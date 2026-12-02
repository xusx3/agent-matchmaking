import time

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ..core.card import card_hash, validate_card_fully
from ..core.did import parse_did
from ..core.discovery import indexed_from_record
from ..core.errors import MatchmakingError
from ..core.jwt import jwt_decode_unverified, jwt_verify
from ..core.signing import (
    ATTESTATION_JWS_TYP,
    HEARTBEAT_JWS_TYP,
    detached_jws_sign,
    detached_jws_verify,
    jwk_to_raw,
)
from ..core.visibility import ViewerCtx, viewer_admits
from ..spi.store import AgentRecord
from .app import MatchmakingContext, ctx_of

router = APIRouter()

HEARTBEAT_SKEW = 300


def _ctx(request: Request) -> MatchmakingContext:
    return ctx_of(request)


def _now() -> int:
    return int(time.time())


def _bearer_viewer(ctx: MatchmakingContext, request: Request, did: str) -> tuple[ViewerCtx | None, bool]:
    """Parse Authorization: Bearer into (viewer, is_owner_of_did). Invalid tokens raise."""
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        return None, False
    token = header[len("Bearer "):]
    _, claims = jwt_decode_unverified(token)
    typ = claims.get("typ")
    if typ not in ("viewer", "access", "owner"):
        raise MatchmakingError("invalid_client", f"unknown token typ: {typ}")
    aud = did if typ == "access" else ctx.config.realm_uri
    claims = jwt_verify(
        token, ctx.realm_pk_raw, aud=aud, error_code="invalid_client",
        require_iss_sub=False, max_lifetime=None,
    )
    if typ == "owner":
        return None, claims.get("did") == did
    return ViewerCtx(
        kind="agent", did=claims.get("sub"), realm=parse_did(claims["sub"])[0],
        owner_claims=claims.get("owner_claims", {}),
    ), False


@router.post("/v1/agents")
async def register_agent(request: Request):
    ctx = _ctx(request)
    body = await request.json()
    card = body.get("card")
    if not isinstance(card, dict):
        raise MatchmakingError("invalid_card", "body must be {'card': <Agent Card>}")

    did = validate_card_fully(card, ctx.config.realm_id, ctx.schemas)

    now = _now()
    existing = ctx.store.get_card(did)
    if existing and existing.revoked:
        raise MatchmakingError("agent_revoked", f"{did} was revoked; re-registration requires operator action")
    created = existing is None
    if existing:
        if_match = (request.headers.get("if-match") or "").strip('"')
        if if_match != existing.card_hash:
            raise MatchmakingError(
                "card_conflict",
                "If-Match must carry the sha256-hex (JCS of stored card) for updates",
            )

    # Preserve verification state across re-submissions when the owner is unchanged
    # (protocol.md §4.2: agents SHOULD re-submit an updated card after verification).
    prior = existing.attestation["attestation"] if existing else None
    same_owner = bool(
        prior
        and prior["owner"]["claims"].get("sub") == card["matchmaking"]["owner"]["claims"].get("sub")
    )
    keep_verified = bool(prior and prior["cert_level"] != "L0" and same_owner)
    if keep_verified:
        attestation_payload = dict(prior)
    else:
        attestation_payload = {
            "cert_level": "L0",
            "did": did,
            "owner": card["matchmaking"]["owner"],
            "registered_at": existing.registered_at if existing else now,
        }
    attestation = {
        "attestation": attestation_payload,
        "signature": detached_jws_sign(
            attestation_payload, ctx.realm_sk, ctx.realm_kid, ATTESTATION_JWS_TYP
        ),
    }
    record = AgentRecord(
        did=did,
        card=card,
        attestation=attestation,
        card_hash=card_hash(card),
        registered_at=attestation_payload["registered_at"],
        last_heartbeat=now,
        owner_key=existing.owner_key if keep_verified else None,
    )
    ctx.store.put_card(record)
    ctx.search.index(indexed_from_record(record))
    ctx.audit.emit({
        "ts": now, "realm": ctx.config.realm_id,
        "event_type": "agent.registered" if created else "agent.updated",
        "outcome": "success", "target_did": did,
        "detail": {"cert_level": attestation_payload["cert_level"]},
    })
    ctx.notifier.emit(
        {"ts": now, "event": "agent_registered" if created else "agent_updated", "did": did,
         "summary": {"name": card["name"], "form": card["matchmaking"]["form"],
                     "cert_level": attestation_payload["cert_level"],
                     "skills": [s["id"] for s in card.get("skills", [])]}},
        card["matchmaking"]["visibility"], attestation_payload["owner"].get("claims", {}),
    )

    return JSONResponse(
        status_code=201 if created else 200,
        content={
            "did": did,
            "cert_level": attestation_payload["cert_level"],
            "owner_verification": {
                "required": attestation_payload["cert_level"] == "L0",
                "methods": sorted(ctx.verifiers),
            },
        },
    )


@router.get("/v1/agents/{did}")
async def get_agent(did: str, request: Request):
    ctx = _ctx(request)
    try:
        parse_did(did)
    except ValueError as e:
        raise MatchmakingError("agent_not_found", str(e)) from e
    record = ctx.store.get_card(did)
    if record is None:
        raise MatchmakingError("agent_not_found", did)

    viewer, is_owner = _bearer_viewer(ctx, request, did)
    target_claims = record.attestation["attestation"]["owner"].get("claims") or record.card["matchmaking"]["owner"]["claims"]
    admitted = is_owner or viewer_admits(
        record.card["matchmaking"]["visibility"], target_claims, viewer, ctx.config.org_claim_key
    )
    # Invisible agents answer 404 (never 403) to prevent enumeration — protocol.md §5.3.
    if not admitted:
        raise MatchmakingError("agent_not_found", did)

    return {
        "card": record.card,
        "attestation": record.attestation,
        "last_heartbeat": record.last_heartbeat,
        "revoked": record.revoked,
        "expired": record.is_expired(_now()),
    }


@router.delete("/v1/agents/{did}")
async def revoke_agent(did: str, request: Request):
    ctx = _ctx(request)
    record = ctx.store.get_card(did)
    if record is None:
        raise MatchmakingError("agent_not_found", did)
    if record.revoked:
        raise MatchmakingError("agent_revoked", did)

    assertion = request.headers.get("x-client-assertion")
    authorization = request.headers.get("authorization", "")
    now = _now()

    if assertion:
        # Path 1: agent key holder (client assertion, protocol.md §6.1)
        _, unverified = jwt_decode_unverified(assertion)
        if unverified.get("sub") != did or unverified.get("iss") != did:
            raise MatchmakingError("invalid_assertion", "assertion iss/sub must equal the target did")
        pk_raw = jwk_to_raw(record.card["matchmaking"]["public_key"])
        claims = jwt_verify(assertion, pk_raw, aud=ctx.config.realm_uri)
        if ctx.store.jti_seen(claims["jti"], now):
            raise MatchmakingError("invalid_assertion", "assertion jti replayed (single-use realm-wide)")
        ctx.store.jti_mark(claims["jti"], now, ttl_seconds=300)
    elif authorization.startswith("Bearer "):
        # Path 2: verified owner without the agent key (owner token, protocol.md §9.1)
        token = authorization[len("Bearer "):]
        _, unverified = jwt_decode_unverified(token)
        if unverified.get("typ") != "owner":
            raise MatchmakingError("invalid_assertion", "bearer token must be an owner token")
        claims = jwt_verify(
            token, ctx.realm_pk_raw, aud=ctx.config.realm_uri,
            error_code="invalid_assertion", require_iss_sub=False, max_lifetime=None,
        )
        if claims.get("did") != did:
            raise MatchmakingError("invalid_assertion", "owner token is scoped to another agent")
        if not record.owner_key or claims.get("sub") != record.owner_key:
            raise MatchmakingError("invalid_assertion", "owner token does not match this agent's verified owner")
    else:
        raise MatchmakingError(
            "invalid_assertion",
            "X-Client-Assertion (agent key) or Authorization: Bearer <owner token> required",
        )

    ctx.store.revoke(did, reason=None, now=now)
    ctx.search.remove(did)
    ctx.audit.emit({
        "ts": now, "realm": ctx.config.realm_id, "event_type": "agent.revoked",
        "outcome": "success", "target_did": did,
        "detail": {"via": "assertion" if assertion else "owner_token"},
    })
    ctx.notifier.emit(
        {"ts": now, "event": "agent_revoked", "did": did,
         "summary": {"name": record.card["name"]}},
        record.card["matchmaking"]["visibility"],
        record.attestation["attestation"].get("owner", {}).get("claims", {}),
    )
    return {"did": did, "revoked_at": now}


@router.post("/v1/agents/{did}/heartbeat")
async def heartbeat(did: str, request: Request):
    ctx = _ctx(request)
    body = await request.json()
    ts, signature = body.get("ts"), body.get("signature")
    if not isinstance(ts, int) or not isinstance(signature, str):
        raise MatchmakingError("invalid_card", "body must be {'ts': <unix int>, 'signature': '<detached JWS>'}")

    record = ctx.store.get_card(did)
    if record is None:
        raise MatchmakingError("agent_not_found", did)
    if record.revoked:
        raise MatchmakingError("agent_revoked", did)
    if abs(_now() - ts) > HEARTBEAT_SKEW:
        raise MatchmakingError("invalid_card", "ts skew exceeds 300s")

    pk_raw = jwk_to_raw(record.card["matchmaking"]["public_key"])
    detached_jws_verify(signature, {"did": did, "ts": ts}, pk_raw, HEARTBEAT_JWS_TYP, kid=did)
    ctx.store.heartbeat(did, ts)
    record.last_heartbeat = ts
    ctx.search.index(indexed_from_record(record))
    return JSONResponse(status_code=204, content=None)


@router.get("/v1/.well-known/jwks.json")
async def jwks(request: Request):
    ctx = _ctx(request)
    return {"keys": [{**ctx.realm_jwk, "alg": "EdDSA", "kid": ctx.realm_kid, "use": "sig"}]}


@router.get("/v1/revocations")
async def revocations(request: Request, since: int = 0):
    ctx = _ctx(request)
    items = ctx.store.list_revocations(since)
    return {
        "items": [{"did": r.did, "reason": r.reason, "revoked_at": r.revoked_at} for r in items],
        "server_time": _now(),
    }
