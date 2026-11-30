import time

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ..core.card import card_hash, validate_card_fully
from ..core.did import parse_did
from ..core.errors import PlazaError
from ..core.jwt import jwt_decode_unverified, jwt_verify
from ..core.signing import (
    ATTESTATION_JWS_TYP,
    HEARTBEAT_JWS_TYP,
    detached_jws_sign,
    detached_jws_verify,
    jwk_to_raw,
)
from ..spi.store import AgentRecord
from .app import PlazaContext, ctx_of

router = APIRouter()

HEARTBEAT_SKEW = 300


def _ctx(request: Request) -> PlazaContext:
    return ctx_of(request)


def _now() -> int:
    return int(time.time())


@router.post("/v1/agents")
async def register_agent(request: Request):
    ctx = _ctx(request)
    body = await request.json()
    card = body.get("card")
    if not isinstance(card, dict):
        raise PlazaError("invalid_card", "body must be {'card': <Agent Card>}")

    did = validate_card_fully(card, ctx.config.realm_id, ctx.schemas)

    now = _now()
    existing = ctx.store.get_card(did)
    if existing and existing.revoked:
        raise PlazaError("agent_revoked", f"{did} was revoked; re-registration requires operator action")
    created = existing is None
    if existing:
        if_match = (request.headers.get("if-match") or "").strip('"')
        if if_match != existing.card_hash:
            raise PlazaError(
                "card_conflict",
                "If-Match must carry the sha256-hex (JCS of stored card) for updates",
            )

    attestation_payload = {
        "cert_level": "L0",
        "did": did,
        "owner": card["plaza"]["owner"],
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
    )
    ctx.store.put_card(record)

    return JSONResponse(
        status_code=201 if created else 200,
        content={
            "did": did,
            "cert_level": "L0",
            "owner_verification": {"required": True, "methods": ctx.config.verifier_methods},
        },
    )


@router.get("/v1/agents/{did}")
async def get_agent(did: str, request: Request):
    ctx = _ctx(request)
    try:
        parse_did(did)
    except ValueError as e:
        raise PlazaError("agent_not_found", str(e)) from e
    record = ctx.store.get_card(did)
    # M1: only public cards are served; non-public modes return 404 to prevent
    # enumeration (viewer tokens land with M2/M3 — protocol.md §5.3).
    if record is None or record.card["plaza"]["visibility"]["mode"] != "public":
        raise PlazaError("agent_not_found", did)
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
    assertion = request.headers.get("x-client-assertion")
    if not assertion:
        raise PlazaError("invalid_assertion", "X-Client-Assertion header required (protocol.md §6.1)")

    _, unverified = jwt_decode_unverified(assertion)
    if unverified.get("sub") != did or unverified.get("iss") != did:
        raise PlazaError("invalid_assertion", "assertion iss/sub must equal the target did")

    record = ctx.store.get_card(did)
    if record is None:
        raise PlazaError("agent_not_found", did)
    if record.revoked:
        raise PlazaError("agent_revoked", did)

    pk_raw = jwk_to_raw(record.card["plaza"]["public_key"])
    claims = jwt_verify(assertion, pk_raw, aud=ctx.config.realm_uri)

    now = _now()
    if ctx.store.jti_seen(claims["jti"], now):
        raise PlazaError("invalid_assertion", "assertion jti replayed")
    ctx.store.jti_mark(claims["jti"], now, ttl_seconds=300)

    ctx.store.revoke(did, reason=None, now=now)
    return {"did": did, "revoked_at": now}


@router.post("/v1/agents/{did}/heartbeat")
async def heartbeat(did: str, request: Request):
    ctx = _ctx(request)
    body = await request.json()
    ts, signature = body.get("ts"), body.get("signature")
    if not isinstance(ts, int) or not isinstance(signature, str):
        raise PlazaError("invalid_card", "body must be {'ts': <unix int>, 'signature': '<detached JWS>'}")

    record = ctx.store.get_card(did)
    if record is None:
        raise PlazaError("agent_not_found", did)
    if record.revoked:
        raise PlazaError("agent_revoked", did)
    if abs(_now() - ts) > HEARTBEAT_SKEW:
        raise PlazaError("invalid_card", "ts skew exceeds 300s")

    pk_raw = jwk_to_raw(record.card["plaza"]["public_key"])
    detached_jws_verify(signature, {"did": did, "ts": ts}, pk_raw, HEARTBEAT_JWS_TYP, kid=did)
    ctx.store.heartbeat(did, ts)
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
