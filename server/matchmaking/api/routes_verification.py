import time
import uuid
from dataclasses import asdict

from fastapi import APIRouter, Request

from ..core.did import derive_owner_key
from ..core.discovery import indexed_from_record
from ..core.errors import MatchmakingError
from ..core.jwt import jwt_sign
from ..core.signing import ATTESTATION_JWS_TYP, detached_jws_sign
from ..spi.verifier import Challenge
from .app import MatchmakingContext, ctx_of

router = APIRouter()


def _now() -> int:
    return int(time.time())


@router.post("/v1/agents/{did}/verification-challenge")
async def begin_verification(did: str, request: Request):
    ctx: MatchmakingContext = ctx_of(request)
    body = await request.json()
    method = body.get("method")
    params = body.get("params") or {}

    record = ctx.store.get_card(did)
    if record is None:
        raise MatchmakingError("agent_not_found", did)
    if record.revoked:
        raise MatchmakingError("agent_revoked", did)

    verifier = ctx.verifiers.get(method)
    if verifier is None:
        raise MatchmakingError(
            "verification_failed",
            f"method '{method}' not configured on this realm; available: {sorted(ctx.verifiers)}",
        )

    challenge = verifier.begin(did, record.card["matchmaking"]["owner"]["type"], params, _now())
    ctx.store.put_challenge(asdict(challenge))
    return {
        "challenge_id": challenge.challenge_id,
        "method": challenge.method,
        "expires_at": challenge.expires_at,
        "params": challenge.params,
    }


@router.post("/v1/agents/{did}/verification")
async def complete_verification(did: str, request: Request):
    ctx: MatchmakingContext = ctx_of(request)
    body = await request.json()
    challenge_id = body.get("challenge_id") or ""
    response = body.get("response") or {}
    now = _now()

    ch = ctx.store.take_challenge(challenge_id, now)
    if ch is None or ch.get("did") != did:
        raise MatchmakingError("challenge_not_found", challenge_id)
    verifier = ctx.verifiers.get(ch["method"])
    if verifier is None:
        raise MatchmakingError("verification_failed", f"verifier '{ch['method']}' no longer configured")

    result = verifier.complete(Challenge(**ch), response, now)
    claims = result.claims
    if "sub" not in claims:
        raise MatchmakingError("verification_failed", "verifier produced no sub claim")

    record = ctx.store.get_card(did)
    if record is None:
        raise MatchmakingError("agent_not_found", did)
    if record.revoked:
        raise MatchmakingError("agent_revoked", did)

    owner_key = derive_owner_key(ctx.config.realm_id, ch["method"], claims["sub"])
    card_owner = record.card["matchmaking"]["owner"]
    owner = {
        "type": card_owner["type"],
        "display": card_owner.get("display") or claims["sub"],
        "claims": claims,
        "verified_by": {"realm": ctx.config.realm_id, "method": ch["method"]},
    }
    att_payload = {
        "cert_level": "L1",
        "did": did,
        "owner": owner,
        "registered_at": record.registered_at,
    }
    envelope = {
        "attestation": att_payload,
        "signature": detached_jws_sign(att_payload, ctx.realm_sk, ctx.realm_kid, ATTESTATION_JWS_TYP),
    }
    ctx.store.update_verification(did, envelope, owner_key)
    record.attestation = envelope
    record.owner_key = owner_key
    ctx.search.index(indexed_from_record(record))
    ctx.audit.emit({
        "ts": now, "realm": ctx.config.realm_id, "event_type": "agent.verified",
        "outcome": "success", "target_did": did, "detail": {"method": ch["method"]},
    })
    ctx.notifier.emit(
        {"ts": now, "event": "agent_updated", "did": did,
         "summary": {"name": record.card["name"], "cert_level": "L1"}},
        record.card["matchmaking"]["visibility"], claims,
    )

    owner_token = jwt_sign(
        {
            "iss": ctx.config.realm_uri,
            "sub": owner_key,
            "aud": ctx.config.realm_uri,
            "typ": "owner",
            "did": did,
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + ctx.config.owner_token_ttl_seconds,
        },
        ctx.realm_sk,
        kid=ctx.realm_kid,
    )
    return {"did": did, "cert_level": "L1", "owner": owner, "owner_token": owner_token}
