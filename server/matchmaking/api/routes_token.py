"""POST /v1/oauth/token — OAuth2 token-exchange (protocol.md §6).

Caller authenticates with a client assertion (§6.1); the realm issues viewer or
access tokens. Assertions are single-use realm-wide via the shared jti store (§9.1).
"""
import time
import uuid

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ..core.did import parse_did
from ..core.errors import MatchmakingError
from ..core.jwt import jwt_decode_unverified, jwt_sign, jwt_verify
from ..core.policy import CallerContext, evaluate
from ..core.signing import jwk_to_raw
from ..core.visibility import ViewerCtx, viewer_admits
from .app import MatchmakingContext, ctx_of

router = APIRouter()

TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"
DISCOVER_SCOPE = "matchmaking:discover"
TOKEN_CLAIMS_SCHEMA = "urn:agentmatchmaking:schema:token-claims:0.1"


def _now() -> int:
    return int(time.time())


def _oauth_error(ctx, status: int, error: str, description: str = "", matchmaking_code: str | None = None):
    ctx.audit.emit({
        "ts": _now(), "realm": ctx.config.realm_id, "event_type": "token.denied",
        "outcome": "denied", "detail": {"error": error, "description": description, "matchmaking_code": matchmaking_code},
    })
    body = {"error": error}
    if description:
        body["error_description"] = description
    if matchmaking_code:
        body["matchmaking_detail"] = {"type": f"urn:agentmatchmaking:error:{matchmaking_code}"}
    return JSONResponse(status_code=status, content=body)


@router.post("/v1/oauth/token")
async def token_endpoint(request: Request):
    ctx: MatchmakingContext = ctx_of(request)
    form = await request.form()
    grant = form.get("grant_type")
    if grant != TOKEN_EXCHANGE_GRANT:
        return _oauth_error(ctx, 400, "unsupported_grant_type", "only token-exchange is supported")
    if form.get("subject_token_type") not in (None, JWT_TOKEN_TYPE):
        return _oauth_error(ctx, 400, "invalid_request", "subject_token_type must be jwt")

    subject_token = form.get("subject_token")
    resource = form.get("resource")
    scopes = (form.get("scope") or "").split()
    if not subject_token or not resource:
        return _oauth_error(ctx, 400, "invalid_request", "subject_token and resource are required")

    now = _now()
    try:
        _, unverified = jwt_decode_unverified(str(subject_token))
        caller_did = unverified.get("sub")
        record = ctx.store.get_card(caller_did) if isinstance(caller_did, str) else None
        if record is None:
            return _oauth_error(ctx, 401, "invalid_client", "subject not registered in this realm")
        if record.revoked:
            return _oauth_error(ctx, 401, "invalid_client", "", matchmaking_code="agent_revoked")
        pk = jwk_to_raw(record.card["matchmaking"]["public_key"])
        claims = jwt_verify(
            str(subject_token), pk, aud=ctx.config.realm_uri, error_code="invalid_client"
        )
        if ctx.store.jti_seen(claims["jti"], now):
            return _oauth_error(ctx, 401, "invalid_client", "assertion jti replayed (single-use realm-wide)")
        ctx.store.jti_mark(claims["jti"], now, 300)
        if record.is_expired(now):
            return _oauth_error(ctx, 401, "invalid_client", "", matchmaking_code="agent_expired")
    except MatchmakingError as e:
        return _oauth_error(ctx, e.status if e.status in (400, 401) else 401, "invalid_client", e.detail)

    att = record.attestation["attestation"]
    caller_cert = att["cert_level"]
    caller_claims = att["owner"].get("claims", {})
    caller_realm = parse_did(caller_did)[0]

    if resource == ctx.config.realm_uri:
        if scopes != [DISCOVER_SCOPE]:
            return _oauth_error(ctx, 400, "invalid_scope", "viewer tokens require scope=matchmaking:discover exactly")
        return _issue(ctx, {
            "typ": "viewer", "sub": caller_did, "aud": ctx.config.realm_uri,
            "scope": DISCOVER_SCOPE, "cert_level": caller_cert,
        }, now, validate=True)

    try:
        parse_did(str(resource))
    except ValueError:
        return _oauth_error(ctx, 400, "invalid_request", "resource must be a matchmaking DID or the realm URI")
    callee_did = str(resource)
    callee = ctx.store.get_card(callee_did)
    if callee is None:
        return _oauth_error(ctx, 403, "access_denied", "", matchmaking_code="agent_not_found")
    if callee.revoked:
        return _oauth_error(ctx, 403, "access_denied", "", matchmaking_code="agent_revoked")
    if callee.is_expired(now):
        return _oauth_error(ctx, 403, "access_denied", "", matchmaking_code="agent_expired")

    cc = callee.card
    if cc["matchmaking"]["endpoint_mode"] == "relay" and not ctx.config.relay_enabled:
        raise MatchmakingError("relay_not_supported", f"{callee_did} is relay-only and relay is not enabled on this realm")

    skill_ids = []
    for s in scopes:
        if not s.startswith("skill:"):
            return _oauth_error(ctx, 400, "invalid_scope", f"bad scope '{s}'")
        skill_ids.append(s.split(":", 1)[1])
    if not skill_ids:
        return _oauth_error(ctx, 400, "invalid_scope", "at least one skill: scope is required")
    known = {s["id"] for s in cc["skills"]}
    unknown = [s for s in skill_ids if s not in known]
    if unknown:
        return _oauth_error(ctx, 400, "invalid_scope", f"callee has no skills: {unknown}")

    # visibility (§5.3)
    viewer = ViewerCtx(kind="agent", did=caller_did, realm=caller_realm, owner_claims=caller_claims)
    target_owner_claims = callee.attestation["attestation"]["owner"].get("claims") or cc["matchmaking"]["owner"]["claims"]
    if not viewer_admits(cc["matchmaking"]["visibility"], target_owner_claims, viewer, ctx.config.org_claim_key):
        return _oauth_error(ctx, 403, "access_denied", "callee visibility policy excludes caller", matchmaking_code="policy_denied")

    # intake policy (§7)
    intake = cc["matchmaking"].get("intake") or {"mode": "local", "default": "deny", "rules": []}
    caller_ctx = CallerContext(
        did=caller_did, realm=caller_realm, cert_level=caller_cert,
        owner_claims=caller_claims, same_realm=(caller_realm == parse_did(callee_did)[0]),
    )
    ext_policy = None
    if intake.get("mode") == "local":
        decision = evaluate(intake, caller_ctx, skill_ids)
        conditions = decision.conditions
        if decision.effect != "allow":
            return _oauth_error(ctx, 
                403, "access_denied",
                f"intake policy: {decision.effect} (matched_rule={decision.matched_rule}, default={intake.get('default')})",
                matchmaking_code="policy_denied",
            )
    else:
        req = {
            "request_id": str(uuid.uuid4()),
            "caller": {"did": caller_did, "realm": caller_realm, "cert_level": caller_cert, "owner_claims": caller_claims},
            "callee_did": callee_did,
            "scopes": scopes,
            "context": {},
            "nonce": uuid.uuid4().hex,
            "timestamp": now,
        }
        resp = ctx.evaluator.decide(req, cc)
        ctx.audit.emit({
            "ts": now, "realm": ctx.config.realm_id, "event_type": "policy.external_decision",
            "outcome": "success" if resp and resp.get("decision") == "allow" else "denied",
            "actor_did": caller_did, "target_did": callee_did,
            "detail": {"decision": resp.get("decision") if resp else "unreachable"},
        })
        if resp is None:
            if intake.get("on_unreachable", "deny") == "deny":
                return _oauth_error(ctx, 403, "access_denied", "external policy endpoint unreachable", matchmaking_code="policy_denied")
            decision = evaluate(
                {"mode": "local", "default": "deny", "rules": intake.get("fallback_rules", [])},
                caller_ctx, skill_ids,
            )
            conditions = decision.conditions
            if decision.effect != "allow":
                return _oauth_error(ctx, 403, "access_denied", f"fallback rules: {decision.effect}", matchmaking_code="policy_denied")
        else:
            if resp.get("decision") != "allow":
                return _oauth_error(ctx, 403, "access_denied", str(resp.get("reason", "")), matchmaking_code="policy_denied")
            conditions = {}
            ext_policy = {"decision": "allow", "signed_by": callee_did}
            if isinstance(resp.get("ttl"), int):
                ext_policy["ttl"] = resp["ttl"]
            if isinstance(resp.get("extra_claims"), dict):
                ext_policy["extra_claims"] = resp["extra_claims"]

    if conditions.get("require_human_approval"):
        return _oauth_error(ctx, 
            403, "access_denied",
            "callee requires human approval; approval workflow not implemented in M2",
            matchmaking_code="policy_denied",
        )
    rate = conditions.get("rate")
    if rate and not ctx.store.rate_bucket(f"{caller_did}|{callee_did}|{','.join(sorted(skill_ids))}", rate):
        raise MatchmakingError("rate_limited", f"exceeds {rate} for this caller x callee x skills")

    token_claims = {
        "typ": "access", "sub": caller_did, "aud": callee_did,
        "scope": " ".join(f"skill:{s}" for s in skill_ids), "cert_level": caller_cert,
    }
    mapped = ctx.mapper.map(caller_claims, callee_did, skill_ids)
    if mapped:
        token_claims["owner_claims"] = mapped
    if ext_policy:
        token_claims["ext_policy"] = ext_policy
    return _issue(ctx, token_claims, now, validate=True)


def _issue(ctx: MatchmakingContext, claims: dict, now: int, validate: bool = False) -> dict:
    full = {
        "iss": ctx.config.realm_uri,
        "iat": now,
        "exp": now + ctx.config.access_token_ttl_seconds,
        "jti": uuid.uuid4().hex,
        **claims,
    }
    if validate:
        errors = list(ctx.schemas.validator(TOKEN_CLAIMS_SCHEMA).iter_errors(full))
        if errors:
            raise RuntimeError(f"internal error: token claims violate spec schema: {errors[0].message}")
    token = jwt_sign(full, ctx.realm_sk, kid=ctx.realm_kid)
    ctx.audit.emit({
        "ts": now, "realm": ctx.config.realm_id, "event_type": "token.issued",
        "outcome": "success", "actor_did": full["sub"],
        **({"target_did": full["aud"]} if str(full["aud"]).startswith("did:matchmaking:") else {}),
        "detail": {"typ": full["typ"], "scope": full["scope"]},
    })
    return {
        "access_token": token,
        "token_type": "Bearer",
        "expires_in": ctx.config.access_token_ttl_seconds,
        "scope": full["scope"],
    }
