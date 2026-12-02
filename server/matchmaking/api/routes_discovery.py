"""GET /v1/agents — discovery search (protocol.md §5.1).

Visibility/expiry/revocation filtering is enforced by core.discovery.run_search
above the SearchBackend, never by the backend alone (§5.3).
"""
import time

from fastapi import APIRouter, Query, Request

from ..core.discovery import CERT_ORDER, run_search
from ..core.errors import MatchmakingError
from ..core.jwt import jwt_decode_unverified, jwt_verify
from ..core.did import parse_did
from ..core.visibility import ViewerCtx
from .app import ctx_of

router = APIRouter()

_FORMS = {"service", "cli", "im-bot", "virtual-employee"}


def _discovery_viewer(ctx, request: Request) -> ViewerCtx | None:
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        return None
    token = header[len("Bearer "):]
    _, claims = jwt_decode_unverified(token)
    typ = claims.get("typ")
    if typ == "viewer":
        claims = jwt_verify(token, ctx.realm_pk_raw, aud=ctx.config.realm_uri,
                            error_code="invalid_client", require_iss_sub=False, max_lifetime=None)
        did = claims["sub"]
        return ViewerCtx(kind="agent", did=did, realm=parse_did(did)[0],
                         owner_claims=claims.get("owner_claims", {}))
    if typ == "access":
        # access tokens are aud-bound to a callee DID; accept ones issued by this realm
        aud = claims.get("aud", "")
        claims = jwt_verify(token, ctx.realm_pk_raw, aud=aud,
                            error_code="invalid_client", require_iss_sub=False, max_lifetime=None)
        if parse_did(aud)[0] != ctx.config.realm_id:
            raise MatchmakingError("invalid_client", "access token audience is outside this realm")
        did = claims["sub"]
        return ViewerCtx(kind="agent", did=did, realm=parse_did(did)[0],
                         owner_claims=claims.get("owner_claims", {}))
    if typ == "owner":
        claims = jwt_verify(token, ctx.realm_pk_raw, aud=ctx.config.realm_uri,
                            error_code="invalid_client", require_iss_sub=False, max_lifetime=None)
        did = claims.get("did")
        record = ctx.store.get_card(did) if did else None
        owner_claims = (
            record.attestation["attestation"].get("owner", {}).get("claims", {}) if record else {}
        )
        return ViewerCtx(kind="owner", did=did, realm=parse_did(did)[0] if did else None,
                         owner_claims=owner_claims)
    raise MatchmakingError("invalid_client", f"unknown token typ: {typ}")


@router.get("/v1/agents")
async def search_agents(
    request: Request,
    q: str | None = None,
    skill: list[str] | None = Query(None),
    tag: list[str] | None = Query(None),
    form: list[str] | None = Query(None),
    realm: list[str] | None = Query(None),
    min_cert_level: str | None = None,
    sort: str | None = None,
    cursor: str | None = None,
    limit: int = 20,
):
    ctx = ctx_of(request)
    if not 1 <= limit <= 100:
        raise MatchmakingError("invalid_query", "limit must be 1..100")
    if q is not None and len(q) > 512:
        raise MatchmakingError("invalid_query", "q exceeds 512 characters")
    if min_cert_level is not None and min_cert_level not in CERT_ORDER:
        raise MatchmakingError("invalid_query", f"min_cert_level must be one of {CERT_ORDER}")
    if form and not set(form) <= _FORMS:
        raise MatchmakingError("invalid_query", f"form values must be in {sorted(_FORMS)}")
    if sort is not None and sort not in ("updated_at", "relevance"):
        raise MatchmakingError("invalid_query", "sort must be 'updated_at' or 'relevance'")
    if sort == "relevance":
        if not (q or "").strip():
            raise MatchmakingError("invalid_query", "sort=relevance requires q")
        if not getattr(ctx.search, "semantic_enabled", False):
            raise MatchmakingError("invalid_query", "realm has no embedder configured; sort=relevance unsupported")

    viewer = _discovery_viewer(ctx, request)
    query = {"limit": limit}
    for key, val in (("q", q), ("skill", skill), ("tag", tag), ("form", form),
                     ("realm", realm), ("min_cert_level", min_cert_level),
                     ("sort", sort), ("cursor", cursor)):
        if val is not None:
            query[key] = val

    now = int(time.time())
    result = run_search(ctx.search, ctx.store, ctx.config, query, viewer, now)
    ctx.audit.emit({
        "ts": now, "realm": ctx.config.realm_id, "event_type": "discovery.search",
        "outcome": "success",
        **({"actor_did": viewer.did} if viewer and viewer.did else {}),
        "detail": {"query": query, "results": len(result["items"])},
    })
    return result
