import hashlib
import logging
from dataclasses import dataclass, field

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from ..config import ServerConfig
from ..core.card import SchemaRegistry
from ..core.errors import MatchmakingError
from ..core.signing import generate_key, jwk_pub, key_from_seed, public_raw
from ..spi.claims_mapper import ClaimsMapper
from ..spi.mail import MailSender
from ..spi.policy_evaluator import PolicyEvaluator
from ..spi.search import SearchBackend
from ..spi.store import Store
from ..spi.verifier import IdentityVerifier

log = logging.getLogger("matchmaking")


@dataclass
class MatchmakingContext:
    config: ServerConfig
    store: Store
    realm_sk: Ed25519PrivateKey
    realm_kid: str
    realm_jwk: dict
    schemas: SchemaRegistry
    verifiers: dict[str, IdentityVerifier] = field(default_factory=dict)
    evaluator: PolicyEvaluator | None = None
    mapper: ClaimsMapper | None = None
    search: SearchBackend | None = None
    audit: object | None = None  # AuditSink; NullAuditSink when unconfigured
    hub: object | None = None  # RelayHub (protocol.md §8.1)
    notifier: object | None = None  # Notifier (protocol.md §5.4)

    @property
    def realm_pk_raw(self) -> bytes:
        return public_raw(self.realm_sk)


def _build_verifiers(config: ServerConfig, mail_sender: MailSender | None, jwks_fetchers: dict) -> dict[str, IdentityVerifier]:
    from ..builtin.mail_senders import ConsoleMailSender
    from ..builtin.verifier_email_otp import EmailOtpVerifier
    from ..builtin.verifier_oidc import OidcVerifier

    out: dict[str, IdentityVerifier] = {}
    for name, spec in config.verifiers.items():
        vtype, vconf = spec.get("type"), dict(spec.get("config", {}))
        if vtype == "email-otp":
            verifier = EmailOtpVerifier(sender=mail_sender or ConsoleMailSender(), **vconf)
        elif vtype == "oidc":
            fetcher = jwks_fetchers.get(name)
            verifier = OidcVerifier(jwks_fetcher=fetcher, **vconf)
        else:
            raise ValueError(f"unknown verifier type '{vtype}' for '{name}' (M2 built-ins: email-otp, oidc)")
        verifier.name = name
        out[name] = verifier
    return out


def _build_context(
    config: ServerConfig,
    store: Store | None,
    mail_sender: MailSender | None,
    jwks_fetchers: dict,
    http_transport: httpx.BaseTransport | None,
    search: SearchBackend | None = None,
    audit=None,
) -> MatchmakingContext:
    if config.realm_key_seed is not None:
        realm_sk = key_from_seed(config.realm_key_seed)
    else:
        realm_sk = generate_key()
        log.warning(
            "realm %s: no MATCHMAKING_REALM_KEY_SEED_HEX configured — using an EPHEMERAL signing key "
            "(tokens/attestations will not survive restart; dev only)",
            config.realm_id,
        )
    pk_raw = public_raw(realm_sk)
    realm_kid = "matchmaking-" + hashlib.sha256(pk_raw).hexdigest()[:16]
    if store is None:
        if config.store_type == "mysql":
            from ..builtin.store_mysql import MysqlStore

            store = MysqlStore(**config.store_config)
        elif config.store_type == "sqlite":
            from ..builtin.store_sqlite import SqliteStore

            store = SqliteStore(config.store_path)
        else:
            raise ValueError(
                f"store type '{config.store_type}' has no built-in implementation "
                "(built-ins: sqlite, mysql; postgres planned)"
            )

    search_type = config.search_type or ("mysql" if config.store_type == "mysql" else "sqlite")
    if search is None:
        if search_type == "mysql":
            from ..builtin.search_mysql import MysqlSearch

            search = MysqlSearch(**config.store_config)
        elif search_type == "sqlite":
            from ..builtin.search_sqlite import SqliteSearch

            search = SqliteSearch(config.store_path)
        else:
            raise ValueError(f"unknown search_type '{search_type}' (built-ins: sqlite, mysql)")

    if config.embedder_type:
        if config.embedder_type != "http-openai":
            raise ValueError(
                f"unknown embedder_type '{config.embedder_type}' (built-in: http-openai)"
            )
        from ..builtin.embedder_http import HttpEmbedder
        from ..builtin.search_semantic import SemanticSearchBackend

        embedder = HttpEmbedder(**config.embedder_config)
        vector_db = (
            {"type": "mysql", **config.store_config}
            if search_type == "mysql"
            else {"type": "sqlite", "path": config.store_path}
        )
        search = SemanticSearchBackend(
            search, embedder, vector_db,
            window=config.semantic_window,
            scan_limit=config.semantic_scan_limit,
            rrf_k=config.semantic_rrf_k,
        )

    if audit is None:
        from ..builtin.audit_sinks import InMemoryAuditSink, JsonlAuditSink, NullAuditSink

        if config.audit_type == "jsonl":
            audit = JsonlAuditSink(config.audit_path)
        elif config.audit_type == "in-memory":
            audit = InMemoryAuditSink()
        else:
            audit = NullAuditSink()

    from ..builtin.claims_mappers import KeyFilterMapper
    from ..builtin.policy_webhook import HttpWebhookEvaluator
    from ..spi.notifier import NullNotifier
    from .relay_hub import RelayHub

    if config.notifier_enabled:
        from ..builtin.notifier import NotifierHub

        notifier = NotifierHub(store, config, audit=audit)
    else:
        notifier = NullNotifier()

    return MatchmakingContext(
        config=config,
        store=store,
        realm_sk=realm_sk,
        realm_kid=realm_kid,
        realm_jwk=jwk_pub(pk_raw),
        schemas=SchemaRegistry(config.schemas_dir),
        verifiers=_build_verifiers(config, mail_sender, jwks_fetchers),
        evaluator=HttpWebhookEvaluator(transport=http_transport),
        mapper=KeyFilterMapper(config.claims_keys),
        search=search,
        audit=audit,
        hub=RelayHub(),
        notifier=notifier,
    )


def create_app(
    config: ServerConfig | None = None,
    store: Store | None = None,
    mail_sender: MailSender | None = None,
    jwks_fetchers: dict | None = None,
    http_transport: httpx.BaseTransport | None = None,
    search: SearchBackend | None = None,
    audit=None,
) -> FastAPI:
    """App factory. All SPI collaborators are injectable for tests/embedding."""
    config = config or ServerConfig.from_env()
    ctx = _build_context(config, store, mail_sender, jwks_fetchers or {}, http_transport, search, audit)

    app = FastAPI(title="Agent Matchmaking", version="0.1.0", docs_url=None, redoc_url=None)
    app.state.matchmaking = ctx

    @app.exception_handler(MatchmakingError)
    async def _matchmaking_error_handler(request: Request, exc: MatchmakingError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status,
            content=exc.problem(instance=request.url.path),
            media_type="application/problem+json",
        )

    @app.on_event("shutdown")
    def _shutdown():
        if hasattr(ctx.notifier, "close"):
            ctx.notifier.close()
        if hasattr(ctx.search, "close"):
            ctx.search.close()

    from .routes import router as agents_router
    from .routes_discovery import router as discovery_router
    from .routes_events import router as events_router
    from .routes_relay import router as relay_router
    from .routes_token import router as token_router
    from .routes_verification import router as verification_router

    app.include_router(agents_router)
    app.include_router(discovery_router)
    app.include_router(events_router)
    app.include_router(relay_router)
    app.include_router(verification_router)
    app.include_router(token_router)
    return app


def ctx_of(app_or_request) -> MatchmakingContext:
    if isinstance(app_or_request, Request):
        return app_or_request.app.state.matchmaking
    return app_or_request.state.matchmaking
