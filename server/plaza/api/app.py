import hashlib
import logging
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from ..config import ServerConfig
from ..core.card import SchemaRegistry
from ..core.errors import PlazaError
from ..core.signing import generate_key, jwk_pub, key_from_seed, public_raw
from ..spi.store import Store

log = logging.getLogger("plaza")


@dataclass
class PlazaContext:
    config: ServerConfig
    store: Store
    realm_sk: Ed25519PrivateKey
    realm_kid: str
    realm_jwk: dict
    schemas: SchemaRegistry

    @property
    def realm_pk_raw(self) -> bytes:
        return public_raw(self.realm_sk)


def _build_context(config: ServerConfig, store: Store | None) -> PlazaContext:
    if config.realm_key_seed is not None:
        realm_sk = key_from_seed(config.realm_key_seed)
    else:
        realm_sk = generate_key()
        log.warning(
            "realm %s: no PLAZA_REALM_KEY_SEED_HEX configured — using an EPHEMERAL signing key "
            "(tokens/attestations will not survive restart; dev only)",
            config.realm_id,
        )
    pk_raw = public_raw(realm_sk)
    realm_kid = "plaza-" + hashlib.sha256(pk_raw).hexdigest()[:16]
    if store is None:
        if config.store_type != "sqlite":
            raise ValueError(
                f"store type '{config.store_type}' has no built-in implementation in M1 "
                "(postgres store lands in M2 with docker-compose testability)"
            )
        from ..builtin.store_sqlite import SqliteStore

        store = SqliteStore(config.store_path)
    return PlazaContext(
        config=config,
        store=store,
        realm_sk=realm_sk,
        realm_kid=realm_kid,
        realm_jwk=jwk_pub(pk_raw),
        schemas=SchemaRegistry(config.schemas_dir),
    )


def create_app(config: ServerConfig | None = None, store: Store | None = None) -> FastAPI:
    config = config or ServerConfig.from_env()
    ctx = _build_context(config, store)

    app = FastAPI(title="Agent Plaza", version="0.1.0", docs_url=None, redoc_url=None)
    app.state.plaza = ctx

    @app.exception_handler(PlazaError)
    async def _plaza_error_handler(request: Request, exc: PlazaError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status,
            content=exc.problem(instance=request.url.path),
            media_type="application/problem+json",
        )

    from .routes import router

    app.include_router(router)
    return app


def ctx_of(app_or_request) -> PlazaContext:
    if isinstance(app_or_request, Request):
        return app_or_request.app.state.plaza
    return app_or_request.state.plaza
