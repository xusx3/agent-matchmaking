import os
import re
from dataclasses import dataclass, field, fields
from pathlib import Path

from .core.did import realm_uri

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _expand_env(value):
    """Recursively replace ${VAR} / ${VAR:-default} in strings."""
    if isinstance(value, str):
        def sub(m):
            if m.group(1) in os.environ:
                return os.environ[m.group(1)]
            if m.group(2) is not None:
                return m.group(2)
            raise ValueError(f"environment variable '{m.group(1)}' is required by config but not set")
        return _ENV_RE.sub(sub, value)
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    return value


@dataclass
class ServerConfig:
    realm_id: str = "matchmaking.local"
    # 32-byte Ed25519 seed for the realm signing key; None = ephemeral key (dev only, warned at startup)
    realm_key_seed: bytes | None = None
    store_type: str = "sqlite"
    store_path: str = ":memory:"
    store_config: dict = field(default_factory=dict)  # mysql: host/port/user/password/database
    schemas_dir: Path | None = None  # default: <repo>/spec/schemas

    search_type: str | None = None  # sqlite | mysql; None = follow store_type
    embedder_type: str | None = None  # "http-openai"; None = semantic search disabled
    embedder_config: dict = field(default_factory=dict)  # base_url, model, api_key?, timeout?
    semantic_window: int = 100  # vector/keyword candidate window for relevance fusion
    semantic_scan_limit: int = 1000  # bounded filter scan for vector candidates
    semantic_rrf_k: int = 60
    audit_type: str = "none"  # none | jsonl | in-memory
    audit_path: str | None = None  # jsonl file; None = stdout

    # IdentityVerifier wiring: name -> {"type": "email-otp"|"oidc", "config": {...}}
    # OidcVerifier config keys: issuer, client_id, authorization_endpoint?, redirect_uri?, jwks_url?
    verifiers: dict[str, dict] = field(default_factory=dict)
    mail_sender_type: str = "console"  # console | in-memory (tests inject the instance directly)

    claims_keys: tuple[str, ...] = ("sub", "groups", "email")  # ClaimsMapper key allowlist
    owner_token_ttl_seconds: int = 30 * 86400
    access_token_ttl_seconds: int = 900
    org_claim_key: str = "groups"  # visibility mode 'org' matching key
    require_verified_for_listing: bool = False

    relay_enabled: bool = False
    relay_request_timeout_seconds: int = 30
    relay_task_ttl_seconds: int = 86400
    relay_max_payload_bytes: int = 1048576

    notifier_enabled: bool = False
    notifier_sweep_seconds: int = 60
    notifier_queue_size: int = 1000
    notifier_webhook_timeout_seconds: int = 5

    @property
    def realm_uri(self) -> str:
        return realm_uri(self.realm_id)

    @classmethod
    def from_env(cls) -> "ServerConfig":
        import json

        seed_hex = os.environ.get("MATCHMAKING_REALM_KEY_SEED_HEX")
        verifiers = json.loads(os.environ.get("MATCHMAKING_VERIFIERS", "{}"))
        return cls(
            realm_id=os.environ.get("MATCHMAKING_REALM_ID", "matchmaking.local"),
            realm_key_seed=bytes.fromhex(seed_hex) if seed_hex else None,
            store_type=os.environ.get("MATCHMAKING_STORE_TYPE", "sqlite"),
            store_path=os.environ.get("MATCHMAKING_STORE_PATH", ":memory:"),
            store_config=json.loads(os.environ.get("MATCHMAKING_STORE_CONFIG", "{}")),
            search_type=os.environ.get("MATCHMAKING_SEARCH_TYPE") or None,
            embedder_type=os.environ.get("MATCHMAKING_EMBEDDER_TYPE") or None,
            embedder_config=json.loads(os.environ.get("MATCHMAKING_EMBEDDER_CONFIG", "{}")),
            audit_type=os.environ.get("MATCHMAKING_AUDIT_TYPE", "none"),
            audit_path=os.environ.get("MATCHMAKING_AUDIT_PATH") or None,
            schemas_dir=Path(os.environ["MATCHMAKING_SCHEMAS_DIR"]) if os.environ.get("MATCHMAKING_SCHEMAS_DIR") else None,
            verifiers=verifiers,
            require_verified_for_listing=os.environ.get("MATCHMAKING_REQUIRE_VERIFIED", "") == "1",
            relay_enabled=os.environ.get("MATCHMAKING_RELAY_ENABLED", "") == "1",
            notifier_enabled=os.environ.get("MATCHMAKING_NOTIFIER_ENABLED", "") == "1",
        )

    @classmethod
    def from_yaml(cls, path: str | Path) -> "ServerConfig":
        """Load config from YAML; strings support ${VAR} / ${VAR:-default} interpolation."""
        import yaml

        raw = _expand_env(yaml.safe_load(Path(path).read_text(encoding="utf-8")))
        if not isinstance(raw, dict):
            raise ValueError(f"{path}: expected a YAML mapping at top level")
        known = {f.name for f in fields(cls)}
        unknown = set(raw) - known
        if unknown:
            raise ValueError(f"{path}: unknown config keys: {sorted(unknown)}")
        kwargs = dict(raw)
        if "realm_key_seed" in kwargs:
            seed = kwargs["realm_key_seed"]
            kwargs["realm_key_seed"] = bytes.fromhex(seed) if isinstance(seed, str) else seed
        if "schemas_dir" in kwargs and kwargs["schemas_dir"] is not None:
            kwargs["schemas_dir"] = Path(kwargs["schemas_dir"])
        if "claims_keys" in kwargs:
            kwargs["claims_keys"] = tuple(kwargs["claims_keys"])
        return cls(**kwargs)
