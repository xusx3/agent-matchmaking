import os
from dataclasses import dataclass, field
from pathlib import Path

from .core.did import realm_uri


@dataclass
class ServerConfig:
    realm_id: str = "plaza.local"
    # 32-byte Ed25519 seed for the realm signing key; None = ephemeral key (dev only, warned at startup)
    realm_key_seed: bytes | None = None
    store_type: str = "sqlite"
    store_path: str = ":memory:"
    schemas_dir: Path | None = None  # default: <repo>/spec/schemas

    # IdentityVerifier wiring: name -> {"type": "email-otp"|"oidc", "config": {...}}
    # OidcVerifier config keys: issuer, client_id, authorization_endpoint?, redirect_uri?, jwks_url?
    verifiers: dict[str, dict] = field(default_factory=dict)
    mail_sender_type: str = "console"  # console | in-memory (tests inject the instance directly)

    claims_keys: tuple[str, ...] = ("sub", "groups", "email")  # ClaimsMapper key allowlist
    owner_token_ttl_seconds: int = 30 * 86400
    access_token_ttl_seconds: int = 900
    org_claim_key: str = "groups"  # visibility mode 'org' matching key
    require_verified_for_listing: bool = False

    @property
    def realm_uri(self) -> str:
        return realm_uri(self.realm_id)

    @classmethod
    def from_env(cls) -> "ServerConfig":
        import json

        seed_hex = os.environ.get("PLAZA_REALM_KEY_SEED_HEX")
        verifiers = json.loads(os.environ.get("PLAZA_VERIFIERS", "{}"))
        return cls(
            realm_id=os.environ.get("PLAZA_REALM_ID", "plaza.local"),
            realm_key_seed=bytes.fromhex(seed_hex) if seed_hex else None,
            store_type=os.environ.get("PLAZA_STORE_TYPE", "sqlite"),
            store_path=os.environ.get("PLAZA_STORE_PATH", ":memory:"),
            schemas_dir=Path(os.environ["PLAZA_SCHEMAS_DIR"]) if os.environ.get("PLAZA_SCHEMAS_DIR") else None,
            verifiers=verifiers,
            require_verified_for_listing=os.environ.get("PLAZA_REQUIRE_VERIFIED", "") == "1",
        )
