import os
from dataclasses import dataclass, field
from pathlib import Path

from .core.did import realm_uri
from .core.signing import key_from_seed, generate_key


@dataclass
class ServerConfig:
    realm_id: str = "plaza.local"
    # 32-byte Ed25519 seed for the realm signing key; None = ephemeral key (dev only, warned at startup)
    realm_key_seed: bytes | None = None
    store_type: str = "sqlite"
    store_path: str = ":memory:"
    schemas_dir: Path | None = None  # default: <repo>/spec/schemas
    require_verified_for_listing: bool = False
    # IdentityVerifier methods advertised at registration (empty until M2 wires real verifiers)
    verifier_methods: list[str] = field(default_factory=list)

    @property
    def realm_uri(self) -> str:
        return realm_uri(self.realm_id)

    @classmethod
    def from_env(cls) -> "ServerConfig":
        seed_hex = os.environ.get("PLAZA_REALM_KEY_SEED_HEX")
        return cls(
            realm_id=os.environ.get("PLAZA_REALM_ID", "plaza.local"),
            realm_key_seed=bytes.fromhex(seed_hex) if seed_hex else None,
            store_type=os.environ.get("PLAZA_STORE_TYPE", "sqlite"),
            store_path=os.environ.get("PLAZA_STORE_PATH", ":memory:"),
            schemas_dir=Path(os.environ["PLAZA_SCHEMAS_DIR"]) if os.environ.get("PLAZA_SCHEMAS_DIR") else None,
            require_verified_for_listing=os.environ.get("PLAZA_REQUIRE_VERIFIED", "") == "1",
        )
