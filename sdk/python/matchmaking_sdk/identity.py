"""Agent identity: key custody, DID derivation, card/assertion/heartbeat signing."""
from . import crypto


class AgentIdentity:
    def __init__(self, seed: bytes | None = None):
        self._sk = crypto.key_from_seed(seed) if seed else crypto.generate_key()
        self.pk_raw = crypto.public_raw(self._sk)

    @classmethod
    def generate(cls) -> "AgentIdentity":
        return cls()

    @classmethod
    def from_seed_hex(cls, seed_hex: str) -> "AgentIdentity":
        return cls(bytes.fromhex(seed_hex))

    def seed_hex(self) -> str:
        from cryptography.hazmat.primitives import serialization

        return self._sk.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        ).hex()

    def did(self, realm_id: str) -> str:
        return crypto.derive_did(realm_id, self.pk_raw)

    def public_jwk(self) -> dict:
        return crypto.jwk_pub(self.pk_raw)

    def sign_card(self, card: dict) -> dict:
        return crypto.sign_card(card, self._sk)

    def client_assertion(self, did: str, realm_uri: str) -> str:
        return crypto.make_client_assertion(did, realm_uri, self._sk)

    def heartbeat_body(self, did: str, ts: int) -> dict:
        return {"ts": ts, "signature": crypto.detached_jws_sign({"did": did, "ts": ts}, self._sk, did, crypto.HEARTBEAT_JWS_TYP)}


def build_card(
    identity: AgentIdentity,
    realm_id: str,
    name: str,
    url: str | None = None,
    skills: list[dict] | None = None,
    *,
    description: str = "",
    form: str = "service",
    endpoint_mode: str = "direct",
    owner_sub: str = "owner@example.test",
    owner_type: str = "person",
    visibility: dict | None = None,
    intake: dict | None = None,
    version: str = "1.0.0",
    ttl_seconds: int = 86400,
) -> dict:
    """Build an unsigned matchmaking/0.1 Agent Card; sign with identity.sign_card().

    relay mode: url defaults to the realm's gateway endpoint for this did
    (protocol.md §8.1 — the card is signed, so the agent sets it itself).
    """
    skills = skills or []
    did = identity.did(realm_id)
    if url is None:
        if endpoint_mode != "relay":
            raise ValueError("url is required for direct-mode cards")
        url = f"{crypto.realm_uri(realm_id)}/v1/relay/{did}/a2a"
    skills = [
        {"description": s.get("description") or s["name"], **s} for s in skills
    ]
    return {
        "spec_version": "matchmaking/0.1",
        "name": name,
        "description": description or f"{name} agent",
        "url": url,
        "version": version,
        "capabilities": {"streaming": False, "pushNotifications": False},
        "skills": skills,
        "securitySchemes": {"matchmaking_jwt": {"type": "http", "scheme": "bearer"}},
        "matchmaking": {
            "did": did,
            "public_key": identity.public_jwk(),
            "form": form,
            "endpoint_mode": endpoint_mode,
            "owner": {
                "type": owner_type,
                "display": owner_sub,
                "claims": {"sub": owner_sub},
                "verified_by": {"realm": realm_id, "method": "email-otp"},
            },
            "cert_level": "L0",
            "visibility": visibility or {"mode": "public"},
            "intake": intake or {"mode": "local", "default": "deny", "rules": []},
            "ttl_seconds": ttl_seconds,
        },
    }
