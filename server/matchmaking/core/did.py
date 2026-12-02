import hashlib
import re

DID_PATTERN = re.compile(
    r"^did:matchmaking:([a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+):([0-9a-f]{20})$"
)
KEYHASH_LEN = 20


def derive_did(realm_id: str, public_key_raw: bytes) -> str:
    keyhash = hashlib.sha256(public_key_raw).hexdigest()[:KEYHASH_LEN]
    return f"did:matchmaking:{realm_id}:{keyhash}"


def parse_did(did: str) -> tuple[str, str]:
    """Return (realm_id, keyhash); raise ValueError on malformed DIDs."""
    m = DID_PATTERN.match(did)
    if not m:
        raise ValueError(f"malformed did: {did}")
    return m.group(1), m.group(5)


def realm_uri(realm_id: str) -> str:
    return f"https://{realm_id}"


def derive_owner_key(realm_id: str, method: str, owner_sub: str) -> str:
    """Stable owner identity within a realm (protocol.md §9.1)."""
    return hashlib.sha256(f"{realm_id}|{method}|{owner_sub}".encode("utf-8")).hexdigest()[:32]
