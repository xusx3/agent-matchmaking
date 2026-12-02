import base64
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import canonical_bytes, canonical_json
from .errors import MatchmakingError

CARD_JWS_TYP = "matchmaking-card+jws"
ATTESTATION_JWS_TYP = "matchmaking-attestation+jws"
HEARTBEAT_JWS_TYP = "matchmaking-heartbeat+jws"
POLICY_JWS_TYP = "matchmaking-policy+jws"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def generate_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def key_from_seed(seed: bytes) -> Ed25519PrivateKey:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_raw(sk: Ed25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def jwk_pub(pk_raw: bytes) -> dict:
    return {"crv": "Ed25519", "kty": "OKP", "x": b64url(pk_raw)}


def jwk_to_raw(jwk: dict) -> bytes:
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise MatchmakingError("invalid_card", "public_key must be an Ed25519 JWK")
    raw = b64url_decode(jwk["x"])
    if len(raw) != 32:
        raise MatchmakingError("invalid_card", "public_key x must decode to 32 bytes")
    return raw


def detached_jws_sign(payload_obj: dict, sk: Ed25519PrivateKey, kid: str, typ: str) -> str:
    """Sign JCS(payload_obj); return compact JWS with empty payload segment (protocol.md §3)."""
    header_b64 = b64url(canonical_bytes({"alg": "EdDSA", "kid": kid, "typ": typ}))
    payload_b64 = b64url(canonical_bytes(payload_obj))
    signature = sk.sign(f"{header_b64}.{payload_b64}".encode("ascii"))
    return f"{header_b64}..{b64url(signature)}"


def detached_jws_verify(
    compact: str, payload_obj: dict, pk_raw: bytes, typ: str, kid: str | None = None
) -> None:
    """Verify a detached JWS over JCS(payload_obj); raise MatchmakingError on any failure."""
    parts = compact.split(".")
    if len(parts) != 3 or parts[1] != "":
        raise MatchmakingError("invalid_card_signature", "malformed detached JWS")
    header_b64, _, sig_b64 = parts
    try:
        header = json.loads(b64url_decode(header_b64))
    except (ValueError, json.JSONDecodeError) as e:
        raise MatchmakingError("invalid_card_signature", f"bad JWS header: {e}") from e
    if header.get("alg") != "EdDSA":
        raise MatchmakingError("invalid_card_signature", f"unsupported alg: {header.get('alg')}")
    if header.get("typ") != typ:
        raise MatchmakingError("invalid_card_signature", f"unexpected typ: {header.get('typ')}")
    if kid is not None and header.get("kid") != kid:
        raise MatchmakingError("invalid_card_signature", "JWS kid mismatch")
    signing_string = f"{header_b64}.{b64url(canonical_bytes(payload_obj))}".encode("ascii")
    try:
        Ed25519PublicKey.from_public_bytes(pk_raw).verify(b64url_decode(sig_b64), signing_string)
    except Exception as e:  # cryptography raises InvalidSignature
        raise MatchmakingError("invalid_card_signature", f"signature verification failed: {e}") from e


def sign_card(card: dict, sk: Ed25519PrivateKey) -> dict:
    """Return a copy of card (without any prior signature) carrying a valid signature."""
    unsigned = {k: v for k, v in card.items() if k != "signature"}
    did = unsigned["matchmaking"]["did"]
    signed = dict(unsigned)
    signed["signature"] = detached_jws_sign(unsigned, sk, did, CARD_JWS_TYP)
    return signed


def verify_card_signature(card: dict) -> None:
    pk_raw = jwk_to_raw(card["matchmaking"]["public_key"])
    unsigned = {k: v for k, v in card.items() if k != "signature"}
    detached_jws_verify(
        card.get("signature", ""), unsigned, pk_raw, CARD_JWS_TYP, kid=card["matchmaking"]["did"]
    )


def card_jcs(card: dict) -> str:
    return canonical_json({k: v for k, v in card.items() if k != "signature"})
