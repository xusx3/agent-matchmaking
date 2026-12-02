"""Minimal EdDSA JWT (RFC 7519 subset) sign/verify — no third-party JWT dependency.

Used for: client assertions (protocol.md §6.1) and realm-issued access tokens (§6.2).
"""
import json
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import canonical_bytes
from .errors import MatchmakingError
from .signing import b64url, b64url_decode

MAX_ASSERTION_LIFETIME = 300
CLOCK_SKEW = 60


def jwt_sign(claims: dict, sk: Ed25519PrivateKey, kid: str | None = None) -> str:
    header = {"alg": "EdDSA", "typ": "JWT"}
    if kid:
        header["kid"] = kid
    signing_input = f"{b64url(canonical_bytes(header))}.{b64url(canonical_bytes(claims))}"
    signature = sk.sign(signing_input.encode("ascii"))
    return f"{signing_input}.{b64url(signature)}"


def jwt_decode_unverified(token: str) -> tuple[dict, dict]:
    parts = token.split(".")
    if len(parts) != 3:
        raise MatchmakingError("invalid_assertion", "JWT must have 3 segments")
    try:
        header = json.loads(b64url_decode(parts[0]))
        claims = json.loads(b64url_decode(parts[1]))
    except (ValueError, json.JSONDecodeError) as e:
        raise MatchmakingError("invalid_assertion", f"malformed JWT: {e}") from e
    return header, claims


def jwt_verify(
    token: str,
    pk_raw: bytes,
    *,
    aud: str,
    error_code: str = "invalid_assertion",
    now: int | None = None,
    require_iss_sub: bool = True,
    max_lifetime: int = MAX_ASSERTION_LIFETIME,
) -> dict:
    """Verify signature and standard claims. Returns claims.

    require_iss_sub: enforce iss==sub (self-signed client assertions). Realm-issued
    tokens (viewer/access/owner) set this False and pass max_lifetime accordingly.
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise MatchmakingError(error_code, "JWT must have 3 segments")
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(b64url_decode(header_b64))
    except (ValueError, json.JSONDecodeError) as e:
        raise MatchmakingError(error_code, f"bad JWT header: {e}") from e
    if header.get("alg") != "EdDSA":
        raise MatchmakingError(error_code, f"unsupported alg: {header.get('alg')}")
    try:
        Ed25519PublicKey.from_public_bytes(pk_raw).verify(
            b64url_decode(sig_b64), f"{header_b64}.{payload_b64}".encode("ascii")
        )
    except Exception as e:
        raise MatchmakingError(error_code, f"JWT signature verification failed: {e}") from e

    now = int(now if now is not None else time.time())
    try:
        claims = json.loads(b64url_decode(payload_b64))
    except (ValueError, json.JSONDecodeError) as e:
        raise MatchmakingError(error_code, f"bad JWT payload: {e}") from e
    if require_iss_sub and claims.get("iss") != claims.get("sub"):
        raise MatchmakingError(error_code, "iss must equal sub (self-signed assertion)")
    if claims.get("aud") != aud:
        raise MatchmakingError(error_code, f"aud mismatch: expected {aud}")
    iat, exp = claims.get("iat"), claims.get("exp")
    if not isinstance(iat, int) or not isinstance(exp, int):
        raise MatchmakingError(error_code, "iat/exp required (unix seconds)")
    if max_lifetime is not None and exp - iat > max_lifetime:
        raise MatchmakingError(error_code, f"token lifetime exceeds {max_lifetime}s")
    if now > exp + CLOCK_SKEW:
        raise MatchmakingError(error_code, "assertion expired")
    if now < iat - CLOCK_SKEW:
        raise MatchmakingError(error_code, "assertion issued in the future")
    if not claims.get("jti"):
        raise MatchmakingError(error_code, "jti required")
    return claims


def make_client_assertion(did: str, realm_uri: str, sk: Ed25519PrivateKey, now: int | None = None) -> str:
    now = int(now if now is not None else time.time())
    return jwt_sign(
        {"iss": did, "sub": did, "aud": realm_uri, "jti": str(uuid.uuid4()), "iat": now, "exp": now + 120},
        sk,
    )
