"""Standalone matchmaking/0.1 crypto primitives (protocol.md §2, §3, §6.1).

Independent of the reference server on purpose: interoperability is proven by
passing the SAME spec/conformance vectors (sdk/python/tests/test_conformance.py).
"""
import base64
import hashlib
import json
import re
import time
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

CARD_JWS_TYP = "matchmaking-card+jws"
HEARTBEAT_JWS_TYP = "matchmaking-heartbeat+jws"
MAX_ASSERTION_LIFETIME = 300
CLOCK_SKEW = 60

DID_PATTERN = re.compile(
    r"^did:matchmaking:([a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+):([0-9a-f]{20})$"
)


class CryptoError(ValueError):
    pass


def canonical_json(value) -> str:
    """RFC 8785 (JCS) subset required by matchmaking/0.1."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value.is_integer():
            return str(int(value))
        text = repr(value)
        if "e" in text or "E" in text or text in ("-inf", "inf", "nan"):
            raise CryptoError(f"float not representable in JCS subset: {value!r}")
        return text
    if isinstance(value, str):
        out = ['"']
        for ch in value:
            if ch == '"':
                out.append('\\"')
            elif ch == "\\":
                out.append("\\\\")
            elif ch == "\n":
                out.append("\\n")
            elif ch == "\r":
                out.append("\\r")
            elif ch == "\t":
                out.append("\\t")
            elif ord(ch) < 0x20:
                out.append("\\u%04x" % ord(ch))
            else:
                out.append(ch)
        out.append('"')
        return "".join(out)
    if isinstance(value, list):
        return "[" + ",".join(canonical_json(v) for v in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0])
        return "{" + ",".join(canonical_json(k) + ":" + canonical_json(v) for k, v in items) + "}"
    raise TypeError(f"unsupported type for canonicalization: {type(value)}")


def canonical_bytes(value) -> bytes:
    return canonical_json(value).encode("utf-8")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def generate_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def key_from_seed(seed: bytes) -> Ed25519PrivateKey:
    if len(seed) != 32:
        raise CryptoError("Ed25519 seed must be 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_raw(sk: Ed25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def jwk_pub(pk_raw: bytes) -> dict:
    return {"crv": "Ed25519", "kty": "OKP", "x": b64url(pk_raw)}


def jwk_to_raw(jwk: dict) -> bytes:
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise CryptoError("public_key must be an Ed25519 JWK")
    raw = b64url_decode(jwk["x"])
    if len(raw) != 32:
        raise CryptoError("public_key x must decode to 32 bytes")
    return raw


def derive_did(realm_id: str, pk_raw: bytes) -> str:
    return f"did:matchmaking:{realm_id}:{hashlib.sha256(pk_raw).hexdigest()[:20]}"


def parse_did(did: str) -> tuple[str, str]:
    m = DID_PATTERN.match(did)
    if not m:
        raise CryptoError(f"malformed did: {did}")
    return m.group(1), m.group(5)


def realm_uri(realm_id: str) -> str:
    return f"https://{realm_id}"


def detached_jws_sign(payload_obj: dict, sk: Ed25519PrivateKey, kid: str, typ: str) -> str:
    header_b64 = b64url(canonical_bytes({"alg": "EdDSA", "kid": kid, "typ": typ}))
    payload_b64 = b64url(canonical_bytes(payload_obj))
    signature = sk.sign(f"{header_b64}.{payload_b64}".encode("ascii"))
    return f"{header_b64}..{b64url(signature)}"


def detached_jws_verify(compact: str, payload_obj: dict, pk_raw: bytes, typ: str, kid: str | None = None) -> None:
    parts = compact.split(".")
    if len(parts) != 3 or parts[1] != "":
        raise CryptoError("malformed detached JWS")
    header_b64, _, sig_b64 = parts
    try:
        header = json.loads(b64url_decode(header_b64))
    except (ValueError, json.JSONDecodeError) as e:
        raise CryptoError(f"bad JWS header: {e}") from e
    if header.get("alg") != "EdDSA":
        raise CryptoError(f"unsupported alg: {header.get('alg')}")
    if header.get("typ") != typ:
        raise CryptoError(f"unexpected typ: {header.get('typ')}")
    if kid is not None and header.get("kid") != kid:
        raise CryptoError("JWS kid mismatch")
    signing_string = f"{header_b64}.{b64url(canonical_bytes(payload_obj))}".encode("ascii")
    try:
        Ed25519PublicKey.from_public_bytes(pk_raw).verify(b64url_decode(sig_b64), signing_string)
    except Exception as e:
        raise CryptoError(f"signature verification failed: {e}") from e


def sign_card(card: dict, sk: Ed25519PrivateKey) -> dict:
    unsigned = {k: v for k, v in card.items() if k != "signature"}
    signed = dict(unsigned)
    signed["signature"] = detached_jws_sign(unsigned, sk, unsigned["matchmaking"]["did"], CARD_JWS_TYP)
    return signed


def card_hash(card: dict) -> str:
    """If-Match value: sha256-hex of JCS of the FULL card including signature."""
    return hashlib.sha256(canonical_bytes(card)).hexdigest()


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
        raise CryptoError("JWT must have 3 segments")
    try:
        return json.loads(b64url_decode(parts[0])), json.loads(b64url_decode(parts[1]))
    except (ValueError, json.JSONDecodeError) as e:
        raise CryptoError(f"malformed JWT: {e}") from e


def jwt_verify(token: str, pk_raw: bytes, *, aud: str, now: int | None = None,
               require_iss_sub: bool = True, max_lifetime: int | None = MAX_ASSERTION_LIFETIME) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise CryptoError("JWT must have 3 segments")
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(b64url_decode(header_b64))
    except (ValueError, json.JSONDecodeError) as e:
        raise CryptoError(f"bad JWT header: {e}") from e
    if header.get("alg") != "EdDSA":
        raise CryptoError(f"unsupported alg: {header.get('alg')}")
    try:
        Ed25519PublicKey.from_public_bytes(pk_raw).verify(
            b64url_decode(sig_b64), f"{header_b64}.{payload_b64}".encode("ascii")
        )
    except Exception as e:
        raise CryptoError(f"JWT signature verification failed: {e}") from e
    now = int(now if now is not None else time.time())
    try:
        claims = json.loads(b64url_decode(payload_b64))
    except (ValueError, json.JSONDecodeError) as e:
        raise CryptoError(f"bad JWT payload: {e}") from e
    if require_iss_sub and claims.get("iss") != claims.get("sub"):
        raise CryptoError("iss must equal sub (self-signed assertion)")
    if claims.get("aud") != aud:
        raise CryptoError(f"aud mismatch: expected {aud}")
    iat, exp = claims.get("iat"), claims.get("exp")
    if not isinstance(iat, int) or not isinstance(exp, int):
        raise CryptoError("iat/exp required (unix seconds)")
    if max_lifetime is not None and exp - iat > max_lifetime:
        raise CryptoError(f"token lifetime exceeds {max_lifetime}s")
    if now > exp + CLOCK_SKEW:
        raise CryptoError("token expired")
    if now < iat - CLOCK_SKEW:
        raise CryptoError("token issued in the future")
    if not claims.get("jti"):
        raise CryptoError("jti required")
    return claims


def make_client_assertion(did: str, realm_uri_: str, sk: Ed25519PrivateKey, now: int | None = None) -> str:
    now = int(now if now is not None else time.time())
    return jwt_sign(
        {"iss": did, "sub": did, "aud": realm_uri_, "jti": str(uuid.uuid4()), "iat": now, "exp": now + 120},
        sk,
    )
