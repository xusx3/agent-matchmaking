"""OIDC IdentityVerifier — enterprise SSO (Keycloak / Entra ID / Okta / any standard IdP).

Supports the implicit id_token flow: the agent daemon opens redirect_url in a browser,
the owner authenticates against the IdP, and the resulting id_token is submitted to
POST /v1/agents/{did}/verification as {"id_token": "..."}.

id_token signature algorithms: RS256, ES256, EdDSA. JWKS fetching is injectable
(jwks_fetcher) for tests and for realms behind egress proxies.
"""
import json
import secrets
from typing import Callable
from urllib.parse import urlencode

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from ..core.errors import MatchmakingError
from ..core.jwt import jwt_decode_unverified
from ..core.signing import b64url_decode
from ..spi.verifier import Challenge, IdentityVerifier, VerifierResult

CLOCK_SKEW = 120


def _jwk_to_public_key(jwk: dict):
    kty = jwk.get("kty")
    if kty == "RSA":
        n = int.from_bytes(b64url_decode(jwk["n"]), "big")
        e = int.from_bytes(b64url_decode(jwk["e"]), "big")
        return rsa.RSAPublicNumbers(e, n).public_key()
    if kty == "EC" and jwk.get("crv") == "P-256":
        x = int.from_bytes(b64url_decode(jwk["x"]), "big")
        y = int.from_bytes(b64url_decode(jwk["y"]), "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    if kty == "OKP" and jwk.get("crv") == "Ed25519":
        return ed25519.Ed25519PublicKey.from_public_bytes(b64url_decode(jwk["x"]))
    raise MatchmakingError("verification_failed", f"unsupported IdP key type: {kty}/{jwk.get('crv')}")


def _verify_signature(token: str, header: dict, jwks: dict) -> None:
    alg = header.get("alg")
    kid = header.get("kid")
    key_jwk = next((k for k in jwks.get("keys", []) if k.get("kid") == kid), None)
    if key_jwk is None:
        raise MatchmakingError("verification_failed", f"IdP JWKS has no kid '{kid}'")
    pubkey = _jwk_to_public_key(key_jwk)
    h_b64, p_b64, s_b64 = token.split(".")
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    signature = b64url_decode(s_b64)
    try:
        if alg == "RS256":
            pubkey.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
        elif alg == "ES256":
            if len(signature) != 64:
                raise ValueError("ES256 signature must be 64 bytes (r||s)")
            der = encode_dss_signature(
                int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
            )
            pubkey.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
        elif alg == "EdDSA":
            pubkey.verify(signature, signing_input)
        else:
            raise MatchmakingError("verification_failed", f"unsupported id_token alg: {alg}")
    except MatchmakingError:
        raise
    except Exception as e:
        raise MatchmakingError("verification_failed", f"id_token signature invalid: {e}") from e


class OidcVerifier(IdentityVerifier):
    name = "oidc"

    def __init__(
        self,
        issuer: str,
        client_id: str,
        authorization_endpoint: str | None = None,
        redirect_uri: str | None = None,
        jwks_url: str | None = None,
        jwks_fetcher: Callable[[], dict] | None = None,
        claims_keys: tuple[str, ...] = ("sub", "email", "groups"),
        ttl_seconds: int = 600,
    ):
        if jwks_fetcher is None:
            if not jwks_url:
                raise ValueError("OidcVerifier requires jwks_url or jwks_fetcher")
            def jwks_fetcher() -> dict:
                # explicit configured endpoint; do not inherit ambient proxy env
                resp = httpx.get(jwks_url, timeout=10, trust_env=False)
                resp.raise_for_status()
                return resp.json()
        self._issuer = issuer.rstrip("/")
        self._client_id = client_id
        self._authz = authorization_endpoint or f"{self._issuer}/protocol/openid-connect/auth"
        self._redirect_uri = redirect_uri
        self._fetch_jwks = jwks_fetcher
        self._claims_keys = claims_keys
        self._ttl = ttl_seconds

    def begin(self, did: str, owner_type: str, params: dict, now: int) -> Challenge:
        challenge_id = secrets.token_urlsafe(16)
        query = {
            "client_id": self._client_id,
            "response_type": "id_token",
            "scope": "openid",
            "nonce": challenge_id,
            "state": did,
        }
        if self._redirect_uri:
            query["redirect_uri"] = self._redirect_uri
        return Challenge(
            challenge_id=challenge_id,
            method=self.name,
            did=did,
            owner_type=owner_type,
            expires_at=now + self._ttl,
            params={"issuer": self._issuer, "redirect_url": f"{self._authz}?{urlencode(query)}"},
            secret={"nonce": challenge_id},
        )

    def complete(self, challenge: Challenge, response: dict, now: int) -> VerifierResult:
        if now > challenge.expires_at:
            raise MatchmakingError("challenge_expired", challenge.challenge_id)
        id_token = (response or {}).get("id_token")
        if not isinstance(id_token, str) or id_token.count(".") != 2:
            raise MatchmakingError("verification_failed", "response.id_token required")
        header, claims = jwt_decode_unverified(id_token)
        _verify_signature(id_token, header, self._fetch_jwks())
        if claims.get("iss") != self._issuer:
            raise MatchmakingError("verification_failed", f"iss mismatch: {claims.get('iss')}")
        aud = claims.get("aud")
        aud_list = aud if isinstance(aud, list) else [aud]
        if self._client_id not in aud_list:
            raise MatchmakingError("verification_failed", "aud does not contain client_id")
        if claims.get("nonce") != challenge.secret.get("nonce"):
            raise MatchmakingError("verification_failed", "nonce mismatch (replayed or foreign id_token)")
        exp, iat = claims.get("exp"), claims.get("iat")
        if not isinstance(exp, int) or now > exp + CLOCK_SKEW:
            raise MatchmakingError("verification_failed", "id_token expired")
        if isinstance(iat, int) and now < iat - CLOCK_SKEW:
            raise MatchmakingError("verification_failed", "id_token issued in the future")

        out = {"iss": self._issuer}
        for key in ("sub", *self._claims_keys):
            if key in claims:
                out[key] = claims[key]
        if "sub" not in out:
            raise MatchmakingError("verification_failed", "id_token has no sub claim")
        return VerifierResult(claims=out)
