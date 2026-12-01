"""TokenValidator — callee-side validation, normative checks of protocol.md §6.3.

jwks-local strategy: fetch the issuing realm's JWKS (cache <= 1 h), verify EdDSA,
typ/aud/exp/iat, jti replay window (300 s), skill scope, ext_policy.signed_by.
"""
import threading
import time

import httpx

from . import crypto


class TokenError(Exception):
    pass


class TokenValidator:
    def __init__(self, realm_uri: str, own_did: str, http: httpx.Client | None = None,
                 jwks_ttl: int = 3600, replay_window: int = 300):
        self.realm_uri = realm_uri.rstrip("/")
        self.own_did = own_did
        self._http = http or httpx.Client(timeout=10)
        self._jwks_ttl = min(jwks_ttl, 3600)
        self._replay_window = replay_window
        self._keys: dict[str, bytes] = {}
        self._keys_fetched_at = 0.0
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def _realm_keys(self) -> dict[str, bytes]:
        with self._lock:
            if self._keys and time.monotonic() - self._keys_fetched_at < self._jwks_ttl:
                return self._keys
        resp = self._http.get(f"{self.realm_uri}/v1/.well-known/jwks.json")
        resp.raise_for_status()
        keys = {}
        for jwk in resp.json()["keys"]:
            if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
                keys[jwk["kid"]] = crypto.jwk_to_raw(jwk)
        with self._lock:
            self._keys, self._keys_fetched_at = keys, time.monotonic()
        return keys

    def validate(self, token: str, required_scope: str) -> dict:
        """required_scope: e.g. 'skill:translate'. Returns verified claims."""
        try:
            header, unverified = crypto.jwt_decode_unverified(token)
        except crypto.CryptoError as e:
            raise TokenError(str(e)) from e
        if unverified.get("typ") != "access":
            raise TokenError(f"typ must be 'access', got {unverified.get('typ')!r}")
        keys = self._realm_keys()
        pk = keys.get(header.get("kid"))
        if pk is None:
            raise TokenError(f"unknown realm kid: {header.get('kid')}")
        try:
            claims = crypto.jwt_verify(token, pk, aud=self.own_did,
                                       require_iss_sub=False, max_lifetime=None)
        except crypto.CryptoError as e:
            raise TokenError(str(e)) from e
        scopes = set((claims.get("scope") or "").split())
        if required_scope not in scopes:
            raise TokenError(f"scope {required_scope!r} not granted (have: {sorted(scopes)})")
        ext = claims.get("ext_policy")
        if ext is not None and ext.get("signed_by") != self.own_did:
            raise TokenError("ext_policy.signed_by is not this agent")
        jti = claims["jti"]
        now = time.monotonic()
        with self._lock:
            self._seen = {j: t for j, t in self._seen.items() if now - t < self._replay_window}
            if jti in self._seen:
                raise TokenError("token jti replayed within the 300s window")
            self._seen[jti] = now
        return claims
