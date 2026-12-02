"""MatchmakingClient — registry, verification, tokens, discovery (protocol.md §4–§6)."""
import json
import time

import httpx

from . import crypto
from .identity import AgentIdentity

TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"


class MatchmakingError(Exception):
    def __init__(self, status: int, body: dict):
        self.status = status
        self.body = body
        super().__init__(f"HTTP {status}: {body.get('type') or body.get('error') or body}")


class MatchmakingClient:
    def __init__(self, base_url: str, identity: AgentIdentity | None = None,
                 http: httpx.Client | None = None, realm_id: str | None = None):
        self.base_url = base_url.rstrip("/")
        self.identity = identity
        self._http = http or httpx.Client(timeout=10)
        self._realm_id = realm_id
        self.owner_token: str | None = None
        self._card_hash: str | None = None

    # -- plumbing ---------------------------------------------------------
    def _url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    def _request(self, method: str, path: str, **kw) -> httpx.Response:
        resp = self._http.request(method, self._url(path), **kw)
        if resp.status_code >= 400:
            try:
                body = resp.json()
            except ValueError:
                body = {"detail": resp.text}
            raise MatchmakingError(resp.status_code, body)
        return resp

    @property
    def realm_id(self) -> str:
        if self._realm_id is None:
            raise ValueError("realm_id unknown; pass realm_id= or register a card first")
        return self._realm_id

    @property
    def realm_uri(self) -> str:
        return crypto.realm_uri(self.realm_id)

    def _assertion(self) -> str:
        if self.identity is None or self._did is None:
            raise ValueError("client has no identity/did; register first")
        return self.identity.client_assertion(self._did, self.realm_uri)

    _did: str | None = None

    # -- registration (§4) ------------------------------------------------
    def register(self, card: dict) -> dict:
        signed = self.identity.sign_card(card) if "signature" not in card else card
        headers = {}
        if self._card_hash:
            headers["If-Match"] = self._card_hash
        resp = self._request("POST", "/v1/agents", json={"card": signed}, headers=headers)
        self._did = signed["matchmaking"]["did"]
        self._realm_id = crypto.parse_did(self._did)[0]
        self._card_hash = crypto.card_hash(signed)
        return resp.json()

    def heartbeat(self, ts: int | None = None) -> None:
        ts = int(ts if ts is not None else time.time())
        self._request("POST", f"/v1/agents/{self._did}/heartbeat",
                      json=self.identity.heartbeat_body(self._did, ts))

    def revoke(self, owner_token: str | None = None) -> dict:
        token = owner_token or self.owner_token
        if token:
            resp = self._request("DELETE", f"/v1/agents/{self._did}",
                                 headers={"Authorization": f"Bearer {token}"})
        else:
            resp = self._request("DELETE", f"/v1/agents/{self._did}",
                                 headers={"X-Client-Assertion": self._assertion()})
        return resp.json()

    # -- owner verification (§4.2) ----------------------------------------
    def verification_challenge(self, method: str, params: dict | None = None) -> dict:
        return self._request("POST", f"/v1/agents/{self._did}/verification-challenge",
                             json={"method": method, "params": params or {}}).json()

    def complete_verification(self, challenge_id: str, response: dict) -> dict:
        out = self._request("POST", f"/v1/agents/{self._did}/verification",
                            json={"challenge_id": challenge_id, "response": response}).json()
        self.owner_token = out.get("owner_token")
        return out

    # -- tokens (§6.2) ------------------------------------------------------
    def _token(self, resource: str, scope: str) -> dict:
        resp = self._request("POST", "/v1/oauth/token", data={
            "grant_type": TOKEN_EXCHANGE_GRANT,
            "subject_token": self._assertion(),
            "subject_token_type": JWT_TOKEN_TYPE,
            "resource": resource,
            "scope": scope,
        })
        return resp.json()

    def viewer_token(self) -> str:
        return self._token(self.realm_uri, "matchmaking:discover")["access_token"]

    def access_token(self, callee_did: str, skills: list[str]) -> str:
        return self._token(callee_did, " ".join(f"skill:{s}" for s in skills))["access_token"]

    # -- discovery (§5) -----------------------------------------------------
    def search(self, token: str | None = None, **filters) -> dict:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        params = {k: v for k, v in filters.items() if v is not None}
        return self._request("GET", "/v1/agents", params=params, headers=headers).json()

    def get_card(self, did: str, token: str | None = None) -> dict:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return self._request("GET", f"/v1/agents/{did}", headers=headers).json()

    def revocations(self, since: int = 0) -> dict:
        return self._request("GET", "/v1/revocations", params={"since": since}).json()

    def jwks(self) -> dict:
        return self._request("GET", "/v1/.well-known/jwks.json").json()

    # -- notifications (§5.4) -------------------------------------------------
    def events(self, token: str | None = None, events: list[str] | None = None):
        """SSE stream: yields notification_event dicts until the caller stops iterating."""
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        params = {"event": ",".join(events)} if events else {}
        with self._http.stream("GET", self._url("/v1/events"), headers=headers,
                               params=params, timeout=None) as resp:
            if resp.status_code >= 400:
                raise MatchmakingError(resp.status_code, resp.json())
            for line in resp.iter_lines():
                if line.startswith("data: "):
                    yield json.loads(line[len("data: "):])

    def create_subscription(self, url: str, token: str, events: list[str] | None = None,
                            secret: str | None = None) -> dict:
        body = {"url": url, "events": events or []}
        if secret:
            body["secret"] = secret
        return self._request("POST", "/v1/subscriptions", json=body,
                             headers={"Authorization": f"Bearer {token}"}).json()

    def list_subscriptions(self, token: str) -> dict:
        return self._request("GET", "/v1/subscriptions",
                             headers={"Authorization": f"Bearer {token}"}).json()

    def delete_subscription(self, subscription_id: str, token: str) -> dict:
        return self._request("DELETE", f"/v1/subscriptions/{subscription_id}",
                             headers={"Authorization": f"Bearer {token}"}).json()
