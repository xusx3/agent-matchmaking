"""A2A helpers (protocol.md §8, direct mode): callee guard + caller message/send."""
import uuid

import httpx

from .validator import TokenError, TokenValidator


class A2AGuard:
    """Framework-agnostic callee guard: authenticate an incoming A2A request.

    guard(headers, skill) -> verified claims, or raises TokenError.
    """

    def __init__(self, validator: TokenValidator):
        self.validator = validator

    def __call__(self, headers: dict, skill: str) -> dict:
        auth = headers.get("authorization") or headers.get("Authorization") or ""
        if not auth.startswith("Bearer "):
            raise TokenError("missing Authorization: Bearer <matchmaking access token>")
        return self.validator.validate(auth[len("Bearer "):], f"skill:{skill}")

    def fastapi_dependency(self, skill: str):
        """Optional FastAPI integration (requires fastapi installed)."""
        from fastapi import HTTPException, Request

        async def dep(request: Request) -> dict:
            try:
                return self(dict(request.headers), skill)
            except TokenError as e:
                raise HTTPException(status_code=401, detail=str(e))

        return dep


def send_message(callee_url: str, token: str, text: str, skill: str | None = None,
                 http: httpx.Client | None = None) -> dict:
    """A2A message/send (JSON-RPC 2.0). Returns the result object."""
    message = {
        "role": "user",
        "parts": [{"kind": "text", "text": text}],
        "messageId": uuid.uuid4().hex,
        **({"metadata": {"skill": skill}} if skill else {}),
    }
    payload = {"jsonrpc": "2.0", "id": uuid.uuid4().hex, "method": "message/send",
               "params": {"message": message}}
    client = http or httpx.Client(timeout=30)
    resp = client.post(callee_url, json=payload, headers={"Authorization": f"Bearer {token}"})
    resp.raise_for_status()
    body = resp.json()
    if "error" in body:
        raise RuntimeError(f"A2A error {body['error']}")
    return body["result"]
