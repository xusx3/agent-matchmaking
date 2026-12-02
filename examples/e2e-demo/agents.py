"""Two demo direct-mode agents with real A2A endpoints guarded by the SDK."""
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from matchmaking_sdk import A2AGuard, TokenError, TokenValidator

_ZH_EN = {"你好": "hello", "世界": "world", "智能体": "agent", "撮合": "matchmaking"}


def translate(text: str) -> str:
    words = [_ZH_EN.get(w, f"[en]{w}") for w in text.split()]
    return " ".join(words)


def summarize(text: str) -> str:
    words = text.split()
    head = " ".join(words[:8])
    return head + (" …" if len(words) > 8 else "")


def build_agent_app(own_did: str, realm_base_url: str, skill: str, handler, http=None) -> FastAPI:
    guard = A2AGuard(TokenValidator(realm_base_url, own_did, http=http))
    app = FastAPI(title=f"demo-{skill}")

    @app.post("/a2a")
    async def a2a(request: Request):
        body = await request.json()
        message = (body.get("params") or {}).get("message") or {}
        text = next((p.get("text", "") for p in message.get("parts", []) if p.get("kind") == "text"), "")
        skill_used = (message.get("metadata") or {}).get("skill") or skill
        try:
            claims = guard(dict(request.headers), skill_used)
        except TokenError as e:
            return JSONResponse(
                status_code=401,
                content={"jsonrpc": "2.0", "id": body.get("id"),
                         "error": {"code": -32001, "message": str(e)}},
            )
        return {
            "jsonrpc": "2.0", "id": body.get("id"),
            "result": {
                "kind": "message", "role": "agent", "messageId": uuid.uuid4().hex,
                "parts": [{"kind": "text", "text": handler(text)}],
                "metadata": {"caller": claims["sub"], "skill": skill_used},
            },
        }

    return app
