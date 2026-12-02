"""Relay gateway (protocol.md §8.1): agent WS connection + caller-facing A2A proxy.

Online: transparent request/response routing. Offline: store-and-forward tasks.
The gateway applies every §6.3 token check with aud bound to the path did.
"""
import asyncio
import json
import time
import uuid

from fastapi import APIRouter, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse

from ..core.discovery import indexed_from_record
from ..core.errors import MatchmakingError
from ..core.jwt import jwt_decode_unverified, jwt_verify
from ..core.signing import jwk_to_raw
from .app import MatchmakingContext, ctx_of

router = APIRouter()

# access-token jti replay window (§6.3), process-local like the SDK validator
_seen_jti: dict[str, float] = {}
_REPLAY_WINDOW = 300


def _now() -> int:
    return int(time.time())


def _check_access_token(ctx: MatchmakingContext, request: Request, did: str) -> dict:
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        raise MatchmakingError("invalid_client", "Authorization: Bearer <access token> required")
    token = header[len("Bearer "):]
    _, unverified = jwt_decode_unverified(token)
    if unverified.get("typ") != "access":
        raise MatchmakingError("invalid_client", "typ must be 'access'")
    claims = jwt_verify(token, ctx.realm_pk_raw, aud=did, error_code="invalid_client",
                        require_iss_sub=False, max_lifetime=None)
    now = time.monotonic()
    global _seen_jti
    _seen_jti = {j: t for j, t in _seen_jti.items() if now - t < _REPLAY_WINDOW}
    if claims["jti"] in _seen_jti:
        raise MatchmakingError("invalid_client", "token jti replayed within the 300s window")
    _seen_jti[claims["jti"]] = now
    return claims


def _jsonrpc_error(body: dict, code: int, message: str, status: int = 200) -> JSONResponse:
    return JSONResponse(status_code=status, content={
        "jsonrpc": "2.0", "id": (body or {}).get("id"),
        "error": {"code": code, "message": message},
    })


@router.websocket("/v1/relay/connect")
async def relay_connect(ws: WebSocket):
    ctx: MatchmakingContext = ws.app.state.matchmaking
    await ws.accept()
    if not ctx.config.relay_enabled:
        await ws.close(code=4404)
        return
    try:
        hello = await asyncio.wait_for(ws.receive_json(), timeout=10)
        assertion = hello.get("assertion") if isinstance(hello, dict) else None
        if not isinstance(assertion, str):
            raise MatchmakingError("invalid_assertion", "hello.assertion required")
        _, unverified = jwt_decode_unverified(assertion)
        did = unverified.get("sub")
        record = ctx.store.get_card(did) if isinstance(did, str) else None
        if record is None or record.revoked:
            raise MatchmakingError("invalid_assertion", "unknown or revoked agent")
        claims = jwt_verify(assertion, jwk_to_raw(record.card["matchmaking"]["public_key"]),
                            aud=ctx.config.realm_uri)
        now = _now()
        if ctx.store.jti_seen(claims["jti"], now):
            raise MatchmakingError("invalid_assertion", "assertion jti replayed (single-use realm-wide)")
        ctx.store.jti_mark(claims["jti"], now, 300)
    except (MatchmakingError, ValueError, asyncio.TimeoutError):
        await ws.close(code=4401)
        return

    await ctx.hub.register(did, ws)
    ctx.store.heartbeat(did, _now())
    record.last_heartbeat = _now()
    ctx.search.index(indexed_from_record(record))
    pending = ctx.store.list_pending_relay_tasks(did, _now())
    await ws.send_json({"type": "welcome", "did": did, "pending_tasks": len(pending)})
    for task in pending:
        await ws.send_json({"type": "task", "task_id": task["task_id"], "payload": task["payload"]})

    try:
        while True:
            msg = await ws.receive_json()
            kind = msg.get("type") if isinstance(msg, dict) else None
            if kind == "response":
                ctx.hub.resolve(msg.get("request_id"), msg.get("payload"))
            elif kind == "task_result":
                task = ctx.store.get_relay_task(msg.get("task_id", ""))
                if task and task["did"] == did:
                    payload = msg.get("payload") or {}
                    status = "failed" if "error" in payload else "completed"
                    ctx.store.update_relay_task(task["task_id"], status, payload.get("result"))
            elif kind == "pong":
                ctx.store.heartbeat(did, _now())
            elif kind == "ping":
                await ws.send_json({"type": "pong"})
    except WebSocketDisconnect:
        pass
    finally:
        ctx.hub.unregister(did, ws)


@router.post("/v1/relay/{did}/a2a")
async def relay_a2a(did: str, request: Request):
    ctx: MatchmakingContext = ctx_of(request)
    if not ctx.config.relay_enabled:
        raise MatchmakingError("relay_not_supported", "relay is not enabled on this realm")
    raw = await request.body()
    if len(raw) > ctx.config.relay_max_payload_bytes:
        raise MatchmakingError("invalid_card", "payload exceeds relay_max_payload_bytes")
    body = json.loads(raw)
    claims = _check_access_token(ctx, request, did)

    record = ctx.store.get_card(did)
    if record is None:
        raise MatchmakingError("agent_not_found", did)
    if record.revoked:
        raise MatchmakingError("agent_revoked", did)

    method = body.get("method")
    params = body.get("params") or {}

    if method == "tasks/get":
        task = ctx.store.get_relay_task(params.get("id", ""))
        if task is None or task["did"] != did:
            raise MatchmakingError("relay_task_not_found", params.get("id", ""))
        state = task["status"]
        if state == "submitted" and _now() > task["expires_at"]:
            state = "expired"
        result = {"id": task["task_id"], "status": {"state": state}}
        if task["result"] is not None:
            result["result"] = task["result"]
        return {"jsonrpc": "2.0", "id": body.get("id"), "result": result}

    if method != "message/send":
        return _jsonrpc_error(body, -32601, f"method not supported: {method}", status=400)

    if record.is_expired(_now()):
        raise MatchmakingError("agent_expired", did)
    message = params.get("message") or {}
    skill = (message.get("metadata") or {}).get("skill") or record.card["skills"][0]["id"]
    if f"skill:{skill}" not in (claims.get("scope") or "").split():
        raise MatchmakingError("invalid_scope", f"token does not grant skill:{skill}")

    if ctx.hub.is_online(did):
        try:
            response = await ctx.hub.request(did, body, ctx.config.relay_request_timeout_seconds)
            return JSONResponse(content=response)
        except asyncio.TimeoutError:
            return _jsonrpc_error(body, -32000, "relay timeout", status=504)

    task_id = uuid.uuid4().hex
    now = _now()
    ctx.store.put_relay_task({
        "task_id": task_id, "did": did, "payload": body, "status": "submitted",
        "result": None, "created_at": now,
        "expires_at": now + ctx.config.relay_task_ttl_seconds,
    })
    return {"jsonrpc": "2.0", "id": body.get("id"),
            "result": {"id": task_id, "status": {"state": "submitted"}}}
