"""RelayConnection — outbound-only WebSocket link for relay-mode agents (§8.1).

handler(message: dict) -> result dict (e.g. an A2A message object); exceptions
become JSON-RPC errors. Runs its own thread + asyncio loop; auto-reconnects
with exponential backoff using a fresh single-use assertion each time.
"""
import asyncio
import json
import threading
import uuid

import websockets

from . import crypto
from .identity import AgentIdentity


def text_result(text: str) -> dict:
    return {"kind": "message", "role": "agent", "messageId": uuid.uuid4().hex,
            "parts": [{"kind": "text", "text": text}]}


class RelayConnection:
    def __init__(self, base_url: str, identity: AgentIdentity, did: str, handler):
        self._ws_url = (base_url.rstrip("/")
                        .replace("https://", "wss://").replace("http://", "ws://")
                        + "/v1/relay/connect")
        self._identity = identity
        self.did = did
        self._realm_uri = crypto.realm_uri(crypto.parse_did(did)[0])
        self._handler = handler
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.connected = threading.Event()
        self.last_error: str | None = None
        self.pending_tasks = 0

    def start(self) -> "RelayConnection":
        self._thread = threading.Thread(target=lambda: asyncio.run(self._run()),
                                        daemon=True, name=f"relay-{self.did[-8:]}")
        self._thread.start()
        return self

    def stop(self, timeout: float = 3.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)

    def wait_connected(self, timeout: float = 10.0) -> bool:
        return self.connected.wait(timeout)

    async def _run(self):
        backoff = 0.5
        while not self._stop.is_set():
            try:
                async with websockets.connect(self._ws_url) as ws:
                    await ws.send(json.dumps({
                        "type": "hello",
                        "assertion": self._identity.client_assertion(self.did, self._realm_uri),
                    }))
                    welcome = json.loads(await ws.recv())
                    if welcome.get("type") != "welcome":
                        raise RuntimeError(f"unexpected first message: {welcome}")
                    self.pending_tasks = welcome.get("pending_tasks", 0)
                    self.connected.set()
                    backoff = 0.5
                    await self._serve(ws)
            except Exception as e:
                self.last_error = str(e)
                self.connected.clear()
            if self._stop.is_set():
                break
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 10)

    async def _serve(self, ws):
        loop = asyncio.get_running_loop()
        while not self._stop.is_set():
            msg = json.loads(await ws.recv())
            kind = msg.get("type")
            if kind == "ping":
                await ws.send(json.dumps({"type": "pong"}))
            elif kind in ("request", "task"):
                response = await loop.run_in_executor(None, self._handle, msg["payload"])
                if kind == "request":
                    out = {"type": "response", "request_id": msg["request_id"], "payload": response}
                else:
                    out = {"type": "task_result", "task_id": msg["task_id"], "payload": response}
                await ws.send(json.dumps(out))

    def _handle(self, payload: dict) -> dict:
        try:
            message = (payload.get("params") or {}).get("message") or {}
            return {"jsonrpc": "2.0", "id": payload.get("id"), "result": self._handler(message)}
        except Exception as e:
            return {"jsonrpc": "2.0", "id": payload.get("id"),
                    "error": {"code": -32000, "message": str(e)}}
