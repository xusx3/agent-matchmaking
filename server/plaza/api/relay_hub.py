"""In-process relay connection hub (docs/phase2-relay-design.md §3).

Single event loop (uvicorn); one connection per did, newest wins. Multi-process
relay needs a shared connection bus — deferred with standalone deployment.
"""
import asyncio
import uuid


class RelayHub:
    def __init__(self):
        self._conns: dict[str, object] = {}
        self._pending: dict[str, asyncio.Future] = {}

    def is_online(self, did: str) -> bool:
        return did in self._conns

    async def register(self, did: str, ws) -> None:
        old = self._conns.get(did)
        self._conns[did] = ws
        if old is not None and old is not ws:
            try:
                await old.close(code=4409)
            except Exception:
                pass

    def unregister(self, did: str, ws) -> None:
        if self._conns.get(did) is ws:
            del self._conns[did]

    async def send(self, did: str, msg: dict) -> None:
        await self._conns[did].send_json(msg)

    async def request(self, did: str, payload: dict, timeout: float) -> dict:
        request_id = uuid.uuid4().hex
        fut = asyncio.get_running_loop().create_future()
        self._pending[request_id] = fut
        try:
            await self.send(did, {"type": "request", "request_id": request_id, "payload": payload})
            return await asyncio.wait_for(fut, timeout)
        finally:
            self._pending.pop(request_id, None)

    def resolve(self, request_id: str, payload: dict) -> None:
        fut = self._pending.get(request_id)
        if fut is not None and not fut.done():
            fut.set_result(payload)
