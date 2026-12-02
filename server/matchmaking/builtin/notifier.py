"""Built-in notifier hub: SSE connection queues + HMAC-signed webhook delivery
with backoff retry + expiry sweeper (protocol.md §5.4, docs/phase2-notifier-design.md).
"""
import asyncio
import hashlib
import hmac
import json
import logging
import queue
import threading
import time

import httpx

from ..core.visibility import ViewerCtx, viewer_admits
from ..spi.notifier import Notifier

log = logging.getLogger("matchmaking.notifier")

EVENT_TYPES = {"agent_registered", "agent_updated", "agent_revoked", "agent_expired"}
_SSE_QUEUE = 256


class NotifierHub(Notifier):
    def __init__(self, store, config, audit=None):
        self._store = store
        self._config = config
        self._audit = audit
        self._org_key = config.org_claim_key
        self._sse: list[dict] = []
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._webhook_q: queue.Queue = queue.Queue(maxsize=config.notifier_queue_size)
        self._stop = threading.Event()
        self._worker = threading.Thread(target=self._deliver_loop, daemon=True, name="matchmaking-webhook")
        self._worker.start()
        self._sweeper = threading.Thread(target=self._sweep_loop, daemon=True, name="matchmaking-sweeper")
        self._sweeper.start()

    # -- SSE ----------------------------------------------------------------
    def attach_sse(self, viewer: ViewerCtx | None, events_filter: set[str] | None) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=_SSE_QUEUE)
        with self._lock:
            self._sse.append({"queue": q, "viewer": viewer, "filter": events_filter})
            self._loop = asyncio.get_running_loop()
        return q

    def detach_sse(self, q: asyncio.Queue) -> None:
        with self._lock:
            self._sse = [s for s in self._sse if s["queue"] is not q]

    def _sse_put(self, sub: dict, event: dict) -> None:
        q = sub["queue"]
        try:
            q.put_nowait(event)
        except asyncio.QueueFull:
            try:
                q.get_nowait()  # drop-oldest: push is best-effort
            except asyncio.QueueEmpty:
                pass
            q.put_nowait(event)

    # -- emit -----------------------------------------------------------------
    def emit(self, event: dict, visibility: dict, owner_claims: dict) -> None:
        with self._lock:
            sse = list(self._sse)
            loop = self._loop
        for sub in sse:
            if sub["filter"] and event["event"] not in sub["filter"]:
                continue
            if not viewer_admits(visibility, owner_claims, sub["viewer"], self._org_key):
                continue
            if loop is not None:
                loop.call_soon_threadsafe(self._sse_put, sub, event)
        for sub in self._store.list_subscriptions():
            if sub["events"] and event["event"] not in sub["events"]:
                continue
            subscriber = ViewerCtx(**sub["subscriber"])
            if not viewer_admits(visibility, owner_claims, subscriber, self._org_key):
                continue
            try:
                self._webhook_q.put_nowait((sub, event))
            except queue.Full:
                try:
                    self._webhook_q.get_nowait()
                except queue.Empty:
                    pass
                self._webhook_q.put_nowait((sub, event))

    # -- webhook delivery -------------------------------------------------------
    def _deliver_loop(self):
        timeout = self._config.notifier_webhook_timeout_seconds
        while not self._stop.is_set():
            try:
                sub, event = self._webhook_q.get(timeout=0.5)
            except queue.Empty:
                continue
            body = json.dumps(event, ensure_ascii=False)
            for delay in (0, 1, 2, 4):  # initial attempt + 3 backoff retries
                if delay and self._stop.wait(delay):
                    return
                ts = int(time.time())
                sig = hmac.new(sub["secret"].encode(), f"{ts}.{body}".encode(), hashlib.sha256).hexdigest()
                try:
                    resp = httpx.post(
                        sub["url"], content=body.encode("utf-8"), timeout=timeout, trust_env=False,
                        headers={"Content-Type": "application/json",
                                 "X-Matchmaking-Timestamp": str(ts), "X-Matchmaking-Signature": f"v1={sig}"},
                    )
                    if resp.status_code < 300:
                        break
                except Exception as e:
                    log.warning("webhook %s delivery error: %s", sub["subscription_id"], e)
            else:
                log.warning("webhook %s dropped after retries", sub["subscription_id"])

    # -- expiry sweeper -----------------------------------------------------------
    def _sweep_loop(self):
        seen: set[str] = set()
        interval = self._config.notifier_sweep_seconds
        while not self._stop.wait(interval):
            now = int(time.time())
            try:
                for rec in self._store.iter_agent_records():
                    if rec.revoked or not rec.is_expired(now) or rec.did in seen:
                        continue
                    seen.add(rec.did)
                    matchmaking = rec.card["matchmaking"]
                    owner_claims = (
                        rec.attestation["attestation"].get("owner", {}).get("claims")
                        or matchmaking["owner"].get("claims", {})
                    )
                    self.emit(
                        {"ts": now, "event": "agent_expired", "did": rec.did,
                         "summary": {"name": rec.card["name"], "form": matchmaking["form"]}},
                        matchmaking["visibility"], owner_claims,
                    )
                    if self._audit is not None:
                        self._audit.emit({
                            "ts": now, "realm": self._config.realm_id,
                            "event_type": "heartbeat.missed", "outcome": "error",
                            "target_did": rec.did,
                        })
            except Exception as e:
                log.warning("sweeper error: %s", e)

    def close(self):
        self._stop.set()
        self._worker.join(timeout=2)
        self._sweeper.join(timeout=2)
