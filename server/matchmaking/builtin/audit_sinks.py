"""AuditSink built-ins: null (default), in-memory (tests), jsonl (file/stdout).

jsonl is non-blocking: bounded queue + writer thread; on overflow the oldest event
is dropped and a self-audit `outcome: error` event is recorded (spec/spi.md §7).
"""
import json
import queue
import sys
import threading
import time

from ..spi.audit import AuditSink


class NullAuditSink(AuditSink):
    def emit(self, event: dict) -> None:
        pass


class InMemoryAuditSink(AuditSink):
    def __init__(self):
        self.events: list[dict] = []
        self._lock = threading.Lock()

    def emit(self, event: dict) -> None:
        with self._lock:
            self.events.append(event)


class JsonlAuditSink(AuditSink):
    def __init__(self, path: str | None = None, maxsize: int = 1000):
        if maxsize < 2:
            raise ValueError("maxsize must be >= 2 (room for an event plus its overflow self-audit)")
        self._path = path
        self._q: queue.Queue = queue.Queue(maxsize=maxsize)
        self._overflow = 0
        self._lock = threading.Lock()
        self._worker = threading.Thread(target=self._run, daemon=True, name="matchmaking-audit")
        self._worker.start()

    def emit(self, event: dict) -> None:
        try:
            self._q.put_nowait(event)
            return
        except queue.Full:
            pass
        with self._lock:
            self._overflow += 1
            overflow = self._overflow
        for _ in range(2):  # drop-oldest: room for the event AND its self-audit
            try:
                self._q.get_nowait()
            except queue.Empty:
                break
        self._q.put_nowait(event)
        self._q.put_nowait({
            "ts": int(time.time()), "realm": event.get("realm", ""),
            "event_type": "audit.overflow", "outcome": "error",
            "detail": {"dropped_total": overflow},
        })

    def _run(self):
        fh = open(self._path, "a", encoding="utf-8") if self._path else sys.stdout
        try:
            while True:
                event = self._q.get()
                if event is None:
                    return
                fh.write(json.dumps(event, ensure_ascii=False) + "\n")
                fh.flush()
        finally:
            if self._path:
                fh.close()

    def close(self, timeout: float = 2.0):
        self._q.put(None)
        self._worker.join(timeout)
