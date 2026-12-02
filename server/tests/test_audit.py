"""AuditSink built-ins: non-blocking jsonl with drop-oldest overflow self-audit."""
import json
import threading
import time

from matchmaking.builtin.audit_sinks import InMemoryAuditSink, JsonlAuditSink


def event(i):
    return {"ts": int(time.time()), "realm": "test.matchmaking.dev",
            "event_type": "agent.registered", "outcome": "success", "detail": {"i": i}}


def test_in_memory_sink():
    sink = InMemoryAuditSink()
    sink.emit(event(1))
    assert sink.events[0]["detail"]["i"] == 1


def test_jsonl_sink_writes_file(tmp_path):
    path = tmp_path / "audit.jsonl"
    sink = JsonlAuditSink(str(path))
    for i in range(5):
        sink.emit(event(i))
    sink.close()
    lines = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()]
    assert [l["detail"]["i"] for l in lines] == list(range(5))


def test_jsonl_overflow_drops_oldest_and_self_audits(tmp_path):
    path = tmp_path / "audit.jsonl"
    sink = JsonlAuditSink(str(path), maxsize=2)
    # Gate the worker's queue consumption so the bounded queue actually fills.
    gate = threading.Event()
    original_get = sink._q.get

    def gated_get(*a, **kw):
        # only gate the worker's blocking get(); get_nowait() internally calls
        # get(block=False) and must NOT be gated (emit's drop-oldest uses it)
        if not a and kw.get("block", True):
            gate.wait()
        return original_get(*a, **kw)

    sink._q.get = gated_get
    for i in range(6):
        sink.emit(event(i))
    gate.set()
    sink.close()

    lines = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()]
    overflow = [l for l in lines if l["event_type"] == "audit.overflow"]
    assert overflow and overflow[0]["outcome"] == "error"
    assert overflow[0]["detail"]["dropped_total"] >= 1
    kept = [l["detail"]["i"] for l in lines if l["event_type"] == "agent.registered"]
    assert 5 in kept and len(kept) < 6  # newest kept, some oldest dropped


def test_jsonl_rejects_tiny_queue(tmp_path):
    try:
        JsonlAuditSink(str(tmp_path / "a.jsonl"), maxsize=1)
        raise AssertionError("expected ValueError")
    except ValueError:
        pass
