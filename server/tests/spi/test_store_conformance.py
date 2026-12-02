"""Store conformance suite (spec/spi.md §5): every built-in MUST pass identically."""
import time
import uuid

import pytest

from matchmaking.builtin.store_sqlite import SqliteStore
from matchmaking.spi.store import AgentRecord
from tests.helpers import mysql_params, mysql_reachable, truncate_mysql


@pytest.fixture(params=["sqlite", "mysql"])
def store(request):
    if request.param == "sqlite":
        yield SqliteStore()
        return
    if not mysql_reachable():
        pytest.skip("MySQL not reachable")
    truncate_mysql()
    from matchmaking.builtin.store_mysql import MysqlStore

    yield MysqlStore(**mysql_params())


def make_record(did=None, name="conformance-agent"):
    did = did or f"did:matchmaking:test.matchmaking.dev:{uuid.uuid4().hex[:20]}"
    now = int(time.time())
    card = {
        "name": name,
        "matchmaking": {"did": did, "ttl_seconds": 86400, "owner": {"claims": {"sub": "测试@example.test"}}},
    }
    return AgentRecord(
        did=did, card=card, attestation={"attestation": {"cert_level": "L0"}, "signature": "x"},
        card_hash="a" * 64, registered_at=now, last_heartbeat=now,
    )


def test_put_get_roundtrip_unicode(store):
    rec = make_record(name="翻译助手")
    store.put_card(rec)
    got = store.get_card(rec.did)
    assert got is not None
    assert got.card == rec.card
    assert got.card_hash == rec.card_hash
    assert got.registered_at == rec.registered_at
    assert got.revoked is False
    assert store.get_card("did:matchmaking:test.matchmaking.dev:nonexistent") is None


def test_put_card_upsert(store):
    rec = make_record()
    store.put_card(rec)
    rec.card["name"] = "renamed"
    rec.card_hash = "b" * 64
    rec.last_heartbeat += 10
    store.put_card(rec)
    got = store.get_card(rec.did)
    assert got.card["name"] == "renamed"
    assert got.card_hash == "b" * 64
    assert got.registered_at == rec.registered_at


def test_heartbeat(store):
    rec = make_record()
    store.put_card(rec)
    ts = rec.last_heartbeat + 5
    assert store.heartbeat(rec.did, ts) is True
    assert store.get_card(rec.did).last_heartbeat == ts
    assert store.heartbeat("did:matchmaking:test.matchmaking.dev:unknown", ts) is False
    store.revoke(rec.did, None, ts)
    assert store.heartbeat(rec.did, ts + 1) is False


def test_revoke_and_feed(store):
    rec = make_record()
    store.put_card(rec)
    now = int(time.time())
    assert store.revoke(rec.did, "compromised", now) is True
    assert store.revoke(rec.did, "again", now) is False  # idempotent: already revoked
    got = store.get_card(rec.did)
    assert got.revoked and got.revoked_at == now and got.revoke_reason == "compromised"
    feed = store.list_revocations(now - 1)
    assert any(r.did == rec.did and r.reason == "compromised" for r in feed)
    assert all(r.did != rec.did for r in store.list_revocations(now + 1))


def test_jti_single_use_and_expiry(store):
    now = int(time.time())
    jti = uuid.uuid4().hex
    assert store.jti_seen(jti, now) is False
    store.jti_mark(jti, now, 300)
    assert store.jti_seen(jti, now) is True
    assert store.jti_seen(jti, now + 299) is True
    assert store.jti_seen(jti, now + 301) is False  # expired rows purged


def test_rate_bucket(store):
    key = f"bucket-{uuid.uuid4().hex}"
    assert store.rate_bucket(key, "2/s") is True
    assert store.rate_bucket(key, "2/s") is True
    assert store.rate_bucket(key, "2/s") is False
    time.sleep(1.1)  # 2/s refills 2 tokens per second
    assert store.rate_bucket(key, "2/s") is True


def test_challenge_single_use(store):
    now = int(time.time())
    ch = {"challenge_id": uuid.uuid4().hex, "did": "d", "expires_at": now + 600, "secret": "s"}
    store.put_challenge(ch)
    assert store.take_challenge(ch["challenge_id"], now) == ch
    assert store.take_challenge(ch["challenge_id"], now) is None


def test_expired_challenge_still_returned(store):
    """take_challenge returns expired rows so the verifier can raise challenge_expired."""
    now = int(time.time())
    ch = {"challenge_id": uuid.uuid4().hex, "expires_at": now - 1}
    store.put_challenge(ch)
    assert store.take_challenge(ch["challenge_id"], now) == ch


def test_update_verification(store):
    rec = make_record()
    store.put_card(rec)
    env = {"attestation": {"cert_level": "L1", "owner": {"claims": {"sub": "verified@example.test"}}}, "signature": "y"}
    assert store.update_verification(rec.did, env, "f" * 32) is True
    got = store.get_card(rec.did)
    assert got.attestation == env
    assert got.owner_key == "f" * 32
    assert store.update_verification("did:matchmaking:test.matchmaking.dev:unknown", env, "f" * 32) is False
    store.revoke(rec.did, None, int(time.time()))
    assert store.update_verification(rec.did, env, "f" * 32) is False


def test_expiry_semantics(store):
    rec = make_record()
    rec.card["matchmaking"]["ttl_seconds"] = 100
    store.put_card(rec)
    now = rec.registered_at
    assert store.get_card(rec.did).is_expired(now + 100) is False
    assert store.get_card(rec.did).is_expired(now + 101) is True


def test_relay_tasks(store):
    now = int(time.time())
    did = f"did:matchmaking:test.matchmaking.dev:{uuid.uuid4().hex[:20]}"
    task = {"task_id": uuid.uuid4().hex, "did": did, "payload": {"method": "message/send", "中文": True},
            "status": "submitted", "result": None, "created_at": now, "expires_at": now + 3600}
    store.put_relay_task(task)
    assert store.get_relay_task(task["task_id"]) == task
    assert store.get_relay_task("missing") is None

    pending = store.list_pending_relay_tasks(did, now)
    assert [t["task_id"] for t in pending] == [task["task_id"]]
    assert store.list_pending_relay_tasks(did, now + 3601) == []  # expired excluded

    assert store.update_relay_task(task["task_id"], "completed", {"answer": 42}) is True
    got = store.get_relay_task(task["task_id"])
    assert got["status"] == "completed" and got["result"] == {"answer": 42}
    assert store.list_pending_relay_tasks(did, now) == []  # completed not pending
    assert store.update_relay_task("missing", "completed", None) is False


def test_subscriptions_and_iter_records(store):
    now = int(time.time())
    sub = {"subscription_id": uuid.uuid4().hex, "url": "https://hook.test/x",
           "events": ["agent_registered"], "secret": "s3cret",
           "subscriber": {"kind": "agent", "did": "did:matchmaking:test.matchmaking.dev:x", "realm": "test.matchmaking.dev", "owner_claims": {}},
           "created_at": now}
    store.put_subscription(sub)
    assert store.get_subscription(sub["subscription_id"]) == sub
    assert any(s["subscription_id"] == sub["subscription_id"] for s in store.list_subscriptions())
    assert store.delete_subscription(sub["subscription_id"]) is True
    assert store.delete_subscription(sub["subscription_id"]) is False
    assert store.get_subscription(sub["subscription_id"]) is None

    rec = make_record()
    store.put_card(rec)
    assert any(r.did == rec.did for r in store.iter_agent_records())
