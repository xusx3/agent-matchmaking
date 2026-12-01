import json
import sqlite3
import threading
import time

from ..spi.store import AgentRecord, Revocation, Store

_SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    did TEXT PRIMARY KEY,
    card TEXT NOT NULL,
    attestation TEXT NOT NULL,
    card_hash TEXT NOT NULL,
    registered_at INTEGER NOT NULL,
    last_heartbeat INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    revoked_at INTEGER,
    revoke_reason TEXT,
    owner_key TEXT
);
CREATE TABLE IF NOT EXISTS jtis (
    jti TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jtis_exp ON jtis(expires_at);
CREATE TABLE IF NOT EXISTS challenges (
    challenge_id TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS relay_tasks (
    task_id TEXT PRIMARY KEY,
    did TEXT NOT NULL,
    payload TEXT NOT NULL,
    status TEXT NOT NULL,
    result TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_relay_did ON relay_tasks(did, status);
CREATE TABLE IF NOT EXISTS subscriptions (
    subscription_id TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    events TEXT NOT NULL,
    secret TEXT NOT NULL,
    subscriber TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
"""

_RATE_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class SqliteStore(Store):
    """Built-in dev/test Store. Rate buckets are per-process in-memory (documented limitation)."""

    def __init__(self, path: str = ":memory:"):
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def put_card(self, record: AgentRecord) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO agents (did, card, attestation, card_hash, registered_at, last_heartbeat, owner_key)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(did) DO UPDATE SET
                     card = excluded.card, attestation = excluded.attestation,
                     card_hash = excluded.card_hash, last_heartbeat = excluded.last_heartbeat,
                     owner_key = excluded.owner_key""",
                (
                    record.did,
                    json.dumps(record.card),
                    json.dumps(record.attestation),
                    record.card_hash,
                    record.registered_at,
                    record.last_heartbeat,
                    record.owner_key,
                ),
            )
            self._conn.commit()

    def get_card(self, did: str) -> AgentRecord | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM agents WHERE did = ?", (did,)).fetchone()
        if row is None:
            return None
        return AgentRecord(
            did=row["did"],
            card=json.loads(row["card"]),
            attestation=json.loads(row["attestation"]),
            card_hash=row["card_hash"],
            registered_at=row["registered_at"],
            last_heartbeat=row["last_heartbeat"],
            revoked=bool(row["revoked"]),
            revoked_at=row["revoked_at"],
            revoke_reason=row["revoke_reason"],
            owner_key=row["owner_key"],
        )

    def heartbeat(self, did: str, ts: int) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE agents SET last_heartbeat = ? WHERE did = ? AND revoked = 0", (ts, did)
            )
            self._conn.commit()
            return cur.rowcount == 1

    def revoke(self, did: str, reason: str | None, now: int) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE agents SET revoked = 1, revoked_at = ?, revoke_reason = ? WHERE did = ? AND revoked = 0",
                (now, reason, did),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def list_revocations(self, since: int) -> list[Revocation]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT did, revoked_at, revoke_reason FROM agents WHERE revoked = 1 AND revoked_at >= ? ORDER BY revoked_at",
                (since,),
            ).fetchall()
        return [Revocation(r["did"], r["revoked_at"], r["revoke_reason"]) for r in rows]

    def jti_seen(self, jti: str, now: int) -> bool:
        with self._lock:
            self._conn.execute("DELETE FROM jtis WHERE expires_at < ?", (now,))
            row = self._conn.execute("SELECT 1 FROM jtis WHERE jti = ?", (jti,)).fetchone()
            self._conn.commit()
            return row is not None

    def jti_mark(self, jti: str, now: int, ttl_seconds: int) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO jtis (jti, expires_at) VALUES (?, ?)",
                (jti, now + ttl_seconds),
            )
            self._conn.commit()

    def rate_bucket(self, key: str, rate: str) -> bool:
        count, unit = rate.split("/")
        capacity = int(count)
        refill_per_sec = capacity / _RATE_UNITS[unit]
        now = time.monotonic()
        with self._lock:
            tokens, last = self._buckets.get(key, (float(capacity), now))
            tokens = min(capacity, tokens + (now - last) * refill_per_sec)
            if tokens >= 1:
                self._buckets[key] = (tokens - 1, now)
                return True
            self._buckets[key] = (tokens, now)
            return False

    def put_challenge(self, challenge: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO challenges (challenge_id, data, expires_at) VALUES (?, ?, ?)",
                (challenge["challenge_id"], json.dumps(challenge), challenge["expires_at"]),
            )
            self._conn.commit()

    def take_challenge(self, challenge_id: str, now: int) -> dict | None:
        """Single-use retrieval. Returns the challenge even if expired (verifier raises
        challenge_expired); lazily purges other expired rows."""
        with self._lock:
            row = self._conn.execute(
                "SELECT data FROM challenges WHERE challenge_id = ?", (challenge_id,)
            ).fetchone()
            self._conn.execute("DELETE FROM challenges WHERE challenge_id = ?", (challenge_id,))
            self._conn.execute(
                "DELETE FROM challenges WHERE expires_at < ? AND challenge_id != ?", (now, challenge_id)
            )
            self._conn.commit()
        if row is None:
            return None
        return json.loads(row["data"])

    def update_verification(self, did: str, attestation: dict, owner_key: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE agents SET attestation = ?, owner_key = ? WHERE did = ? AND revoked = 0",
                (json.dumps(attestation), owner_key, did),
            )
            self._conn.commit()
            return cur.rowcount == 1

    @staticmethod
    def _relay_row(row) -> dict:
        return {
            "task_id": row["task_id"], "did": row["did"], "payload": json.loads(row["payload"]),
            "status": row["status"], "result": json.loads(row["result"]) if row["result"] else None,
            "created_at": row["created_at"], "expires_at": row["expires_at"],
        }

    def put_relay_task(self, task: dict) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT OR REPLACE INTO relay_tasks
                   (task_id, did, payload, status, result, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (task["task_id"], task["did"], json.dumps(task["payload"]), task["status"],
                 json.dumps(task["result"]) if task.get("result") is not None else None,
                 task["created_at"], task["expires_at"]),
            )
            self._conn.commit()

    def get_relay_task(self, task_id: str) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM relay_tasks WHERE task_id = ?", (task_id,)).fetchone()
        return self._relay_row(row) if row else None

    def update_relay_task(self, task_id: str, status: str, result: dict | None) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE relay_tasks SET status = ?, result = ? WHERE task_id = ?",
                (status, json.dumps(result) if result is not None else None, task_id),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def list_pending_relay_tasks(self, did: str, now: int) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM relay_tasks WHERE did = ? AND status = 'submitted' AND expires_at > ? ORDER BY created_at",
                (did, now),
            ).fetchall()
        return [self._relay_row(r) for r in rows]

    @staticmethod
    def _sub_row(row) -> dict:
        return {
            "subscription_id": row["subscription_id"], "url": row["url"],
            "events": json.loads(row["events"]), "secret": row["secret"],
            "subscriber": json.loads(row["subscriber"]), "created_at": row["created_at"],
        }

    def put_subscription(self, sub: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO subscriptions (subscription_id, url, events, secret, subscriber, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (sub["subscription_id"], sub["url"], json.dumps(sub["events"]), sub["secret"],
                 json.dumps(sub["subscriber"]), sub["created_at"]),
            )
            self._conn.commit()

    def get_subscription(self, subscription_id: str) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM subscriptions WHERE subscription_id = ?", (subscription_id,)).fetchone()
        return self._sub_row(row) if row else None

    def list_subscriptions(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM subscriptions ORDER BY created_at").fetchall()
        return [self._sub_row(r) for r in rows]

    def delete_subscription(self, subscription_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM subscriptions WHERE subscription_id = ?", (subscription_id,))
            self._conn.commit()
            return cur.rowcount == 1

    def iter_agent_records(self):
        with self._lock:
            rows = self._conn.execute("SELECT did FROM agents").fetchall()
        for row in rows:
            record = self.get_card(row["did"])
            if record is not None:
                yield record
