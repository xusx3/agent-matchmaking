"""MySQL Store (spec/spi.md §5). MySQL 5.7+ / 8.0, utf8mb4. Rate buckets are persisted
so limits hold across processes (unlike the sqlite built-in's in-memory buckets)."""
import json
import threading
import time

import pymysql

from ..spi.store import AgentRecord, Revocation, Store

_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS agents (
        did VARCHAR(300) PRIMARY KEY,
        card MEDIUMTEXT NOT NULL,
        attestation MEDIUMTEXT NOT NULL,
        card_hash CHAR(64) NOT NULL,
        registered_at BIGINT NOT NULL,
        last_heartbeat BIGINT NOT NULL,
        revoked TINYINT NOT NULL DEFAULT 0,
        revoked_at BIGINT NULL,
        revoke_reason VARCHAR(512) NULL,
        owner_key CHAR(32) NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC""",
    """CREATE TABLE IF NOT EXISTS jtis (
        jti VARCHAR(128) PRIMARY KEY,
        expires_at BIGINT NOT NULL,
        KEY idx_jtis_exp (expires_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci""",
    """CREATE TABLE IF NOT EXISTS challenges (
        challenge_id VARCHAR(128) PRIMARY KEY,
        data MEDIUMTEXT NOT NULL,
        expires_at BIGINT NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci""",
    """CREATE TABLE IF NOT EXISTS rate_buckets (
        bucket_key VARCHAR(300) PRIMARY KEY,
        tokens DOUBLE NOT NULL,
        last_ts DOUBLE NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC""",
    """CREATE TABLE IF NOT EXISTS relay_tasks (
        task_id VARCHAR(64) PRIMARY KEY,
        did VARCHAR(300) NOT NULL,
        payload MEDIUMTEXT NOT NULL,
        status VARCHAR(16) NOT NULL,
        result MEDIUMTEXT NULL,
        created_at BIGINT NOT NULL,
        expires_at BIGINT NOT NULL,
        KEY idx_relay_did (did, status)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC""",
    """CREATE TABLE IF NOT EXISTS subscriptions (
        subscription_id VARCHAR(64) PRIMARY KEY,
        url VARCHAR(2048) NOT NULL,
        events TEXT NOT NULL,
        secret VARCHAR(128) NOT NULL,
        subscriber TEXT NOT NULL,
        created_at BIGINT NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci""",
]

_RATE_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


class MysqlStore(Store):
    def __init__(self, host="127.0.0.1", port=3306, user="root", password="", database="matchmaking", **kw):
        self._conn = pymysql.connect(
            host=host, port=int(port), user=user, password=password, database=database,
            charset="utf8mb4", autocommit=True, **kw,
        )
        self._lock = threading.Lock()
        with self._lock, self._conn.cursor() as cur:
            for stmt in _SCHEMA:
                cur.execute(stmt)

    def _cur(self):
        self._conn.ping(reconnect=True)
        return self._conn.cursor()

    def put_card(self, record: AgentRecord) -> None:
        with self._lock, self._cur() as cur:
            cur.execute(
                """INSERT INTO agents (did, card, attestation, card_hash, registered_at, last_heartbeat, owner_key)
                   VALUES (%s, %s, %s, %s, %s, %s, %s)
                   ON DUPLICATE KEY UPDATE
                     card = VALUES(card), attestation = VALUES(attestation),
                     card_hash = VALUES(card_hash), last_heartbeat = VALUES(last_heartbeat),
                     owner_key = VALUES(owner_key)""",
                (record.did, json.dumps(record.card, ensure_ascii=False),
                 json.dumps(record.attestation, ensure_ascii=False), record.card_hash,
                 record.registered_at, record.last_heartbeat, record.owner_key),
            )

    def get_card(self, did: str) -> AgentRecord | None:
        with self._lock, self._cur() as cur:
            cur.execute("SELECT * FROM agents WHERE did = %s", (did,))
            row = cur.fetchone()
        if row is None:
            return None
        return AgentRecord(
            did=row[0], card=json.loads(row[1]), attestation=json.loads(row[2]),
            card_hash=row[3], registered_at=row[4], last_heartbeat=row[5],
            revoked=bool(row[6]), revoked_at=row[7], revoke_reason=row[8], owner_key=row[9],
        )

    def heartbeat(self, did: str, ts: int) -> bool:
        with self._lock, self._cur() as cur:
            n = cur.execute("UPDATE agents SET last_heartbeat = %s WHERE did = %s AND revoked = 0", (ts, did))
        return n == 1

    def revoke(self, did: str, reason: str | None, now: int) -> bool:
        with self._lock, self._cur() as cur:
            n = cur.execute(
                "UPDATE agents SET revoked = 1, revoked_at = %s, revoke_reason = %s WHERE did = %s AND revoked = 0",
                (now, reason, did),
            )
        return n == 1

    def list_revocations(self, since: int) -> list[Revocation]:
        with self._lock, self._cur() as cur:
            cur.execute(
                "SELECT did, revoked_at, revoke_reason FROM agents WHERE revoked = 1 AND revoked_at >= %s ORDER BY revoked_at",
                (since,),
            )
            rows = cur.fetchall()
        return [Revocation(r[0], r[1], r[2]) for r in rows]

    def jti_seen(self, jti: str, now: int) -> bool:
        with self._lock, self._cur() as cur:
            cur.execute("DELETE FROM jtis WHERE expires_at < %s", (now,))
            cur.execute("SELECT 1 FROM jtis WHERE jti = %s", (jti,))
            return cur.fetchone() is not None

    def jti_mark(self, jti: str, now: int, ttl_seconds: int) -> None:
        with self._lock, self._cur() as cur:
            cur.execute(
                "INSERT INTO jtis (jti, expires_at) VALUES (%s, %s) ON DUPLICATE KEY UPDATE expires_at = VALUES(expires_at)",
                (jti, now + ttl_seconds),
            )

    def rate_bucket(self, key: str, rate: str) -> bool:
        count, unit = rate.split("/")
        capacity = int(count)
        refill_per_sec = capacity / _RATE_UNITS[unit]
        now = time.time()
        with self._lock:
            self._conn.ping(reconnect=True)
            self._conn.begin()
            try:
                with self._conn.cursor() as cur:
                    cur.execute("SELECT tokens, last_ts FROM rate_buckets WHERE bucket_key = %s FOR UPDATE", (key,))
                    row = cur.fetchone()
                    tokens, last = row if row else (float(capacity), now)
                    tokens = min(capacity, tokens + (now - last) * refill_per_sec)
                    allowed = tokens >= 1
                    new_tokens = tokens - 1 if allowed else tokens
                    cur.execute(
                        """INSERT INTO rate_buckets (bucket_key, tokens, last_ts) VALUES (%s, %s, %s)
                           ON DUPLICATE KEY UPDATE tokens = VALUES(tokens), last_ts = VALUES(last_ts)""",
                        (key, new_tokens, now),
                    )
                self._conn.commit()
            except BaseException:
                self._conn.rollback()
                raise
        return allowed

    def put_challenge(self, challenge: dict) -> None:
        with self._lock, self._cur() as cur:
            cur.execute(
                """INSERT INTO challenges (challenge_id, data, expires_at) VALUES (%s, %s, %s)
                   ON DUPLICATE KEY UPDATE data = VALUES(data), expires_at = VALUES(expires_at)""",
                (challenge["challenge_id"], json.dumps(challenge, ensure_ascii=False), challenge["expires_at"]),
            )

    def take_challenge(self, challenge_id: str, now: int) -> dict | None:
        """Single-use retrieval; returns the row even if expired (verifier raises
        challenge_expired); lazily purges other expired rows."""
        with self._lock, self._cur() as cur:
            cur.execute("SELECT data FROM challenges WHERE challenge_id = %s", (challenge_id,))
            row = cur.fetchone()
            cur.execute("DELETE FROM challenges WHERE challenge_id = %s", (challenge_id,))
            cur.execute("DELETE FROM challenges WHERE expires_at < %s AND challenge_id != %s", (now, challenge_id))
        return json.loads(row[0]) if row else None

    def update_verification(self, did: str, attestation: dict, owner_key: str) -> bool:
        with self._lock, self._cur() as cur:
            n = cur.execute(
                "UPDATE agents SET attestation = %s, owner_key = %s WHERE did = %s AND revoked = 0",
                (json.dumps(attestation, ensure_ascii=False), owner_key, did),
            )
        return n == 1

    @staticmethod
    def _relay_row(row) -> dict:
        return {
            "task_id": row[0], "did": row[1], "payload": json.loads(row[2]),
            "status": row[3], "result": json.loads(row[4]) if row[4] else None,
            "created_at": row[5], "expires_at": row[6],
        }

    def put_relay_task(self, task: dict) -> None:
        with self._lock, self._cur() as cur:
            cur.execute(
                """INSERT INTO relay_tasks (task_id, did, payload, status, result, created_at, expires_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s)
                   ON DUPLICATE KEY UPDATE payload = VALUES(payload), status = VALUES(status),
                     result = VALUES(result), expires_at = VALUES(expires_at)""",
                (task["task_id"], task["did"], json.dumps(task["payload"], ensure_ascii=False),
                 task["status"], json.dumps(task["result"], ensure_ascii=False) if task.get("result") is not None else None,
                 task["created_at"], task["expires_at"]),
            )

    def get_relay_task(self, task_id: str) -> dict | None:
        with self._lock, self._cur() as cur:
            cur.execute("SELECT * FROM relay_tasks WHERE task_id = %s", (task_id,))
            row = cur.fetchone()
        return self._relay_row(row) if row else None

    def update_relay_task(self, task_id: str, status: str, result: dict | None) -> bool:
        with self._lock, self._cur() as cur:
            n = cur.execute(
                "UPDATE relay_tasks SET status = %s, result = %s WHERE task_id = %s",
                (status, json.dumps(result, ensure_ascii=False) if result is not None else None, task_id),
            )
        return n == 1

    def list_pending_relay_tasks(self, did: str, now: int) -> list[dict]:
        with self._lock, self._cur() as cur:
            cur.execute(
                "SELECT * FROM relay_tasks WHERE did = %s AND status = 'submitted' AND expires_at > %s ORDER BY created_at",
                (did, now),
            )
            rows = cur.fetchall()
        return [self._relay_row(r) for r in rows]

    @staticmethod
    def _sub_row(row) -> dict:
        return {
            "subscription_id": row[0], "url": row[1], "events": json.loads(row[2]),
            "secret": row[3], "subscriber": json.loads(row[4]), "created_at": row[5],
        }

    def put_subscription(self, sub: dict) -> None:
        with self._lock, self._cur() as cur:
            cur.execute(
                """INSERT INTO subscriptions (subscription_id, url, events, secret, subscriber, created_at)
                   VALUES (%s, %s, %s, %s, %s, %s)
                   ON DUPLICATE KEY UPDATE url = VALUES(url), events = VALUES(events),
                     secret = VALUES(secret), subscriber = VALUES(subscriber)""",
                (sub["subscription_id"], sub["url"], json.dumps(sub["events"]), sub["secret"],
                 json.dumps(sub["subscriber"]), sub["created_at"]),
            )

    def get_subscription(self, subscription_id: str) -> dict | None:
        with self._lock, self._cur() as cur:
            cur.execute("SELECT * FROM subscriptions WHERE subscription_id = %s", (subscription_id,))
            row = cur.fetchone()
        return self._sub_row(row) if row else None

    def list_subscriptions(self) -> list[dict]:
        with self._lock, self._cur() as cur:
            cur.execute("SELECT * FROM subscriptions ORDER BY created_at")
            rows = cur.fetchall()
        return [self._sub_row(r) for r in rows]

    def delete_subscription(self, subscription_id: str) -> bool:
        with self._lock, self._cur() as cur:
            n = cur.execute("DELETE FROM subscriptions WHERE subscription_id = %s", (subscription_id,))
        return n == 1

    def iter_agent_records(self):
        with self._lock, self._cur() as cur:
            cur.execute("SELECT did FROM agents")
            dids = [r[0] for r in cur.fetchall()]
        for did in dids:
            record = self.get_card(did)
            if record is not None:
                yield record
