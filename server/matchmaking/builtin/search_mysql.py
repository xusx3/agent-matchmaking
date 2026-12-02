"""mysql-fts SearchBackend: InnoDB FULLTEXT with the ngram parser (CJK-friendly),
exact filters via a skill/tag side table, keyset cursor (updated_at DESC, did ASC)."""
import json
import re
import threading

import pymysql

from ..core.discovery import CERT_ORDER, decode_cursor, encode_cursor
from ..spi.search import IndexedCard, SearchBackend

_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS search_index (
        did VARCHAR(300) PRIMARY KEY,
        realm VARCHAR(253) NOT NULL,
        name VARCHAR(255) NOT NULL,
        description VARCHAR(512) NOT NULL,
        skill_text TEXT NOT NULL,
        form VARCHAR(32) NOT NULL,
        cert_level CHAR(2) NOT NULL,
        skills_json MEDIUMTEXT NOT NULL,
        updated_at BIGINT NOT NULL,
        ttl_seconds INT NOT NULL,
        FULLTEXT KEY ft_matchmaking (name, description, skill_text) WITH PARSER ngram,
        KEY idx_order (updated_at, did)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC""",
    """CREATE TABLE IF NOT EXISTS search_skill (
        did VARCHAR(300) NOT NULL,
        skill_id VARCHAR(128) NOT NULL,
        tag VARCHAR(128) NULL,
        KEY idx_skill (skill_id, did),
        KEY idx_tag (tag, did),
        KEY idx_did (did)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC""",
]

_BOOL_STRIP = re.compile(r'[+\-><()~*"@]+')


def _boolean_query(q: str) -> str:
    # require every word (+): plain boolean-mode words are OR-ish and would
    # match rows sharing any single ngram phrase with the query
    return " ".join("+" + w for w in _BOOL_STRIP.sub(" ", q).split())


class MysqlSearch(SearchBackend):
    def __init__(self, host="127.0.0.1", port=3306, user="root", password="", database="matchmaking", **kw):
        self._conn = pymysql.connect(
            host=host, port=int(port), user=user, password=password, database=database,
            charset="utf8mb4", autocommit=True, **kw,
        )
        self._lock = threading.Lock()
        self._fts_session_ok: bool | None = None
        with self._lock, self._conn.cursor() as cur:
            for stmt in _SCHEMA:
                cur.execute(stmt)

    def _cur(self):
        self._conn.ping(reconnect=True)
        return self._conn.cursor()

    def _sync_fts(self, cur):
        # InnoDB keeps deleted docs matchable in the FULLTEXT index until an
        # fts-only OPTIMIZE syncs the deleted cache. MySQL 8.0 allows SESSION
        # scope; 5.7 only GLOBAL (needs SUPER), so set it briefly and restore.
        if self._fts_session_ok is None:
            try:
                cur.execute("SET SESSION innodb_optimize_fulltext_only=ON")
                self._fts_session_ok = True
            except pymysql.err.OperationalError:
                self._fts_session_ok = False
        if self._fts_session_ok:
            cur.execute("OPTIMIZE TABLE search_index")
            cur.fetchall()
        else:
            cur.execute("SET GLOBAL innodb_optimize_fulltext_only=ON")
            try:
                cur.execute("OPTIMIZE TABLE search_index")
                cur.fetchall()
            finally:
                cur.execute("SET GLOBAL innodb_optimize_fulltext_only=OFF")

    def index(self, entry: IndexedCard) -> None:
        skill_text = " ".join(
            " ".join([s["id"], s["name"], *s.get("tags", [])]) for s in entry.skills
        )
        with self._lock, self._cur() as cur:
            cur.execute(
                """REPLACE INTO search_index
                   (did, realm, name, description, skill_text, form, cert_level, skills_json, updated_at, ttl_seconds)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (entry.did, entry.realm, entry.name[:255], entry.description[:512], skill_text,
                 entry.form, entry.cert_level, json.dumps(entry.skills, ensure_ascii=False),
                 entry.updated_at, entry.ttl_seconds),
            )
            cur.execute("DELETE FROM search_skill WHERE did = %s", (entry.did,))
            rows = [
                (entry.did, s["id"], tag)
                for s in entry.skills
                for tag in (s.get("tags") or [None])
            ]
            if rows:
                cur.executemany("INSERT INTO search_skill (did, skill_id, tag) VALUES (%s, %s, %s)", rows)
            self._sync_fts(cur)

    def remove(self, did: str) -> None:
        with self._lock, self._cur() as cur:
            cur.execute("DELETE FROM search_index WHERE did = %s", (did,))
            cur.execute("DELETE FROM search_skill WHERE did = %s", (did,))
            self._sync_fts(cur)

    def get_rows(self, dids: list[str]) -> list[dict]:
        if not dids:
            return []
        ph = ",".join(["%s"] * len(dids))
        with self._lock, self._cur() as cur:
            cur.execute(
                f"SELECT did, realm, name, description, form, cert_level, skills_json, updated_at "
                f"FROM search_index WHERE did IN ({ph})",
                dids,
            )
            rows = cur.fetchall()
        return [
            {
                "did": r[0], "realm": r[1], "name": r[2], "description": r[3],
                "form": r[4], "cert_level": r[5], "skills": json.loads(r[6]), "updated_at": r[7],
            }
            for r in rows
        ]

    def search(self, query: dict, viewer) -> dict:
        # No viewer pre-filtering here: the core (core/discovery.run_search) is the
        # sole enforcement point for protocol.md §5.3.
        where, params = ["1=1"], []
        q = _boolean_query(query.get("q") or "")
        if q:
            where.append("MATCH(name, description, skill_text) AGAINST (%s IN BOOLEAN MODE)")
            params.append(q)
        for col, key in (("form", "form"), ("realm", "realm")):
            vals = query.get(key)
            if vals:
                where.append(f"{col} IN ({','.join(['%s'] * len(vals))})")
                params.extend(vals)
        if query.get("skill"):
            vals = query["skill"]
            where.append(f"did IN (SELECT did FROM search_skill WHERE skill_id IN ({','.join(['%s'] * len(vals))}))")
            params.extend(vals)
        if query.get("tag"):
            vals = query["tag"]
            where.append(f"did IN (SELECT did FROM search_skill WHERE tag IN ({','.join(['%s'] * len(vals))}))")
            params.extend(vals)
        if query.get("min_cert_level"):
            levels = CERT_ORDER[CERT_ORDER.index(query["min_cert_level"]):]
            where.append(f"cert_level IN ({','.join(['%s'] * len(levels))})")
            params.extend(levels)
        if query.get("cursor"):
            ts, did = decode_cursor(query["cursor"])
            where.append("(updated_at < %s OR (updated_at = %s AND did > %s))")
            params.extend([ts, ts, did])
        limit = int(query.get("limit", 20))
        sql = (
            f"SELECT did, realm, name, description, form, cert_level, skills_json, updated_at "
            f"FROM search_index WHERE {' AND '.join(where)} ORDER BY updated_at DESC, did ASC LIMIT %s"
        )
        with self._lock, self._cur() as cur:
            cur.execute(sql, [*params, limit])
            rows = cur.fetchall()
        items = [
            {
                "did": r[0], "realm": r[1], "name": r[2], "description": r[3],
                "form": r[4], "cert_level": r[5], "skills": json.loads(r[6]), "updated_at": r[7],
            }
            for r in rows
        ]
        next_cursor = encode_cursor(items[-1]["updated_at"], items[-1]["did"]) if len(items) == limit else None
        return {"items": items, "next_cursor": next_cursor}
