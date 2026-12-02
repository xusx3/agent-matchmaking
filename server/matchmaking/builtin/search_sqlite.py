"""SQLite SearchBackend — zero-dependency dev/test parity with mysql-fts.
Substring matching instead of FULLTEXT; same filters, ordering and cursor codec."""
import json
import sqlite3
import threading

from ..core.discovery import CERT_ORDER, decode_cursor, encode_cursor
from ..spi.search import IndexedCard, SearchBackend

_SCHEMA = """
CREATE TABLE IF NOT EXISTS search_index (
    did TEXT PRIMARY KEY,
    realm TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    skill_text TEXT NOT NULL,
    form TEXT NOT NULL,
    cert_level TEXT NOT NULL,
    skills_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    ttl_seconds INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_search_order ON search_index(updated_at, did);
CREATE TABLE IF NOT EXISTS search_skill (
    did TEXT NOT NULL,
    skill_id TEXT NOT NULL,
    tag TEXT
);
CREATE INDEX IF NOT EXISTS idx_search_skill ON search_skill(skill_id, did);
CREATE INDEX IF NOT EXISTS idx_search_tag ON search_skill(tag, did);
"""


class SqliteSearch(SearchBackend):
    def __init__(self, path: str = ":memory:"):
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def index(self, entry: IndexedCard) -> None:
        skill_text = " ".join(
            " ".join([s["id"], s["name"], *s.get("tags", [])]) for s in entry.skills
        )
        with self._lock:
            self._conn.execute("DELETE FROM search_index WHERE did = ?", (entry.did,))
            self._conn.execute(
                """INSERT INTO search_index
                   (did, realm, name, description, skill_text, form, cert_level, skills_json, updated_at, ttl_seconds)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (entry.did, entry.realm, entry.name[:255], entry.description[:512], skill_text,
                 entry.form, entry.cert_level, json.dumps(entry.skills, ensure_ascii=False),
                 entry.updated_at, entry.ttl_seconds),
            )
            self._conn.execute("DELETE FROM search_skill WHERE did = ?", (entry.did,))
            self._conn.executemany(
                "INSERT INTO search_skill (did, skill_id, tag) VALUES (?, ?, ?)",
                [(entry.did, s["id"], tag) for s in entry.skills for tag in (s.get("tags") or [None])],
            )
            self._conn.commit()

    def remove(self, did: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM search_index WHERE did = ?", (did,))
            self._conn.execute("DELETE FROM search_skill WHERE did = ?", (did,))
            self._conn.commit()

    def get_rows(self, dids: list[str]) -> list[dict]:
        if not dids:
            return []
        ph = ",".join(["?"] * len(dids))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT did, realm, name, description, form, cert_level, skills_json, updated_at "
                f"FROM search_index WHERE did IN ({ph})",
                dids,
            ).fetchall()
        return [
            {
                "did": r["did"], "realm": r["realm"], "name": r["name"], "description": r["description"],
                "form": r["form"], "cert_level": r["cert_level"], "skills": json.loads(r["skills_json"]),
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]

    def search(self, query: dict, viewer) -> dict:
        where, params = ["1=1"], []
        q = (query.get("q") or "").strip()
        if q:
            like = f"%{q}%"
            where.append("(name LIKE ? OR description LIKE ? OR skill_text LIKE ?)")
            params.extend([like, like, like])
        for col, key in (("form", "form"), ("realm", "realm")):
            vals = query.get(key)
            if vals:
                where.append(f"{col} IN ({','.join(['?'] * len(vals))})")
                params.extend(vals)
        if query.get("skill"):
            vals = query["skill"]
            where.append(f"did IN (SELECT did FROM search_skill WHERE skill_id IN ({','.join(['?'] * len(vals))}))")
            params.extend(vals)
        if query.get("tag"):
            vals = query["tag"]
            where.append(f"did IN (SELECT did FROM search_skill WHERE tag IN ({','.join(['?'] * len(vals))}))")
            params.extend(vals)
        if query.get("min_cert_level"):
            levels = CERT_ORDER[CERT_ORDER.index(query["min_cert_level"]):]
            where.append(f"cert_level IN ({','.join(['?'] * len(levels))})")
            params.extend(levels)
        if query.get("cursor"):
            ts, did = decode_cursor(query["cursor"])
            where.append("(updated_at < ? OR (updated_at = ? AND did > ?))")
            params.extend([ts, ts, did])
        limit = int(query.get("limit", 20))
        sql = (
            f"SELECT did, realm, name, description, form, cert_level, skills_json, updated_at "
            f"FROM search_index WHERE {' AND '.join(where)} ORDER BY updated_at DESC, did ASC LIMIT ?"
        )
        with self._lock:
            rows = self._conn.execute(sql, [*params, limit]).fetchall()
        items = [
            {
                "did": r["did"], "realm": r["realm"], "name": r["name"], "description": r["description"],
                "form": r["form"], "cert_level": r["cert_level"], "skills": json.loads(r["skills_json"]),
                "updated_at": r["updated_at"],
            }
            for r in rows
        ]
        next_cursor = encode_cursor(items[-1]["updated_at"], items[-1]["did"]) if len(items) == limit else None
        return {"items": items, "next_cursor": next_cursor}
