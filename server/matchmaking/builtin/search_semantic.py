"""semantic-hybrid SearchBackend (spec/spi.md §6, protocol.md §5.1 sort=relevance).

Wraps a keyword backend (mysql-fts / sqlite) and adds an embedding-vector path:
brute-force cosine recall over a search_vector table, RRF fusion with the keyword
rank, relevance keyset cursors ([score, did], opaque to clients via per-hit "_cursor").

Visibility (§5.3) is still enforced by core.discovery.run_search ABOVE this backend.
Reference scale: cosine is O(N·dim) in Python and the structured-filter scan is
bounded (semantic_scan_limit); larger deployments implement SearchBackend over a
native vector store instead.
"""
import base64
import json
import logging
import math
import struct
import threading

from ..spi.embedder import Embedder
from ..spi.search import IndexedCard, SearchBackend

log = logging.getLogger("matchmaking.search")

_FILTER_KEYS = ("skill", "tag", "form", "realm", "min_cert_level")


def _pack(vec: list[float]) -> bytes:
    return struct.pack(f"<{len(vec)}f", *vec)


def _unpack(blob: bytes) -> list[float]:
    n = len(blob) // 4
    return list(struct.unpack(f"<{n}f", blob))


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0 or nb == 0:
        return 0.0
    return dot / (na * nb)


def entry_text(entry: IndexedCard) -> str:
    skills = " ".join(" ".join([s["id"], s["name"], *s.get("tags", [])]) for s in entry.skills)
    return f"{entry.name}. {entry.description}. {skills}".strip()


def encode_rel_cursor(score: float, did: str) -> str:
    return base64.urlsafe_b64encode(json.dumps([score, did]).encode()).decode().rstrip("=")


def decode_rel_cursor(cursor: str) -> tuple[float, str]:
    pad = "=" * (-len(cursor) % 4)
    score, did = json.loads(base64.urlsafe_b64decode(cursor + pad))
    return float(score), str(did)


class _VectorTable:
    """search_vector storage on a private connection (same DB kind as the keyword backend)."""

    def __init__(self, db: dict):
        self.type = db.get("type", "sqlite")
        if self.type == "mysql":
            import pymysql

            params = {k: v for k, v in db.items() if k != "type"}
            self._conn = pymysql.connect(charset="utf8mb4", autocommit=True, **params)
            with self._conn.cursor() as cur:
                cur.execute(
                    """CREATE TABLE IF NOT EXISTS search_vector (
                        did VARCHAR(300) PRIMARY KEY,
                        model VARCHAR(128) NOT NULL,
                        dim INT NOT NULL,
                        vec MEDIUMBLOB NOT NULL,
                        updated_at BIGINT NOT NULL
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci ROW_FORMAT=DYNAMIC"""
                )
        elif self.type == "sqlite":
            import sqlite3

            self._conn = sqlite3.connect(db.get("path", ":memory:"), check_same_thread=False)
            self._conn.execute(
                """CREATE TABLE IF NOT EXISTS search_vector (
                    did TEXT PRIMARY KEY, model TEXT NOT NULL,
                    dim INTEGER NOT NULL, vec BLOB NOT NULL, updated_at INTEGER NOT NULL)"""
            )
            self._conn.commit()
        else:
            raise ValueError(f"unknown vector db type: {self.type}")
        self._lock = threading.Lock()

    def _ph(self) -> str:
        return "%s" if self.type == "mysql" else "?"

    def upsert(self, did: str, model: str, vec: list[float], updated_at: int) -> None:
        ph = self._ph()
        verb = "REPLACE INTO" if self.type == "mysql" else "INSERT OR REPLACE INTO"
        sql = (
            f"{verb} search_vector (did, model, dim, vec, updated_at) "
            f"VALUES ({ph}, {ph}, {ph}, {ph}, {ph})"
        )
        row = (did, model, len(vec), _pack(vec), updated_at)
        with self._lock:
            if self.type == "mysql":
                with self._conn.cursor() as cur:
                    cur.execute(sql, row)
            else:
                self._conn.execute(sql, row)
                self._conn.commit()

    def delete(self, did: str) -> None:
        with self._lock:
            if self.type == "mysql":
                self._conn.cursor().execute("DELETE FROM search_vector WHERE did = %s", (did,))
            else:
                self._conn.execute("DELETE FROM search_vector WHERE did = ?", (did,))
                self._conn.commit()

    def load(self, model: str) -> list[tuple[str, list[float]]]:
        with self._lock:
            if self.type == "mysql":
                cur = self._conn.cursor()
                cur.execute("SELECT did, vec FROM search_vector WHERE model = %s", (model,))
                return [(r[0], _unpack(bytes(r[1]))) for r in cur.fetchall()]
            rows = self._conn.execute(
                "SELECT did, vec FROM search_vector WHERE model = ?", (model,)
            ).fetchall()
            return [(r[0], _unpack(bytes(r[1]))) for r in rows]

    def close(self) -> None:
        self._conn.close()


class SemanticSearchBackend(SearchBackend):
    semantic_enabled = True

    def __init__(
        self,
        keyword: SearchBackend,
        embedder: Embedder,
        db: dict,
        window: int = 100,
        scan_limit: int = 1000,
        rrf_k: int = 60,
    ):
        self._keyword = keyword
        self._embedder = embedder
        self._vectors = _VectorTable(db)
        self._window = int(window)
        self._scan_limit = int(scan_limit)
        self._rrf_k = int(rrf_k)

    # ---- write path ----

    def index(self, entry: IndexedCard) -> None:
        self._keyword.index(entry)
        try:
            vec = self._embedder.embed([entry_text(entry)])[0]
        except Exception as e:
            log.warning("semantic index degraded to keyword-only for %s: %s", entry.did, e)
            return
        self._vectors.upsert(entry.did, self._embedder.model, vec, entry.updated_at)

    def remove(self, did: str) -> None:
        self._keyword.remove(did)
        self._vectors.delete(did)

    def get_rows(self, dids: list[str]) -> list[dict]:
        return self._keyword.get_rows(dids)

    # ---- read path ----

    def search(self, query: dict, viewer) -> dict:
        if query.get("sort") != "relevance":
            return self._keyword.search(query, viewer)
        if not (query.get("q") or "").strip():
            return self._keyword.search(query, viewer)
        try:
            qv = self._embedder.embed([query["q"]])[0]
        except Exception as e:
            log.warning("relevance query degraded to keyword ordering: %s", e)
            return self._keyword.search(query, viewer)

        limit = int(query.get("limit", 20))
        scored = self._fuse(query, viewer, qv)

        cursor = query.get("cursor")
        if cursor:
            cs, cd = decode_rel_cursor(cursor)
            scored = [(s, d) for s, d in scored if s < cs or (s == cs and d > cd)]
        page = scored[:limit]
        rows = {r["did"]: r for r in self._keyword.get_rows([d for _, d in page])}
        items = []
        for score, did in page:
            row = rows.get(did)
            if row is None:
                continue
            items.append({**row, "_cursor": encode_rel_cursor(score, did)})
        next_cursor = items[-1]["_cursor"] if len(items) == limit else None
        return {"items": items, "next_cursor": next_cursor}

    def _fuse(self, query: dict, viewer, qv: list[float]) -> list[tuple[float, str]]:
        """RRF-fuse vector cosine rank with keyword rank -> [(score, did)] DESC, did ASC."""
        # vector recall (same-model rows only; brute force)
        sims = sorted(
            ((_cosine(qv, vec), did) for did, vec in self._vectors.load(self._embedder.model)),
            key=lambda t: (-t[0], t[1]),
        )
        vec_dids = [did for s, did in sims[: self._window] if s > 0]

        # structured filters apply to vector candidates via a bounded keyword scan
        filters = {k: query[k] for k in _FILTER_KEYS if query.get(k)}
        if filters:
            scan = self._keyword.search({**filters, "limit": self._scan_limit}, viewer)
            allowed = {it["did"] for it in scan["items"]}
            vec_dids = [d for d in vec_dids if d in allowed]

        kw = self._keyword.search({**query, "cursor": None, "limit": self._window}, viewer)
        kw_rank = {it["did"]: i + 1 for i, it in enumerate(kw["items"])}
        vec_rank = {d: i + 1 for i, d in enumerate(vec_dids)}

        k = self._rrf_k
        scores: dict[str, float] = {}
        for d, r in vec_rank.items():
            scores[d] = scores.get(d, 0.0) + 1.0 / (k + r)
        for d, r in kw_rank.items():
            scores[d] = scores.get(d, 0.0) + 1.0 / (k + r)
        return sorted(((s, d) for d, s in scores.items()), key=lambda t: (-t[0], t[1]))

    def close(self) -> None:
        self._vectors.close()
