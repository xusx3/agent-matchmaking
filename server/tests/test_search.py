"""SearchBackend conformance: mysql-fts (ngram, CJK) and sqlite parity."""
import uuid

import pytest

from matchmaking.builtin.search_sqlite import SqliteSearch
from matchmaking.core.discovery import encode_cursor
from matchmaking.spi.search import IndexedCard
from tests.helpers import REALM, mysql_params, mysql_reachable, truncate_mysql


@pytest.fixture(params=["sqlite", "mysql"])
def backend(request):
    if request.param == "sqlite":
        yield SqliteSearch()
        return
    if not mysql_reachable():
        pytest.skip("MySQL not reachable")
    truncate_mysql()
    from matchmaking.builtin.search_mysql import MysqlSearch

    yield MysqlSearch(**mysql_params())


def entry(name, description="desc", skills=None, form="service", cert="L0", updated_at=1000, did=None):
    return IndexedCard(
        did=did or f"did:matchmaking:{REALM}:{uuid.uuid4().hex[:20]}",
        realm=REALM, name=name, description=description, form=form, cert_level=cert,
        skills=skills or [{"id": "translate", "name": "Translate", "tags": ["nlp"]}],
        visibility={"mode": "public"}, owner_claims={"sub": "t@example.test"},
        updated_at=updated_at, ttl_seconds=86400,
    )


def dids(result):
    return [h["did"] for h in result["items"]]


def test_q_matches_name_description_skills(backend):
    a = entry("translation-bot", description="translates text between languages")
    b = entry("summarizer", description="condenses documents", skills=[{"id": "summarize", "name": "Summarize"}])
    backend.index(a)
    backend.index(b)
    assert dids(backend.search({"q": "translation"}, None)) == [a.did]
    assert dids(backend.search({"q": "condenses"}, None)) == [b.did]
    assert dids(backend.search({"q": "summarize"}, None)) == [b.did]
    assert backend.search({"q": "nonexistent-term-xyz"}, None)["items"] == []


def test_q_cjk(backend):
    a = entry("翻译助手", description="把中文翻译成英文")
    backend.index(a)
    assert dids(backend.search({"q": "翻译"}, None)) == [a.did]


def test_exact_filters(backend):
    a = entry("a", form="service", cert="L1", skills=[{"id": "translate", "name": "T", "tags": ["nlp"]}])
    b = entry("b", form="cli", cert="L0", skills=[{"id": "search", "name": "S", "tags": ["web"]}])
    backend.index(a)
    backend.index(b)
    assert dids(backend.search({"skill": ["translate"]}, None)) == [a.did]
    assert dids(backend.search({"tag": ["web"]}, None)) == [b.did]
    assert dids(backend.search({"form": ["cli"]}, None)) == [b.did]
    assert set(dids(backend.search({"realm": [REALM]}, None))) == {a.did, b.did}
    assert dids(backend.search({"min_cert_level": "L1"}, None)) == [a.did]
    assert dids(backend.search({"realm": ["other.realm"]}, None)) == []


def test_ordering_and_keyset_cursor(backend):
    entries = [entry(f"agent-{i}", updated_at=1000 + i) for i in range(5)]
    for e in entries:
        backend.index(e)
    page1 = backend.search({"limit": 2}, None)
    assert dids(page1) == [entries[4].did, entries[3].did]  # updated_at DESC
    assert page1["next_cursor"]
    page2 = backend.search({"limit": 2, "cursor": page1["next_cursor"]}, None)
    assert dids(page2) == [entries[2].did, entries[1].did]
    page3 = backend.search({"limit": 2, "cursor": page2["next_cursor"]}, None)
    assert dids(page3) == [entries[0].did]
    assert page3["next_cursor"] is None


def test_cursor_tie_break_by_did(backend):
    a = entry("a", updated_at=5000, did=f"did:matchmaking:{REALM}:{'a' * 20}")
    b = entry("b", updated_at=5000, did=f"did:matchmaking:{REALM}:{'b' * 20}")
    backend.index(a)
    backend.index(b)
    page1 = backend.search({"limit": 1}, None)
    assert dids(page1) == [a.did]
    page2 = backend.search({"limit": 1, "cursor": page1["next_cursor"]}, None)
    assert dids(page2) == [b.did]


def test_reindex_and_remove(backend):
    e = entry("old-name")
    backend.index(e)
    e.name = "new-name"
    e.skills = [{"id": "other", "name": "Other"}]
    backend.index(e)
    assert backend.search({"q": "old-name"}, None)["items"] == []
    assert dids(backend.search({"q": "new-name"}, None)) == [e.did]
    assert backend.search({"skill": ["translate"]}, None)["items"] == []
    backend.remove(e.did)
    assert backend.search({}, None)["items"] == []


def test_search_hit_shape(backend):
    e = entry("shaped")
    backend.index(e)
    hit = backend.search({}, None)["items"][0]
    assert set(hit) == {"did", "name", "description", "form", "cert_level", "realm", "skills", "updated_at"}
    assert hit["skills"] == e.skills
