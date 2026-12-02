"""semantic-hybrid SearchBackend + sort=relevance (spec/spi.md §6/§9, protocol.md §5.1).

FakeEmbedder is a deterministic concept-projection test double (like FakeIdP in the
e2e demo): each concept (translate/summarize/weather) is one axis, multilingual
synonyms map to the same axis. The semantic wins under test are real — the queries
do NOT match via LIKE or FULLTEXT, only via vectors.
"""
import json
import uuid

import httpx
import pytest
from fastapi.testclient import TestClient

from matchmaking.api.app import create_app
from matchmaking.builtin.embedder_http import HttpEmbedder
from matchmaking.builtin.mail_senders import InMemoryMailSender
from matchmaking.builtin.search_semantic import SemanticSearchBackend
from matchmaking.builtin.search_sqlite import SqliteSearch
from matchmaking.spi.embedder import Embedder
from matchmaking.spi.search import IndexedCard
from tests.helpers import (
    REALM, REALM_URI, get_token, make_agent, mysql_params, mysql_reachable,
    realm_config, register, truncate_mysql,
)


class FakeEmbedder(Embedder):
    CONCEPTS = {
        "translate": ("translate", "translation", "翻译", "互译", "译成"),
        "summarize": ("summarize", "summary", "摘要", "总结"),
        "weather": ("weather", "天气", "预报", "forecast"),
    }

    def __init__(self, model="fake-embed-v1", fail=False):
        self.model = model
        self.fail = fail

    def embed(self, texts):
        if self.fail:
            raise RuntimeError("embedding service down")
        out = []
        for t in texts:
            low = t.lower()
            out.append([float(sum(low.count(w) for w in words)) for words in self.CONCEPTS.values()])
        return out


def entry(name, description="desc", skills=None, form="service", cert="L0", updated_at=1000, did=None):
    return IndexedCard(
        did=did or f"did:matchmaking:{REALM}:{uuid.uuid4().hex[:20]}",
        realm=REALM, name=name, description=description, form=form, cert_level=cert,
        skills=skills or [{"id": "general", "name": "General"}],
        visibility={"mode": "public"}, owner_claims={"sub": "t@example.test"},
        updated_at=updated_at, ttl_seconds=86400,
    )


def dids(result):
    return [h["did"] for h in result["items"]]


REL = {"sort": "relevance"}


@pytest.fixture(params=["sqlite", "mysql"])
def hybrid(request):
    embedder = FakeEmbedder()
    if request.param == "sqlite":
        kw = SqliteSearch()
        db = {"type": "sqlite", "path": ":memory:"}
    else:
        if not mysql_reachable():
            pytest.skip("MySQL not reachable")
        truncate_mysql()
        from matchmaking.builtin.search_mysql import MysqlSearch

        kw = MysqlSearch(**mysql_params())
        db = {"type": "mysql", **mysql_params()}
    backend = SemanticSearchBackend(kw, embedder, db)
    yield backend, embedder
    backend.close()


def test_semantic_recall_where_keyword_fails(hybrid):
    backend, _ = hybrid
    a = entry("中英互译服务", description="把中文和英文来回转换")
    backend.index(a)
    # LIKE '%translation%' / FTS bigrams of 'translation' match nothing in the row
    assert dids(backend.search({"q": "translation"}, None)) == []
    assert dids(backend.search({**REL, "q": "translation service"}, None)) == [a.did]


def test_rrf_fusion_ranks_dual_match_first(hybrid):
    backend, _ = hybrid
    x = entry("translation-x", description="translation service", updated_at=1000)
    y = entry("中英互译", description="跨语言转换", updated_at=2000)  # newer; recency would rank it first
    backend.index(x)
    backend.index(y)
    assert dids(backend.search({**REL, "q": "translation service"}, None)) == [x.did, y.did]


def test_relevance_cursor_pagination(hybrid):
    backend, _ = hybrid
    agents = [entry(f"翻译代理{i}", description="翻译", updated_at=1000 + i) for i in range(3)]
    for a in agents:
        backend.index(a)
    whole = dids(backend.search({**REL, "q": "translation", "limit": 3}, None))
    assert sorted(whole) == sorted(a.did for a in agents)
    seen, cursor = [], None
    for _ in range(3):
        page = backend.search({**REL, "q": "translation", "limit": 1, "cursor": cursor}, None)
        assert len(page["items"]) == 1
        seen.append(page["items"][0]["did"])
        cursor = page["next_cursor"]
        assert cursor
    assert seen == whole
    tail = backend.search({**REL, "q": "translation", "limit": 1, "cursor": cursor}, None)
    assert tail["items"] == [] and tail["next_cursor"] is None


def test_structured_filters_apply_to_vector_candidates(hybrid):
    backend, _ = hybrid
    a = entry("中英互译服务", description="跨语言", skills=[{"id": "summarize", "name": "Summarize"}])
    b = entry("翻译代理B", description="译成多种语言", skills=[{"id": "translate", "name": "Translate"}])
    backend.index(a)
    backend.index(b)
    got = dids(backend.search({**REL, "q": "translation service", "skill": ["translate"]}, None))
    assert got == [b.did]
    got = dids(backend.search({**REL, "q": "translation service", "min_cert_level": "L1"}, None))
    assert got == []  # both are L0


def test_model_change_ignores_stale_vectors(hybrid):
    backend, embedder = hybrid
    a = entry("中英互译服务")
    backend.index(a)
    backend._embedder = FakeEmbedder(model="fake-embed-v2")
    assert dids(backend.search({**REL, "q": "translation"}, None)) == []
    b = entry("翻译代理B")
    backend.index(b)
    assert dids(backend.search({**REL, "q": "translation"}, None)) == [b.did]


def test_index_embed_failure_degrades_to_keyword(hybrid):
    backend, embedder = hybrid
    a = entry("翻译代理A")
    embedder.fail = True
    backend.index(a)
    embedder.fail = False
    assert dids(backend.search({**REL, "q": "translation"}, None)) == []  # no vector stored
    assert dids(backend.search({"q": "翻译代理A"}, None)) == [a.did]  # keyword path intact


def test_query_embed_failure_degrades_to_keyword_ordering(hybrid):
    backend, embedder = hybrid
    a = entry("翻译代理A")
    backend.index(a)
    embedder.fail = True
    assert dids(backend.search({**REL, "q": "翻译代理A"}, None)) == [a.did]
    assert dids(backend.search({**REL, "q": "translation"}, None)) == []


def test_default_sort_delegates_to_keyword_backend(hybrid):
    backend, _ = hybrid
    a = entry("翻译代理A", updated_at=1000)
    b = entry("翻译代理B", updated_at=2000)
    backend.index(a)
    backend.index(b)
    got = backend.search({"q": "翻译代理"}, None)  # no sort -> recency contract unchanged
    assert dids(got) == [b.did, a.did]
    assert all("_cursor" not in h for h in got["items"])


def test_http_embedder_openai_compatible():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/embeddings"
        assert request.headers["authorization"] == "Bearer k"
        body = json.loads(request.content)
        assert body == {"model": "m", "input": ["a", "b"]}
        return httpx.Response(200, json={
            "data": [{"index": 1, "embedding": [2.0]}, {"index": 0, "embedding": [1.0]}],
        })

    emb = HttpEmbedder("http://embed.test", "m", api_key="k", transport=httpx.MockTransport(handler))
    assert emb.embed(["a", "b"]) == [[1.0], [2.0]]
    emb.close()


# ---- API level (sqlite keyword backend + FakeEmbedder hybrid, injected) ----


@pytest.fixture()
def api_env():
    kw = SqliteSearch()
    embedder = FakeEmbedder()
    hybrid_be = SemanticSearchBackend(kw, embedder, {"type": "sqlite", "path": ":memory:"})
    config = realm_config(verifiers={"email-otp": {"type": "email-otp"}})
    app = create_app(config, search=hybrid_be, mail_sender=InMemoryMailSender())
    with TestClient(app) as client:
        yield client, hybrid_be, embedder
    hybrid_be.close()


def test_api_relevance_hit_and_no_cursor_leak(api_env):
    client, _, _ = api_env
    _, card = make_agent(name="中英互译官")
    register(client, card)
    did = card["matchmaking"]["did"]

    plain = client.get("/v1/agents", params={"q": "translation service"}).json()
    assert did not in [h["did"] for h in plain["items"]]

    rel = client.get("/v1/agents", params={"q": "translation service", "sort": "relevance"})
    assert rel.status_code == 200
    items = rel.json()["items"]
    assert [h["did"] for h in items] == [did]
    assert "_cursor" not in items[0]  # opaque cursor must not leak into search_hit


def test_api_relevance_validation(api_env):
    client, _, _ = api_env
    assert client.get("/v1/agents", params={"sort": "relevance"}).status_code == 400
    assert client.get("/v1/agents", params={"q": "x", "sort": "bogus"}).status_code == 400

    plain_app = create_app(realm_config(), mail_sender=InMemoryMailSender())
    with TestClient(plain_app) as plain_client:
        resp = plain_client.get("/v1/agents", params={"q": "x", "sort": "relevance"})
        assert resp.status_code == 400
        assert resp.json()["type"].endswith("invalid_query")


def test_api_relevance_visibility_enforced(api_env):
    client, _, _ = api_env
    _, hidden = make_agent(name="内部翻译服务", visibility={"mode": "authenticated"})
    register(client, hidden)
    hidden_did = hidden["matchmaking"]["did"]

    anon = client.get("/v1/agents", params={"q": "translation", "sort": "relevance"}).json()
    assert hidden_did not in [h["did"] for h in anon["items"]]

    sk, viewer_agent = make_agent(name="viewer")
    register(client, viewer_agent)
    token = get_token(client, sk, viewer_agent, REALM_URI, "matchmaking:discover").json()["access_token"]
    auth = client.get(
        "/v1/agents", params={"q": "translation", "sort": "relevance"},
        headers={"Authorization": f"Bearer {token}"},
    ).json()
    assert hidden_did in [h["did"] for h in auth["items"]]


def test_api_relevance_pagination_through_run_search(api_env):
    client, _, _ = api_env
    registered = []
    for i in range(3):
        _, card = make_agent(name=f"翻译节点{i}")
        register(client, card)
        registered.append(card["matchmaking"]["did"])

    seen, cursor = [], None
    for _ in range(3):
        params = {"q": "translation", "sort": "relevance", "limit": 1}
        if cursor:
            params["cursor"] = cursor
        body = client.get("/v1/agents", params=params).json()
        assert len(body["items"]) == 1
        seen.append(body["items"][0]["did"])
        cursor = body["next_cursor"]
    assert sorted(seen) == sorted(registered)


def test_app_wiring_wraps_search_when_embedder_configured():
    config = realm_config(
        embedder_type="http-openai",
        embedder_config={"base_url": "http://127.0.0.1:9", "model": "m"},
    )
    app = create_app(config)
    ctx = app.state.matchmaking
    assert isinstance(ctx.search, SemanticSearchBackend)
    assert ctx.search.semantic_enabled
    ctx.search.close()
