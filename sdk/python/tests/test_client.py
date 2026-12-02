"""MatchmakingClient against the reference server in-process (httpx ASGITransport)."""
import re

import pytest
from fastapi.testclient import TestClient

from matchmaking.api.app import create_app
from matchmaking.builtin.mail_senders import InMemoryMailSender
from matchmaking.config import ServerConfig
from matchmaking_sdk import AgentIdentity, MatchmakingClient, build_card

REALM = "test.matchmaking.dev"


@pytest.fixture()
def env():
    mail = InMemoryMailSender()
    config = ServerConfig(realm_id=REALM, realm_key_seed=bytes(range(32)),
                          verifiers={"email-otp": {"type": "email-otp"}})
    app = create_app(config, mail_sender=mail)
    http = TestClient(app)
    yield http, mail


def make_client(http, name, **card_kw):
    identity = AgentIdentity.generate()
    client = MatchmakingClient("http://matchmaking.test", identity, http=http)
    card = build_card(identity, REALM, name, f"https://{name}.test/a2a",
                      [{"id": "translate", "name": "Translate", "tags": ["nlp"]}], **card_kw)
    return client, card


def test_register_verify_token_search_revoke(env):
    http, mail = env
    caller, caller_card = make_client(http, "caller")
    out = caller.register(caller_card)
    assert out["cert_level"] == "L0"

    # owner verification (email-otp) → L1 + owner token
    ch = caller.verification_challenge("email-otp", {"email": "owner@example.test"})
    code = re.search(r"\b(\d{6})\b", mail.outbox[-1][2]).group(1)
    v = caller.complete_verification(ch["challenge_id"], {"email": "owner@example.test", "code": code})
    assert v["cert_level"] == "L1" and caller.owner_token

    # callee with allow-all intake
    callee, callee_card = make_client(
        http, "callee", intake={"mode": "local", "default": "allow", "rules": []})
    callee.register(callee_card)
    callee_did = callee_card["matchmaking"]["did"]

    # discovery with viewer token
    token = caller.viewer_token()
    hits = caller.search(token=token, q="callee")["items"]
    assert [h["did"] for h in hits] == [callee_did]

    # access token bound to callee + skill
    access = caller.access_token(callee_did, ["translate"])
    from matchmaking_sdk import crypto
    claims = crypto.jwt_decode_unverified(access)[1]
    assert claims["aud"] == callee_did and claims["scope"] == "skill:translate"
    assert claims["cert_level"] == "L1"

    # single card fetch + heartbeat + update with If-Match
    fetched = caller.get_card(callee_did)
    assert fetched["card"]["matchmaking"]["did"] == callee_did
    callee.heartbeat()
    updated = dict(callee_card, version="1.1.0")
    assert callee.register(updated)["did"] == callee_did

    # revoke WITHOUT the agent key, using the owner token
    out = callee.revoke()
    assert out["did"] == callee_did
    assert any(r["did"] == callee_did for r in caller.revocations()["items"])


def test_register_requires_if_match_on_update(env):
    http, _ = env
    client, card = make_client(http, "updater")
    client.register(card)
    # a second client instance without the stored hash must conflict
    other = MatchmakingClient("http://matchmaking.test", client.identity, http=http)
    other._did = card["matchmaking"]["did"]
    other._realm_id = REALM
    from matchmaking_sdk import MatchmakingError
    with pytest.raises(MatchmakingError) as ei:
        other.register(dict(card, version="2.0.0"))
    assert ei.value.status == 409


def test_semantic_relevance_search():
    from matchmaking.builtin.search_semantic import SemanticSearchBackend
    from matchmaking.builtin.search_sqlite import SqliteSearch
    from matchmaking.spi.embedder import Embedder

    class FakeEmbedder(Embedder):
        model = "fake-v1"

        def embed(self, texts):
            return [[float(t.count("翻译") + t.lower().count("translation"))] for t in texts]

    hybrid = SemanticSearchBackend(
        SqliteSearch(), FakeEmbedder(), {"type": "sqlite", "path": ":memory:"})
    config = ServerConfig(realm_id=REALM, realm_key_seed=bytes(range(32)),
                          verifiers={"email-otp": {"type": "email-otp"}})
    app = create_app(config, mail_sender=InMemoryMailSender(), search=hybrid)
    http = TestClient(app)
    try:
        caller, card = make_client(http, "中英翻译官")
        caller.register(card)
        did = card["matchmaking"]["did"]

        assert caller.search(q="translation")["items"] == []  # keyword path misses
        hits = caller.search(q="translation", sort="relevance")["items"]
        assert [h["did"] for h in hits] == [did]
        assert "_cursor" not in hits[0]
    finally:
        hybrid.close()
