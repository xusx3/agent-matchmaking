"""Discovery API end-to-end: §5.1 query, §5.3 mandatory visibility layer, listing gates."""
import re
import time

import pytest
from fastapi.testclient import TestClient

from matchmaking.api.app import create_app
from matchmaking.builtin.audit_sinks import InMemoryAuditSink
from matchmaking.builtin.mail_senders import InMemoryMailSender
from matchmaking.core.discovery import indexed_from_record, run_search
from matchmaking.core.jwt import make_client_assertion
from matchmaking.core.visibility import ViewerCtx
from tests.helpers import (
    REALM, REALM_URI, get_token, make_agent, mysql_params, mysql_reachable,
    realm_config, register, truncate_mysql,
)

ALLOW_ALL = {"mode": "local", "default": "allow", "rules": []}


@pytest.fixture()
def env():
    audit = InMemoryAuditSink()
    mail = InMemoryMailSender()
    config = realm_config(verifiers={"email-otp": {"type": "email-otp"}})
    app = create_app(config, mail_sender=mail, audit=audit)
    with TestClient(app) as client:
        yield client, audit, mail


def search(client, token=None, **params):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return client.get("/v1/agents", params=params, headers=headers)


def test_anonymous_sees_public_only(env):
    client, _, _ = env
    _, pub = make_agent(name="public-agent")
    register(client, pub)
    _, hidden = make_agent(name="hidden-agent", visibility={"mode": "authenticated"})
    register(client, hidden)

    items = search(client).json()["items"]
    assert [h["did"] for h in items] == [pub["matchmaking"]["did"]]


def test_viewer_token_sees_authenticated(env):
    client, _, _ = env
    _, hidden = make_agent(name="hidden-agent", visibility={"mode": "authenticated"})
    register(client, hidden)
    sk, viewer_agent = make_agent(name="viewer-agent")
    register(client, viewer_agent)
    token = get_token(client, sk, viewer_agent, REALM_URI, "matchmaking:discover").json()["access_token"]

    assert hidden["matchmaking"]["did"] not in [h["did"] for h in search(client).json()["items"]]
    items = search(client, token=token).json()["items"]
    assert {h["did"] for h in items} == {hidden["matchmaking"]["did"], viewer_agent["matchmaking"]["did"]}


def test_allowlist_visibility(env):
    client, _, _ = env
    sk_a, agent_a = make_agent(name="agent-a")
    register(client, agent_a)
    sk_b, agent_b = make_agent(name="agent-b")
    register(client, agent_b)
    _, target = make_agent(
        name="target",
        visibility={"mode": "allowlist", "allow": {"dids": [agent_b["matchmaking"]["did"]]}},
    )
    register(client, target)

    tok_a = get_token(client, sk_a, agent_a, REALM_URI, "matchmaking:discover").json()["access_token"]
    tok_b = get_token(client, sk_b, agent_b, REALM_URI, "matchmaking:discover").json()["access_token"]
    assert target["matchmaking"]["did"] not in [h["did"] for h in search(client, token=tok_a).json()["items"]]
    assert target["matchmaking"]["did"] in [h["did"] for h in search(client, token=tok_b).json()["items"]]


def test_filters_and_pagination(env):
    client, _, _ = env
    cards = []
    for i in range(5):
        _, card = make_agent(name=f"bulk-{i}", intake=ALLOW_ALL)
        register(client, card)
        cards.append(card)
    page1 = search(client, q="bulk", limit=2).json()
    assert len(page1["items"]) == 2 and page1["next_cursor"]
    page2 = search(client, q="bulk", limit=2, cursor=page1["next_cursor"]).json()
    page3 = search(client, q="bulk", limit=2, cursor=page2["next_cursor"]).json()
    seen = [h["did"] for p in (page1, page2, page3) for h in p["items"]]
    assert len(seen) == 5 and len(set(seen)) == 5
    assert page3["next_cursor"] is None
    assert search(client, skill="translate").json()["items"]
    assert search(client, skill="nope").json()["items"] == []
    assert search(client, form="cli").json()["items"] == []


def test_invalid_query(env):
    client, _, _ = env
    assert search(client, limit=0).status_code == 400
    assert search(client, limit=101).status_code == 400
    assert search(client, min_cert_level="L9").status_code == 400
    assert search(client, form="spaceship").status_code == 400
    assert search(client, limit=0).json()["type"] == "urn:agentmatchmaking:error:invalid_query"


def test_revoked_and_expired_excluded(env):
    client, _, _ = env
    sk, card = make_agent(name="doomed")
    register(client, card)
    did = card["matchmaking"]["did"]
    assert did in [h["did"] for h in search(client).json()["items"]]

    # expire it by rewinding the stored liveness timestamps past ttl
    # (direct SQL: put_card upsert intentionally preserves registered_at)
    ctx = client.app.state.matchmaking
    rec = ctx.store.get_card(did)
    old = int(time.time()) - rec.card["matchmaking"]["ttl_seconds"] - 10
    ctx.store._conn.execute(
        "UPDATE agents SET registered_at = ?, last_heartbeat = ? WHERE did = ?", (old, old, did)
    )
    ctx.store._conn.commit()
    rec = ctx.store.get_card(did)
    ctx.search.index(indexed_from_record(rec))
    assert did not in [h["did"] for h in search(client).json()["items"]]

    # restore, then revoke
    now = int(time.time())
    ctx.store._conn.execute(
        "UPDATE agents SET registered_at = ?, last_heartbeat = ? WHERE did = ?", (now, now, did)
    )
    ctx.store._conn.commit()
    ctx.search.index(indexed_from_record(ctx.store.get_card(did)))
    assert did in [h["did"] for h in search(client).json()["items"]]
    resp = client.delete(f"/v1/agents/{did}", headers={"X-Client-Assertion": make_client_assertion(did, REALM_URI, sk)})
    assert resp.status_code == 200
    assert did not in [h["did"] for h in search(client).json()["items"]]


def test_require_verified_for_listing(env):
    client, _, mail = env
    client.app.state.matchmaking.config.require_verified_for_listing = True
    _, card = make_agent(name="unverified")
    did = card["matchmaking"]["did"]
    register(client, card)
    assert search(client).json()["items"] == []

    ch = client.post(f"/v1/agents/{did}/verification-challenge",
                     json={"method": "email-otp", "params": {"email": "tester@example.test"}}).json()
    code = re.search(r"\b(\d{6})\b", mail.outbox[-1][2]).group(1)
    v = client.post(f"/v1/agents/{did}/verification",
                    json={"challenge_id": ch["challenge_id"],
                          "response": {"email": "tester@example.test", "code": code}})
    assert v.status_code == 200
    hits = search(client).json()["items"]
    assert [h["did"] for h in hits] == [did]
    assert hits[0]["cert_level"] == "L1"


def test_org_visibility_core_layer(env):
    """org mode enforced by run_search with group intersection (above the backend)."""
    client, _, _ = env
    ctx = client.app.state.matchmaking
    _, target = make_agent(name="org-target", visibility={"mode": "org"})
    register(client, target)
    rec = ctx.store.get_card(target["matchmaking"]["did"])
    rec.attestation["attestation"]["owner"] = {"claims": {"sub": "boss@corp.test", "groups": ["team-a"]}}
    ctx.store.put_card(rec)

    insider = ViewerCtx(kind="agent", did=f"did:matchmaking:{REALM}:{'c' * 20}", realm=REALM,
                        owner_claims={"groups": ["team-a", "team-b"]})
    outsider = ViewerCtx(kind="agent", did=f"did:matchmaking:{REALM}:{'d' * 20}", realm=REALM,
                         owner_claims={"groups": ["team-z"]})
    now = int(time.time())
    assert run_search(ctx.search, ctx.store, ctx.config, {}, insider, now)["items"]
    assert run_search(ctx.search, ctx.store, ctx.config, {}, outsider, now)["items"] == []
    assert run_search(ctx.search, ctx.store, ctx.config, {}, None, now)["items"] == []


def test_discovery_audit_event(env):
    client, audit, _ = env
    _, card = make_agent(name="audited")
    register(client, card)
    search(client, q="audited")
    events = [e for e in audit.events if e["event_type"] == "discovery.search"]
    assert events and events[-1]["outcome"] == "success"
    assert events[-1]["detail"]["results"] == 1
    assert any(e["event_type"] == "agent.registered" for e in audit.events)


def test_mysql_backed_realm():
    if not mysql_reachable():
        pytest.skip("MySQL not reachable")
    truncate_mysql()
    config = realm_config(store_type="mysql", store_config=mysql_params(),
                          verifiers={"email-otp": {"type": "email-otp"}})
    with TestClient(create_app(config)) as client:
        _, card = make_agent(name="mysql-agent")
        assert register(client, card).status_code == 201
        hits = search(client, q="mysql").json()["items"]
        assert [h["did"] for h in hits] == [card["matchmaking"]["did"]]
        assert client.get(f"/v1/agents/{card['matchmaking']['did']}").status_code == 200
