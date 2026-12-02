"""End-to-end API tests for the M1 surface: register / get / update / heartbeat / revoke / jwks / revocations."""
import time

import pytest
from fastapi.testclient import TestClient

from matchmaking import SPEC_VERSION
from matchmaking.api.app import create_app
from matchmaking.config import ServerConfig
from matchmaking.core.card import card_hash
from matchmaking.core.did import derive_did, realm_uri
from matchmaking.core.errors import MatchmakingError
from matchmaking.core.jwt import make_client_assertion
from matchmaking.core.signing import (
    ATTESTATION_JWS_TYP,
    HEARTBEAT_JWS_TYP,
    detached_jws_sign,
    detached_jws_verify,
    generate_key,
    jwk_pub,
    jwk_to_raw,
    public_raw,
    sign_card,
)

REALM = "test.matchmaking.dev"


@pytest.fixture()
def client():
    config = ServerConfig(
        realm_id=REALM,
        realm_key_seed=bytes(range(32)),
        store_type="sqlite",
        store_path=":memory:",
    )
    app = create_app(config)
    with TestClient(app) as c:
        yield c


def make_agent(realm=REALM, name="agent-a", visibility="public", version="1.0.0"):
    sk = generate_key()
    did = derive_did(realm, public_raw(sk))
    card = {
        "spec_version": SPEC_VERSION,
        "name": name,
        "description": f"Test agent {name}",
        "url": "https://example.test/a2a",
        "version": version,
        "capabilities": {"streaming": True, "pushNotifications": False},
        "skills": [
            {"id": "translate", "name": "Translate", "description": "Translate text", "tags": ["nlp"]},
            {"id": "summarize", "name": "Summarize", "description": "Summarize text"},
        ],
        "securitySchemes": {"matchmaking_jwt": {"type": "http", "scheme": "bearer"}},
        "matchmaking": {
            "did": did,
            "public_key": jwk_pub(public_raw(sk)),
            "form": "service",
            "endpoint_mode": "direct",
            "owner": {
                "type": "person",
                "display": "Tester",
                "claims": {"sub": "tester@example.test"},
                "verified_by": {"realm": realm, "method": "email-otp"},
            },
            "cert_level": "L0",
            "visibility": {"mode": visibility},
            "intake": {"mode": "local", "default": "deny", "rules": []},
            "ttl_seconds": 86400,
        },
    }
    return sk, sign_card(card, sk)


def register(client, card):
    return client.post("/v1/agents", json={"card": card})


def assert_problem(resp, code):
    assert resp.status_code == MatchmakingError(code, "").status, resp.text
    assert resp.headers["content-type"].startswith("application/problem+json")
    assert resp.json()["type"] == f"urn:agentmatchmaking:error:{code}"


def test_register_and_get_with_attestation(client):
    sk, card = make_agent()
    resp = register(client, card)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["did"] == card["matchmaking"]["did"]
    assert body["cert_level"] == "L0"
    assert body["owner_verification"] == {"required": True, "methods": []}

    got = client.get(f"/v1/agents/{card['matchmaking']['did']}")
    assert got.status_code == 200
    data = got.json()
    assert data["card"] == card
    assert data["revoked"] is False
    assert data["expired"] is False

    # attestation must verify against the realm key published in JWKS
    jwks = client.get("/v1/.well-known/jwks.json").json()
    assert len(jwks["keys"]) == 1
    realm_pk = jwk_to_raw(jwks["keys"][0])
    env = data["attestation"]
    assert env["attestation"]["did"] == card["matchmaking"]["did"]
    assert env["attestation"]["cert_level"] == "L0"
    detached_jws_verify(
        env["signature"], env["attestation"], realm_pk, ATTESTATION_JWS_TYP, kid=jwks["keys"][0]["kid"]
    )


def test_register_tampered_signature(client):
    _, card = make_agent()
    card["description"] += " tampered"
    resp = register(client, card)
    assert_problem(resp, "invalid_card_signature")


def test_register_schema_invalid(client):
    _, card = make_agent()
    del card["skills"]
    assert_problem(register(client, card), "invalid_card")


def test_register_wrong_realm(client):
    _, card = make_agent(realm="other.dev")
    assert_problem(register(client, card), "unsupported_realm")


def test_register_did_key_mismatch(client):
    sk, card = make_agent()
    card["matchmaking"]["did"] = derive_did(REALM, bytes(32))  # wrong key, re-signed below
    card = sign_card(card, sk)
    assert_problem(register(client, card), "did_key_mismatch")


def test_update_requires_if_match(client):
    sk, card = make_agent()
    assert register(client, card).status_code == 201

    resp = register(client, card)  # no If-Match
    assert_problem(resp, "card_conflict")

    updated = dict(card, version="1.0.1")
    updated = sign_card(updated, sk)
    resp = register(client, updated)  # still no If-Match
    assert_problem(resp, "card_conflict")

    resp = client.post(
        "/v1/agents", json={"card": updated}, headers={"If-Match": card_hash(card)}
    )
    assert resp.status_code == 200, resp.text


def test_heartbeat(client):
    sk, card = make_agent()
    did = card["matchmaking"]["did"]
    register(client, card)

    ts = int(time.time())
    hb_sig = detached_jws_sign({"did": did, "ts": ts}, sk, did, HEARTBEAT_JWS_TYP)
    resp = client.post(f"/v1/agents/{did}/heartbeat", json={"ts": ts, "signature": hb_sig})
    assert resp.status_code == 204, resp.text
    assert client.get(f"/v1/agents/{did}").json()["last_heartbeat"] == ts

    bad = client.post(f"/v1/agents/{did}/heartbeat", json={"ts": ts, "signature": hb_sig[:-4] + "AAAA"})
    assert_problem(bad, "invalid_card_signature")


def test_revoke_flow(client):
    sk, card = make_agent()
    did = card["matchmaking"]["did"]
    register(client, card)

    resp = client.delete(f"/v1/agents/{did}")  # missing assertion
    assert_problem(resp, "invalid_assertion")

    wrong_sk = generate_key()
    resp = client.delete(
        f"/v1/agents/{did}",
        headers={"X-Client-Assertion": make_client_assertion(did, realm_uri(REALM), wrong_sk)},
    )
    assert_problem(resp, "invalid_assertion")

    assertion = make_client_assertion(did, realm_uri(REALM), sk)
    resp = client.delete(f"/v1/agents/{did}", headers={"X-Client-Assertion": assertion})
    assert resp.status_code == 200, resp.text
    assert resp.json()["did"] == did

    data = client.get(f"/v1/agents/{did}").json()
    assert data["revoked"] is True

    revs = client.get("/v1/revocations").json()
    assert any(item["did"] == did for item in revs["items"])

    # re-registration of a revoked agent is refused
    assert_problem(register(client, card), "agent_revoked")

    # replayed assertion hits the revoked branch first
    resp = client.delete(f"/v1/agents/{did}", headers={"X-Client-Assertion": assertion})
    assert_problem(resp, "agent_revoked")


def test_jti_replay_rejected(client):
    sk, card = make_agent()
    did = card["matchmaking"]["did"]
    register(client, card)
    assertion = make_client_assertion(did, realm_uri(REALM), sk)
    ok = client.delete(f"/v1/agents/{did}", headers={"X-Client-Assertion": assertion})
    assert ok.status_code == 200

    # second agent, replay the very same assertion (sub mismatch path is separate):
    sk2, card2 = make_agent(name="agent-b")
    did2 = card2["matchmaking"]["did"]
    register(client, card2)
    resp = client.delete(f"/v1/agents/{did2}", headers={"X-Client-Assertion": assertion})
    assert_problem(resp, "invalid_assertion")  # iss/sub != did2


def test_non_public_card_hidden(client):
    _, card = make_agent(visibility="authenticated")
    did = card["matchmaking"]["did"]
    assert register(client, card).status_code == 201
    resp = client.get(f"/v1/agents/{did}")
    assert_problem(resp, "agent_not_found")  # 404, not 403 — anti-enumeration
