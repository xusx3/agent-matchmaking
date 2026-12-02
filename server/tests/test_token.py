"""POST /v1/oauth/token: viewer/access tokens, policy gates, single-use assertions, rate limits."""
import re

import pytest
from fastapi.testclient import TestClient

from matchmaking.api.app import create_app
from matchmaking.api.routes_token import TOKEN_CLAIMS_SCHEMA
from matchmaking.builtin.mail_senders import InMemoryMailSender
from matchmaking.core.card import SchemaRegistry
from matchmaking.core.jwt import jwt_verify
from matchmaking.core.signing import jwk_to_raw
from tests.helpers import REALM_URI, get_token, make_agent, realm_config, register, token_form

SCHEMAS = SchemaRegistry()


@pytest.fixture()
def client():
    config = realm_config(verifiers={"email-otp": {"type": "email-otp"}})
    mail = InMemoryMailSender()
    app = create_app(config, mail_sender=mail)
    with TestClient(app) as c:
        c.app.state.mail = mail
        yield c


def assert_valid_token(client, token: str, aud: str, typ: str) -> dict:
    jwks = client.get("/v1/.well-known/jwks.json").json()
    realm_pk = jwk_to_raw(jwks["keys"][0])
    claims = jwt_verify(token, realm_pk, aud=aud, error_code="invalid_client",
                        require_iss_sub=False, max_lifetime=None)
    assert claims["typ"] == typ
    errors = list(SCHEMAS.validator(TOKEN_CLAIMS_SCHEMA).iter_errors(claims))
    assert not errors, errors[0].message
    return claims


def test_viewer_token(client):
    sk, card = make_agent()
    register(client, card)
    resp = get_token(client, sk, card, REALM_URI, "matchmaking:discover")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["token_type"] == "Bearer"
    claims = assert_valid_token(client, body["access_token"], REALM_URI, "viewer")
    assert claims["sub"] == card["matchmaking"]["did"]
    assert claims["scope"] == "matchmaking:discover"


def test_access_token_allowed(client):
    _, callee_card = make_agent(
        name="callee",
        intake={"mode": "local", "default": "deny",
                "rules": [{"effect": "allow", "caller": {"min_cert_level": "L0"}, "skills": ["translate"]}]},
    )
    register(client, callee_card)
    sk, caller = make_agent(name="caller")
    register(client, caller)

    resp = get_token(client, sk, caller, callee_card["matchmaking"]["did"], "skill:translate")
    assert resp.status_code == 200, resp.text
    claims = assert_valid_token(client, resp.json()["access_token"], callee_card["matchmaking"]["did"], "access")
    assert claims["scope"] == "skill:translate"
    assert claims["cert_level"] == "L0"
    assert claims["owner_claims"] == {"sub": "tester@example.test"}  # default key filter


def test_access_denied_by_default_policy(client):
    _, callee_card = make_agent(name="callee")  # default deny, no rules
    register(client, callee_card)
    sk, caller = make_agent(name="caller")
    register(client, caller)
    resp = get_token(client, sk, caller, callee_card["matchmaking"]["did"], "skill:translate")
    assert resp.status_code == 403
    body = resp.json()
    assert body["error"] == "access_denied"
    assert body["matchmaking_detail"]["type"] == "urn:agentmatchmaking:error:policy_denied"


def test_invalid_scope_unknown_skill(client):
    _, callee_card = make_agent(
        name="callee",
        intake={"mode": "local", "default": "allow", "rules": []},
    )
    register(client, callee_card)
    sk, caller = make_agent(name="caller")
    register(client, caller)
    resp = get_token(client, sk, caller, callee_card["matchmaking"]["did"], "skill:nope")
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_scope"


def test_assertion_single_use_across_endpoints(client):
    _, callee_card = make_agent(name="callee",
                                intake={"mode": "local", "default": "allow", "rules": []})
    register(client, callee_card)
    sk, caller = make_agent(name="caller")
    register(client, caller)

    form = token_form(sk, caller, callee_card["matchmaking"]["did"], "skill:translate")
    first = client.post("/v1/oauth/token", data=form)
    assert first.status_code == 200
    replay = client.post("/v1/oauth/token", data=form)
    assert replay.status_code == 401
    assert "replayed" in replay.json()["error_description"]

    # the same consumed assertion must also fail at DELETE (shared jti store)
    resp = client.delete(f"/v1/agents/{caller['matchmaking']['did']}",
                         headers={"X-Client-Assertion": form["subject_token"]})
    assert resp.status_code == 401


def test_cert_level_gate_with_verification(client):
    mail = client.app.state.mail
    _, callee_card = make_agent(
        name="callee",
        intake={"mode": "local", "default": "deny",
                "rules": [{"effect": "allow", "caller": {"min_cert_level": "L1"}, "skills": ["*"]}]},
    )
    register(client, callee_card)
    sk, caller = make_agent(name="caller")
    did = caller["matchmaking"]["did"]
    register(client, caller)

    denied = get_token(client, sk, caller, callee_card["matchmaking"]["did"], "skill:translate")
    assert denied.status_code == 403

    # verify the caller (L0 → L1), then retry with a fresh assertion
    ch = client.post(f"/v1/agents/{did}/verification-challenge",
                     json={"method": "email-otp", "params": {"email": "tester@example.test"}}).json()
    code = re.search(r"\b(\d{6})\b", mail.outbox[-1][2]).group(1)
    v = client.post(f"/v1/agents/{did}/verification",
                    json={"challenge_id": ch["challenge_id"],
                          "response": {"email": "tester@example.test", "code": code}})
    assert v.status_code == 200

    ok = get_token(client, sk, caller, callee_card["matchmaking"]["did"], "skill:translate")
    assert ok.status_code == 200, ok.text
    assert assert_valid_token(client, ok.json()["access_token"],
                              callee_card["matchmaking"]["did"], "access")["cert_level"] == "L1"


def test_visibility_allowlist_enforced(client):
    sk_a, caller_a = make_agent(name="caller-a")
    register(client, caller_a)
    _, caller_b = make_agent(name="caller-b")
    register(client, caller_b)
    _, callee = make_agent(
        name="callee",
        visibility={"mode": "allowlist", "allow": {"dids": [caller_b["matchmaking"]["did"]]}},
        intake={"mode": "local", "default": "allow", "rules": []},
    )
    register(client, callee)

    denied = get_token(client, sk_a, caller_a, callee["matchmaking"]["did"], "skill:translate")
    assert denied.status_code == 403
    assert denied.json()["matchmaking_detail"]["type"] == "urn:agentmatchmaking:error:policy_denied"


def test_relay_callee_rejected(client):
    _, callee = make_agent(name="callee", endpoint_mode="relay")
    register(client, callee)
    sk, caller = make_agent(name="caller")
    register(client, caller)
    resp = get_token(client, sk, caller, callee["matchmaking"]["did"], "skill:translate")
    assert resp.status_code == 501
    assert resp.json()["type"] == "urn:agentmatchmaking:error:relay_not_supported"


def test_rate_limit_from_rule_conditions(client):
    _, callee = make_agent(
        name="callee",
        intake={"mode": "local", "default": "deny",
                "rules": [{"effect": "allow", "skills": ["*"], "limits": {"rate": "2/m"}}]},
    )
    register(client, callee)
    sk, caller = make_agent(name="caller")
    register(client, caller)

    for i in range(2):
        resp = get_token(client, sk, caller, callee["matchmaking"]["did"], "skill:translate")
        assert resp.status_code == 200, f"request {i}: {resp.text}"
    limited = get_token(client, sk, caller, callee["matchmaking"]["did"], "skill:translate")
    assert limited.status_code == 429
    assert limited.json()["type"] == "urn:agentmatchmaking:error:rate_limited"
