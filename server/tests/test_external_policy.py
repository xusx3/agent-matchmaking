"""External intake policies (protocol.md §7.3): webhook evaluator, callee-signed decisions, fallback."""
import json

import httpx
from fastapi.testclient import TestClient

from matchmaking.api.app import create_app
from matchmaking.api.routes_token import TOKEN_CLAIMS_SCHEMA
from matchmaking.core.card import SchemaRegistry
from matchmaking.core.jwt import jwt_decode_unverified
from matchmaking.core.signing import POLICY_JWS_TYP, detached_jws_sign, generate_key
from tests.helpers import get_token, make_agent, realm_config, register

SCHEMAS = SchemaRegistry()
POLICY_URL = "https://policy.test/decide"


def external_intake(on_unreachable="deny", fallback_rules=None, timeout_ms=2000):
    intake = {
        "mode": "external",
        "policy_endpoint": POLICY_URL,
        "timeout_ms": timeout_ms,
        "on_unreachable": on_unreachable,
    }
    if fallback_rules is not None:
        intake["fallback_rules"] = fallback_rules
    return intake


def signed_decision(sk, kid, request_body: dict, decision="allow", **extra) -> dict:
    payload = {"request_id": request_body["request_id"], "decision": decision, **extra}
    payload["signature"] = detached_jws_sign(payload, sk, kid, POLICY_JWS_TYP)
    return payload


def setup_pair(client, callee_intake):
    callee_sk, callee = make_agent(name="callee", intake=callee_intake)
    register(client, callee)
    caller_sk, caller = make_agent(name="caller")
    register(client, caller)
    return callee_sk, callee, caller_sk, caller


def run_case(handler, callee_intake, scope="skill:translate"):
    """Register a (callee, caller) pair and fire one token request.

    handler(request, ctx) sees ctx = {callee_sk, callee_did} so it can sign
    decisions with the callee's key. Returns the token-endpoint response.
    """
    ctx = {}
    client = TestClient(create_app(realm_config(), http_transport=httpx.MockTransport(
        lambda request: handler(request, ctx))))
    with client:
        callee_sk, callee, caller_sk, caller = setup_pair(client, callee_intake)
        ctx.update(callee_sk=callee_sk, callee_did=callee["matchmaking"]["did"])
        return get_token(client, caller_sk, caller, callee["matchmaking"]["did"], scope)


def test_external_allow_issues_token_with_ext_policy():
    def handler(request: httpx.Request, ctx: dict) -> httpx.Response:
        body = json.loads(request.content)
        assert body["callee_did"] == ctx["callee_did"]
        assert body["scopes"] == ["skill:translate"]
        return httpx.Response(200, json=signed_decision(
            ctx["callee_sk"], ctx["callee_did"], body, ttl=60, extra_claims={"cost_center": "42"}))

    resp = run_case(handler, external_intake())
    assert resp.status_code == 200, resp.text
    claims = jwt_decode_unverified(resp.json()["access_token"])[1]
    assert claims["ext_policy"]["decision"] == "allow"
    assert claims["ext_policy"]["signed_by"] == claims["aud"]
    assert claims["ext_policy"]["ttl"] == 60
    assert claims["ext_policy"]["extra_claims"] == {"cost_center": "42"}
    assert not list(SCHEMAS.validator(TOKEN_CLAIMS_SCHEMA).iter_errors(claims))


def test_external_deny():
    def handler(request: httpx.Request, ctx: dict) -> httpx.Response:
        body = json.loads(request.content)
        return httpx.Response(200, json=signed_decision(
            ctx["callee_sk"], ctx["callee_did"], body, decision="deny", reason="not today"))

    resp = run_case(handler, external_intake())
    assert resp.status_code == 403
    assert resp.json()["matchmaking_detail"]["type"] == "urn:agentmatchmaking:error:policy_denied"


def test_unreachable_deny():
    def handler(request: httpx.Request, ctx: dict) -> httpx.Response:
        raise httpx.ConnectError("boom", request=request)

    resp = run_case(handler, external_intake(on_unreachable="deny"))
    assert resp.status_code == 403


def test_unreachable_fallback_rules():
    def handler(request: httpx.Request, ctx: dict) -> httpx.Response:
        raise httpx.ConnectError("boom", request=request)

    resp = run_case(handler, external_intake(
        on_unreachable="fallback_rules",
        fallback_rules=[{"effect": "allow", "caller": {"same_realm": True}, "skills": ["*"]}]))
    assert resp.status_code == 200, resp.text


def test_bad_signature_rejected():
    wrong_sk = generate_key()

    def handler(request: httpx.Request, ctx: dict) -> httpx.Response:
        body = json.loads(request.content)
        return httpx.Response(200, json=signed_decision(wrong_sk, ctx["callee_did"], body))

    resp = run_case(handler, external_intake())
    assert resp.status_code == 403
    assert resp.json()["type"] == "urn:agentmatchmaking:error:policy_denied"


def test_request_id_mismatch_rejected():
    def handler(request: httpx.Request, ctx: dict) -> httpx.Response:
        body = json.loads(request.content)
        body["request_id"] = "forged-id"
        return httpx.Response(200, json=signed_decision(ctx["callee_sk"], ctx["callee_did"], body))

    resp = run_case(handler, external_intake())
    assert resp.status_code == 403
