"""Owner verification: email-otp + OIDC SSO verifiers, owner tokens, L0→L1 promotion."""
import base64
import json
import re
import time

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient

from matchmaking.api.app import create_app
from matchmaking.builtin.mail_senders import InMemoryMailSender
from matchmaking.core.card import card_hash
from matchmaking.core.signing import sign_card
from tests.helpers import REALM, make_agent, register

ISSUER = "https://sso.test"
CLIENT_ID = "matchmaking-test"

_rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_pub_numbers = _rsa_key.public_key().public_numbers()


def _b64u_int(i: int) -> str:
    return base64.urlsafe_b64encode(i.to_bytes((i.bit_length() + 7) // 8, "big")).decode().rstrip("=")


FAKE_JWKS = {
    "keys": [
        {"kty": "RSA", "kid": "sso-key-1", "use": "sig", "alg": "RS256",
         "n": _b64u_int(_pub_numbers.n), "e": _b64u_int(_pub_numbers.e)}
    ]
}


def _b64(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def make_id_token(claims: dict, kid="sso-key-1", alg="RS256") -> str:
    header = {"alg": alg, "typ": "JWT", "kid": kid}
    signing_input = f"{_b64(header)}.{_b64(claims)}"
    sig = _rsa_key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{base64.urlsafe_b64encode(sig).decode().rstrip('=')}"


@pytest.fixture()
def env():
    mail = InMemoryMailSender()
    config = realm_config_with_verifiers()
    app = create_app(config, mail_sender=mail, jwks_fetchers={"sso": lambda: FAKE_JWKS})
    with TestClient(app) as client:
        yield client, mail


def realm_config_with_verifiers():
    from tests.helpers import realm_config

    return realm_config(
        verifiers={
            "email-otp": {"type": "email-otp"},
            "sso": {"type": "oidc", "config": {"issuer": ISSUER, "client_id": CLIENT_ID, "jwks_url": f"{ISSUER}/jwks"}},
        }
    )


def otp_code(mail: InMemoryMailSender) -> str:
    _, _, body = mail.outbox[-1]
    return re.search(r"\b(\d{6})\b", body).group(1)


def challenge(client, did, method, params=None):
    resp = client.post(f"/v1/agents/{did}/verification-challenge", json={"method": method, "params": params or {}})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_email_otp_full_flow(env):
    client, mail = env
    _, card = make_agent()
    did = card["matchmaking"]["did"]
    register(client, card)

    ch = challenge(client, did, "email-otp", {"email": "tester@example.test"})
    assert ch["method"] == "email-otp"
    assert ch["params"]["email_masked"].startswith("t***@")
    assert mail.outbox and mail.outbox[-1][0] == "tester@example.test"

    resp = client.post(f"/v1/agents/{did}/verification",
                       json={"challenge_id": ch["challenge_id"],
                             "response": {"email": "tester@example.test", "code": otp_code(mail)}})
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["cert_level"] == "L1"
    assert body["owner"]["claims"]["sub"] == "tester@example.test"
    assert body["owner"]["verified_by"] == {"realm": REALM, "method": "email-otp"}
    assert body["owner_token"].count(".") == 2

    got = client.get(f"/v1/agents/{did}").json()
    assert got["attestation"]["attestation"]["cert_level"] == "L1"


def test_email_otp_wrong_code(env):
    client, mail = env
    _, card = make_agent()
    did = card["matchmaking"]["did"]
    register(client, card)
    ch = challenge(client, did, "email-otp", {"email": "tester@example.test"})
    resp = client.post(f"/v1/agents/{did}/verification",
                       json={"challenge_id": ch["challenge_id"],
                             "response": {"email": "tester@example.test", "code": "000000"}})
    assert resp.status_code == 403
    assert resp.json()["type"] == "urn:agentmatchmaking:error:verification_failed"


def test_challenge_single_use(env):
    client, mail = env
    _, card = make_agent()
    did = card["matchmaking"]["did"]
    register(client, card)
    ch = challenge(client, did, "email-otp", {"email": "tester@example.test"})
    payload = {"challenge_id": ch["challenge_id"],
               "response": {"email": "tester@example.test", "code": otp_code(mail)}}
    assert client.post(f"/v1/agents/{did}/verification", json=payload).status_code == 200
    again = client.post(f"/v1/agents/{did}/verification", json=payload)
    assert again.status_code == 404
    assert again.json()["type"] == "urn:agentmatchmaking:error:challenge_not_found"


def test_unknown_method(env):
    client, _ = env
    _, card = make_agent()
    register(client, card)
    resp = client.post(
        f"/v1/agents/{card['matchmaking']['did']}/verification-challenge", json={"method": "carrier-pigeon"})
    assert resp.status_code == 403
    assert resp.json()["type"] == "urn:agentmatchmaking:error:verification_failed"


def test_oidc_sso_flow(env):
    client, _ = env
    _, card = make_agent()
    did = card["matchmaking"]["did"]
    register(client, card)

    ch = challenge(client, did, "sso")
    assert ch["params"]["redirect_url"].startswith(f"{ISSUER}/protocol/openid-connect/auth?")
    assert f"nonce={ch['challenge_id']}" in ch["params"]["redirect_url"]

    now = int(time.time())
    id_token = make_id_token({
        "iss": ISSUER, "aud": CLIENT_ID, "sub": "acme-user-42", "nonce": ch["challenge_id"],
        "iat": now, "exp": now + 300, "email": "user@acme.com", "groups": ["nlp", "partners"],
    })
    resp = client.post(f"/v1/agents/{did}/verification",
                       json={"challenge_id": ch["challenge_id"], "response": {"id_token": id_token}})
    assert resp.status_code == 200, resp.text
    claims = resp.json()["owner"]["claims"]
    assert claims["sub"] == "acme-user-42"
    assert claims["groups"] == ["nlp", "partners"]
    assert claims["iss"] == ISSUER


def test_oidc_bad_nonce(env):
    client, _ = env
    _, card = make_agent()
    did = card["matchmaking"]["did"]
    register(client, card)
    ch = challenge(client, did, "sso")
    now = int(time.time())
    id_token = make_id_token({"iss": ISSUER, "aud": CLIENT_ID, "sub": "u", "nonce": "wrong",
                              "iat": now, "exp": now + 300})
    resp = client.post(f"/v1/agents/{did}/verification",
                       json={"challenge_id": ch["challenge_id"], "response": {"id_token": id_token}})
    assert resp.status_code == 403


def test_oidc_bad_aud(env):
    client, _ = env
    _, card = make_agent()
    did = card["matchmaking"]["did"]
    register(client, card)
    ch = challenge(client, did, "sso")
    now = int(time.time())
    id_token = make_id_token({"iss": ISSUER, "aud": "some-other-app", "sub": "u",
                              "nonce": ch["challenge_id"], "iat": now, "exp": now + 300})
    resp = client.post(f"/v1/agents/{did}/verification",
                       json={"challenge_id": ch["challenge_id"], "response": {"id_token": id_token}})
    assert resp.status_code == 403


def test_owner_token_revokes_without_agent_key(env):
    client, mail = env
    sk, card = make_agent()
    did = card["matchmaking"]["did"]
    register(client, card)
    ch = challenge(client, did, "email-otp", {"email": "tester@example.test"})
    resp = client.post(f"/v1/agents/{did}/verification",
                       json={"challenge_id": ch["challenge_id"],
                             "response": {"email": "tester@example.test", "code": otp_code(mail)}})
    owner_token = resp.json()["owner_token"]

    # owner token scoped to another agent is rejected
    _, other = make_agent(name="agent-b")
    register(client, other)
    bad = client.delete(f"/v1/agents/{other['matchmaking']['did']}",
                        headers={"Authorization": f"Bearer {owner_token}"})
    assert bad.status_code == 401

    ok = client.delete(f"/v1/agents/{did}", headers={"Authorization": f"Bearer {owner_token}"})
    assert ok.status_code == 200, ok.text
    assert client.get(f"/v1/agents/{did}").json()["revoked"] is True


def test_verification_survives_card_update(env):
    client, mail = env
    sk, card = make_agent()  # owner_sub defaults to tester@example.test
    did = card["matchmaking"]["did"]
    register(client, card)
    ch = challenge(client, did, "email-otp", {"email": "tester@example.test"})
    client.post(f"/v1/agents/{did}/verification",
                json={"challenge_id": ch["challenge_id"],
                      "response": {"email": "tester@example.test", "code": otp_code(mail)}})

    updated = sign_card(dict(card, version="1.1.0"), sk)
    resp = client.post("/v1/agents", json={"card": updated}, headers={"If-Match": card_hash(card)})
    assert resp.status_code == 200, resp.text
    assert resp.json()["cert_level"] == "L1"
    assert resp.json()["owner_verification"]["required"] is False
    assert client.get(f"/v1/agents/{did}").json()["attestation"]["attestation"]["cert_level"] == "L1"


def test_owner_token_grants_access_to_non_public_card(env):
    client, mail = env
    _, card = make_agent(visibility={"mode": "authenticated"})
    did = card["matchmaking"]["did"]
    register(client, card)
    assert client.get(f"/v1/agents/{did}").status_code == 404  # anonymous blocked

    ch = challenge(client, did, "email-otp", {"email": "tester@example.test"})
    resp = client.post(f"/v1/agents/{did}/verification",
                       json={"challenge_id": ch["challenge_id"],
                             "response": {"email": "tester@example.test", "code": otp_code(mail)}})
    owner_token = resp.json()["owner_token"]
    got = client.get(f"/v1/agents/{did}", headers={"Authorization": f"Bearer {owner_token}"})
    assert got.status_code == 200
