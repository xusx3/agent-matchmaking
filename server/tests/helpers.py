"""Shared test helpers."""
from plaza import SPEC_VERSION
from plaza.core.did import derive_did, realm_uri
from plaza.core.jwt import make_client_assertion
from plaza.core.signing import generate_key, jwk_pub, public_raw, sign_card

REALM = "test.plaza.dev"
REALM_URI = realm_uri(REALM)
TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"


def make_agent(
    realm=REALM,
    name="agent-a",
    visibility=None,
    intake=None,
    endpoint_mode="direct",
    version="1.0.0",
    owner_sub="tester@example.test",
):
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
        "securitySchemes": {"plaza_jwt": {"type": "http", "scheme": "bearer"}},
        "plaza": {
            "did": did,
            "public_key": jwk_pub(public_raw(sk)),
            "form": "service",
            "endpoint_mode": endpoint_mode,
            "owner": {
                "type": "person",
                "display": "Tester",
                "claims": {"sub": owner_sub},
                "verified_by": {"realm": realm, "method": "email-otp"},
            },
            "cert_level": "L0",
            "visibility": visibility or {"mode": "public"},
            "intake": intake or {"mode": "local", "default": "deny", "rules": []},
            "ttl_seconds": 86400,
        },
    }
    return sk, sign_card(card, sk)


def register(client, card):
    return client.post("/v1/agents", json={"card": card})


def token_form(sk, card, resource, scope):
    return {
        "grant_type": TOKEN_EXCHANGE_GRANT,
        "subject_token": make_client_assertion(card["plaza"]["did"], REALM_URI, sk),
        "subject_token_type": JWT_TOKEN_TYPE,
        "resource": resource,
        "scope": scope,
    }


def get_token(client, sk, card, resource, scope):
    return client.post("/v1/oauth/token", data=token_form(sk, card, resource, scope))


def realm_config(**kw):
    from plaza.config import ServerConfig

    return ServerConfig(realm_id=REALM, realm_key_seed=bytes(range(32)), **kw)
