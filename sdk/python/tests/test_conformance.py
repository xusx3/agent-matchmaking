"""SDK crypto MUST pass the same spec/conformance vectors as the reference server,
and interoperate with it in both directions (independent implementations)."""
import hashlib
import json
from pathlib import Path

import pytest

from matchmaking_sdk import crypto

SPEC = Path(__file__).resolve().parents[3] / "spec" / "conformance"


@pytest.fixture(scope="module")
def signing_vector():
    return json.loads((SPEC / "signing" / "ed25519-vector-1.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def jcs_vectors():
    return json.loads((SPEC / "signing" / "jcs-vectors.json").read_text(encoding="utf-8"))["cases"]


def test_jcs_vectors(jcs_vectors):
    for case in jcs_vectors:
        assert crypto.canonical_json(json.loads(case["input"])) == case["canonical"], case["name"]


def test_did_derivation(signing_vector):
    sk = crypto.key_from_seed(bytes.fromhex(signing_vector["key"]["private_key_seed_hex"]))
    did = crypto.derive_did(signing_vector["realm"], crypto.public_raw(sk))
    assert did == signing_vector["did"]["value"]


def test_card_signature_matches_vector(signing_vector):
    sk = crypto.key_from_seed(bytes.fromhex(signing_vector["key"]["private_key_seed_hex"]))
    card = signing_vector["card"]
    unsigned = {k: v for k, v in card.items() if k != "signature"}
    assert crypto.canonical_json(unsigned) == signing_vector["signing"]["signing_input_jcs"]
    signed = crypto.sign_card(unsigned, sk)
    assert signed["signature"] == card["signature"]
    header_b64 = signed["signature"].split(".")[0]
    assert header_b64 == signing_vector["signing"]["jws_header_b64url"]
    crypto.detached_jws_verify(signed["signature"], unsigned, crypto.public_raw(sk),
                               crypto.CARD_JWS_TYP, kid=did_of(card))


def did_of(card):
    return card["matchmaking"]["did"]


def test_cross_implementation_sdk_signs_server_verifies(signing_vector):
    from matchmaking.core.signing import verify_card_signature

    sk = crypto.key_from_seed(bytes.fromhex(signing_vector["key"]["private_key_seed_hex"]))
    unsigned = {k: v for k, v in signing_vector["card"].items() if k != "signature"}
    verify_card_signature(crypto.sign_card(unsigned, sk))  # server verifies SDK output


def test_cross_implementation_server_signs_sdk_verifies(signing_vector):
    from matchmaking.core.signing import key_from_seed as server_key, sign_card as server_sign

    sk = server_key(bytes.fromhex(signing_vector["key"]["private_key_seed_hex"]))
    unsigned = {k: v for k, v in signing_vector["card"].items() if k != "signature"}
    signed = server_sign(unsigned, sk)
    crypto.detached_jws_verify(signed["signature"], unsigned, crypto.public_raw(sk),
                               crypto.CARD_JWS_TYP, kid=did_of(unsigned))


def test_assertion_interop(signing_vector):
    from matchmaking.core.jwt import jwt_verify as server_verify
    from matchmaking.core.signing import key_from_seed as server_key, public_raw as server_pub

    seed = bytes.fromhex(signing_vector["key"]["private_key_seed_hex"])
    sk = crypto.key_from_seed(seed)
    did = signing_vector["did"]["value"]
    realm_uri = crypto.realm_uri(signing_vector["realm"])
    assertion = crypto.make_client_assertion(did, realm_uri, sk)
    claims = server_verify(assertion, server_pub(server_key(seed)), aud=realm_uri)
    assert claims["sub"] == did
