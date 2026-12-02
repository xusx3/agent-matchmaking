"""Core crypto/canonicalization tests against the frozen M0 conformance vectors."""
import json
import time

import pytest

from matchmaking.core.canonical import canonical_json
from matchmaking.core.did import derive_did, parse_did, realm_uri
from matchmaking.core.errors import MatchmakingError
from matchmaking.core.jwt import jwt_verify, make_client_assertion
from matchmaking.core.signing import (
    CARD_JWS_TYP,
    detached_jws_sign,
    detached_jws_verify,
    generate_key,
    jwk_to_raw,
    public_raw,
    verify_card_signature,
)


def test_vector_did_derivation(signing_vector):
    pk_raw = bytes.fromhex(signing_vector["key"]["public_key_raw_hex"])
    assert derive_did(signing_vector["realm"], pk_raw) == signing_vector["did"]["value"]


def test_vector_jwk_roundtrip(signing_vector):
    jwk = signing_vector["key"]["public_key_jwk"]
    assert jwk_to_raw(jwk) == bytes.fromhex(signing_vector["key"]["public_key_raw_hex"])


def test_vector_card_signature_verifies(signing_vector):
    verify_card_signature(signing_vector["card"])  # must not raise


def test_vector_card_tamper_detected(signing_vector):
    card = json.loads(json.dumps(signing_vector["card"]))
    card["description"] += " tampered"
    with pytest.raises(MatchmakingError) as e:
        verify_card_signature(card)
    assert e.value.code == "invalid_card_signature"


def test_vector_signing_input_jcs(signing_vector):
    unsigned = {k: v for k, v in signing_vector["card"].items() if k != "signature"}
    assert canonical_json(unsigned) == signing_vector["signing"]["signing_input_jcs"]


def test_jcs_vectors(jcs_vectors):
    for case in jcs_vectors["cases"]:
        assert canonical_json(json.loads(case["input"])) == case["canonical"], case["name"]


def test_detached_jws_roundtrip():
    sk = generate_key()
    pk = public_raw(sk)
    payload = {"b": 1, "a": [1, 2, {"z": None}]}
    sig = detached_jws_sign(payload, sk, kid="kid-1", typ=CARD_JWS_TYP)
    detached_jws_verify(sig, payload, pk, CARD_JWS_TYP, kid="kid-1")
    with pytest.raises(MatchmakingError):
        detached_jws_verify(sig, {"b": 2}, pk, CARD_JWS_TYP, kid="kid-1")
    with pytest.raises(MatchmakingError):
        detached_jws_verify(sig, payload, pk, "wrong-typ", kid="kid-1")


def test_did_parse():
    realm, keyhash = parse_did("did:matchmaking:matchmaking.dev:0123456789abcdef0123")
    assert realm == "matchmaking.dev"
    assert keyhash == "0123456789abcdef0123"
    with pytest.raises(ValueError):
        parse_did("did:matchmaking:nodots:0123456789abcdef0123")
    assert realm_uri("matchmaking.dev") == "https://matchmaking.dev"


def test_client_assertion_roundtrip():
    sk = generate_key()
    did = derive_did("matchmaking.dev", public_raw(sk))
    token = make_client_assertion(did, "https://matchmaking.dev", sk)
    claims = jwt_verify(token, public_raw(sk), aud="https://matchmaking.dev")
    assert claims["iss"] == claims["sub"] == did


def test_client_assertion_wrong_aud():
    sk = generate_key()
    did = derive_did("matchmaking.dev", public_raw(sk))
    token = make_client_assertion(did, "https://matchmaking.dev", sk)
    with pytest.raises(MatchmakingError) as e:
        jwt_verify(token, public_raw(sk), aud="https://other.dev")
    assert e.value.code == "invalid_assertion"


def test_client_assertion_expired():
    sk = generate_key()
    did = derive_did("matchmaking.dev", public_raw(sk))
    token = make_client_assertion(did, "https://matchmaking.dev", sk, now=int(time.time()) - 1000)
    with pytest.raises(MatchmakingError):
        jwt_verify(token, public_raw(sk), aud="https://matchmaking.dev")
