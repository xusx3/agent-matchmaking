#!/usr/bin/env python3
"""Generate deterministic conformance vectors for the agent-matchmaking spec (matchmaking/0.1).

Outputs:
  spec/conformance/signing/ed25519-vector-1.json
  spec/conformance/signing/jcs-vectors.json

Regeneration must produce a byte-identical diff (deterministic seed, sorted output).
"""
import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(ROOT, "spec", "conformance", "signing")
SPEC_VERSION = "matchmaking/0.1"
REALM = "conformance.agentmatchmaking.dev"
SEED_LABEL = "agent-matchmaking-conformance-vector-1"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def canonical_json(value) -> str:
    """RFC 8785 (JCS) for the value subset used in conformance vectors.

    Covers: objects (keys sorted by code unit), arrays, strings (ECMAScript
    JSON.stringify escaping, literal UTF-8), booleans, null, and numbers that
    are integers or short decimals representable identically by Python repr
    and ECMAScript Number::toString. Vectors deliberately avoid double-
    precision edge cases (exponents, -0, subnormals).
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value.is_integer():
            return str(int(value))
        return repr(value)
    if isinstance(value, str):
        out = ['"']
        for ch in value:
            if ch == '"':
                out.append('\\"')
            elif ch == "\\":
                out.append("\\\\")
            elif ch == "\n":
                out.append("\\n")
            elif ch == "\r":
                out.append("\\r")
            elif ch == "\t":
                out.append("\\t")
            elif ord(ch) < 0x20:
                out.append("\\u%04x" % ord(ch))
            else:
                out.append(ch)
        out.append('"')
        return "".join(out)
    if isinstance(value, list):
        return "[" + ",".join(canonical_json(v) for v in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: kv[0])
        return "{" + ",".join(
            canonical_json(k) + ":" + canonical_json(v) for k, v in items
        ) + "}"
    raise TypeError(f"unsupported type: {type(value)}")


JCS_VECTORS = [
    {
        "name": "key-sorting",
        "input": '{"b": 1, "a": 2, "C": 3}',
        "canonical": '{"C":3,"a":2,"b":1}',
    },
    {
        "name": "nested-objects-sorted-recursively",
        "input": '{"o": {"z": 1, "a": {"y": 2, "b": 3}}, "m": [3, 1]}',
        "canonical": '{"m":[3,1],"o":{"a":{"b":3,"y":2},"z":1}}',
    },
    {
        "name": "numbers-integers-and-decimals",
        "input": '{"x": 1.0, "y": 3.25, "z": 0, "w": -7}',
        "canonical": '{"w":-7,"x":1,"y":3.25,"z":0}',
    },
    {
        "name": "unicode-literal-and-escapes",
        "input": '{"s": "h\\u00e9llo \\"q\\"\\n\\u0001"}',
        "canonical": '{"s":"héllo \\"q\\"\\n\\u0001"}',
    },
    {
        "name": "empties-and-nesting",
        "input": '{"a": [], "b": {}, "c": [1, [2, {"e": true, "d": null}]]}',
        "canonical": '{"a":[],"b":{},"c":[1,[2,{"d":null,"e":true}]]}',
    },
]


def build_signing_vector() -> dict:
    seed = hashlib.sha256(SEED_LABEL.encode("utf-8")).digest()
    sk = Ed25519PrivateKey.from_private_bytes(seed)
    pk_raw = sk.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    pubkey_sha256 = hashlib.sha256(pk_raw).hexdigest()
    keyhash = pubkey_sha256[:20]
    did = f"did:matchmaking:{REALM}:{keyhash}"

    card = {
        "spec_version": SPEC_VERSION,
        "name": "conformance-translate",
        "description": "Deterministic conformance card for matchmaking/0.1 signing vectors.",
        "url": "https://conformance.agentmatchmaking.dev/a2a",
        "version": "1.0.0",
        "capabilities": {"streaming": True, "pushNotifications": False},
        "skills": [
            {
                "id": "translate",
                "name": "Translate text",
                "description": "Translates text between languages.",
                "tags": ["nlp", "translate"],
                "examples": ["Translate 'hello' to French"],
                "inputModes": ["text/plain"],
                "outputModes": ["application/json"],
            },
            {
                "id": "summarize",
                "name": "Summarize text",
                "description": "Produces a short summary of the input.",
                "tags": ["nlp"],
                "inputModes": ["text/plain"],
                "outputModes": ["text/plain"],
            },
        ],
        "securitySchemes": {"matchmaking_jwt": {"type": "http", "scheme": "bearer"}},
        "matchmaking": {
            "did": did,
            "public_key": {"kty": "OKP", "crv": "Ed25519", "x": b64url(pk_raw)},
            "form": "service",
            "endpoint_mode": "direct",
            "owner": {
                "type": "org",
                "display": "Agent Matchmaking Conformance",
                "claims": {"sub": "conformance-org", "groups": ["conformance"]},
                "verified_by": {"realm": REALM, "method": "email-otp"},
            },
            "cert_level": "L1",
            "visibility": {"mode": "public"},
            "intake": {
                "mode": "local",
                "default": "deny",
                "rules": [
                    {
                        "effect": "allow",
                        "caller": {"min_cert_level": "L1"},
                        "skills": ["translate"],
                        "limits": {"rate": "100/h"},
                    },
                    {"effect": "allow", "caller": {"same_realm": True}, "skills": ["*"]},
                ],
            },
            "mcp": {
                "servers_exposed": [{"name": "translate", "tools": ["translate_text"]}],
                "clients_of": [],
            },
            "ttl_seconds": 604800,
        },
    }

    signing_input = canonical_json(card).encode("utf-8")
    header_json = canonical_json(
        {"alg": "EdDSA", "kid": did, "typ": "matchmaking-card+jws"}
    )
    header_b64 = b64url(header_json.encode("utf-8"))
    payload_b64 = b64url(signing_input)
    signing_string = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = sk.sign(signing_string)
    sig_b64 = b64url(signature)

    card["signature"] = f"{header_b64}..{sig_b64}"

    return {
        "spec_version": SPEC_VERSION,
        "generated_by": "tools/gen_conformance_vectors.py",
        "realm": REALM,
        "key": {
            "derivation": f"seed = SHA-256('{SEED_LABEL}'); Ed25519 private key from seed bytes",
            "seed_hex": seed.hex(),
            "private_key_seed_hex": seed.hex(),
            "public_key_raw_hex": pk_raw.hex(),
            "public_key_jwk": {"kty": "OKP", "crv": "Ed25519", "x": b64url(pk_raw)},
            "public_key_sha256_hex": pubkey_sha256,
        },
        "did": {
            "value": did,
            "derivation": "did:matchmaking:{realm}:{lowercase_hex(sha256(raw_ed25519_pubkey))[0:20]}",
            "keyhash": keyhash,
        },
        "card": card,
        "signing": {
            "signing_input_rule": "JCS (RFC 8785) canonicalization of the card JSON with the 'signature' member removed",
            "signing_input_jcs": canonical_json(
                {k: v for k, v in card.items() if k != "signature"}
            ),
            "signing_input_sha256_hex": hashlib.sha256(signing_input).hexdigest(),
            "jws_header_json": {"alg": "EdDSA", "kid": did, "typ": "matchmaking-card+jws"},
            "jws_header_b64url": header_b64,
            "signing_string_rule": "b64url(header_json) + '.' + b64url(signing_input); Ed25519 sign; compact form = b64url(header) + '..' + b64url(signature)",
            "signature_b64url": sig_b64,
        },
    }


def main() -> None:
    os.makedirs(OUT_DIR, exist_ok=True)

    for case in JCS_VECTORS:
        got = canonical_json(json.loads(case["input"]))
        assert got == case["canonical"], (
            f"JCS vector '{case['name']}' failed:\n  expected {case['canonical']}\n  got      {got}"
        )

    jcs_doc = {
        "spec_version": SPEC_VERSION,
        "reference": "RFC 8785 (JCS); see protocol.md §3",
        "generated_by": "tools/gen_conformance_vectors.py",
        "cases": JCS_VECTORS,
    }

    signing_doc = build_signing_vector()

    with open(os.path.join(OUT_DIR, "jcs-vectors.json"), "w", encoding="utf-8") as f:
        json.dump(jcs_doc, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")
    with open(os.path.join(OUT_DIR, "ed25519-vector-1.json"), "w", encoding="utf-8") as f:
        json.dump(signing_doc, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")

    print(f"OK  jcs-vectors.json        ({len(JCS_VECTORS)} cases)")
    print(f"OK  ed25519-vector-1.json   (did={signing_doc['did']['value']})")


if __name__ == "__main__":
    main()
