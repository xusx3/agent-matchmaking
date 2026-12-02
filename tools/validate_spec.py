#!/usr/bin/env python3
"""Conformance harness for the agent-matchmaking spec (matchmaking/0.1).

Checks:
  1. All JSON Schemas are valid draft 2020-12 and cross-refs resolve (URN registry).
  2. signing/ed25519-vector-1.json: DID derivation, JCS signing input, detached JWS verify,
     and schema-validity of the embedded card.
  3. signing/jcs-vectors.json: every canonicalization case reproduces.
  4. policy/decision-cases.json: reference evaluator (normative semantics per protocol.md §7)
     reproduces every expected decision, and every policy is schema-valid.

Run: python tools/validate_spec.py
"""
import base64
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_conformance_vectors import canonical_json  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMA_DIR = os.path.join(ROOT, "spec", "schemas")
CONF_DIR = os.path.join(ROOT, "spec", "conformance")

FAILURES = []


def check(name: str, ok: bool, detail: str = "") -> None:
    if ok:
        print(f"PASS  {name}")
    else:
        print(f"FAIL  {name}  {detail}")
        FAILURES.append(name)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def load_json(path: str):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def build_registry() -> Registry:
    resources = []
    for fn in sorted(os.listdir(SCHEMA_DIR)):
        if not fn.endswith(".json"):
            continue
        schema = load_json(os.path.join(SCHEMA_DIR, fn))
        resources.append((schema["$id"], Resource.from_contents(schema, DRAFT202012)))
    return Registry().with_resources(resources)


def validator_for(schema_id: str, registry: Registry) -> Draft202012Validator:
    schema = registry.contents(schema_id)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, registry=registry)


def validate_schemas(registry: Registry) -> None:
    for fn in sorted(os.listdir(SCHEMA_DIR)):
        if fn.endswith(".json"):
            schema = load_json(os.path.join(SCHEMA_DIR, fn))
            try:
                Draft202012Validator.check_schema(schema)
                check(f"schema-valid: {fn}", True)
            except Exception as e:  # noqa: BLE001
                check(f"schema-valid: {fn}", False, str(e))


CERT_ORDER = {"L0": 0, "L1": 1, "L2": 2, "L3": 3}


def claims_match(rule_claims: dict, caller_claims: dict) -> bool:
    for k, rv in rule_claims.items():
        if k not in caller_claims:
            return False
        cv = caller_claims[k]
        if isinstance(rv, list):
            rv_set = set(map(json.dumps, rv))
            cv_set = {json.dumps(cv)} if not isinstance(cv, list) else set(map(json.dumps, cv))
            if not rv_set & cv_set:
                return False
        elif isinstance(cv, list):
            if json.dumps(rv) not in {json.dumps(x) for x in cv}:
                return False
        elif rv != cv:
            return False
    return True


def caller_matches(rule_caller: dict | None, caller: dict) -> bool:
    if not rule_caller:
        return True
    if "dids" in rule_caller and caller["did"] not in rule_caller["dids"]:
        return False
    if "realms" in rule_caller and caller["realm"] not in rule_caller["realms"]:
        return False
    if "min_cert_level" in rule_caller and (
        CERT_ORDER[caller["cert_level"]] < CERT_ORDER[rule_caller["min_cert_level"]]
    ):
        return False
    if "same_realm" in rule_caller and bool(caller["same_realm"]) != bool(rule_caller["same_realm"]):
        return False
    if "owner_claims" in rule_caller and not claims_match(rule_caller["owner_claims"], caller.get("owner_claims", {})):
        return False
    return True


def skills_cover(rule_skills, scopes) -> bool:
    if not rule_skills:
        return True
    if "*" in rule_skills:
        return True
    return set(scopes) <= set(rule_skills)


def evaluate_policy(policy: dict, request: dict) -> dict:
    """Reference implementation of protocol.md §7.1 (local policies)."""
    for i, rule in enumerate(policy.get("rules", [])):
        if caller_matches(rule.get("caller"), request["caller"]) and skills_cover(rule.get("skills"), request["scopes"]):
            conditions = dict(rule.get("limits", {}))
            conditions["require_human_approval"] = rule.get("require_human_approval", False)
            return {"decision": rule["effect"], "matched_rule": i, "conditions": conditions}
    return {"decision": policy["default"], "matched_rule": None}


def normalize_conditions(expected: dict, got: dict) -> bool:
    exp_c = expected.get("conditions")
    got_c = got.get("conditions")
    if exp_c is None:
        return True  # case does not assert conditions
    return {k: v for k, v in (got_c or {}).items()} == exp_c


def main() -> int:
    registry = build_registry()
    validate_schemas(registry)

    card_v = validator_for("urn:agentmatchmaking:schema:agent-card:0.1", registry)
    policy_v = validator_for("urn:agentmatchmaking:schema:intake-policy:0.1", registry)

    # ---- signing vector ----
    vec = load_json(os.path.join(CONF_DIR, "signing", "ed25519-vector-1.json"))
    card = vec["card"]
    pk_raw = bytes.fromhex(vec["key"]["public_key_raw_hex"])

    derived = "did:matchmaking:%s:%s" % (vec["realm"], hashlib.sha256(pk_raw).hexdigest()[:20])
    check("vector: did derivation", derived == vec["did"]["value"] == card["matchmaking"]["did"], derived)

    unsigned = {k: v for k, v in card.items() if k != "signature"}
    jcs = canonical_json(unsigned)
    check("vector: jcs signing input", jcs == vec["signing"]["signing_input_jcs"])
    check(
        "vector: jcs sha256",
        hashlib.sha256(jcs.encode("utf-8")).hexdigest() == vec["signing"]["signing_input_sha256_hex"],
    )

    header_b64, _, sig_b64 = card["signature"].partition("..")
    check("vector: jws header b64", header_b64 == vec["signing"]["jws_header_b64url"])
    signing_string = f"{header_b64}.{b64url(jcs.encode('utf-8'))}".encode("ascii")
    try:
        Ed25519PublicKey.from_public_bytes(pk_raw).verify(b64url_decode(sig_b64), signing_string)
        check("vector: ed25519 signature verifies", True)
    except Exception as e:  # noqa: BLE001
        check("vector: ed25519 signature verifies", False, str(e))

    errors = sorted(card_v.iter_errors(card), key=lambda e: list(e.path))
    check("vector: card valid against agent-card schema", not errors,
          "; ".join(f"{'/'.join(map(str, e.path))}: {e.message}" for e in errors[:5]))

    # ---- jcs vectors ----
    jcs_doc = load_json(os.path.join(CONF_DIR, "signing", "jcs-vectors.json"))
    for case in jcs_doc["cases"]:
        got = canonical_json(json.loads(case["input"]))
        check(f"jcs: {case['name']}", got == case["canonical"], f"got {got!r}")

    # ---- policy decision cases ----
    pol_doc = load_json(os.path.join(CONF_DIR, "policy", "decision-cases.json"))
    for case in pol_doc["cases"]:
        errors = list(policy_v.iter_errors(case["policy"]))
        if errors:
            check(f"policy schema: {case['name']}", False, errors[0].message)
            continue
        got = evaluate_policy(case["policy"], case["request"])
        ok = (
            got["decision"] == case["expected"]["decision"]
            and got["matched_rule"] == case["expected"]["matched_rule"]
            and normalize_conditions(case["expected"], got)
        )
        check(f"policy: {case['name']}", ok, f"expected {case['expected']} got {got}")

    print()
    if FAILURES:
        print(f"{len(FAILURES)} FAILURE(S): {', '.join(FAILURES)}")
        return 1
    print("All conformance checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
