"""Run the frozen policy decision cases through the production evaluator."""
import pytest

from matchmaking.core.policy import CallerContext, evaluate


def test_policy_decision_cases(policy_cases):
    failures = []
    for case in policy_cases["cases"]:
        c = case["request"]["caller"]
        caller = CallerContext(
            did=c["did"],
            realm=c["realm"],
            cert_level=c["cert_level"],
            owner_claims=c.get("owner_claims", {}),
            same_realm=c.get("same_realm", False),
        )
        got = evaluate(case["policy"], caller, case["request"]["scopes"])
        expected = case["expected"]
        ok = got.effect == expected["decision"] and got.matched_rule == expected["matched_rule"]
        if ok and "conditions" in expected:
            ok = got.conditions == expected["conditions"]
        if not ok:
            failures.append(f"{case['name']}: expected {expected}, got {got}")
    assert not failures, "\n".join(failures)


def test_evaluate_rejects_external_mode():
    with pytest.raises(ValueError):
        evaluate({"mode": "external"}, CallerContext("d", "r", "L0"), ["x"])
