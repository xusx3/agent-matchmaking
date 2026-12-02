"""Reference implementation of the local intake-policy semantics (protocol.md §7).

Note: tools/validate_spec.py deliberately keeps an independent copy of these
semantics — the conformance harness must not import the implementation under test.
"""
from dataclasses import dataclass, field

CERT_ORDER = {"L0": 0, "L1": 1, "L2": 2, "L3": 3}


@dataclass(frozen=True)
class CallerContext:
    did: str
    realm: str
    cert_level: str
    owner_claims: dict = field(default_factory=dict)
    same_realm: bool = False


@dataclass(frozen=True)
class Decision:
    effect: str  # "allow" | "deny"
    matched_rule: int | None
    conditions: dict = field(default_factory=dict)


def _claims_match(rule_claims: dict, caller_claims: dict) -> bool:
    for key, rule_val in rule_claims.items():
        if key not in caller_claims:
            return False
        caller_val = caller_claims[key]
        rule_list = rule_val if isinstance(rule_val, list) else [rule_val]
        caller_list = caller_val if isinstance(caller_val, list) else [caller_val]
        if not set(map(_freeze, rule_list)) & set(map(_freeze, caller_list)):
            return False
    return True


def _freeze(v):
    return v if isinstance(v, (str, int, float, bool)) or v is None else repr(v)


def _caller_matches(rule_caller: dict | None, caller: CallerContext) -> bool:
    if not rule_caller:
        return True
    if "dids" in rule_caller and caller.did not in rule_caller["dids"]:
        return False
    if "realms" in rule_caller and caller.realm not in rule_caller["realms"]:
        return False
    if "min_cert_level" in rule_caller:
        if CERT_ORDER[caller.cert_level] < CERT_ORDER[rule_caller["min_cert_level"]]:
            return False
    if "same_realm" in rule_caller and bool(caller.same_realm) != bool(rule_caller["same_realm"]):
        return False
    if "owner_claims" in rule_caller and not _claims_match(rule_caller["owner_claims"], caller.owner_claims):
        return False
    return True


def _skills_cover(rule_skills: list | None, scopes: list[str]) -> bool:
    if not rule_skills:
        return True
    if "*" in rule_skills:
        return True
    return set(scopes) <= set(rule_skills)


def evaluate(policy: dict, caller: CallerContext, scopes: list[str]) -> Decision:
    """Evaluate a local-mode intake policy. First matching rule wins (protocol.md §7.1)."""
    if policy.get("mode") != "local":
        raise ValueError("evaluate() handles local policies only; external mode goes through PolicyEvaluator SPI")
    for i, rule in enumerate(policy.get("rules", [])):
        if _caller_matches(rule.get("caller"), caller) and _skills_cover(rule.get("skills"), scopes):
            conditions = dict(rule.get("limits", {}))
            conditions["require_human_approval"] = bool(rule.get("require_human_approval", False))
            return Decision(rule["effect"], i, conditions)
    return Decision(policy["default"], None)
