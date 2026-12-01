"""Visibility filtering (protocol.md §5.3) — enforced by the core above every SearchBackend."""
from dataclasses import dataclass, field

from .policy import _claims_match


@dataclass(frozen=True)
class ViewerCtx:
    """An authenticated viewer. kind: 'agent' (assertion/token sub is a DID) or 'owner' (owner token)."""

    kind: str
    did: str | None = None
    realm: str | None = None
    owner_claims: dict = field(default_factory=dict)


def viewer_admits(
    visibility: dict,
    target_owner_claims: dict,
    viewer: ViewerCtx | None,
    org_claim_key: str = "groups",
) -> bool:
    mode = visibility.get("mode", "public")
    if mode == "public":
        return True
    if viewer is None:
        return False
    if mode == "authenticated":
        return True
    allow = visibility.get("allow", {}) or {}
    if mode == "allowlist":
        if viewer.did and viewer.did in allow.get("dids", []):
            return True
        if viewer.realm and viewer.realm in allow.get("realms", []):
            return True
        if allow.get("owner_claims") and viewer.owner_claims:
            return _claims_match(allow["owner_claims"], viewer.owner_claims)
        return False
    if mode == "org":
        if not viewer.owner_claims or org_claim_key not in viewer.owner_claims:
            return False
        return _claims_match(
            {org_claim_key: target_owner_claims.get(org_claim_key, [])},
            viewer.owner_claims,
        ) if org_claim_key in target_owner_claims else False
    return False
