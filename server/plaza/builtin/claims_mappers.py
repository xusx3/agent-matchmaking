from ..spi.claims_mapper import ClaimsMapper

DEFAULT_KEYS = ("sub", "groups", "email")


class KeyFilterMapper(ClaimsMapper):
    """Copies an allowlisted key set from owner claims into tokens ('passthrough'/'allowlist' types)."""

    def __init__(self, keys=DEFAULT_KEYS):
        self._keys = tuple(keys)

    def map(self, owner_claims: dict, callee_did: str, scopes: list[str]) -> dict:
        return {k: v for k, v in owner_claims.items() if k in self._keys}
