"""ClaimsMapper SPI (spec/spi.md §3): filter/enrich owner claims copied into tokens."""
from abc import ABC, abstractmethod


class ClaimsMapper(ABC):
    @abstractmethod
    def map(self, owner_claims: dict, callee_did: str, scopes: list[str]) -> dict:
        """Return the claims subset for the token. MUST NOT alter sub/did/cert_level (core-owned)."""
