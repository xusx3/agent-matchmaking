"""SearchBackend SPI (spec/spi.md §6).

The visibility filter of protocol.md §5.3 is enforced by the core ABOVE this SPI
(core/discovery.py). Backends receive a ViewerContext only for cheap pre-filtering
and MUST NOT be the sole enforcement point.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class IndexedCard:
    """Visibility-filterable projection of a card (spec/spi.md §6)."""

    did: str
    realm: str
    name: str
    description: str
    form: str
    cert_level: str
    skills: list[dict]  # [{id, name, tags?}]
    visibility: dict
    owner_claims: dict
    updated_at: int
    ttl_seconds: int = 604800


class SearchBackend(ABC):
    @abstractmethod
    def index(self, entry: IndexedCard) -> None: ...

    @abstractmethod
    def remove(self, did: str) -> None: ...

    @abstractmethod
    def search(self, query: dict, viewer) -> dict:
        """query: search_filter_query (spi-payloads schema).
        Returns {"items": [search_hit...], "next_cursor": str | None}.
        Ordering MUST be deterministic: updated_at DESC, did ASC (keyset cursor),
        unless the query asks for sort=relevance and the backend supports it —
        then hits MAY carry an opaque per-hit "_cursor" the core paginates by."""

    def get_rows(self, dids: list[str]) -> list[dict]:
        """Point lookup of search_hit rows by did. Required for sort=relevance
        (the semantic-hybrid backend fetches fused pages through it)."""
        raise NotImplementedError(f"{type(self).__name__} does not support get_rows")