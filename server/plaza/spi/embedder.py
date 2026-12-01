"""Embedder SPI (spec/spi.md §9): text -> vectors for relevance search.

Only vectors stored under the same `model` are compared; changing the model
invalidates previous vectors (re-index by re-registering cards).
"""
from abc import ABC, abstractmethod


class Embedder(ABC):
    model: str = ""

    @abstractmethod
    def embed(self, texts: list[str]) -> list[list[float]]:
        """Return one vector per input text. Implementations MUST bound their latency."""
