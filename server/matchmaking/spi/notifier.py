"""Notifier SPI (spec/spi.md §8). emit MUST be non-blocking; visibility filtering
per subscriber is mandatory (protocol.md §5.4)."""
from abc import ABC, abstractmethod


class Notifier(ABC):
    @abstractmethod
    def emit(self, event: dict, visibility: dict, owner_claims: dict) -> None:
        """event: notification_event; visibility/owner_claims: the target agent's."""


class NullNotifier(Notifier):
    def emit(self, event: dict, visibility: dict, owner_claims: dict) -> None:
        pass
