"""AuditSink SPI (spec/spi.md §7). emit MUST be non-blocking to the request path."""
from abc import ABC, abstractmethod


class AuditSink(ABC):
    @abstractmethod
    def emit(self, event: dict) -> None:
        """event: audit_event (spi-payloads schema)."""