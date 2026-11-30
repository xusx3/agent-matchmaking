"""Store SPI (spec/spi.md §5). All timestamps are unix seconds passed in explicitly (no hidden clock)."""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class AgentRecord:
    did: str
    card: dict
    attestation: dict  # {"attestation": {...}, "signature": "<detached JWS by realm key>"}
    card_hash: str
    registered_at: int
    last_heartbeat: int
    revoked: bool = False
    revoked_at: int | None = None
    revoke_reason: str | None = None

    def is_expired(self, now: int) -> bool:
        ttl = int(self.card.get("plaza", {}).get("ttl_seconds", 604800))
        return (now - max(self.last_heartbeat, self.registered_at)) > ttl


@dataclass
class Revocation:
    did: str
    revoked_at: int
    reason: str | None = None


class Store(ABC):
    @abstractmethod
    def put_card(self, record: AgentRecord) -> None: ...

    @abstractmethod
    def get_card(self, did: str) -> AgentRecord | None: ...

    @abstractmethod
    def heartbeat(self, did: str, ts: int) -> bool:
        """Update last_heartbeat; False if unknown or revoked."""

    @abstractmethod
    def revoke(self, did: str, reason: str | None, now: int) -> bool: ...

    @abstractmethod
    def list_revocations(self, since: int) -> list[Revocation]: ...

    @abstractmethod
    def jti_seen(self, jti: str, now: int) -> bool: ...

    @abstractmethod
    def jti_mark(self, jti: str, now: int, ttl_seconds: int) -> None: ...

    @abstractmethod
    def rate_bucket(self, key: str, rate: str) -> bool:
        """Token bucket for rate strings like '100/h'. True if a token was consumed."""
