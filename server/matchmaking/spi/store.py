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
    owner_key: str | None = None  # set after owner verification (protocol.md §9.1)

    def is_expired(self, now: int) -> bool:
        ttl = int(self.card.get("matchmaking", {}).get("ttl_seconds", 604800))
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

    @abstractmethod
    def put_challenge(self, challenge: dict) -> None:
        """Persist an IdentityVerifier challenge (dataclasses.asdict of spi.verifier.Challenge)."""

    @abstractmethod
    def take_challenge(self, challenge_id: str, now: int) -> dict | None:
        """Single-use retrieval; removes the row. Returns None if unknown or expired."""

    @abstractmethod
    def update_verification(self, did: str, attestation: dict, owner_key: str) -> bool:
        """Promote to L1: replace attestation envelope and record the owner key."""

    # -- relay store-and-forward (protocol.md §8.1) -------------------------
    @abstractmethod
    def put_relay_task(self, task: dict) -> None:
        """task: {task_id, did, payload, status, result, created_at, expires_at}."""

    @abstractmethod
    def get_relay_task(self, task_id: str) -> dict | None: ...

    @abstractmethod
    def update_relay_task(self, task_id: str, status: str, result: dict | None) -> bool: ...

    @abstractmethod
    def list_pending_relay_tasks(self, did: str, now: int) -> list[dict]:
        """status=submitted and unexpired, ordered by created_at."""

    # -- notifier subscriptions (protocol.md §5.4) --------------------------
    @abstractmethod
    def put_subscription(self, sub: dict) -> None:
        """sub: {subscription_id, url, events, secret, subscriber, created_at}."""

    @abstractmethod
    def get_subscription(self, subscription_id: str) -> dict | None: ...

    @abstractmethod
    def list_subscriptions(self) -> list[dict]: ...

    @abstractmethod
    def delete_subscription(self, subscription_id: str) -> bool: ...

    @abstractmethod
    def iter_agent_records(self):
        """Yield all AgentRecords (expiry sweeper)."""
