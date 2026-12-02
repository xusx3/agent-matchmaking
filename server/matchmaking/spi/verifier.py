"""IdentityVerifier SPI (spec/spi.md §1): proves who owns an agent (L0 → L1)."""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field


@dataclass
class Challenge:
    challenge_id: str
    method: str
    did: str
    owner_type: str  # person | org
    expires_at: int
    params: dict = field(default_factory=dict)  # client-visible (e.g. masked email)
    secret: dict = field(default_factory=dict)  # server-side only (OTP hash, nonce); never returned to clients


@dataclass
class VerifierResult:
    claims: dict  # provider-agnostic owner claims; MUST include "sub"


class IdentityVerifier(ABC):
    name: str = ""

    @abstractmethod
    def begin(self, did: str, owner_type: str, params: dict, now: int) -> Challenge:
        """Start a verification session. Raise MatchmakingError('verification_failed', ...) on bad params."""

    @abstractmethod
    def complete(self, challenge: Challenge, response: dict, now: int) -> VerifierResult:
        """Validate proof. Raise MatchmakingError('challenge_expired'|'verification_failed', ...)."""
