import hashlib
import re
import secrets

from ..core.errors import MatchmakingError
from ..spi.mail import MailSender
from ..spi.verifier import Challenge, IdentityVerifier, VerifierResult

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class EmailOtpVerifier(IdentityVerifier):
    name = "email-otp"

    def __init__(self, sender: MailSender, ttl_seconds: int = 600, digits: int = 6):
        self._sender = sender
        self._ttl = ttl_seconds
        self._digits = digits

    def begin(self, did: str, owner_type: str, params: dict, now: int) -> Challenge:
        email = (params or {}).get("email", "")
        if not EMAIL_RE.match(email):
            raise MatchmakingError("verification_failed", "params.email is required and must be a valid address")
        challenge_id = secrets.token_urlsafe(16)
        code = "".join(secrets.choice("0123456789") for _ in range(self._digits))
        self._sender.send(
            email,
            "[Agent Matchmaking] Verify your agent registration",
            f"Verification code for {did}: {code} (valid {self._ttl // 60} minutes)",
        )
        user, _, domain = email.partition("@")
        masked = (user[:1] + "***" if user else "***") + "@" + domain
        return Challenge(
            challenge_id=challenge_id,
            method=self.name,
            did=did,
            owner_type=owner_type,
            expires_at=now + self._ttl,
            params={"email_masked": masked},
            secret={"email": email, "code_hash": self._hash(challenge_id, code)},
        )

    def complete(self, challenge: Challenge, response: dict, now: int) -> VerifierResult:
        if now > challenge.expires_at:
            raise MatchmakingError("challenge_expired", challenge.challenge_id)
        email = (response or {}).get("email", "")
        code = str((response or {}).get("code", ""))
        if email != challenge.secret.get("email") or self._hash(challenge.challenge_id, code) != challenge.secret.get("code_hash"):
            raise MatchmakingError("verification_failed", "email/code mismatch")
        return VerifierResult(claims={"sub": email, "email": email, "iss": self.name})

    @staticmethod
    def _hash(challenge_id: str, code: str) -> str:
        return hashlib.sha256(f"{challenge_id}:{code}".encode("utf-8")).hexdigest()
