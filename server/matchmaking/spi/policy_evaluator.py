"""PolicyEvaluator SPI (spec/spi.md §2): external intake decisions (enterprise IAM / OPA)."""
from abc import ABC, abstractmethod


class PolicyEvaluator(ABC):
    @abstractmethod
    def decide(self, request: dict, callee_card: dict) -> dict | None:
        """POST an external_policy_request to the callee's policy_endpoint.

        Returns the verified external_policy_response payload (minus 'signature'),
        or None when the endpoint is unreachable/errored (caller applies
        intake.on_unreachable). MUST verify the callee-key signature (§7.3) and
        raise MatchmakingError('policy_denied', ...) when it is invalid.
        """
