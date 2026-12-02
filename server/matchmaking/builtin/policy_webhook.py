"""http-webhook PolicyEvaluator (spec/spi.md §2, protocol.md §7.3)."""
import httpx

from ..core.errors import MatchmakingError
from ..core.signing import POLICY_JWS_TYP, detached_jws_verify, jwk_to_raw
from ..spi.policy_evaluator import PolicyEvaluator


class HttpWebhookEvaluator(PolicyEvaluator):
    def __init__(self, transport: httpx.BaseTransport | None = None, default_timeout_ms: int = 2000):
        self._transport = transport
        self._default_timeout_ms = default_timeout_ms

    def decide(self, request: dict, callee_card: dict) -> dict | None:
        intake = callee_card["matchmaking"]["intake"]
        endpoint = intake["policy_endpoint"]
        timeout_ms = intake.get("timeout_ms", self._default_timeout_ms)
        try:
            with httpx.Client(transport=self._transport, timeout=timeout_ms / 1000, trust_env=False) as client:
                resp = client.post(endpoint, json=request)
                resp.raise_for_status()
                data = resp.json()
        except Exception:
            return None  # unreachable → caller applies intake.on_unreachable

        if not isinstance(data, dict) or data.get("request_id") != request["request_id"]:
            raise MatchmakingError("policy_denied", "external decision request_id mismatch")
        pk_raw = jwk_to_raw(callee_card["matchmaking"]["public_key"])
        payload = {k: v for k, v in data.items() if k != "signature"}
        try:
            detached_jws_verify(
                str(data.get("signature", "")), payload, pk_raw, POLICY_JWS_TYP,
                kid=callee_card["matchmaking"]["did"],
            )
        except MatchmakingError as e:
            # An unverifiable decision must never be honored (protocol.md §7.3).
            raise MatchmakingError("policy_denied", f"external decision signature invalid: {e.detail}") from e
        return payload
