ERROR_REGISTRY = {
    # code: (http_status, title)
    "invalid_card": (400, "Card failed schema validation"),
    "invalid_card_signature": (400, "Card signature verification failed"),
    "did_key_mismatch": (400, "Card DID does not match its public key or this realm"),
    "card_conflict": (409, "Card update conflict (If-Match mismatch or missing)"),
    "agent_not_found": (404, "Agent not registered in this realm"),
    "agent_expired": (410, "Agent card expired (no heartbeat within ttl)"),
    "agent_revoked": (410, "Agent registration has been revoked"),
    "challenge_not_found": (404, "Verification challenge not found"),
    "challenge_expired": (410, "Verification challenge expired"),
    "verification_failed": (403, "Owner verification failed"),
    "policy_denied": (403, "Request denied by visibility or intake policy"),
    "invalid_scope": (400, "Requested scope not grantable"),
    "relay_not_supported": (501, "Relay endpoint mode is not supported in this phase"),
    "rate_limited": (429, "Rate limit exceeded"),
    "unsupported_realm": (400, "Card belongs to another realm; federation not enabled"),
    "invalid_assertion": (401, "Client assertion missing, malformed, or signature invalid"),
    "invalid_client": (401, "Client authentication failed"),
    "invalid_query": (400, "Discovery query parameters invalid"),
    "relay_task_not_found": (404, "Relay task unknown or purged"),
    "notifier_not_supported": (501, "Notifier is not enabled on this realm"),
    "subscription_not_found": (404, "Subscription unknown or not owned by the caller"),
}


class MatchmakingError(Exception):
    def __init__(self, code: str, detail: str = "", http_status: int | None = None):
        if code not in ERROR_REGISTRY:
            raise KeyError(f"unregistered error code: {code}")
        status, title = ERROR_REGISTRY[code]
        self.code = code
        self.title = title
        self.status = http_status or status
        self.detail = detail
        super().__init__(f"{code}: {detail or title}")

    def problem(self, instance: str = "") -> dict:
        body = {
            "type": f"urn:agentmatchmaking:error:{self.code}",
            "title": self.title,
            "status": self.status,
        }
        if self.detail:
            body["detail"] = self.detail
        if instance:
            body["instance"] = instance
        return body
