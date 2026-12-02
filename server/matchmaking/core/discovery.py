"""Discovery orchestration (protocol.md §5): the MANDATORY visibility/expiry/revocation
filter layer above every SearchBackend, plus the shared keyset-cursor codec."""
import base64
import json

from ..spi.search import IndexedCard
from ..spi.store import AgentRecord
from .visibility import ViewerCtx, viewer_admits

CERT_ORDER = ["L0", "L1", "L2", "L3"]


def encode_cursor(updated_at: int, did: str) -> str:
    return base64.urlsafe_b64encode(json.dumps([updated_at, did]).encode()).decode().rstrip("=")


def decode_cursor(cursor: str) -> tuple[int, str]:
    pad = "=" * (-len(cursor) % 4)
    ts, did = json.loads(base64.urlsafe_b64decode(cursor + pad))
    return int(ts), str(did)


def indexed_from_record(record: AgentRecord) -> IndexedCard:
    card = record.card
    matchmaking = card["matchmaking"]
    att = record.attestation["attestation"]
    owner_claims = att.get("owner", {}).get("claims") or matchmaking["owner"].get("claims", {})
    return IndexedCard(
        did=record.did,
        realm=matchmaking["did"].split(":")[2],
        name=card["name"],
        description=card.get("description", "")[:512],
        form=matchmaking["form"],
        cert_level=att["cert_level"],
        skills=[
            {"id": s["id"], "name": s["name"], **({"tags": s["tags"]} if s.get("tags") else {})}
            for s in card.get("skills", [])
        ],
        visibility=matchmaking["visibility"],
        owner_claims=owner_claims,
        updated_at=max(record.last_heartbeat, record.registered_at),
        ttl_seconds=int(matchmaking.get("ttl_seconds", 604800)),
    )


def run_search(backend, store, config, query: dict, viewer: ViewerCtx | None, now: int) -> dict:
    """Fetch candidate pages from the backend, re-check every hit against the Store
    (visibility §5.3, expiry §4.3, revocation, verified-listing gate) and refill until
    `limit` visible items are collected or candidates are exhausted."""
    limit = int(query.get("limit", 20))
    items: list[dict] = []
    cursor = query.get("cursor")
    next_cursor = None
    for _ in range(25):  # bounded overfetch; a page of all-invisible agents must not loop forever
        page = backend.search({**query, "cursor": cursor, "limit": limit}, viewer)
        candidates = page["items"]
        for hit in candidates:
            hit = dict(hit)
            opaque = hit.pop("_cursor", None)
            cursor = opaque if opaque is not None else encode_cursor(hit["updated_at"], hit["did"])
            record = store.get_card(hit["did"])
            if record is None or record.revoked or record.is_expired(now):
                continue
            if config.require_verified_for_listing and record.attestation["attestation"]["cert_level"] == "L0":
                continue
            target_claims = (
                record.attestation["attestation"].get("owner", {}).get("claims")
                or record.card["matchmaking"]["owner"].get("claims", {})
            )
            if not viewer_admits(record.card["matchmaking"]["visibility"], target_claims, viewer, config.org_claim_key):
                continue
            items.append(hit)
            if len(items) >= limit:
                return {"items": items, "next_cursor": cursor}
        if len(candidates) < limit:
            return {"items": items, "next_cursor": None}
        next_cursor = cursor
    return {"items": items, "next_cursor": next_cursor}
