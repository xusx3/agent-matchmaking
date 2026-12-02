"""Event notifications (protocol.md §5.4): SSE stream + webhook subscriptions.

Visibility is enforced per subscriber inside the notifier hub — events about
invisible agents are never delivered (existence must not leak).
"""
import asyncio
import json
import secrets
import time
import uuid

from fastapi import APIRouter, Request
from fastapi.responses import StreamingResponse

from ..builtin.notifier import EVENT_TYPES
from ..core.errors import MatchmakingError
from .app import MatchmakingContext, ctx_of
from .routes_discovery import _discovery_viewer

router = APIRouter()


def _ctx(request: Request) -> MatchmakingContext:
    ctx = ctx_of(request)
    if not ctx.config.notifier_enabled:
        raise MatchmakingError("notifier_not_supported", "notifier is not enabled on this realm")
    return ctx


def _require_viewer(ctx, request):
    viewer = _discovery_viewer(ctx, request)
    if viewer is None:
        raise MatchmakingError("invalid_client", "Bearer token required for subscription management")
    return viewer


def _snapshot(viewer) -> dict:
    return {"kind": viewer.kind, "did": viewer.did, "realm": viewer.realm,
            "owner_claims": viewer.owner_claims}


@router.get("/v1/events")
async def events_stream(request: Request, event: str | None = None):
    ctx = _ctx(request)
    viewer = _discovery_viewer(ctx, request)
    events_filter = None
    if event:
        events_filter = set(event.split(","))
        if not events_filter <= EVENT_TYPES:
            raise MatchmakingError("invalid_query", f"event values must be in {sorted(EVENT_TYPES)}")
    queue = ctx.notifier.attach_sse(viewer, events_filter)

    async def stream():
        try:
            yield "retry: 3000\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    evt = await asyncio.wait_for(queue.get(), timeout=15)
                    yield f"data: {json.dumps(evt, ensure_ascii=False)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            ctx.notifier.detach_sse(queue)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/v1/subscriptions")
async def create_subscription(request: Request):
    ctx = _ctx(request)
    viewer = _require_viewer(ctx, request)
    body = await request.json()
    url = body.get("url", "")
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        raise MatchmakingError("invalid_query", "url must be an http(s) URL")
    events = body.get("events") or []
    if not isinstance(events, list) or not set(events) <= EVENT_TYPES:
        raise MatchmakingError("invalid_query", f"events must be a subset of {sorted(EVENT_TYPES)}")
    secret = body.get("secret") or secrets.token_hex(32)
    sub = {
        "subscription_id": uuid.uuid4().hex,
        "url": url, "events": events, "secret": secret,
        "subscriber": _snapshot(viewer), "created_at": int(time.time()),
    }
    ctx.store.put_subscription(sub)
    return {"subscription_id": sub["subscription_id"], "url": url, "events": events, "secret": secret}


@router.get("/v1/subscriptions")
async def list_subscriptions(request: Request):
    ctx = _ctx(request)
    viewer = _require_viewer(ctx, request)
    mine = [
        {"subscription_id": s["subscription_id"], "url": s["url"],
         "events": s["events"], "created_at": s["created_at"]}
        for s in ctx.store.list_subscriptions()
        if s["subscriber"].get("did") == viewer.did and s["subscriber"].get("kind") == viewer.kind
    ]
    return {"items": mine}


@router.delete("/v1/subscriptions/{subscription_id}")
async def delete_subscription(subscription_id: str, request: Request):
    ctx = _ctx(request)
    viewer = _require_viewer(ctx, request)
    sub = ctx.store.get_subscription(subscription_id)
    if (sub is None or sub["subscriber"].get("did") != viewer.did
            or sub["subscriber"].get("kind") != viewer.kind):
        raise MatchmakingError("subscription_not_found", subscription_id)  # 404, never leak others' subs
    ctx.store.delete_subscription(subscription_id)
    return {"subscription_id": subscription_id, "deleted": True}
