"""SDK notification client: events() SSE generator + subscription management."""
import socket
import threading
import time

import httpx
import pytest
import uvicorn

from matchmaking.api.app import create_app
from matchmaking.config import ServerConfig
from matchmaking_sdk import AgentIdentity, MatchmakingClient, build_card

REALM = "events.matchmaking.local"


@pytest.fixture()
def realm():
    config = ServerConfig(realm_id=REALM, realm_key_seed=bytes(range(32)),
                          notifier_enabled=True, notifier_sweep_seconds=3600)
    app = create_app(config)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    base = f"http://127.0.0.1:{port}"
    yield app, base
    server.should_exit = True
    thread.join(5)


def make_client(base):
    identity = AgentIdentity.generate()
    http = httpx.Client(base_url=base, timeout=10, trust_env=False)
    client = MatchmakingClient(base, identity, http=http)
    client.register(build_card(identity, REALM, "events-client", "https://x.test/a2a",
                               [{"id": "assist", "name": "Assist"}]))
    return client


def test_events_stream_and_subscriptions(realm):
    app, base = realm
    watcher = make_client(base)
    token = watcher.viewer_token()

    received = []
    stop = threading.Event()

    def consume():
        try:
            for event in watcher.events(token=token):
                received.append(event)
                if stop.is_set():
                    return
        except Exception:
            pass

    t = threading.Thread(target=consume, daemon=True)
    t.start()
    hub = app.state.matchmaking.notifier
    deadline = time.time() + 5
    while not hub._sse and time.time() < deadline:
        time.sleep(0.05)
    assert hub._sse

    watched = make_client(base)
    did = watched._did
    deadline = time.time() + 5
    while not any(e["did"] == did for e in received) and time.time() < deadline:
        time.sleep(0.05)
    assert any(e["did"] == did and e["event"] == "agent_registered" for e in received)
    stop.set()

    sub = watcher.create_subscription("https://hook.test/x", token, events=["agent_revoked"])
    assert sub["secret"]
    mine = watcher.list_subscriptions(token)["items"]
    assert [s["subscription_id"] for s in mine] == [sub["subscription_id"]]
    assert watcher.delete_subscription(sub["subscription_id"], token)["deleted"] is True
    assert watcher.list_subscriptions(token)["items"] == []
