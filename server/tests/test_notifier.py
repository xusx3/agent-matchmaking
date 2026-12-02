"""Notifier (protocol.md §5.4): SSE, HMAC webhooks, per-subscriber visibility, sweeper."""
import hashlib
import hmac
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import httpx
import pytest
import uvicorn

from matchmaking.api.app import create_app
from matchmaking.builtin.audit_sinks import InMemoryAuditSink
from matchmaking.core.jwt import make_client_assertion
from tests.helpers import REALM_URI, get_token, make_agent, realm_config, register


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_realm(config, audit=None):
    app = create_app(config, audit=audit)
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started
    base = f"http://127.0.0.1:{port}"
    http = httpx.Client(base_url=base, timeout=10, trust_env=False)
    return SimpleNamespace(app=app, server=server, thread=thread, base=base, http=http)


def stop_realm(e):
    e.server.should_exit = True
    e.thread.join(5)
    e.http.close()


@pytest.fixture()
def env():
    e = start_realm(realm_config(notifier_enabled=True, notifier_sweep_seconds=3600))
    yield e
    stop_realm(e)


def sse_collector(base, token, out, stop):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    while not stop.is_set():
        try:
            with httpx.Client(trust_env=False, timeout=httpx.Timeout(5, read=2.0)) as c:
                with c.stream("GET", f"{base}/v1/events", headers=headers) as r:
                    for line in r.iter_lines():
                        if stop.is_set():
                            return
                        if line.startswith("data: "):
                            out.append(json.loads(line[len("data: "):]))
        except httpx.ReadTimeout:
            continue
        except Exception:
            return


def wait_sse_attached(env, n=1):
    hub = env.app.state.matchmaking.notifier
    assert wait_for(lambda: len(hub._sse) >= n), "SSE connection not attached"
    time.sleep(0.1)


def wait_for(predicate, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


class WebhookReceiver:
    def __init__(self, fail_times=0):
        self.received = []
        self.fail_times = fail_times
        receiver = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                if len(receiver.received) < receiver.fail_times:
                    receiver.received.append(("fail", dict(self.headers), body))
                    self.send_response(500)
                    self.end_headers()
                    return
                receiver.received.append(("ok", dict(self.headers), body))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", free_port()), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/hook"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()


def viewer_token(e, name="subscriber"):
    sk, card = make_agent(name=name)
    register(e.http, card)
    return get_token(e.http, sk, card, REALM_URI, "matchmaking:discover").json()["access_token"], card


def test_sse_anonymous_public_only(env):
    out, stop = [], threading.Event()
    t = threading.Thread(target=sse_collector, args=(env.base, None, out, stop), daemon=True)
    t.start()
    wait_sse_attached(env)
    _, pub = make_agent(name="sse-public")
    register(env.http, pub)
    _, hidden = make_agent(name="sse-hidden", visibility={"mode": "authenticated"})
    register(env.http, hidden)
    assert wait_for(lambda: any(x["did"] == pub["matchmaking"]["did"] for x in out))
    time.sleep(0.5)
    assert not any(x["did"] == hidden["matchmaking"]["did"] for x in out)  # existence must not leak
    stop.set()
    t.join(3)


def test_sse_viewer_sees_authenticated(env):
    token, _ = viewer_token(env)
    out, stop = [], threading.Event()
    t = threading.Thread(target=sse_collector, args=(env.base, token, out, stop), daemon=True)
    t.start()
    wait_sse_attached(env)
    _, hidden = make_agent(name="sse-auth", visibility={"mode": "authenticated"})
    register(env.http, hidden)
    assert wait_for(lambda: any(x["did"] == hidden["matchmaking"]["did"] and x["event"] == "agent_registered" for x in out))
    stop.set()
    t.join(3)


def test_sse_event_filter(env):
    out2, stop2 = [], threading.Event()

    def filtered_collector():
        while not stop2.is_set():
            try:
                with httpx.Client(trust_env=False, timeout=httpx.Timeout(5, read=2.0)) as c:
                    with c.stream("GET", f"{env.base}/v1/events", params={"event": "agent_revoked"}) as r:
                        for line in r.iter_lines():
                            if stop2.is_set():
                                return
                            if line.startswith("data: "):
                                out2.append(json.loads(line[6:]))
            except httpx.ReadTimeout:
                continue
            except Exception:
                return

    t2 = threading.Thread(target=filtered_collector, daemon=True)
    t2.start()
    wait_sse_attached(env)
    _, card2 = make_agent(name="filtered2")
    register(env.http, card2)
    sk, card3 = make_agent(name="to-revoke")
    register(env.http, card3)
    did3 = card3["matchmaking"]["did"]
    env.http.delete(f"/v1/agents/{did3}", headers={"X-Client-Assertion": make_client_assertion(did3, REALM_URI, sk)})
    assert wait_for(lambda: any(x["did"] == did3 and x["event"] == "agent_revoked" for x in out2))
    assert not any(x["event"] == "agent_registered" for x in out2)
    stop2.set()
    t2.join(3)


def test_webhook_hmac_delivery_and_retry(env):
    token, _ = viewer_token(env)
    receiver = WebhookReceiver(fail_times=2)  # first two deliveries 500 → retry must succeed
    try:
        sub = env.http.post("/v1/subscriptions", json={"url": receiver.url, "events": ["agent_registered"]},
                            headers={"Authorization": f"Bearer {token}"}).json()
        assert sub["secret"]
        _, target = make_agent(name="webhook-target")
        register(env.http, target)
        assert wait_for(lambda: any(r[0] == "ok" for r in receiver.received), timeout=10)
        ok = [r for r in receiver.received if r[0] == "ok"][0]
        headers, body = ok[1], ok[2]
        event = json.loads(body)
        assert event["did"] == target["matchmaking"]["did"] and event["event"] == "agent_registered"
        ts = headers["X-Matchmaking-Timestamp"]
        expected = hmac.new(sub["secret"].encode(), f"{ts}.{body.decode()}".encode(), hashlib.sha256).hexdigest()
        assert headers["X-Matchmaking-Signature"] == f"v1={expected}"
        assert sum(1 for r in receiver.received if r[0] == "fail") == 2
    finally:
        receiver.stop()


def test_webhook_visibility_filter(env):
    token_a, card_a = viewer_token(env, "sub-a")
    receiver = WebhookReceiver()
    try:
        env.http.post("/v1/subscriptions", json={"url": receiver.url},
                      headers={"Authorization": f"Bearer {token_a}"})
        # target visible only to a different did
        _, other = make_agent(name="sub-b")
        register(env.http, other)
        _, target = make_agent(name="private-target",
                               visibility={"mode": "allowlist", "allow": {"dids": [other["matchmaking"]["did"]]}},
                               intake={"mode": "local", "default": "allow", "rules": []})
        register(env.http, target)
        time.sleep(1.0)
        assert not any(json.loads(r[2])["did"] == target["matchmaking"]["did"]
                       for r in receiver.received if r[0] == "ok")
    finally:
        receiver.stop()


def test_subscription_lifecycle_and_auth(env):
    token, card = viewer_token(env)
    headers = {"Authorization": f"Bearer {token}"}
    assert env.http.post("/v1/subscriptions", json={"url": "https://x.test/h"}).status_code == 401
    sub = env.http.post("/v1/subscriptions", json={"url": "https://x.test/h"}, headers=headers).json()
    mine = env.http.get("/v1/subscriptions", headers=headers).json()["items"]
    assert [s["subscription_id"] for s in mine] == [sub["subscription_id"]]
    assert "secret" not in mine[0]

    token2, _ = viewer_token(env, "intruder")
    headers2 = {"Authorization": f"Bearer {token2}"}
    assert env.http.delete(f"/v1/subscriptions/{sub['subscription_id']}", headers=headers2).status_code == 404
    assert env.http.delete(f"/v1/subscriptions/{sub['subscription_id']}", headers=headers).status_code == 200
    assert env.http.get("/v1/subscriptions", headers=headers).json()["items"] == []


def test_sweeper_expired_event_and_audit():
    audit = InMemoryAuditSink()
    e = start_realm(realm_config(notifier_enabled=True, notifier_sweep_seconds=0.2), audit=audit)
    try:
        out, stop = [], threading.Event()
        t = threading.Thread(target=sse_collector, args=(e.base, None, out, stop), daemon=True)
        t.start()
        wait_sse_attached(e)
        _, card = make_agent(name="expiring")
        register(e.http, card)
        did = card["matchmaking"]["did"]
        ctx = e.app.state.matchmaking
        old = int(time.time()) - card["matchmaking"]["ttl_seconds"] - 10
        ctx.store._conn.execute("UPDATE agents SET registered_at = ?, last_heartbeat = ? WHERE did = ?", (old, old, did))
        ctx.store._conn.commit()
        assert wait_for(lambda: any(x["did"] == did and x["event"] == "agent_expired" for x in out))
        assert any(a["event_type"] == "heartbeat.missed" and a["target_did"] == did for a in audit.events)
        stop.set()
        t.join(3)
    finally:
        stop_realm(e)


def test_notifier_disabled():
    e = start_realm(realm_config())
    try:
        assert e.http.get("/v1/events").status_code == 501
        assert e.http.post("/v1/subscriptions", json={"url": "https://x.test"}).status_code == 501
    finally:
        stop_realm(e)
