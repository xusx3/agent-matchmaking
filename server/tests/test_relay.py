"""Relay gateway (protocol.md §8.1) over REAL HTTP/WS (uvicorn + websockets sync client).

Note: every gateway request consumes the access-token jti (§6.3 300s window),
so each call needs a freshly issued token — exactly what the spec prescribes.
"""
import json
import socket
import threading
import time
import uuid
from types import SimpleNamespace

import httpx
import pytest
import uvicorn
from websockets.exceptions import ConnectionClosed
from websockets.sync.client import connect as ws_connect

from matchmaking.api.app import create_app
from matchmaking.core.jwt import make_client_assertion
from tests.helpers import REALM_URI, get_token, make_agent, realm_config, register, token_form

ALLOW_ALL = {"mode": "local", "default": "allow", "rules": []}


def a2a_body(text="hi", skill=None):
    return {
        "jsonrpc": "2.0", "id": uuid.uuid4().hex, "method": "message/send",
        "params": {"message": {"role": "user", "parts": [{"kind": "text", "text": text}],
                               **({"metadata": {"skill": skill}} if skill else {})}},
    }


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_realm(config):
    app = create_app(config)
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
    return SimpleNamespace(app=app, server=server, thread=thread, base=base, http=http,
                           ws_url=f"ws://127.0.0.1:{port}/v1/relay/connect")


def stop_realm(env):
    env.server.should_exit = True
    env.thread.join(5)
    env.http.close()


@pytest.fixture()
def env():
    e = start_realm(realm_config(relay_enabled=True))
    sk_c, callee = make_agent(name="relay-callee", endpoint_mode="relay", intake=ALLOW_ALL)
    register(e.http, callee)
    sk_a, caller = make_agent(name="caller")
    register(e.http, caller)
    e.sk_c, e.callee, e.sk_a, e.caller = sk_c, callee, sk_a, caller
    e.did = callee["matchmaking"]["did"]
    yield e
    stop_realm(e)


def fresh_token(e):
    return get_token(e.http, e.sk_a, e.caller, e.did, "skill:translate").json()["access_token"]


def post_a2a(e, body, token=None):
    return e.http.post(f"/v1/relay/{e.did}/a2a", json=body,
                       headers={"Authorization": f"Bearer {token or fresh_token(e)}"})


def hello(e, assertion=None):
    ws = ws_connect(e.ws_url)
    ws.send(json.dumps({"type": "hello",
                        "assertion": assertion or make_client_assertion(e.did, REALM_URI, e.sk_c)}))
    return ws


def test_relay_callee_gets_token(env):
    assert fresh_token(env)  # was 501 relay_not_supported in Phase 1


def test_online_routing_transparent(env):
    with hello(env) as ws:
        assert json.loads(ws.recv())["type"] == "welcome"
        token = fresh_token(env)
        out = {}

        def call():
            out["resp"] = post_a2a(env, a2a_body("你好"), token)

        t = threading.Thread(target=call)
        t.start()
        req = json.loads(ws.recv())
        assert req["type"] == "request"
        assert req["payload"]["params"]["message"]["parts"][0]["text"] == "你好"
        ws.send(json.dumps({"type": "response", "request_id": req["request_id"],
                            "payload": {"jsonrpc": "2.0", "id": req["payload"]["id"],
                                        "result": {"echo": "你好"}}}))
        t.join(5)
        assert out["resp"].status_code == 200
        assert out["resp"].json()["result"] == {"echo": "你好"}


def test_offline_store_and_forward(env):
    resp = post_a2a(env, a2a_body("offline task"))
    assert resp.status_code == 200
    task = resp.json()["result"]
    assert task["status"]["state"] == "submitted"
    task_id = task["id"]

    got = post_a2a(env, {"jsonrpc": "2.0", "id": "g1", "method": "tasks/get", "params": {"id": task_id}})
    assert got.json()["result"]["status"]["state"] == "submitted"

    with hello(env) as ws:
        welcome = json.loads(ws.recv())
        assert welcome["pending_tasks"] == 1
        delivery = json.loads(ws.recv())
        assert delivery["type"] == "task" and delivery["task_id"] == task_id
        ws.send(json.dumps({"type": "task_result", "task_id": task_id,
                            "payload": {"jsonrpc": "2.0", "id": delivery["payload"]["id"],
                                        "result": {"answer": 42}}}))
        time.sleep(0.3)  # let the server loop persist the result

    got = post_a2a(env, {"jsonrpc": "2.0", "id": "g2", "method": "tasks/get", "params": {"id": task_id}})
    result = got.json()["result"]
    assert result["status"]["state"] == "completed"
    assert result["result"] == {"answer": 42}


def test_unknown_task(env):
    resp = post_a2a(env, {"jsonrpc": "2.0", "id": "g", "method": "tasks/get", "params": {"id": "nope"}})
    assert resp.status_code == 404
    assert resp.json()["type"] == "urn:agentmatchmaking:error:relay_task_not_found"


def test_wrong_audience_and_typ(env):
    sk_v, viewer = make_agent(name="viewer2")
    register(env.http, viewer)
    viewer_token = get_token(env.http, sk_v, viewer, REALM_URI, "matchmaking:discover").json()["access_token"]
    resp = post_a2a(env, a2a_body(), viewer_token)
    assert resp.status_code == 401

    _, other = make_agent(name="other-relay", endpoint_mode="relay", intake=ALLOW_ALL)
    register(env.http, other)
    other_token = get_token(env.http, sk_v, viewer, other["matchmaking"]["did"], "skill:translate").json()["access_token"]
    resp = post_a2a(env, a2a_body(), other_token)
    assert resp.status_code == 401  # aud bound to the other did


def test_token_jti_replay_window(env):
    token = fresh_token(env)
    assert post_a2a(env, a2a_body(), token).status_code == 200
    second = post_a2a(env, a2a_body(), token)
    assert second.status_code == 401
    assert "replayed" in second.json()["detail"]


def test_assertion_single_use_across_endpoints(env):
    form = token_form(env.sk_c, env.callee, REALM_URI, "matchmaking:discover")
    assert env.http.post("/v1/oauth/token", data=form).status_code == 200
    with pytest.raises(ConnectionClosed) as ei:
        with hello(env, assertion=form["subject_token"]) as ws:
            ws.recv()
    assert ei.value.rcvd.code == 4401


def test_connection_replacement(env):
    with hello(env) as ws1:
        assert json.loads(ws1.recv())["type"] == "welcome"
        with hello(env) as ws2:
            assert json.loads(ws2.recv())["type"] == "welcome"
            with pytest.raises(ConnectionClosed) as ei:
                ws1.recv()
            assert ei.value.rcvd.code == 4409


def test_relay_disabled():
    e = start_realm(realm_config())
    try:
        sk_c, callee = make_agent(name="relay-off", endpoint_mode="relay", intake=ALLOW_ALL)
        register(e.http, callee)
        sk_a, caller = make_agent(name="caller-off")
        register(e.http, caller)
        resp = get_token(e.http, sk_a, caller, callee["matchmaking"]["did"], "skill:translate")
        assert resp.status_code == 501
        with pytest.raises(ConnectionClosed) as ei:
            with ws_connect(e.ws_url) as ws:
                ws.recv()
        assert ei.value.rcvd.code == 4404
    finally:
        stop_realm(e)


def test_task_expiry(env):
    task_id = post_a2a(env, a2a_body()).json()["result"]["id"]
    ctx = env.app.state.matchmaking
    ctx.store._conn.execute("UPDATE relay_tasks SET expires_at = 1 WHERE task_id = ?", (task_id,))
    ctx.store._conn.commit()
    got = post_a2a(env, {"jsonrpc": "2.0", "id": "g", "method": "tasks/get", "params": {"id": task_id}})
    assert got.json()["result"]["status"]["state"] == "expired"


def test_payload_limit():
    e = start_realm(realm_config(relay_enabled=True, relay_max_payload_bytes=100))
    try:
        sk_c, callee = make_agent(name="small-relay", endpoint_mode="relay", intake=ALLOW_ALL)
        register(e.http, callee)
        sk_a, caller = make_agent(name="caller-small")
        register(e.http, caller)
        token = get_token(e.http, sk_a, caller, callee["matchmaking"]["did"], "skill:translate").json()["access_token"]
        resp = e.http.post(f"/v1/relay/{callee['matchmaking']['did']}/a2a", json=a2a_body("x" * 500),
                           headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 400
    finally:
        stop_realm(e)
