"""CLI daemon: exec contract, key/state custody, real gateway calls, --once offline loop."""
import json
import socket
import sys
import threading
import time
from types import SimpleNamespace

import httpx
import pytest
import uvicorn

from matchmaking.api.app import create_app
from matchmaking.builtin.mail_senders import InMemoryMailSender
from matchmaking.config import ServerConfig
from matchmaking_daemon import CliDaemon
from matchmaking_sdk import AgentIdentity, MatchmakingClient, build_card, send_message

REALM = "daemon.matchmaking.local"
ALLOW_SAME_REALM = {"mode": "local", "default": "deny",
                    "rules": [{"effect": "allow", "caller": {"same_realm": True}, "skills": ["*"]}]}
TRANSLATE_SCRIPT = (
    "import json,sys; m=json.load(sys.stdin); "
    "t=' '.join(p['text'] for p in m['parts'] if p.get('kind')=='text'); "
    "d={'你好':'hello','世界':'world'}; "
    "print(' '.join(d.get(w,w) for w in t.split()))"
)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def realm():
    mail = InMemoryMailSender()
    config = ServerConfig(realm_id=REALM, realm_key_seed=bytes(range(32)),
                          relay_enabled=True, verifiers={"email-otp": {"type": "email-otp"}})
    app = create_app(config, mail_sender=mail)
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
    yield SimpleNamespace(app=app, mail=mail, base=base, http=http)
    server.should_exit = True
    thread.join(5)
    http.close()


def daemon_config(base, tmp_path, command=None):
    return {
        "realm_url": base, "realm_id": REALM, "name": "cli-translator",
        "skills": [{"id": "translate", "name": "Translate", "tags": ["nlp"]}],
        "owner_sub": "cli@example.test", "intake": ALLOW_SAME_REALM,
        "exec": {"command": command or [sys.executable, "-c", TRANSLATE_SCRIPT], "timeout_seconds": 10},
    }


def make_caller(base, http):
    identity = AgentIdentity.generate()
    client = MatchmakingClient(base, identity, http=http)
    card = build_card(identity, REALM, "caller", "https://caller.test/a2a",
                      [{"id": "orchestrate", "name": "Orchestrate"}])
    client.register(card)
    return client


def gateway_url(base, did):
    return f"{base}/v1/relay/{did}/a2a"


def post_a2a(http, url, body, token):
    return http.post(url, json=body, headers={"Authorization": f"Bearer {token}"})


def message_body(text):
    return {"jsonrpc": "2.0", "id": "m1", "method": "message/send",
            "params": {"message": {"role": "user", "parts": [{"kind": "text", "text": text}]}}}


# -- exec contract (no server needed) --------------------------------------

def test_exec_json_stdout(tmp_path):
    script = "import json; print(json.dumps({'kind':'message','parts':[{'kind':'text','text':'hi'}]}))"
    d = CliDaemon(daemon_config("http://unused", tmp_path, [sys.executable, "-c", script]), tmp_path)
    out = d.execute({"parts": []})
    assert out["parts"][0]["text"] == "hi"


def test_exec_plain_text_wrapped(tmp_path):
    d = CliDaemon(daemon_config("http://unused", tmp_path, [sys.executable, "-c", "print('plain answer')"]), tmp_path)
    out = d.execute({"parts": []})
    assert out["parts"][0]["text"] == "plain answer"


def test_exec_nonzero_exit(tmp_path):
    d = CliDaemon(daemon_config("http://unused", tmp_path,
                                [sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(3)"]), tmp_path)
    with pytest.raises(RuntimeError, match="exited 3"):
        d.execute({"parts": []})


def test_exec_timeout(tmp_path):
    cfg = daemon_config("http://unused", tmp_path, [sys.executable, "-c", "import time; time.sleep(5)"])
    cfg["exec"]["timeout_seconds"] = 0.5
    d = CliDaemon(cfg, tmp_path)
    with pytest.raises(RuntimeError, match="timeout"):
        d.execute({"parts": []})


# -- custody ----------------------------------------------------------------

def test_key_and_state_persistence(realm, tmp_path):
    cfg = daemon_config(realm.base, tmp_path)
    d1 = CliDaemon(cfg, tmp_path)
    d1.register()
    assert (tmp_path / "agent.key").exists()
    state = json.loads((tmp_path / "agent.state.json").read_text())
    assert state["card_hash"]

    d2 = CliDaemon(cfg, tmp_path)  # restart: same identity, update not re-register
    assert d2.did == d1.did
    out = d2.register()
    assert out["did"] == d1.did
    d1.stop(); d2.stop()


def test_email_verification_and_owner_token_revoke(realm, tmp_path):
    import re
    cfg = daemon_config(realm.base, tmp_path)
    d = CliDaemon(cfg, tmp_path)
    d.register()
    ch = d.begin_email_verification("cli@example.test")
    code = re.search(r"\b(\d{6})\b", realm.mail.outbox[-1][2]).group(1)
    out = d.complete_email_verification(ch["challenge_id"], "cli@example.test", code)
    assert out["cert_level"] == "L1"
    d.stop()

    restarted = CliDaemon(cfg, tmp_path)
    assert restarted.client.owner_token  # persisted
    resp = restarted.client.revoke()  # uses persisted owner token, no agent key needed
    assert resp["did"] == restarted.did
    restarted.stop()


# -- real calls ---------------------------------------------------------------

def test_online_call_through_gateway(realm, tmp_path):
    d = CliDaemon(daemon_config(realm.base, tmp_path), tmp_path)
    d.start()
    try:
        caller = make_caller(realm.base, realm.http)
        hits = caller.search(token=caller.viewer_token(), skill="translate")["items"]
        assert [h["did"] for h in hits] == [d.did]
        assert hits[0]["form"] == "cli"
        token = caller.access_token(d.did, ["translate"])
        result = send_message(gateway_url(realm.base, d.did), token, "你好 世界",
                              skill="translate", http=realm.http)
        assert result["parts"][0]["text"] == "hello world"
    finally:
        d.stop()


def test_once_processes_offline_tasks(realm, tmp_path):
    cfg = daemon_config(realm.base, tmp_path)
    # register the daemon identity first (card must exist), but keep it offline
    offline = CliDaemon(cfg, tmp_path)
    offline.register()
    offline.stop()

    caller = make_caller(realm.base, realm.http)
    token = caller.access_token(offline.did, ["translate"])
    resp = post_a2a(realm.http, gateway_url(realm.base, offline.did), message_body("你好 世界"), token)
    task_id = resp.json()["result"]["id"]
    assert resp.json()["result"]["status"]["state"] == "submitted"

    worker = CliDaemon(cfg, tmp_path)
    t = threading.Thread(target=lambda: worker.run(once=True))
    t.start()
    state = "submitted"
    for _ in range(100):
        poll = caller.access_token(offline.did, ["translate"])
        got = post_a2a(realm.http, gateway_url(realm.base, offline.did),
                       {"jsonrpc": "2.0", "id": "p", "method": "tasks/get", "params": {"id": task_id}}, poll)
        state = got.json()["result"]["status"]["state"]
        if state == "completed":
            break
        time.sleep(0.1)
    t.join(10)
    assert state == "completed"
    assert got.json()["result"]["result"]["parts"][0]["text"] == "hello world"
