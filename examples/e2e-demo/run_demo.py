"""End-to-end demo: register → verify → discover → authorize → A2A call.

  python run_demo.py            # public-realm config (email-otp owner verification)
  python run_demo.py --sso      # enterprise config (OIDC SSO against a local fake IdP)
  python run_demo.py --mysql    # persist the realm in MySQL instead of SQLite

Everything runs over real HTTP on localhost: one matchmaking realm server, two
direct-mode agents with SDK-guarded A2A endpoints, and one caller CLI agent.
"""
import argparse
import base64
import json
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "sdk" / "python"))
sys.path.insert(0, str(REPO / "server"))

import httpx
import uvicorn
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from matchmaking.api.app import create_app
from matchmaking.builtin.mail_senders import InMemoryMailSender
from matchmaking.config import ServerConfig
from matchmaking_sdk import AgentIdentity, MatchmakingClient, RelayConnection, build_card, send_message, text_result

from agents import build_agent_app, summarize, translate

REALM = "demo.matchmaking.local"
CLIENT_ID = "matchmaking-demo"
INTAKE = {"mode": "local", "default": "deny", "rules": [
    {"effect": "allow", "caller": {"same_realm": True, "min_cert_level": "L1"}, "skills": ["*"]},
]}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve(app, port: int):
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    if not server.started:
        raise RuntimeError("server failed to start")
    return server, thread


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


class FakeIdP:
    """Minimal OIDC implicit-flow IdP: /jwks + /login?nonce=... → {"id_token": ...}."""

    def __init__(self, port: int):
        self.issuer = f"http://127.0.0.1:{port}"
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        nums = self._key.public_key().public_numbers()
        self.jwks = {"keys": [{
            "kty": "RSA", "kid": "demo-idp", "alg": "RS256", "use": "sig",
            "n": b64u(nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")),
            "e": b64u(nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")),
        }]}
        idp = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                u = urlparse(self.path)
                if u.path == "/jwks":
                    self._json(200, idp.jwks)
                elif u.path == "/login":
                    nonce = parse_qs(u.query).get("nonce", [""])[0]
                    self._json(200, {"id_token": idp.id_token(nonce)})
                else:
                    self._json(404, {"error": "not found"})

            def _json(self, status, obj):
                data = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def id_token(self, nonce: str) -> str:
        now = int(time.time())
        header = {"alg": "RS256", "kid": "demo-idp", "typ": "JWT"}
        claims = {
            "iss": self.issuer, "sub": "alice@corp.example", "aud": CLIENT_ID,
            "nonce": nonce, "iat": now, "exp": now + 600,
            "groups": ["team-a"], "email": "alice@corp.example",
        }
        signing_input = f"{b64u(json.dumps(header).encode())}.{b64u(json.dumps(claims).encode())}"
        sig = self._key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{signing_input}.{b64u(sig)}"

    def start(self):
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()


def verify_owner(client: MatchmakingClient, mode: str, mail: InMemoryMailSender, email: str, http: httpx.Client):
    if mode in ("public", "relay"):
        ch = client.verification_challenge("email-otp", {"email": email})
        code = re.search(r"\b(\d{6})\b", mail.outbox[-1][2]).group(1)
        return client.complete_verification(ch["challenge_id"], {"email": email, "code": code})
    ch = client.verification_challenge("corporate-sso")
    # the "browser" step: follow the SSO redirect; the fake IdP returns the id_token
    resp = http.get(ch["params"]["redirect_url"])
    resp.raise_for_status()
    return client.complete_verification(ch["challenge_id"], {"id_token": resp.json()["id_token"]})


def run(mode: str = "public", use_mysql: bool = False, log=print) -> dict:
    relay = mode == "relay"
    realm_port, tr_port, sum_port = free_port(), free_port(), free_port()
    base = f"http://127.0.0.1:{realm_port}"
    # trust_env=False: some environments ship a NO_PROXY this httpx build misparses
    http = httpx.Client(timeout=10, trust_env=False)
    servers, threads = [], []
    idp = None
    conn = None

    store_kw = {}
    if use_mysql:
        store_kw = dict(store_type="mysql", store_config={
            "host": "127.0.0.1", "port": 3306, "user": "root", "password": "123456", "database": "matchmaking"})

    if mode == "enterprise":
        idp = FakeIdP(free_port())
        idp.start()
        verifiers = {"corporate-sso": {"type": "oidc", "config": {
            "issuer": idp.issuer, "client_id": CLIENT_ID,
            "authorization_endpoint": f"{idp.issuer}/login",
            "jwks_url": f"{idp.issuer}/jwks",
            "claims_keys": ["sub", "groups", "email"],
        }}}
    else:
        verifiers = {"email-otp": {"type": "email-otp"}}

    mail = InMemoryMailSender()
    config = ServerConfig(realm_id=REALM, realm_key_seed=bytes(range(32)),
                          verifiers=verifiers, require_verified_for_listing=True,
                          relay_enabled=relay, **store_kw)
    realm_server, realm_thread = serve(create_app(config, mail_sender=mail), realm_port)
    servers.append(realm_server); threads.append(realm_thread)
    log(f"[realm]  {base}  (mode={mode}, store={'mysql' if use_mysql else 'sqlite'})")

    try:
        # 1. register three agents (two service callees + one CLI caller)
        specs = [
            ("translator", "service", [{"id": "translate", "name": "Translate", "tags": ["nlp"]}], "translator@demo.test"),
            ("summarizer", "service", [{"id": "summarize", "name": "Summarize", "tags": ["nlp"]}], "summarizer@demo.test"),
            ("caller-cli", "cli", [{"id": "orchestrate", "name": "Orchestrate"}], "alice@corp.example"),
        ]
        clients, dids = {}, {}
        for name, form, skills, owner in specs:
            identity = AgentIdentity.generate()
            client = MatchmakingClient(base, identity, http=http)
            if name == "translator" and relay:
                did = identity.did(REALM)
                url = f"{base}/v1/relay/{did}/a2a"
                card = build_card(identity, REALM, name, url, skills, form=form,
                                  endpoint_mode="relay", owner_sub=owner, intake=INTAKE)
            else:
                url = (f"http://127.0.0.1:{tr_port if name == 'translator' else sum_port}/a2a"
                       if form == "service" else "https://caller.demo.test/a2a")
                card = build_card(identity, REALM, name, url, skills, form=form,
                                  owner_sub=owner, intake=INTAKE if form == "service" else None)
            out = client.register(card)
            clients[name], dids[name] = client, card["matchmaking"]["did"]
            log(f"[register] {name} → {out['did']} ({out['cert_level']})")

        # 2. owner verification (email-otp or corporate SSO) → L1
        for name, _, _, owner in specs:
            out = verify_owner(clients[name], mode, mail, owner, http)
            log(f"[verify] {name} → {out['cert_level']} via {out['owner']['verified_by']['method']}")

        # 3. start callee endpoints: summarizer always HTTP; translator HTTP
        #    (direct) or an outbound-only relay connection (relay mode)
        for name, port, skill, handler in (("translator", tr_port, "translate", translate),
                                           ("summarizer", sum_port, "summarize", summarize)):
            if name == "translator" and relay:
                continue
            app = build_agent_app(dids[name], base, skill, handler, http=http)
            s, t = serve(app, port)
            servers.append(s); threads.append(t)
            log(f"[agent]  {name} listening on 127.0.0.1:{port}/a2a")

        caller = clients["caller-cli"]
        tr_url = f"{base}/v1/relay/{dids['translator']}/a2a" if relay else f"http://127.0.0.1:{tr_port}/a2a"

        # 4. discover → authorize → call (translate)
        viewer = caller.viewer_token()
        hits = caller.search(token=viewer, skill="translate")["items"]
        assert [h["did"] for h in hits] == [dids["translator"]], hits
        log(f"[discover] skill=translate → {hits[0]['name']} ({hits[0]['cert_level']})")

        token = caller.access_token(dids["translator"], ["translate"])
        if relay:
            # offline phase: translator not connected yet → store-and-forward
            offline = http.post(tr_url, json={
                "jsonrpc": "2.0", "id": "off1", "method": "message/send",
                "params": {"message": {"role": "user", "parts": [{"kind": "text", "text": "你好 世界"}],
                                       "metadata": {"skill": "translate"}}}},
                headers={"Authorization": f"Bearer {token}"})
            task_id = offline.json()["result"]["id"]
            assert offline.json()["result"]["status"]["state"] == "submitted"
            log(f"[relay]  offline message/send → task {task_id[:8]}… submitted")

            def tr_handler(message):
                text = next((p["text"] for p in message.get("parts", []) if p.get("kind") == "text"), "")
                return text_result(translate(text))

            conn = RelayConnection(base, clients["translator"].identity, dids["translator"], tr_handler).start()
            assert conn.wait_connected(10), conn.last_error
            log("[relay]  translator connected (outbound WS only); pending task delivered")
            state = "submitted"
            for _ in range(50):
                poll_token = caller.access_token(dids["translator"], ["translate"])
                got = http.post(tr_url, json={"jsonrpc": "2.0", "id": "poll", "method": "tasks/get",
                                              "params": {"id": task_id}},
                                headers={"Authorization": f"Bearer {poll_token}"})
                state = got.json()["result"]["status"]["state"]
                if state == "completed":
                    break
                time.sleep(0.1)
            assert state == "completed", state
            log("[relay]  tasks/get → completed (store-and-forward loop closed)")
            token = caller.access_token(dids["translator"], ["translate"])

        result = send_message(tr_url, token, "你好 世界", skill="translate", http=http)
        text = result["parts"][0]["text"]
        via = result.get("metadata", {}).get("caller", "relay-gateway")
        log(f"[a2a]    translate('你好 世界') → '{text}'  (caller={via})")
        assert text == "hello world", text

        # 5. second callee (summarize)
        hits = caller.search(token=viewer, skill="summarize")["items"]
        token = caller.access_token(dids["summarizer"], ["summarize"])
        long_text = "agent matchmaking lets every kind of agent register discover and call each other safely"
        result = send_message(f"http://127.0.0.1:{sum_port}/a2a", token, long_text, skill="summarize", http=http)
        summary = result["parts"][0]["text"]
        log(f"[a2a]    summarize(...) → '{summary}'")
        assert summary.startswith("agent matchmaking lets every kind of agent") and summary.endswith("…")

        # 6. negative path: calling without a token must fail (callee guard / gateway)
        resp = http.post(tr_url, json={
            "jsonrpc": "2.0", "id": "x", "method": "message/send",
            "params": {"message": {"role": "user", "parts": [{"kind": "text", "text": "hi"}]}}})
        assert resp.status_code == 401, resp.status_code
        log("[guard]  unauthenticated A2A call → 401 (as required)")

        out = {"translate": text, "summary": summary, "mode": mode,
               "translator_did": dids["translator"], "caller_did": dids["caller-cli"]}
        if mode == "enterprise":
            from matchmaking_sdk import crypto
            claims = crypto.jwt_decode_unverified(token)[1]
            assert claims.get("owner_claims", {}).get("groups") == ["team-a"], claims
            out["sso_groups"] = claims["owner_claims"]["groups"]
            log(f"[sso]    IdP groups flowed into the access token: {out['sso_groups']}")
        log("[done]   full loop verified OK")
        return out
    finally:
        if conn:
            conn.stop()
        for s in servers:
            s.should_exit = True
        for t in threads:
            t.join(timeout=5)
        if idp:
            idp.stop()
        http.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sso", action="store_true", help="enterprise mode: OIDC SSO owner verification")
    parser.add_argument("--relay", action="store_true", help="translator runs in relay mode (outbound WS only)")
    parser.add_argument("--mysql", action="store_true", help="use the MySQL store/search backends")
    args = parser.parse_args()
    mode = "relay" if args.relay else ("enterprise" if args.sso else "public")
    run(mode=mode, use_mysql=args.mysql)
