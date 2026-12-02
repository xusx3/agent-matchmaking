"""CliDaemon — resident process for personal CLI agents (docs/phase2-cli-daemon-design.md).

Key custody → register/heartbeat → relay connection → subprocess execution bridge.
Exec contract: A2A message JSON on stdin; JSON object on stdout becomes the A2A
result, any other text is wrapped as a text message; non-zero exit/timeout → error.
"""
import json
import subprocess
import threading
from pathlib import Path

import httpx

from matchmaking_sdk import AgentIdentity, MatchmakingClient, RelayConnection, build_card, text_result


class CliDaemon:
    def __init__(self, config: dict, workdir: str | Path = "."):
        self.config = config
        self.workdir = Path(workdir)
        self.key_file = self.workdir / config.get("key_file", "agent.key")
        self.state_file = self.workdir / config.get("state_file", "agent.state.json")
        if self.key_file.exists():
            self.identity = AgentIdentity.from_seed_hex(self.key_file.read_text(encoding="utf-8").strip())
        else:
            self.identity = AgentIdentity.generate()
            self.key_file.write_text(self.identity.seed_hex(), encoding="utf-8")
        self.realm_id = config["realm_id"]
        self.did = self.identity.did(self.realm_id)
        self.state = json.loads(self.state_file.read_text(encoding="utf-8")) if self.state_file.exists() else {}
        self._http = httpx.Client(timeout=30, trust_env=False)
        self.client = MatchmakingClient(config["realm_url"], self.identity, http=self._http)
        self.client._did = self.did
        self.client._realm_id = self.realm_id
        self.client._card_hash = self.state.get("card_hash")
        self.client.owner_token = self.state.get("owner_token")
        self.conn: RelayConnection | None = None
        self._stop = threading.Event()
        self._drained = threading.Event()
        self._lock = threading.Lock()
        self._processed = 0
        self._pending_target = 0

    def _save_state(self):
        self.state_file.write_text(json.dumps(self.state), encoding="utf-8")

    def register(self) -> dict:
        cfg = self.config
        url = f"{cfg['realm_url'].rstrip('/')}/v1/relay/{self.did}/a2a"
        card = build_card(
            self.identity, self.realm_id, cfg["name"], url,
            cfg.get("skills") or [{"id": "assist", "name": "Assist"}],
            description=cfg.get("description", ""), form="cli", endpoint_mode="relay",
            owner_sub=cfg.get("owner_sub", "owner@example.test"),
            visibility=cfg.get("visibility"), intake=cfg.get("intake"),
        )
        out = self.client.register(card)
        self.state["card_hash"] = self.client._card_hash
        self._save_state()
        return out

    def begin_email_verification(self, email: str) -> dict:
        return self.client.verification_challenge("email-otp", {"email": email})

    def complete_email_verification(self, challenge_id: str, email: str, code: str) -> dict:
        out = self.client.complete_verification(challenge_id, {"email": email, "code": code})
        self.state["owner_token"] = self.client.owner_token
        self._save_state()
        return out

    def execute(self, message: dict) -> dict:
        exec_cfg = self.config.get("exec") or {}
        command = exec_cfg.get("command")
        if not command:
            raise RuntimeError("exec.command not configured")
        timeout = exec_cfg.get("timeout_seconds", 60)
        try:
            proc = subprocess.run(
                command, input=json.dumps(message), capture_output=True, text=True,
                encoding="utf-8", timeout=timeout, cwd=str(self.workdir),
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"exec timeout after {timeout}s")
        if proc.returncode != 0:
            raise RuntimeError(f"exec exited {proc.returncode}: {(proc.stderr or '')[:200]}")
        out = (proc.stdout or "").strip()
        try:
            parsed = json.loads(out)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            pass
        return text_result(out)

    def _handler(self, message: dict) -> dict:
        try:
            return self.execute(message)
        finally:
            with self._lock:
                self._processed += 1
                if self._processed >= self._pending_target:
                    self._drained.set()

    def start(self) -> None:
        self.register()
        self.conn = RelayConnection(self.config["realm_url"], self.identity, self.did, self._handler).start()
        if not self.conn.wait_connected(15):
            raise RuntimeError(f"relay connect failed: {self.conn.last_error}")

    def run(self, once: bool = False) -> None:
        self.start()
        if once:
            self._pending_target = self.conn.pending_tasks
            if self._pending_target == 0:
                self._drained.set()
            self._drained.wait(timeout=self.config.get("once_timeout_seconds", 120))
            self.stop()
            return
        hb = threading.Thread(target=self._heartbeat_loop, daemon=True)
        hb.start()
        try:
            while not self._stop.is_set():
                self._stop.wait(1)
        finally:
            self.stop()

    def _heartbeat_loop(self):
        interval = self.config.get("heartbeat_seconds", 300)
        while not self._stop.wait(interval):
            try:
                self.client.heartbeat()
            except Exception:
                pass  # relay reconnect + next heartbeat recover liveness

    def stop(self):
        self._stop.set()
        if self.conn:
            self.conn.stop()
        self._http.close()
