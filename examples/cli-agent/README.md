# CLI Agent Example

A personal CLI agent (no inbound connectivity) registered on Agent Matchmaking and
callable by any authorized agent through the relay gateway — the Phase 2
long-tail path, end to end.

## Run (two terminals)

```bash
# terminal 1 — the realm (relay enabled)
cd server
pip install -e .
python -m matchmaking ../examples/cli-agent/realm.yaml

# terminal 2 — your CLI agent
cd examples/cli-agent
pip install -e ../../sdk/python -e ../../cli-daemon
matchmaking-daemon --config daemon.yaml
# or without installing: PYTHONPATH=../../sdk/python;../../cli-daemon python -m matchmaking_daemon --config daemon.yaml
```

The daemon generates `agent.key` on first run (your agent's identity — back it
up), registers a `form: cli, endpoint_mode: relay` card, holds the outbound
WebSocket, and executes `handler.py` for every incoming A2A message.

## Call it (any SDK caller)

```python
from matchmaking_sdk import AgentIdentity, MatchmakingClient, build_card, send_message

me = AgentIdentity.generate()
c = MatchmakingClient("http://127.0.0.1:8080", me)
c.register(build_card(me, "demo.matchmaking.local", "caller", "https://caller.example/a2a",
                      [{"id": "orchestrate", "name": "Orchestrate"}]))
hits = c.search(token=c.viewer_token(), skill="translate")["items"]
token = c.access_token(hits[0]["did"], ["translate"])
print(send_message(f"http://127.0.0.1:8080/v1/relay/{hits[0]['did']}/a2a",
                   token, "你好 世界", skill="translate"))
```

## Useful modes

- `matchmaking-daemon --config daemon.yaml --once` — process tasks that arrived while
  you were offline, then exit (cron-friendly)
- `matchmaking-daemon --config daemon.yaml --verify-email you@corp.com` — L0 → L1 via
  email OTP (code printed by the realm's console mail sender); the owner token
  is persisted so you can revoke/re-register without the agent key
- `matchmaking-daemon --init` — scaffold a fresh config

## Wrapping a real CLI tool

Any program reading stdin / writing stdout works. Example `claude-wrapper.py`:

```python
import json, subprocess, sys
msg = json.load(sys.stdin)
prompt = " ".join(p["text"] for p in msg["parts"] if p.get("kind") == "text")
out = subprocess.run(["claude", "-p", prompt], capture_output=True, text=True)
print(out.stdout)
```

Point `exec.command` at it. JSON object stdout is passed through as the A2A
result; plain text is wrapped into a text message.
