"""matchmaking-daemon CLI: --config daemon.yaml [--once | --verify-email EMAIL | --init]"""
import argparse
import getpass
import sys
from pathlib import Path

import yaml

from .core import CliDaemon

SAMPLE = """\
realm_url: http://127.0.0.1:8080
realm_id: demo.matchmaking.local
name: my-cli-agent
description: Personal CLI agent bridged to Agent Matchmaking
skills:
  - {id: assist, name: Assist, tags: [cli]}
owner_sub: me@example.test
key_file: agent.key
state_file: agent.state.json
exec:
  command: [python, handler.py]
  timeout_seconds: 60
heartbeat_seconds: 300
intake:
  mode: local
  default: deny
  rules:
    - {effect: allow, caller: {same_realm: true}, skills: ["*"]}
"""


def main() -> None:
    parser = argparse.ArgumentParser(prog="matchmaking-daemon", description=__doc__)
    parser.add_argument("--config", default="daemon.yaml", help="YAML config path")
    parser.add_argument("--init", action="store_true", help="write a sample config and exit")
    parser.add_argument("--once", action="store_true", help="process pending offline tasks, then exit")
    parser.add_argument("--verify-email", metavar="EMAIL", help="complete email-otp owner verification, then exit")
    args = parser.parse_args()

    config_path = Path(args.config)
    if args.init:
        if config_path.exists():
            sys.exit(f"{config_path} already exists")
        config_path.write_text(SAMPLE, encoding="utf-8")
        print(f"wrote {config_path}; edit exec.command to your CLI tool, then run: matchmaking-daemon --config {config_path}")
        return

    config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    daemon = CliDaemon(config, workdir=config_path.parent)

    if args.verify_email:
        daemon.register()
        ch = daemon.begin_email_verification(args.verify_email)
        print(f"challenge {ch['challenge_id']} sent; check the realm's mail output for the 6-digit code")
        code = getpass.getpass("OTP code: ").strip()
        out = daemon.complete_email_verification(ch["challenge_id"], args.verify_email, code)
        print(f"verified: {out['cert_level']}; owner token saved to {daemon.state_file}")
        daemon.stop()
        return

    print(f"[daemon] {daemon.did} → {config['realm_url']} (once={args.once})")
    try:
        daemon.run(once=args.once)
    except KeyboardInterrupt:
        daemon.stop()


if __name__ == "__main__":
    main()
