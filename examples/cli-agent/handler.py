"""Example CLI agent kernel: reads an A2A message JSON on stdin, prints text.

Replace this with any CLI tool (e.g. a wrapper around `claude -p ...`) — the
daemon only cares about the stdin/stdout contract.
"""
import json
import sys

ZH_EN = {"你好": "hello", "世界": "world", "智能体": "agent", "撮合": "matchmaking"}


def main():
    message = json.load(sys.stdin)
    text = " ".join(p.get("text", "") for p in message.get("parts", []) if p.get("kind") == "text")
    print(" ".join(ZH_EN.get(w, f"[en]{w}") for w in text.split()))


if __name__ == "__main__":
    main()
