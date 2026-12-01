"""Smoke-test the e2e demo in both deployment modes (real HTTP, ephemeral ports)."""
import sys
from pathlib import Path

DEMO_DIR = Path(__file__).resolve().parents[3] / "examples" / "e2e-demo"
sys.path.insert(0, str(DEMO_DIR))

import run_demo


def test_public_realm_demo():
    out = run_demo.run(mode="public", log=lambda *a: None)
    assert out["translate"] == "hello world"
    assert out["summary"].endswith("…")


def test_enterprise_sso_demo():
    out = run_demo.run(mode="enterprise", log=lambda *a: None)
    assert out["translate"] == "hello world"
    assert out["sso_groups"] == ["team-a"]


def test_relay_demo():
    out = run_demo.run(mode="relay", log=lambda *a: None)
    assert out["translate"] == "hello world"
    assert out["summary"].endswith("…")
