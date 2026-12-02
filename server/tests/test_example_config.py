"""The enterprise-realm example config must load and boot a working app."""
from pathlib import Path

from fastapi.testclient import TestClient

from matchmaking.api.app import create_app
from matchmaking.config import ServerConfig

EXAMPLE_CONFIG = Path(__file__).resolve().parents[2] / "examples" / "enterprise-realm" / "config.yaml"


def test_example_config_boots(tmp_path, monkeypatch):
    monkeypatch.setenv("MATCHMAKING_REALM_KEY_SEED_HEX", "11" * 32)
    monkeypatch.setenv("MATCHMAKING_STORE_PATH", str(tmp_path / "realm.sqlite3"))

    config = ServerConfig.from_yaml(EXAMPLE_CONFIG)
    assert config.realm_id == "matchmaking.acme.example"
    assert config.realm_key_seed == bytes.fromhex("11" * 32)
    assert config.require_verified_for_listing is True
    assert config.org_claim_key == "groups"
    assert set(config.verifiers) == {"corporate-sso", "email-otp"}
    sso = config.verifiers["corporate-sso"]
    assert sso["type"] == "oidc"
    assert sso["config"]["jwks_url"].endswith("/protocol/openid-connect/certs")
    assert sso["config"]["claims_keys"] == ["sub", "groups", "email", "department"]

    app = create_app(config)
    with TestClient(app) as client:
        jwks = client.get("/v1/.well-known/jwks.json")
        assert jwks.status_code == 200
        assert jwks.json()["keys"][0]["kty"] == "OKP"


def test_missing_required_env_var_fails(tmp_path, monkeypatch):
    monkeypatch.delenv("MATCHMAKING_REALM_KEY_SEED_HEX", raising=False)
    monkeypatch.setenv("MATCHMAKING_STORE_PATH", str(tmp_path / "realm.sqlite3"))
    try:
        ServerConfig.from_yaml(EXAMPLE_CONFIG)
        raise AssertionError("expected ValueError for missing env var")
    except ValueError as e:
        assert "MATCHMAKING_REALM_KEY_SEED_HEX" in str(e)
