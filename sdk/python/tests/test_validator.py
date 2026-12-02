"""TokenValidator: every normative check of protocol.md §6.3."""
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from matchmaking.api.app import create_app
from matchmaking.config import ServerConfig
from matchmaking.core.jwt import jwt_sign
from matchmaking_sdk import AgentIdentity, MatchmakingClient, TokenError, TokenValidator, build_card
from matchmaking_sdk.a2a import A2AGuard

REALM = "test.matchmaking.dev"
ALLOW_ALL = {"mode": "local", "default": "allow", "rules": []}


@pytest.fixture()
def env():
    config = ServerConfig(realm_id=REALM, realm_key_seed=bytes(range(32)))
    app = create_app(config)
    http = TestClient(app)

    caller_id = AgentIdentity.generate()
    caller = MatchmakingClient("http://matchmaking.test", caller_id, http=http)
    caller.register(build_card(caller_id, REALM, "caller", "https://caller.test/a2a",
                               [{"id": "translate", "name": "Translate"}]))
    callee_id = AgentIdentity.generate()
    callee_card = build_card(callee_id, REALM, "callee", "https://callee.test/a2a",
                             [{"id": "translate", "name": "Translate"}], intake=ALLOW_ALL)
    MatchmakingClient("http://matchmaking.test", callee_id, http=http).register(callee_card)
    callee_did = callee_card["matchmaking"]["did"]

    validator = TokenValidator("http://matchmaking.test", callee_did, http=http)
    yield app, http, caller, callee_did, validator


def test_valid_token(env):
    _, _, caller, callee_did, validator = env
    token = caller.access_token(callee_did, ["translate"])
    claims = validator.validate(token, "skill:translate")
    assert claims["aud"] == callee_did and claims["typ"] == "access"


def test_replay_within_window(env):
    _, _, caller, callee_did, validator = env
    token = caller.access_token(callee_did, ["translate"])
    validator.validate(token, "skill:translate")
    with pytest.raises(TokenError, match="replayed"):
        validator.validate(token, "skill:translate")


def test_wrong_audience(env):
    app, http, caller, callee_did, validator = env
    other_id = AgentIdentity.generate()
    other_card = build_card(other_id, REALM, "other", "https://other.test/a2a",
                            [{"id": "translate", "name": "Translate"}], intake=ALLOW_ALL)
    MatchmakingClient("http://matchmaking.test", other_id, http=http).register(other_card)
    token = caller.access_token(other_card["matchmaking"]["did"], ["translate"])
    with pytest.raises(TokenError, match="aud mismatch"):
        validator.validate(token, "skill:translate")


def test_scope_not_granted(env):
    _, _, caller, callee_did, validator = env
    token = caller.access_token(callee_did, ["translate"])
    with pytest.raises(TokenError, match="scope"):
        validator.validate(token, "skill:summarize")


def test_viewer_token_rejected(env):
    _, _, caller, callee_did, validator = env
    with pytest.raises(TokenError, match="typ"):
        validator.validate(caller.viewer_token(), "skill:translate")


def test_expired_token_rejected(env):
    app, _, caller, callee_did, validator = env
    ctx = app.state.matchmaking
    now = int(time.time())
    token = jwt_sign({
        "iss": ctx.config.realm_uri, "sub": caller._did, "aud": callee_did,
        "typ": "access", "scope": "skill:translate", "cert_level": "L0",
        "jti": uuid.uuid4().hex, "iat": now - 7200, "exp": now - 3600,
    }, ctx.realm_sk, kid=ctx.realm_kid)
    with pytest.raises(TokenError, match="expired"):
        validator.validate(token, "skill:translate")


def test_garbage_token_rejected(env):
    _, _, _, _, validator = env
    with pytest.raises(TokenError):
        validator.validate("not.a.jwt", "skill:translate")


def test_a2a_guard(env):
    _, _, caller, callee_did, validator = env
    guard = A2AGuard(validator)
    token = caller.access_token(callee_did, ["translate"])
    assert guard({"Authorization": f"Bearer {token}"}, "translate")["aud"] == callee_did
    with pytest.raises(TokenError, match="missing"):
        guard({}, "translate")
