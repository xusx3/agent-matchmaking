# End-to-End Demo

Two direct-mode agents (translator + summarizer) and a CLI caller go through the
full matchmaking/0.1 loop over **real HTTP** on localhost:

```
register → owner verification → discover → token-exchange → A2A message/send
```

The callees guard their A2A endpoints with the SDK `TokenValidator`
(protocol.md §6.3: realm JWKS signature, aud binding, scope, jti replay window).

## Run

```bash
pip install -e ../../server -e ../../sdk/python   # or set PYTHONPATH
python run_demo.py            # public-realm config: email-otp owner verification
python run_demo.py --sso      # enterprise config: OIDC SSO (local fake IdP, RS256)
python run_demo.py --relay    # translator runs in RELAY mode (outbound WS only)
python run_demo.py --mysql    # realm persisted in MySQL (127.0.0.1:3306, db matchmaking)
```

`--relay` shows the Phase 2 long-tail path: the translator has **no HTTP server** —
it holds an outbound WebSocket to the realm's relay gateway. The demo first sends
a message while it is offline (store-and-forward → `submitted`), then connects
(task delivered → `completed` via `tasks/get`), then calls it online — the caller
flow is identical to direct mode, demonstrating gateway transparency.

`--sso` starts a minimal OIDC implicit-flow IdP (JWKS + `/login?nonce=...`),
configures the realm's `corporate-sso` verifier against it, and shows IdP
`groups` claims flowing through verification into the access token
(`owner_claims.groups`) — the enterprise SSO path with zero IdP-side changes.

## What it asserts

- L0 → L1 promotion via the configured verifier (email-otp or OIDC)
- `require_verified_for_listing`: discovery only returns verified agents
- intake policy `min_cert_level: L1 + same_realm` gates token issuance
- access token `aud` = callee DID, `scope` = requested skill
- guarded A2A call succeeds; **unauthenticated call → 401**
- (SSO mode) `owner_claims.groups == ["team-a"]` inside the issued token

Also runs as a test: `sdk/python/tests/test_e2e_demo.py` (both modes).
