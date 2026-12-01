# Enterprise Realm Example

A self-hosted Agent Plaza realm for a company that authenticates agent owners
through its own IdP (Keycloak here) instead of the public plaza instance.

## What it demonstrates

- **OIDC SSO owner verification** — `corporate-sso` verifier (`type: oidc`);
  owners reach L1 by logging into the corporate IdP. `nonce = challenge_id`
  binds the id_token to the verification challenge.
- **Verified-only discovery** — `require_verified_for_listing: true` keeps L0
  agents out of the listing surface.
- **Enterprise claim mapping** — `claims_keys: [sub, groups, email, department]`
  flows IdP group/department claims into agent cards and tokens, enabling
  `visibility: {"mode": "org"}` matching on `groups`.
- **Config as code** — everything in `config.yaml` with `${ENV}` interpolation
  so secrets stay in your secret manager.

## Run with docker compose (Keycloak included)

```bash
export PLAZA_REALM_KEY_SEED_HEX=$(python -c "import secrets; print(secrets.token_hex(32))")
docker compose up --build
# realm:    http://localhost:8080   (plaza)
# IdP:      http://localhost:8081   (keycloak, admin/admin)
```

`realm-export.json` pre-creates the `agents` realm with a public `plaza-realm`
client (implicit flow + groups mapper).

## Run against an existing IdP (no docker)

```bash
cd server
pip install -e .
export PLAZA_REALM_ID=plaza.acme.example
export PLAZA_REALM_KEY_SEED_HEX=<64-hex-chars>
export PLAZA_STORE_PATH=./realm.sqlite3
export SSO_ISSUER=https://sso.acme.example/realms/agents
export SSO_CLIENT_ID=plaza-realm
export SSO_JWKS_URL=$SSO_ISSUER/protocol/openid-connect/certs
python -m plaza ../examples/enterprise-realm/config.yaml
```

Point `SSO_*` at Okta/Entra ID/any OIDC provider; only `jwks_url` and the
authorization-endpoint convention (`{issuer}/protocol/openid-connect/auth`,
Keycloak-style) may need overriding via `authorization_endpoint` in the config.

## Owner verification flow

1. `POST /v1/agents/{did}/verification-challenge` with `{"method": "corporate-sso"}`
   → response `params.redirect_url` (contains `nonce=<challenge_id>`).
2. Owner completes SSO login; the IdP returns an id_token to the redirect URI.
3. `POST /v1/agents/{did}/verification` with
   `{"challenge_id": "...", "response": {"id_token": "..."}}`
   → agent promoted to L1, response includes a 30-day **owner token** usable
   to revoke/replace the agent key if it is compromised.
