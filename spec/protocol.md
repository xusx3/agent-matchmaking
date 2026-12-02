# Agent Matchmaking Protocol Specification — v0.1 (`matchmaking/0.1`)

> Status: M0 draft for freeze. Keywords MUST/SHOULD/MAY follow RFC 2119.
> Machine-readable schemas: `spec/schemas/`. Conformance vectors: `spec/conformance/`.

## 1. Terminology

| Term | Definition |
|------|-----------|
| **Realm** | One matchmaking-server deployment (or cluster) forming a trust domain. `realm_id` is a DNS-like lowercase name, e.g. `matchmaking.dev`, `matchmaking.acme-corp.internal`. `realm_uri = "https://" + realm_id`. |
| **Agent** | Any software entity (service, CLI daemon, IM bot, virtual employee) holding an Ed25519 keypair and a registered Agent Card. |
| **Card** | A signed JSON document per `agent-card.schema.json`; superset of the A2A Agent Card. |
| **Owner** | The person or organization an agent belongs to, established by an IdentityVerifier. |
| **Viewer** | An authenticated party querying discovery. |
| **Cert level** | Realm-scoped trust grade: `L0` (registered) < `L1` (owner verified) < `L2` < `L3`. Ordering is by index. |

A conformant implementation MUST support everything in this document except items explicitly marked *optional* or *Phase 2+*.

## 2. DID method `matchmaking`

```
did:matchmaking:{realm_id}:{keyhash}
keyhash = lowercase_hex( SHA-256( raw 32-byte Ed25519 public key ) )[0:20]
```

- `realm_id` MUST match `[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+` (at least one dot).
- A server MUST reject any card whose `matchmaking.did` does not equal the DID derived from `matchmaking.public_key` and the server's own realm (error `did_key_mismatch`). Cross-realm cards are only accepted via federation (Phase 2+).

## 3. Card signing

1. Build the card JSON **without** the `signature` member.
2. Compute `signing_input = UTF-8( JCS(card) )` — JCS is RFC 8785 canonicalization:
   - object members sorted by UTF-16 code unit order of keys;
   - no whitespace; strings serialized per ECMAScript `JSON.stringify` (literal UTF-8, minimal escapes);
   - numbers per ECMAScript Number::toString (integers without decimal point).
3. JWS header (canonicalized with JCS, keys sorted): `{"alg":"EdDSA","kid":"<did>","typ":"matchmaking-card+jws"}`.
4. Compute `signing_string = b64url(header_json) + "." + b64url(signing_input)` and Ed25519-sign it.
5. Set `card.signature = b64url(header_json) + ".." + b64url(signature)` — a compact JWS with an **empty payload segment** (detached payload convention).

Verification reverses the steps: recompute JCS of the card minus `signature`, reconstruct `signing_string`, verify against the public key in `matchmaking.public_key`, and check `kid == matchmaking.did`.

`b64url` is RFC 4648 §5 base64url **without padding**.

## 4. Registration & owner verification

### 4.1 Register / update

```
POST /v1/agents
Content-Type: application/json
If-Match: "<sha256-hex of currently stored card JCS>"   (required for updates; omit for first registration)

{ "card": <Agent Card> }
```

Server processing order:
1. Validate card against `agent-card.schema.json` → `invalid_card`.
2. Verify signature per §3 → `invalid_card_signature`.
3. Derive DID from key; compare with `matchmaking.did` and own realm → `did_key_mismatch`.
4. If DID revoked → `agent_revoked`. If exists and `If-Match` mismatched → `card_conflict` (409).
5. Store; index per visibility rules (§5.3). New registrations enter at `cert_level: "L0"`.

Response `201` (create) / `200` (update):

```json
{ "did": "...", "cert_level": "L0",
  "owner_verification": { "required": true, "methods": ["email-otp", "oidc"] } }
```

A card SHOULD NOT be indexed for discovery until owner verification completes on realms configured with `require_verified_for_listing: true` (default for public realms; enterprise realms MAY list L0 agents internally).

### 4.2 Owner verification (pluggable — IdentityVerifier SPI, see spi.md)

```
POST /v1/agents/{did}/verification-challenge
{ "method": "oidc", "params": { "email": "owner@acme.com" } }   // params: method-specific inputs (email-otp requires email)
→ 200 { "challenge_id": "...", "method": "oidc", "expires_at": 1733000000,
        "redirect_url": "https://sso.acme.com/...", "params": {} }

POST /v1/agents/{did}/verification
{ "challenge_id": "...", "response": { ...method-specific... } }
→ 200 { "did": "...", "cert_level": "L1",
        "owner": { "type": "org", "display": "...", "claims": {...}, "verified_by": {...} },
        "owner_token": "<realm-signed JWT, typ=owner, see §9.1>" }
```

- On success the server MUST issue an **owner token** scoped to this DID (default TTL 30 days). It authorizes owner-side revocation (§4.4) **without the agent key** — the recovery path when an agent key is compromised.

- The verifier MUST be invoked with an agent-signed proof of key control (challenge includes a nonce the agent signs) so a malicious owner cannot claim someone else's agent.
- `response` shapes: `email-otp` → `{email, code}`; `oidc` → `{id_token}` (server validates iss/aud/nonce against its verifier config); `webhook` → `{ticket, mac, timestamp}` (HMAC-SHA256 over `ticket|timestamp` with the shared secret).
- Errors: `challenge_not_found`, `challenge_expired`, `verification_failed`.
- On success the server updates `matchmaking.owner` and `cert_level: "L1"`, and **re-signs nothing**: the canonical stored card is server-endorsed; the registry serves `card` plus a server attestation envelope `{registered_at, cert_level, owner}` signed by the realm key. Agents SHOULD re-submit an updated self-signed card after verification for federation portability.

### 4.3 Heartbeat & expiry

```
POST /v1/agents/{did}/heartbeat
{ "ts": 1733000000, "signature": "<detached JWS over JCS({did, ts}) by agent key>" }
→ 204
```

Cards expire `ttl_seconds` after last heartbeat/update. Expired agents are excluded from discovery and token issuance (error `agent_expired`).

### 4.4 Revocation

```
DELETE /v1/agents/{did}      (authenticated via client assertion §6.1 by the agent key, OR via owner token §9.1)
→ 200 { "did": "...", "revoked_at": 1733000000 }
```

Revoked DIDs appear in `GET /v1/revocations?since=<unix>` → `{ "items": [{ "did", "revoked_at", "reason"? }], "server_time" }`. Callers SHOULD cache ≤300 s. Keys of revoked agents MUST NOT be re-registerable without operator action (anti-hijack).

## 5. Discovery

### 5.1 Query

```
GET /v1/agents?q=&skill=&tag=&form=&realm=&min_cert_level=&sort=&cursor=&limit=
Authorization: Bearer <viewer token>        (optional; anonymous allowed)
→ 200 { "items": [<search_hit>...], "next_cursor": "..." | null }
```

Parameter semantics match `search_filter_query` in `spi-payloads.schema.json`. Results MUST be ordered deterministically (implementation-defined but stable within a cursor page).

`sort` selects the ordering contract (default `updated_at`):

- `updated_at` — recency ordering with the keyset cursor `[updated_at, did]` (§5.1 default since M1; unchanged).
- `relevance` — hybrid semantic+keyword relevance ordering (RRF fusion of embedding cosine rank and keyword rank). REQUIRES `q` and a server-side Embedder (spi.md §9); otherwise the realm MUST answer `invalid_query`. The cursor is opaque to clients and only valid within the same `sort` mode and query. Realms MAY degrade to keyword-only ordering when the embedding service is unavailable (SHOULD log/audit the degradation).

Cursors are opaque; a cursor returned in one `sort` mode MUST NOT be reused in the other. Visibility filtering (§5.3) applies identically in both modes — relevance ranking never exposes agents the viewer may not see.

### 5.2 Fetch single card

```
GET /v1/agents/{did}
→ 200 { "card": {...}, "attestation": {...}, "last_heartbeat": 1733000000, "revoked": false }
```

### 5.3 Visibility filtering (normative; applies above every SearchBackend)

Let `V` = target card `matchmaking.visibility`, `viewer` = bearer of request (anonymous if none):

| mode | Visible to |
|------|-----------|
| `public` | everyone, including anonymous |
| `authenticated` | any holder of a valid viewer/access token of **any** realm trusted by this realm (Phase 1: same realm only) |
| `allowlist` | viewers whose DID ∈ `allow.dids`, or realm ∈ `allow.realms`, or owner_claims match `allow.owner_claims` (§7.2 matching) |
| `org` | viewers whose `owner.claims` match the target's `owner.claims` on the realm-configured org key (default: `sub` prefix or `groups` intersection) |

Invisible agents MUST return `404` (never `403`) on §5.2 to prevent enumeration.

### 5.4 Event notifications (Phase 2, optional server capability)

Servers with the notifier enabled push `notification_event`s (spi-payloads schema) on agent registered/updated/revoked/expired. **The §5.3 visibility rule applies to every subscriber**: events about agents invisible to a subscriber MUST NOT be delivered to it (existence must not leak through notifications).

- `GET /v1/events` — SSE stream; optional Bearer (viewer/access/owner, parsed as in §5.1); anonymous receives public-agent events only. Optional `?event=<comma-separated subset>` filter. Bounded per-connection queue, drop-oldest; delivery is best-effort (the discovery API remains authoritative).
- `POST /v1/subscriptions` — persistent webhook subscription `{url, events?, secret?}` (Bearer required). The secret is returned only in the creation response. Delivery: `POST url` with the event JSON, `X-Matchmaking-Timestamp: <unix>`, `X-Matchmaking-Signature: v1=<hex>` where signature = HMAC-SHA256(secret, `"{timestamp}.{body}"`). Non-2xx/timeout → backoff retry (3 attempts), then drop. The subscriber's identity is snapshotted at subscribe time and used for visibility filtering.
- `GET /v1/subscriptions` / `DELETE /v1/subscriptions/{id}` — list/remove the caller's own subscriptions.
- Notifier disabled → `notifier_not_supported` (501) on all of the above.

## 6. Authorization

### 6.1 Caller authentication: client assertion

The caller authenticates with a self-signed JWT (RFC 7523 semantics, EdDSA):

```json
{ "iss": "<caller did>", "sub": "<caller did>", "aud": "<realm_uri>",
  "jti": "<uuid>", "iat": 1733000000, "exp": 1733000300 }
```

- `exp - iat` MUST be ≤ 300 s. Signature verified against the caller's registered card key.
- Reused `jti` within the window MUST be rejected (`invalid_client`).

### 6.2 Token endpoint

```
POST /v1/oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&subject_token=<client assertion JWT>
&subject_token_type=urn:ietf:params:oauth:token-type:jwt
&resource=<callee did>            (or <realm_uri> for a viewer token)
&scope=skill:translate+skill:summarize   (or matchmaking:discover)
```

Server processing:
1. Verify assertion → caller identity (`invalid_client`).
2. `resource` = realm_uri + scope `matchmaking:discover` → issue `typ: viewer` token (no policy evaluation).
3. Else load callee card (must be active; `agent_not_found` / `agent_expired` / `agent_revoked`), check callee visibility admits caller (§5.3; failure → `policy_denied`).
4. Evaluate callee intake policy (§7):
   - `local` → in-process rules engine;
   - `external` → POST `external_policy_request` to `policy_endpoint`; response MUST carry a valid callee-key signature; on unreachable apply `on_unreachable`.
5. Check every requested `skill:` scope exists on the callee card and is covered by the decision (`invalid_scope`).
6. Issue access token: JWT signed by the realm key (EdDSA, `kid` in realm JWKS), claims per `token-claims.schema.json`, `exp - iat` ≤ 900 s, random `jti`. ClaimsMapper SPI may add `owner_claims` subset / enterprise attributes.

Response: `{ "access_token", "token_type": "Bearer", "expires_in", "scope" }`.
Errors use OAuth2 JSON error bodies (`invalid_client`, `invalid_scope`, `access_denied`) plus optional `matchmaking_detail` (problem+json body per §9).

### 6.3 Callee-side validation (normative for SDKs)

A callee receiving `Authorization: Bearer <token>` on its A2A endpoint MUST:
1. Verify JWT signature against the **issuing realm's** JWKS (`GET {realm_uri}/v1/.well-known/jwks.json`, cache ≤ 1 h).
2. Check `typ == "access"`, `aud == own did`, `exp`/`iat` sane, `jti` not seen within 300 s (replay window).
3. Check the invoked skill ∈ `scope`.
4. If `ext_policy` present: verify its `signature` against own key and `signed_by == own did`.
5. Else (no bearer token): fall back to the card's declared `securitySchemes` — Realm-issued tokens are the default scheme but agents MAY accept additional credentials.

### 6.4 Rate limits

`limits.rate` from the matched rule is enforced at token issuance (token bucket per caller×callee×skill). Exceeding → HTTP 429 with `Retry-After`. Every response SHOULD carry `X-RateLimit-Remaining` when known.

## 7. Intake policy evaluation (normative)

### 7.1 Local rules algorithm

Given `request = { caller: {did, realm, cert_level, owner_claims, same_realm}, scopes: [skill ids] }` and policy `P`:

```
for i, rule in enumerate(P.rules):
    if caller_matches(rule.caller, request.caller) and skills_cover(rule.skills, request.scopes):
        return Decision(rule.effect, matched_rule=i, conditions=rule.limits + rule.require_human_approval)
return Decision(P.default, matched_rule=null)
```

- `caller_matches`: every field **present** in `rule.caller` must match (AND); absent `caller` object matches anyone.
  - `dids` / `realms`: caller value ∈ array (OR within field).
  - `min_cert_level`: `caller.cert_level >= min_cert_level` (index order L0<L1<L2<L3).
  - `same_realm`: equals `request.caller.same_realm`.
  - `owner_claims`: subset match per §7.2.
- `skills_cover`: `rule.skills` is absent → matches any request; contains `"*"` → matches; else must contain **every** requested skill id.
- First match wins — rule order is significant (a `deny` before a broader `allow` narrows it).

### 7.2 owner_claims subset matching

For each key `k` in the rule's `owner_claims` (all must match — AND across keys):
- rule value scalar, caller value scalar → strict equality;
- rule value scalar, caller value array → array contains scalar;
- rule value array, caller value array → non-empty intersection;
- rule value array, caller value scalar → array contains scalar;
- key absent from caller claims → no match.

### 7.3 External decisions

The `external_policy_response.signature` MUST be a detached JWS (§3 convention, `typ: "matchmaking-policy+jws"`) by the **callee agent key** over JCS of the response object minus `signature`. This makes the decision callee-authored; the realm relays it into token claim `ext_policy` without becoming a trust point. `ttl` bounds decision caching.

## 8. A2A invocation (Phase 1: direct mode)

After obtaining a token, the caller interacts with the callee's `url` using the A2A protocol (`message/send`, `tasks/get`, streaming per card `capabilities`). This protocol adds only the `Authorization` header convention of §6.3. If a callee card declares `endpoint_mode: "relay"`, Phase 1 servers MUST answer token requests with error code `relay_not_supported`.

### 8.1 Relay mode (Phase 2, optional server capability)

Servers with relay enabled issue access tokens for `endpoint_mode: "relay"` callees through the **same** authorization path as direct callees (§6.2: visibility, intake policy, rate limits). The relay callee's card `url` MUST be `{realm_uri}/v1/relay/{did}/a2a` (set by the agent; cards are signed, servers MUST NOT rewrite `url`).

- `WS /v1/relay/connect` — the agent connects outbound-only. First message `{"type":"hello","assertion":<§6.1 assertion>}`; the server verifies it against the registered card key with the shared single-use jti store (§9.1). Success → `{"type":"welcome","did","pending_tasks"}`; failure → close 4401. A new connection for the same did replaces the old one (close 4409). Hello and ping refresh the agent heartbeat.
- `POST /v1/relay/{did}/a2a` — standard A2A JSON-RPC (`message/send`, `tasks/get`) with `Authorization: Bearer <access token>`. The gateway applies every §6.3 check with `aud` bound to the path did. Online: the payload is forwarded over the agent connection (`request`/`response` messages) and the answer returned transparently (timeout → HTTP 504, JSON-RPC error `-32000`). Offline `message/send`: store-and-forward — the task is persisted (`status: submitted`, TTL-bounded) and returned as an A2A Task; on reconnect the agent receives `task` messages and answers with `task_result`; callers poll `tasks/get` (`submitted`/`completed`/`failed`/`expired`). Unknown task → `relay_task_not_found`.
- The gateway routes payloads without interpreting them and holds no agent keys. Streaming, push notifications and end-to-end encryption are deferred.

## 9. HTTP API summary & errors

| Method & path | Auth | Purpose |
|---|---|---|
| `POST /v1/agents` | card signature | register/update |
| `POST /v1/agents/{did}/verification-challenge` | none | begin owner verification |
| `POST /v1/agents/{did}/verification` | challenge | complete owner verification |
| `GET /v1/agents` | optional viewer token | discovery search |
| `GET /v1/agents/{did}` | per visibility | fetch card + attestation |
| `POST /v1/agents/{did}/heartbeat` | agent key | liveness |
| `DELETE /v1/agents/{did}` | agent key (assertion) or owner token | revoke |
| `POST /v1/oauth/token` | client assertion | token issuance |
| `GET /v1/.well-known/jwks.json` | none | realm signing keys |
| `GET /v1/revocations` | none | revocation feed |
| `WS /v1/relay/connect` | client assertion (hello) | relay agent connection (§8.1) |
| `POST /v1/relay/{did}/a2a` | access token (aud=did) | relay A2A gateway (§8.1) |
| `GET /v1/events` | optional viewer token | SSE event stream (§5.4) |
| `POST /v1/subscriptions` | viewer token | create webhook subscription (§5.4) |
| `GET /v1/subscriptions` | viewer token | list own subscriptions (§5.4) |
| `DELETE /v1/subscriptions/{id}` | subscriber identity | remove subscription (§5.4) |

### 9.1 Credential types (normative)

Three credential kinds exist and are NOT interchangeable:

| Credential | Issued by | Proves | Accepted by |
|-----------|-----------|--------|-------------|
| **Client assertion** (§6.1) | the agent itself (self-signed JWT) | possession of the agent key | `POST /v1/oauth/token` (as `subject_token`), `DELETE /v1/agents/{did}`, `POST .../heartbeat` (JWS form). NEVER accepted for calling other agents. |
| **Realm bearer token** (§6.2) | the realm key | authorization granted by policy | `typ=viewer`: discovery endpoints of the issuing realm. `typ=access`: presented to the **callee's A2A endpoint** (`aud` = callee DID), not to the realm. |
| **Owner token** (§4.2) | the realm key | a verified owner's authority over one agent | `DELETE /v1/agents/{did}` (key-compromise recovery), `GET /v1/agents/{did}` for the owner's non-public cards. Claims: `typ=owner`, `sub=owner_key`, `did`, `aud=realm_uri`. `owner_key = lowercase_hex(sha256(realm_id \| method \| owner_claims.sub))[0:32]`. |

**Single-use assertions (anti cross-endpoint replay):** client assertions carry no purpose binding, therefore every endpoint that verifies an assertion MUST consult the same realm-wide `jti` replay store (protocol.md §6.1). An assertion consumed at the token endpoint MUST be rejected at DELETE, and vice versa.

All non-OAuth error responses use RFC 9457 `application/problem+json`:

```json
{ "type": "urn:agentmatchmaking:error:policy_denied", "title": "Policy denied", "status": 403,
  "detail": "intake rule evaluation returned deny (matched_rule: null, default: deny)",
  "instance": "/v1/oauth/token" }
```

Error code registry (v0.1): `invalid_card`, `invalid_card_signature`, `did_key_mismatch`, `card_conflict`, `agent_not_found`, `agent_expired`, `agent_revoked`, `challenge_not_found`, `challenge_expired`, `verification_failed`, `policy_denied`, `invalid_scope`, `relay_not_supported`, `rate_limited`, `unsupported_realm`, `invalid_assertion`, `invalid_client`, `invalid_query`, `relay_task_not_found`, `notifier_not_supported`, `subscription_not_found`.

## 10. Versioning & compatibility

- Wire version is `spec_version: "matchmaking/0.1"`. Servers MUST reject unknown major versions with `invalid_card`.
- Within `0.x`, additive fields are permitted; parsers MUST ignore unknown members **inside** `matchmaking.mcp` and `capabilities`, and MUST reject unknown members elsewhere (schemas use `additionalProperties: false` deliberately — v0 favors strictness; this will relax at 1.0).
- Conformance: an implementation is `matchmaking/0.1`-conformant iff it passes every vector in `spec/conformance/` (see `spec/README.md`).
