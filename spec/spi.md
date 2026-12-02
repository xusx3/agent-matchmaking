# Agent Matchmaking SPI Definitions — v0.1

Every external dependency point of `matchmaking-server` is an SPI. The core MUST NOT import any
concrete implementation; wiring happens via configuration (`type:` selects a built-in or a
third-party entry point). Each SPI lists: signature (language-neutral), built-in reference
implementations, and conformance requirements.

Wire payload shapes: `schemas/spi-payloads.schema.json` (reference by `$anchor`).

## Overview

| SPI | Responsibility | Built-ins (Phase 1) |
|-----|----------------|---------------------|
| IdentityVerifier | Prove who owns an agent (L0→L1) | `email-otp`, `oidc`, `webhook` |
| PolicyEvaluator | Decide external intake policies | `http-webhook`, `opa` *(M2)* |
| ClaimsMapper | Filter/enrich token `owner_claims` | `passthrough`, `allowlist` |
| TokenValidator | Callee-side token check mode | `jwks-local`, `introspection` |
| Store | Persistence | `mysql`, `sqlite` *(dev)* |
| SearchBackend | Discovery index & query | `mysql-fts`, `sqlite` *(dev)*, `semantic-hybrid` |
| AuditSink | Audit trail delivery | `jsonl`, `http` |
| Notifier | Subscription/webhook fan-out | `noop`, `http-webhook` |
| Embedder | Text → vectors for relevance search | `http-openai` (any OpenAI-compatible service) |

---

## 1. IdentityVerifier

```
name: str                                     # referenced by config & verification-challenge.method

begin(req: verifier_begin_request) -> verifier_begin_response
complete(req: verifier_complete_request) -> verifier_complete_response | VerifierError(code)
```

Requirements:
- `complete` MUST be idempotent for the same `challenge_id` within its expiry.
- Claims returned MUST include `sub`; verifiers SHOULD emit stable, non-reassignable `sub` values.
- OIDC built-in: validates `iss` against config allowlist, `aud` == configured client_id, `nonce` == challenge_id, signature via IdP JWKS. Passes through IdP claims (`groups`, `email`, custom) unmodified — policies match on them directly.
- Webhook built-in: HMAC-SHA256 shared secret; request/response per `verifier_*` anchors; server enforces `timestamp` skew ≤ 300 s.

## 2. PolicyEvaluator

```
decide(req: external_policy_request) -> external_policy_response | PolicyError(code)
```

- Invoked only for callee cards with `intake.mode == "external"`.
- MUST verify `external_policy_response.signature` (callee key, `typ: matchmaking-policy+jws`) before honoring the decision.
- MUST honor `timeout_ms` and apply `on_unreachable` (`deny` | evaluate `fallback_rules` with the §7.1 local algorithm).
- `http-webhook` built-in: POST JSON, expects JSON; retries 0 times (decision latency budget).
- `opa` built-in (M2): loads rego bundle, evaluates in-process, wraps result in a locally-generated response signed on behalf of the callee **only when the callee's key is hosted by the enterprise OPA side** — otherwise the enterprise MUST use `http-webhook` pointing at its own signer. (Design note: the signature requirement keeps decisions callee-authored.)

## 3. ClaimsMapper

```
map(caller_owner_claims: obj, callee_did: str, scope: [str]) -> claims_subset: obj
```

- Runs at token issuance; output lands in token claim `owner_claims`.
- `passthrough`: copies configured keys (default `sub`, `groups`).
- `allowlist`: per-callee or global key allowlist; drops everything else.
- Enterprise examples: map OIDC `groups` → `dept`; inject `employee_id` from a directory lookup.
- MUST NOT be able to alter `sub`/`did`/`cert_level` (core-owned claims).

## 4. TokenValidator (callee-side, shipped in SDKs)

```
validate(token: str, own_did: str, required_scope: str) -> Claims | TokenError
```

- `jwks-local` (default): fetch realm JWKS, cache ≤ 1 h, verify EdDSA + all checks of protocol.md §6.3.
- `introspection`: POST token to realm `POST /v1/oauth/introspect` (RFC 7662 shape) for enterprises requiring instant revocation. *(Server endpoint is Phase 1 optional; SDK interface is v0.)*

## 5. Store

```
put_card(did, card, attestation) / get_card(did) -> (card, attestation) | None
list_revocations(since) -> [Revocation] / revoke(did, reason)
put_challenge(...) / take_challenge(id) -> Challenge | None      # single-use
jti_seen(jti, window_s) -> bool / jti_mark(jti, ttl_s)
rate_bucket(key, rate) -> bool                                    # token bucket
put_relay_task(task) / get_relay_task(task_id) -> dict | None     # §8.1 store-and-forward
update_relay_task(task_id, status, result) -> bool
list_pending_relay_tasks(did, now) -> [dict]                      # submitted, unexpired
```

- `mysql` and `sqlite` built-ins; `postgres` planned. All MUST pass the Store conformance suite (integration tests in `server/tests/spi/`).

## 6. SearchBackend

```
index(entry: IndexedCard) / remove(did)
search(query: search_filter_query, viewer: ViewerContext) -> { items: [search_hit], next_cursor }
get_rows(dids: [str]) -> [search_hit]        # optional; point lookup, required for sort=relevance
```

- `IndexedCard` = the visibility-filterable projection of a card (did, realm, name, description, form, cert_level, skills[{id,name,tags}], visibility, owner_claims, updated_at).
- **The visibility filter of protocol.md §5.3 is implemented by the core, above this SPI.** Backends receive a `ViewerContext` only to pre-filter cheaply (e.g. index-level realm scoping); they MUST NOT be the sole enforcement point.
- `mysql-fts` built-in: InnoDB FULLTEXT (ngram parser, CJK-friendly) over name+description+skills, exact filters, keyset cursor; `sqlite` built-in (substring matching) for zero-dependency dev/test parity. `postgres-fts` (tsvector) planned.
- **Relevance mode (`sort=relevance`, protocol.md §5.1):** a backend MAY order hits by relevance instead of `updated_at`. Because the shared keyset cursor `[updated_at, did]` cannot express relevance position, a hit MAY carry an opaque `_cursor` field; the core removes it from the response and uses it as the pagination cursor. Hits without `_cursor` fall back to the default keyset encoding.
- `semantic-hybrid` built-in wraps a keyword backend + an Embedder (§9): vectors in a `search_vector(did, model, vec)` table, brute-force cosine recall, RRF fusion with the keyword rank, relevance cursors. Embedding failures degrade to keyword-only (index and query paths). Reference scale: brute-force recall and a bounded filter scan (documented limits); larger deployments implement this SPI over a native vector store (pgvector, ES kNN) or an enterprise catalog bridge.
- Third parties MAY implement embedding/vector search or bridge an enterprise service catalog (import connector = batch `index()` from CMDB data).

## 7. AuditSink

```
emit(event: audit_event)
```

- `jsonl` (stdout/file) and `http` (SIEM ingest, HMAC-signed, retry with backoff) built-ins.
- MUST be non-blocking to the request path (bounded queue; drop-oldest with a self-audit `outcome: error` event on overflow).

## 8. Notifier

```
emit(event: notification_event, visibility: dict, owner_claims: dict)   # fan-out; non-blocking
```

- Built-in hub: SSE connection queues (`GET /v1/events`) + store-backed webhook
  subscriptions with HMAC-SHA256 signing and backoff retry (protocol.md §5.4).
  `noop` when disabled.
- **Visibility filtering is mandatory per subscriber** (§5.3): the hub receives
  the target's visibility/owner_claims with each event and admits each subscriber
  individually; webhook subscribers are filtered by their subscribe-time identity
  snapshot.
- SSE subscriptions are connection-scoped (no id); webhook subscriptions are
  persistent (Store SPI: put/get/list/delete_subscription).
- Third parties MAY add transports (e.g. enterprise message bus) behind `emit`.

## 9. Embedder

```
model: str                                       # stored alongside vectors; only same-model vectors are compared
embed(texts: [str]) -> [[float]]                 # one vector per input text
```

- `http-openai` built-in: POST `{base_url}/embeddings` with `{"model", "input"}` (OpenAI-compatible request/response; works with vLLM, Ollama, TEI, DashScope, Azure OpenAI, …). Optional `api_key` → `Authorization: Bearer`. Outbound calls do NOT inherit ambient proxy env (explicit configured endpoint).
- Used by the `semantic-hybrid` SearchBackend (§6) at index time (card name+description+skills text) and query time (`q`).
- Failure handling is the caller's: indexing degrades to keyword-only, relevance queries MAY degrade to keyword ordering (both logged). An Embedder MUST NOT block the request path indefinitely — implementations require a bounded timeout.
- Changing `model` invalidates previous vectors (they are ignored, not migrated); re-index by re-registering cards.

---

## Configuration binding (normative shape)

```yaml
realm_id: matchmaking.acme-corp.internal
identity_verifier:
  type: oidc                    # or: email-otp | webhook | <entry-point name>
  config: { issuer: ..., client_id: ..., allowed_groups: [...] }
policy:
  type: http-webhook            # default evaluator for external-mode cards
claims_mapper:
  type: allowlist
  config: { keys: [sub, groups, dept] }
token:
  validator: jwks-local
store:
  type: mysql
  config: { host: 127.0.0.1, user: matchmaking, password_env: MATCHMAKING_DB_PASSWORD, database: matchmaking }
search:
  type: mysql-fts
audit:
  sink: { type: jsonl, config: { path: stdout } }
notifier:
  type: noop
listing:
  require_verified_for_listing: false
```

Third-party implementations register via entry point group `agentmatchmaking.spi.<interface>` (Python)
or equivalent plugin mechanism in other language ports; `type:` then references the plugin name.
