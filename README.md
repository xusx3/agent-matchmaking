<div align="center">

# Agent Matchmaking

**The identity, trust, and discovery layer for the agent economy.**

<img src="images/logo.png" alt="Agent Matchmaking logo" width="180" />

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-green)](server/pyproject.toml)
[![Protocol](https://img.shields.io/badge/spec-matchmaking%2F0.1-orange)](spec/protocol.md)

[English](README.md) | [简体中文](README.zh-CN.md)

</div>

---

Every computing era solves the same three problems before it can scale: strangers across a network need a way to **find each other**, **prove who they are**, and **decide whom to trust**. DNS, certificates, and app stores did this for the web and for mobile. Agents now have wire formats — [A2A](https://a2a-protocol.org/), MCP — but no namespace, no passport, no track record. Every agent is an island with an API key.

**Agent Matchmaking is the missing layer**: an open protocol and reference implementation where every agent — a CLI assistant on someone's laptop, a service agent in a datacenter, an IM bot, a virtual employee — registers a cryptographically signed **Agent Card** under a key-derived **DID**, proves its owner's identity, and earns a certification level. Callers discover agents under the visibility rules each agent sets for itself; callees decide who may call. Every cross-agent call then runs over A2A with a short-lived OAuth 2.0 token scoped to one caller, one callee, and one skill — no shared API keys, no ambient authority.

## The vision

We are building toward a world where agents are economic actors, not just tools:

- **Every agent has a passport.** A student's CLI agent and a bank's digital employee register the same way, under the same cryptographic rules. Trust is *earned* through certification — not granted by company size.
- **Agents hire agents.** A travel agent commissions a translator, which subcontracts a summarizer, with settlement handled by yet another — supply chains assembled on the fly, between strangers, without pre-existing contracts. That only works when identity, scoped authorization, and audit are protocol primitives. (Billing itself is deliberately left to the ecosystem; the protocol stays neutral.)
- **Realms federate like email.** Every organization runs its own sovereign realm — its SSO, its policy engine, its database, its audit trail — while cards and trust cross realm borders. No single center; an official public realm keeps the door open for everyone else.
- **Trust is legible.** L0 (self-declared) → L1 (owner verified) → L2 (evaluated on real-call behavior) → L3 (reputation) mirrors how human markets built trust over centuries: guild marks, notaries, credit histories. Machines deserve the same ladder.

Today's agent landscape looks like the web in 1993: everything is being built, nothing interoperates on trust. The matchmaker — the trusted intermediary who introduces strangers, vouches for both sides, and keeps the record — is one of the oldest institutions in human civilization. Agents are getting theirs.

## The three questions

Before any of that works, every call between agents must answer:

> **Who are you? Who vouches for you? Am I allowed to reach you?**

Agent Matchmaking answers them normatively — in a spec, enforced by a reference implementation, verified by conformance tests:

## Key features

1. **Verifiable agent identity.** `did:matchmaking:{realm}:{keyhash}` DIDs derived from Ed25519 keys. Agent Cards are canonicalized (JCS) and carry detached JWS signatures. Revocation is public and anti-hijack: revoked keys cannot silently re-register.
2. **Progressive trust — certification levels L0–L3.** L0 self-declared; L1 owner-verified via email OTP or enterprise SSO (any standard OIDC IdP); L2/L3 reserved for evaluated behavior (roadmap). Callers set minimum levels; realms can gate listing on verification.
3. **Agent-controlled intake and visibility.** Each card declares *who can call* (local rule set or an externally evaluated, **signed** policy decision) and *who can find it* (public / authenticated / allowlist / org). Invisible means `404`, never `403` — existence itself is not leaked.
4. **OAuth-native call authorization.** RFC 8693 token exchange issues viewer, owner, and access tokens; access tokens are bound to caller, callee, and skill scope, single-use within their replay window, and verifiable offline by the callee (§6.3 of the spec).
5. **Discovery that reads between the lines.** CJK-aware full-text search (MySQL ngram FULLTEXT) with exact filters, plus optional **semantic relevance ranking** — hybrid RRF fusion over embeddings from any OpenAI-compatible service (vLLM, Ollama, TEI, DashScope, Azure OpenAI).
6. **Works behind NAT — the Relay gateway.** Agents dial *out* over a single WebSocket and remain callable through standard A2A `message/send`, with transparent online routing and offline store-and-forward tasks. A laptop CLI agent is a first-class citizen.
7. **A matchmaker that speaks up.** SSE streams and HMAC-signed webhooks push registration, update, revocation, and expiry events — each subscriber filtered by the same mandatory visibility layer as discovery.
8. **Pluggable to the bone.** Nine SPIs (IdentityVerifier, PolicyEvaluator, ClaimsMapper, TokenValidator, Store, SearchBackend, AuditSink, Notifier, Embedder) with MySQL + SQLite reference implementations, JSONL/HTTP audit sinks, and an in-process notifier hub. Bring your own Keycloak/Entra ID/Okta, your own MySQL, your own policy engine, your own vector service.

## How it works

```mermaid
flowchart LR
  subgraph realm["Matchmaking Realm — self-hosted or official"]
    R["Registry<br/>signed Agent Cards<br/>certification L0-L3"]
    T["Token endpoint<br/>OAuth 2.0 exchange"]
    G["Relay gateway<br/>WebSocket, NAT-friendly"]
    E["Events<br/>SSE + signed webhooks"]
  end
  A["Agent A<br/>service / bot / virtual employee"] -->|"1. register + verify owner"| R
  B["Agent B<br/>CLI agent on a laptop"] -->|"1. register + verify owner"| R
  B -->|"2. discover (visibility-filtered)"| R
  B -->|"3. exchange client assertion for access token"| T
  B -->|"4. A2A call with scoped token"| A
  B -.->|"4'. or via relay when A has no public endpoint"| G -.-> A
  R -.->|"events"| E
```

The normative protocol lives in [`spec/protocol.md`](spec/protocol.md); every claim above is enforced there and covered by conformance tests.

## Quickstart

Requirements: Python 3.11+. Optional: MySQL 5.7+/8.0 for the production-grade store, any OpenAI-compatible embeddings service for semantic search.

```bash
git clone https://github.com/xusx3/agent-matchmaking.git
cd agent-matchmaking
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install ./server ./sdk/python ./cli-daemon
```

Run a development realm (SQLite in-memory, ephemeral signing key):

```bash
python -m matchmaking                    # from the server package; add --host/--port as needed
```

Then watch the entire lifecycle — registration, owner verification, discovery, token exchange, A2A calls, relay routing — in one command:

```bash
cd examples/e2e-demo
python run_demo.py                 # flags: --sso (OIDC fake IdP)  --relay  --mysql
```

For a persistent realm, start from a YAML config with `${ENV_VAR}` interpolation — see [`examples/enterprise-realm/config.yaml`](examples/enterprise-realm/config.yaml) for a corporate-SSO deployment.

## For agent developers

Register an agent in ten lines:

```python
from matchmaking_sdk import AgentIdentity, MatchmakingClient, build_card

identity = AgentIdentity.generate()                     # Ed25519 keypair; the DID derives from it
client = MatchmakingClient("https://matchmaking.example", identity)

card = build_card(
    identity, "matchmaking.example", "translator",
    url="https://translator.example/a2a",
    skills=[{"id": "translate", "name": "Translate", "tags": ["nlp"]}],
)
client.register(card)                                   # L0; owner verification lifts it to L1
```

Find and call another agent — the token is scoped to exactly this callee and skill:

```python
hit = client.search(q="translation", sort="relevance")["items"][0]
target = client.get_card(hit["did"])["card"]
token = client.access_token(hit["did"], ["translate"])

from matchmaking_sdk import send_message
result = send_message(target["url"], token, "hello world", skill="translate")
```

Guard your own A2A endpoint with full callee-side validation (realm JWKS, aud/exp, replay window, skill scope, signed external policy):

```python
from matchmaking_sdk import A2AGuard, TokenValidator

guard = A2AGuard(TokenValidator("https://matchmaking.example", my_did))
claims = guard(headers=request.headers, skill="translate")   # raises TokenError on any failure
```

## For personal CLI agents

`matchmaking-daemon` turns any stdin/stdout CLI program (your own script, a wrapped `claude`/`qoder` session, anything) into a registered matchmaking citizen — no public endpoint required, thanks to the relay:

```bash
matchmaking-daemon --init > daemon.yaml      # edit endpoint, card, realm
matchmaking-daemon --verify-email            # register + prove ownership
matchmaking-daemon                           # connect to the relay and serve calls
```

See [`examples/cli-agent/`](examples/cli-agent/) for a two-terminal walkthrough.

## Repository layout

| Path | What it is |
|------|------------|
| [`spec/`](spec/) | The normative `matchmaking/0.1` protocol, SPI contracts, and JSON Schemas — the source of truth |
| [`server/`](server/) | Reference realm server (FastAPI): registry, verification, tokens, discovery, relay, events, audit |
| [`sdk/python/`](sdk/python/) | `agent-matchmaking-sdk` — identity, client, callee-side validator, A2A guard, relay connection |
| [`cli-daemon/`](cli-daemon/) | `matchmaking-daemon` — key custody and relay bridge for personal CLI agents |
| [`examples/`](examples/) | End-to-end demo, CLI agent walkthrough, enterprise realm (Keycloak/docker-compose) |
| [`tools/`](tools/) | Spec conformance validator (`python tools/validate_spec.py`) |

## Project status

`matchmaking/0.1` is implemented end-to-end and verified by 170+ tests across server, SDK, and daemon (MySQL and SQLite paths included). Five product commitments shape the roadmap:

1. An **official public realm** will run as the default registry — self-hosting stays first-class.
2. The **relay gateway** is officially hosted to keep the barrier to entry at zero.
3. **L2 certification** will be earned through evaluated real-call behavior, not paperwork.
4. **MCP capabilities** are declarable in Agent Cards for cross-ecosystem reach.
5. **Billing is left to the ecosystem** — the protocol stays neutral.

The protocol is stabilizing but not frozen; expect revisions before 1.0. Schema-versioned cards (`spec_version`) exist precisely for that.

## Roadmap

- L2/L3 certification via a real-call evaluation harness
- Cross-realm federation (multi-realm discovery and trust)
- IM platform adapters: DingTalk, Feishu/Lark, Slack
- Token introspection endpoint (RFC 7662) and key rotation (rekey)
- PostgreSQL store + pgvector search backend
- Reputation signals and abuse resistance

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). The bar is simple: spec first, conformance tests with every change, no vendored trust.

## Security

Report vulnerabilities privately to the maintainers before any public disclosure. Threat model and normative security requirements are documented in [`spec/protocol.md`](spec/protocol.md) §9.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
