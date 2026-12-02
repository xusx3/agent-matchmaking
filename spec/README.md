# Agent Matchmaking Spec — `matchmaking/0.1`

Normative documents for the Agent Matchmaking protocol. An implementation is conformant with
`matchmaking/0.1` iff it passes every conformance vector in this directory.

## Layout

```
spec/
├── protocol.md                  # normative: DID, signing, registration, discovery, authz, errors
├── spi.md                       # normative: the 8 pluggable interfaces + config binding
├── schemas/
│   ├── agent-card.schema.json   # Card (A2A superset) — JSON Schema 2020-12
│   ├── intake-policy.schema.json# local/external intake policies
│   ├── token-claims.schema.json # issued JWT claims
│   └── spi-payloads.schema.json # wire payloads ($anchor-referenced)
└── conformance/
    ├── signing/ed25519-vector-1.json  # real keypair, DID derivation, JCS, detached JWS
    ├── signing/jcs-vectors.json       # RFC 8785 canonicalization cases
    └── policy/decision-cases.json     # intake rule evaluation cases + reference semantics
```

Schema `$id`s use `urn:agentmatchmaking:schema:<name>:0.1`; cross-file `$ref`s resolve through the
URN→file map in `tools/validate_spec.py` (or any registry the implementer prefers).

## Running conformance validation

```bash
python tools/validate_spec.py        # validates schemas, re-derives vectors, re-evaluates policy cases
python tools/gen_conformance_vectors.py   # regenerates signing vectors (deterministic; diff must be empty)
```

`validate_spec.py` doubles as the **reference semantics harness**: it contains a reference
intake-policy evaluator and a reference JCS/signature implementation; its behavior is normative
where protocol.md leaves room.

## Conformance rules for implementations

1. Card signing/verification MUST reproduce `signing/ed25519-vector-1.json` byte-for-byte
   (same inputs → same `signing_input_jcs` and valid signature).
2. JCS implementations MUST match every case in `signing/jcs-vectors.json`.
3. Policy engines MUST return the exact `expected` decision, `matched_rule` index and
   conditions for every case in `policy/decision-cases.json`.
4. Servers MUST implement all endpoints of protocol.md §9 marked non-optional, with the
   registered error codes.

## Versioning

`matchmaking/0.1` is the M0 freeze candidate. Breaking changes bump the minor (`matchmaking/0.2`);
additive changes within `capabilities` and `matchmaking.mcp` do not (see protocol.md §10).
