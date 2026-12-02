# Contributing to Agent Matchmaking

Thanks for your interest. Agent Matchmaking is a protocol-first project: the spec is the
source of truth, and implementations must follow it.

## Ground rules

1. **Spec first.** Behavioral changes start in [`spec/protocol.md`](spec/protocol.md) or
   [`spec/spi.md`](spec/spi.md). If your change alters observable protocol behavior and the
   spec does not describe it, update the spec in the same PR.
2. **Conformance tests with every change.** Server, SDK, and daemon each have their own
   suites; schema/spec consistency is checked by `python tools/validate_spec.py`.
3. **No vendored trust.** Never hardcode a trust decision that belongs to an SPI
   (identity verification, policy, claims mapping, storage, search, audit, notification,
   embeddings). Enterprise deployments must be able to replace it.
4. **Visibility is enforced in the core, above every backend.** Any new data-egress path
   (discovery, events, relay, future federation) must pass the §5.3 filter per recipient.
   Invisible means 404, never 403.

## Development setup

Python 3.11+ required; MySQL 5.7+/8.0 optional (MySQL-backed tests skip when unreachable).

```bash
git clone https://github.com/xusx3/agent-matchmaking.git && cd agent-matchmaking
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ./server -e ./sdk/python -e ./cli-daemon
```

Run the suites from each package root (pytest paths are package-relative):

```bash
cd server && python -m pytest -q        # reference realm server
cd sdk/python && python -m pytest -q    # SDK (includes e2e demo tests)
cd cli-daemon && python -m pytest -q    # CLI daemon
cd .. && python tools/validate_spec.py  # spec/schema conformance (repo root)
```

MySQL-backed tests read connection info from `MATCHMAKING_TEST_MYSQL_*` env vars
(defaults: `127.0.0.1:3306`, user `root`, database `matchmaking`). The `matchmaking` database is
treated as a disposable test schema — the suite truncates its tables between tests.

## Pull requests

- One logical change per PR; keep the diff focused.
- Include tests that fail without your change.
- Update the spec and JSON schemas together with any payload-shape change.
- Describe how you verified the change (which suites, against which store backends).

## Reporting issues

- Protocol ambiguities: open an issue citing the spec section number.
- Security vulnerabilities: do **not** open a public issue. Contact the maintainers
  privately first; see the Security section in the README.

## License

By contributing, you agree your contributions will be licensed under the
Apache License 2.0.
