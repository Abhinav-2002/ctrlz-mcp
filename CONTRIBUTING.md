# Contributing to CtrlZ (`ctrlz-mcp`)

Contributions are welcome across new database connectors, SaaS compensating connectors (`ExternalConnector`), SQL dialect hardening, and control-plane UI improvements.

## Local Development Setup

```bash
git clone https://github.com/Abhinav-2002/ctrlz-mcp.git
cd ctrlz-mcp
python -m venv .venv
source .venv/bin/activate  # On Windows: .\.venv\Scripts\Activate.ps1
pip install -e ".[postgres,dev,release]"
```

## Running Tests

```bash
# Unit, AST firewall, SQLite edge cases, UI & MCP stdio tests
pytest -v --ignore=tests/test_postgres_integration.py

# Live PostgreSQL 16 integration tests (requires running PostgreSQL instance)
export CTRLZ_TEST_PG_DSN="postgresql://ctrlz:ctrlz_test@localhost:5432/ctrlz_test"
pytest tests/test_postgres_integration.py -v

# Verify packaging artifacts
python -m build
twine check dist/*
```

## Adding a Connector

- **SQL databases:** Subclass `SQLConnector` in `src/ctrlz/connectors/base.py` implementing schema introspection, lock-safe snapshotting, `SAVEPOINT`/`ROLLBACK` dry-runs, and topological `rollback_changes`.
- **SaaS / External APIs:** Implement `ExternalConnector` in `src/ctrlz/connectors/base.py`, returning explicit `ReversibilityClass` classifications (`REVERSIBLE`, `COMPENSATABLE`, `IRREVERSIBLE`) and idempotency keys so `CtrlZEngine` can plan, approve, and undo SaaS mutations uniformly.

Please keep code modular, avoid duplicating SQL/rollback logic, and include deterministic adversarial tests with every PR.
