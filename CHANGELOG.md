# Changelog

All notable changes to `ctrlz-mcp` will be documented in this file.

## [0.1.0] - 2026-12-17

### Added
- **Fail-Closed SQL AST Firewall (`sqlglot`):** Blocks stacked queries, mutating CTEs, DDL, manual transaction control, three-valued constant tautologies (`WHERE 1=1`, `NOT (1=2)`, `NULL IS NULL`), `INSERT OR REPLACE`, and `ON CONFLICT DO UPDATE`.
- **Zero-Side-Effect Dry-Run & HMAC Approval Tokens:** Isolated rollback simulation with blast-radius counting (including FK cascades), TTL expiration, single-use HMAC signatures, and explicit plan rejection (`reject_plan_token`).
- **SQLite & PostgreSQL Connectors:** Atomic snapshots (`BEGIN IMMEDIATE` / `SELECT ... FOR UPDATE`), recursive multi-level `ON DELETE CASCADE`, `ON DELETE SET NULL`, and self-referential FK snapshotting, composite PKs, PK-modifying updates, generated column skipping, Postgres `GENERATED ALWAYS AS IDENTITY` (`OVERRIDING SYSTEM VALUE`) restore support, `UPDATE ... FROM` / `DELETE ... USING` join snapshotting, and trigger blocking.
- **SaaS Compensating Connectors (`SaasCtrlZEngine`):** Built-in `StripeConnector` (customers, subscriptions, refunds, payouts blocked, idempotency keys) and `HubSpotConnector` (CRM contacts, deal stages, GDPR purge blocked) sharing the same dry-run diff, HMAC approval, and SHA-256 audit journal pipeline.
- **Conflict-Safe Topological Undo:** LIFO rollback (`undo_action`, `undo_run`, `rewind_to`) with `ABORT`, `SKIP_CONFLICTS`, and `FORCE` policies backed by canonical SHA-256 row hashes.
- **Tamper-Evident Audit Journal:** Isolated SQLite WAL journal with `prev_hash -> entry_hash` and `sql_sha256` verification.
- **Three Native Interfaces:** MCP stdio server (`mcp 1.x` & `2.x` compatible), warm light-mode XSS-hardened FastAPI Web Control Plane (`Activity & Undo`, `Live Database`, `Try It Live` playground), and Click CLI (`init`, `demo`, `demo --ui`, `mcp`, `ui`, `query`, `plan`, `approve`, `undo`, `history`, `verify-journal`).
- **Docker & CI/CD:** Production non-root `Dockerfile`, GitHub Actions workflow with Python 3.11/3.12 + live PostgreSQL 16 integration service, and PyPI OIDC Trusted Publishing workflow.
