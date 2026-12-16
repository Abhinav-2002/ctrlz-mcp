# Security Policy & Threat Model

## Fail-Closed Guarantees

CtrlZ (`ctrlz-mcp`) is designed as an enforcement boundary between untrusted or hallucinating LLM tool calls and stateful databases:

1. **Deterministic AST Firewall (`sqlglot`):** Every incoming query is parsed before execution. Unparseable SQL, stacked multi-statement queries (`;`), manual `BEGIN`/`COMMIT`/`ROLLBACK`, mutating CTEs (`WITH ... DELETE/UPDATE/INSERT`), DDL, and unselective writes (`WHERE 1=1`, `NOT (1=2)`, `NULL IS NULL`) fail closed.
2. **Credential Redaction:** Connection strings parsed through `redact_dsn()` strip passwords before exceptions or statuses are serialized back to the MCP client or audit journal.
3. **Single-Use HMAC Plan Tokens:** Above `max_rows_auto_approve`, dry-run mutations return an HMAC-SHA256 token bound to `run_id`, `sql_sha256`, and an expiration TTL. Tokens cannot be replayed, reused after explicit rejection, or applied to a modified SQL statement.
4. **Tamper-Evident Isolated Journal:** Write snapshots and canonical SHA-256 hashes live in a separate SQLite WAL journal (`prev_hash -> entry_hash`, plus `sql_sha256` verification) rather than inside the target database.
5. **Control Plane UI Hardening:** All user-controlled strings (`sql`, `run_id`, JSON diffs, action IDs) are HTML-escaped cleanly in `_DASHBOARD_HTML` with delegated event handlers (`data-*` attributes) instead of inline script interpolation.

## Production Deployment Best Practices

- Pass database DSNs via `CTRLZ_DSN` environment variables or Kubernetes Secrets rather than CLI flags.
- Store the audit journal (`CTRLZ_JOURNAL`) on a separate restricted volume with filesystem permissions inaccessible to the target database role.
- Bind `ctrlz ui` to `127.0.0.1` or place it behind VPC authentication (mTLS / OAuth proxy) before exposing it on a shared network interface.

## Reporting a Vulnerability

Please do not disclose unpatched security vulnerabilities in public issues. Open a private GitHub Security Advisory on `Abhinav-2002/ctrlz-mcp` or include reproduction steps, SQL dialect, and impact details privately to the maintainers.
