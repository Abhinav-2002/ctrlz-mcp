# CtrlZ (`ctrlz-mcp`)

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-green.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-32_passed_%7C_PG16_suite_included-15803d.svg)](tests/)
[![Product Hunt](https://img.shields.io/badge/Product%20Hunt-Live%20Today-da552f?logo=producthunt&logoColor=white)](https://www.producthunt.com/products/ctrlz-ctrlz-mcp?launch=ctrlz-ctrlz-mcp)
[![M8ven Score](https://m8ven.ai/badge/mcp/abhinav-2002-ctrlz-mcp-ywse6k?v=b703fe5e130d88fd19c2c2f78d57f67c)](https://m8ven.ai/mcp/abhinav-2002-ctrlz-mcp-ywse6k?s=readme)

> **Transactional Dry-Run, Per-Agent Read Scoping, SQL AST Firewall & 1-Click Rollback ("Ctrl+Z") Middleware for AI Agents.**  
> Self-hosted, VPC-first safety & compliance layer for your **existing** **PostgreSQL**, **SQLite**, **MCP**, **Salesforce**, **Stripe**, and **HubSpot** workflows—with zero database migration and zero third-party credential sharing.

![CtrlZ Live Control Plane Demo](assets/ctrlz-demo.gif)

---

## The Core USP (Why CtrlZ?)

Prompt rules break under pressure. Recent 2026 research (*MAP, ICML 2026*; *Shah et al., arXiv 2026*; *AgentRewind, arXiv:2608.14380*) and post-mortems (PocketOS 9-second DB wipe, Replit table drop) proved LLM prompts cannot stop runaway tool calls.

Meanwhile, existing recovery tools all leave a clear gap:
- **File checkpoints** (`Claude Code /rewind`, `StateCLI`, `ccundo`) revert local workspace files—**not** relational SQL deletes or `ON DELETE CASCADE` trees.
- **Database branching** (`Dolt`, `Neon`, `Lakebase`) excels in isolated sandboxes, but cannot surgically roll back 5 agent-corrupted rows while concurrent human users write to `main`.
- **Hosted/BaaS lock-in** (`StitchDB`, `Gregale`, `Relayon`) requires migrating your database or sending production secrets through someone else's cloud proxy.
- **Enterprise backup** (`Rubrik Agent Rewind`) starts at $50K–$500K+/yr RSC contracts.
- **Browser/Chrome extensions** (`OpenA2A`, DOM guards) watch browser tabs, not SQL ASTs or Stripe/HubSpot APIs.

**CtrlZ wraps the database and SaaS APIs you already own** under Apache-2.0:

| Capability | Prompt Rules | File Checkpoints (`StateCLI` / `/rewind`) | DB Branching (`Dolt` / `Neon`) | Hosted / BaaS (`StitchDB` / `Gregale`) | **CtrlZ (`ctrlz-mcp`)** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Keep Existing Postgres / SQLite / SaaS** | Yes | N/A | Partial (`Neon` PG) | No (Platform lock-in) | **Yes (Zero migration)** |
| **Fail-Closed SQL AST Firewall (`sqlglot`)** | No | No | No | Partial | **Yes (Default deny)** |
| **Zero-Side-Effect Dry-Run + HMAC Approvals** | No | No | Branch diff | Session diff | **Yes (Single-use HMAC)** |
| **Multi-Table `ON DELETE CASCADE` + `SET NULL` Undo** | No | No | Whole-branch only | Yes (BaaS only) | **Yes (Parent -> Child)** |
| **Concurrent Human-Edit Conflict Policies** | No | Files only | Merge conflicts | Yes (BaaS only) | **Yes (`ABORT`/`SKIP`/`FORCE`)** |
| **SaaS Undo (`Stripe` + `HubSpot`) in Same Journal** | No | No | No | No | **Yes (`SaasCtrlZEngine`)** |

---

## 60-Second Interactive Quickstart

```bash
# 1. Quick install directly from GitHub (or clone for dev)
pip install "git+https://github.com/Abhinav-2002/ctrlz-mcp.git"
# (Or: uvx --from git+https://github.com/Abhinav-2002/ctrlz-mcp.git ctrlz demo --ui)

# Or clone locally for development:
git clone https://github.com/Abhinav-2002/ctrlz-mcp.git
cd ctrlz-mcp
pip install -e ".[dev]"

# 2. Launch the pre-seeded interactive Control Plane Web UI (Approvals, Live DB, Firewall)
ctrlz demo --ui

# 3. Or run the automated CLI rogue-agent & FK-cascade recovery verification
ctrlz demo

# 4. Generate ctrlz.toml + ready-to-paste MCP configs (Claude, Cursor, Antigravity)
ctrlz init --dialect postgres --dsn "postgresql://user:pass@localhost:5432/mydb"
```

---

## Visual Control Plane Walkthrough

<table>
  <tr>
    <td><img src="assets/screenshot-approval.png" alt="Approval queue diff preview" /></td>
    <td><img src="assets/screenshot-firewall-block.png" alt="SQL AST firewall block" /></td>
    <td><img src="assets/screenshot-cascade-undo.png" alt="Multi-table cascade diff" /></td>
  </tr>
  <tr>
    <td align="center"><sub><b>1. Human Approval Diffs</b> (<code>BEFORE &rarr; AFTER</code>)</sub></td>
    <td align="center"><sub><b>2. Fail-Closed AST Firewall</b> (blocks <code>DROP</code> / <code>1=1</code>)</sub></td>
    <td align="center"><sub><b>3. Multi-Table Cascade Recovery</b> (4 tables in 1 click)</sub></td>
  </tr>
</table>

---

## Key Engineering Guarantees

- **Fail-Closed `sqlglot` AST Firewall:** Blocks stacked queries (`; DROP TABLE ...`), mutating CTEs (`WITH d AS (DELETE ...) SELECT ...`), three-valued tautologies (`WHERE 1=1`, `WHERE NOT (1=2)`, `NULL IS NULL`), `INSERT OR REPLACE`, `ON CONFLICT DO UPDATE` upserts, DDL, manual transaction commands, triggers, PK-less `WITHOUT ROWID` tables, and protected system tables.
- **Zero-Side-Effect Dry-Run + Single-Use HMAC Tokens:** Simulates writes inside `ROLLBACK` (SQLite) or `SAVEPOINT` (PostgreSQL), counts FK-cascaded descendants before any commit, and pauses above `max_rows_auto_approve` with `Approve & run` / `Reject` controls.
- **Atomic Snapshot + Conflict-Safe LIFO Undo (`Ctrl+Z`):** Snapshots rows inside `BEGIN IMMEDIATE` / `SELECT ... FOR UPDATE`, restores deletions **Parent -> Child** (`OVERRIDING SYSTEM VALUE` for Postgres `GENERATED ALWAYS AS IDENTITY`), excludes generated columns, reverses PK-mutating updates cleanly, handles self-referential FKs, and verifies live SHA-256 hashes against interleaved human edits (`ABORT`, `SKIP_CONFLICTS`, `FORCE`).
- **Tamper-Evident Isolated WAL Journal:** Stored outside the target database with SHA-256 chaining (`prev_hash -> entry_hash` + `sql_sha256` verification via `ctrlz verify-journal`).
- **Per-Agent Read Scoping & PII Masking (Prompt-Injection DLP):** Stops poisoned-ticket exfiltration (*ForcedLeak / SalesBleed* class attacks) with per-agent table/sObject allowlists (`AgentScopePolicy`), `denied_columns` (including `SELECT *` & `WHERE` inference checks), expression-aware `masked_columns` (catches `SELECT email AS e`), and per-query + cumulative per-run read row circuit breakers (`max_read_rows`, `max_read_rows_per_run`).
- **Shadow-MCP Agent-to-Connector Inventory & Auditor-Ready Exports:** Hash-chained `access_events` record every read, write, block, approval, and rollback per `(agent_id, connector)` (`ctrlz inventory`, `/api/inventory`), and `ctrlz export-audit --format html|csv|json` generates a self-contained printable report with a SHA-256 verification certificate, XSS escaping, and CSV formula-injection neutralization.
- **Unified SQL + SaaS Compensation:** `SalesforceConnector`, `StripeConnector`, and `HubSpotConnector` plug into `SaasCtrlZEngine` with the exact same read scoping, reversibility classification, dry-run diffs, HMAC approval tokens, optimistic SHA-256 conflict detection, and hash-chained audit journal.

---

## Python SDK Examples

### Database Protection (PostgreSQL & SQLite)
```python
from ctrlz import AuditJournal, ConflictPolicy, CtrlZEngine, PolicyConfig, SQLiteConnector

engine = CtrlZEngine(
    connector=SQLiteConnector("./app.db"),
    journal=AuditJournal("./.ctrlz/journal.db"),
    policy=PolicyConfig(max_rows_auto_approve=10),
)

res = engine.execute("DELETE FROM customers WHERE id = 1", run_id="agent_run_42")
if res.status == "EXECUTED":
    # Instantly restores customers + cascaded orders, order_items, and audit_notes
    rb = engine.undo_run("agent_run_42", conflict_policy=ConflictPolicy.ABORT)
    print(rb.rewind_summary)
```

### SaaS API Protection (Stripe & HubSpot)
```python
from ctrlz import AuditJournal, HubSpotConnector, SaasCtrlZEngine, StripeConnector

journal = AuditJournal("./.ctrlz/saas_journal.db")
stripe_proxy = SaasCtrlZEngine(StripeConnector(api_key="sk_test_..."), journal)

# Blocks payouts/deletes; snapshots customer edits with Idempotency-Key + restores cleanly on undo
exec_res = stripe_proxy.execute(
    "stripe.update_customer",
    {"id": "cus_123", "email": "updated@acme.com"},
    run_id="billing_fix",
)
stripe_proxy.undo_run("billing_fix")

crm_proxy = SaasCtrlZEngine(HubSpotConnector(access_token="pat-..."), journal)
crm_proxy.execute("hubspot.update_deal_stage", {"id": "201", "dealstage": "closedlost"}, run_id="crm_1")
crm_proxy.undo_run("crm_1")
```

---

## Verification Matrix

| Subsystem | Status | Scope Verified |
| :--- | :--- | :--- |
| **SQL AST Firewall & Hardening** | Passed | Stacked SQL, mutating CTEs, 3-valued constant folding, upsert blocking, join updates |
| **SQLite + Multi-Level Cascade Engine** | Passed | `ON DELETE CASCADE`, `SET NULL`, self-referential FKs, PK updates, BLOBs, triggers, conflicts |
| **Stripe & HubSpot SaaS Connectors** | Passed | Deterministic `httpx.MockTransport` suites verifying blocks, idempotency, HMAC approvals & LIFO undo |
| **MCP Wire Protocol, CLI & Web UI** | Passed | Real `stdio_client` subprocess MCP session, Click CLI env/alias tests, XSS-escaped light UI |
| **PostgreSQL 16 Live Integration** | Suite + CI template ready | `GENERATED ALWAYS AS IDENTITY`, stored columns, cascades, `UPDATE ... FROM`, conflicts (`tests/test_postgres_integration.py`, activate [ci.yml](docs/ci-workflows/ci.yml) in `.github/workflows/`) |

---

## Try Online on Glama MCP Directory

[![Abhinav-2002/ctrlz-mcp MCP server](https://glama.ai/mcp/servers/Abhinav-2002/ctrlz-mcp/badges/score.svg)](https://glama.ai/mcp/servers/Abhinav-2002/ctrlz-mcp)

Browse CtrlZ's 6 MCP tools (`db_schema`, `db_query`, `db_plan`, `db_approve`, `db_undo`, `db_history`), inspect its quality score on [Glama MCP Server Directory](https://glama.ai/mcp/servers/Abhinav-2002/ctrlz-mcp), or test the server online using [MCP Inspector](https://glama.ai/mcp/inspector).

---

## Guides & Launch Resources

- [docs/HOW_TO_USE.md](docs/HOW_TO_USE.md) — End-to-end user & PyPI release guide.
- [docs/RESEARCH.md](docs/RESEARCH.md) — 2026 academic papers & verified competitive landscape analysis.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Request lifecycle diagrams & 16-point Edge-Case Matrix.
- [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) — Docker, VPC / Kubernetes deployment templates & IDE MCP setup.
- [docs/SOCIAL_DRAFTS.md](docs/SOCIAL_DRAFTS.md) — LinkedIn, GitHub, Show HN, Reddit & X launch drafts.
- [SECURITY.md](SECURITY.md) — Fail-closed threat model, credential redaction & disclosure policy.
