# How to Use CtrlZ (`ctrlz-mcp`)

This guide walks you from a **10-second live UI demo** to protecting production **PostgreSQL, SQLite, Stripe, and HubSpot** across Claude Code, Cursor, Antigravity, Docker, and Python.

---

## 1. 10-Second Interactive Demo (Visual Control Plane)

```bash
pip install -e ".[dev]"   # Or once published to PyPI: pip install ctrlz-mcp
ctrlz demo --ui
```

Open **http://127.0.0.1:8787** in your browser. Inside the calm light-mode interface:
1. **`Activity & Undo` tab:** Review paused bulk changes (**Approve & run** / **Reject**) or click **`Undo this step`** / **`Undo all steps`** on `run_rogue_cleanup` to recover 6 cascaded rows across 4 tables in one click.
2. **`Live Database` tab:** Watch real database rows (`customers`, `orders`, `order_items`, `audit_notes`) vanish and return immediately after Undo.
3. **`Try It Live` tab:** Click **`Try DROP TABLE`**, **`Try WHERE 1=1`**, **`Try 3-Row Bulk Update`**, or **`Add Sample Customer`** to see the AST firewall, approval queue, and snapshot journal work live.

To run the automated non-interactive terminal verification demo instead:
```bash
ctrlz demo
```

---

## 2. Connect to Claude Code, Cursor, or Antigravity (MCP Server)

Run `ctrlz init` to generate your policy file (`ctrlz.toml`) and print copy-paste configs using environment variables (keeping DB passwords out of process flags):

```bash
# SQLite setup
ctrlz init --dialect sqlite --dsn ./app.db

# PostgreSQL setup
ctrlz init --dialect postgres --dsn "postgresql://user:pass@localhost:5432/mydb"
```

### Exposed MCP Tools
Any MCP client connected to `ctrlz mcp` automatically receives 6 safety-wrapped tools:
- `db_schema` — Inspects tables, primary keys, generated columns, triggers, and FK cascades.
- `db_query(sql, run_id)` — Executes safe reads/small writes cleanly; returns `NEEDS_APPROVAL` with diff + single-use `plan_token` above `max_rows_auto_approve`; blocks unsafe ASTs (`DENIED`).
- `db_plan(sql, run_id)` — Always simulates via `ROLLBACK` / `SAVEPOINT` with zero DB changes and returns an HMAC `plan_token`.
- `db_approve(plan_token)` — Validates HMAC signature, expiry, single-use status, and `sql_sha256`, then executes atomically.
- `db_undo(action_id, run_id, conflict_policy)` — Rolls back a step or entire `run_id` in LIFO topological order (`ABORT`, `SKIP_CONFLICTS`, `FORCE`).
- `db_history(run_id)` — Lists runs, diffs, and verifies the SHA-256 hash chain.

---

## 3. Conflict Policies Explained Simply

When a **human** edits a row *after* an AI agent touched it, CtrlZ detects the hash mismatch during Undo and follows your selected policy:
- **`ABORT` (Safe Default):** Stops the entire Undo cleanly and leaves the database untouched if any human conflict exists.
- **`SKIP_CONFLICTS`:** Restores every untouched row and safely skips rows modified by humans.
- **`FORCE`:** Overwrites subsequent human edits back to the agent's pre-mutation snapshot.

---

## 4. Python SDK: PostgreSQL & SQLite

```python
from ctrlz import AuditJournal, ConflictPolicy, CtrlZEngine, PolicyConfig, PostgresConnector

engine = CtrlZEngine(
    connector=PostgresConnector("postgresql://user:pass@localhost:5432/mydb"),
    journal=AuditJournal("./.ctrlz/journal.db"),
    policy=PolicyConfig(max_rows_auto_approve=5),
)

res = engine.execute("DELETE FROM customers WHERE id = 42", run_id="support_agent_09")
if res.status == "NEEDS_APPROVAL":
    print("Preview diff:", res.plan.changes)
    res = engine.approve(res.plan.plan_token)

# Something went wrong downstream? One command restores parent + FK child rows:
rb = engine.undo_run("support_agent_09", conflict_policy=ConflictPolicy.ABORT)
print(rb.rewind_summary)
```

---

## 5. Python SDK: SaaS Connectors (Stripe & HubSpot)

Wrap external API agents using the exact same dry-run diff, HMAC approval gate, idempotency keys, and SHA-256 journal:

```python
from ctrlz import AuditJournal, HubSpotConnector, SaasCtrlZEngine, StripeConnector

journal = AuditJournal("./.ctrlz/saas_journal.db")

# Stripe protection (blocks payouts/deletes; snapshots updates & subscriptions)
stripe_engine = SaasCtrlZEngine(StripeConnector(api_key="sk_test_..."), journal)
plan = stripe_engine.execute(
    "stripe.update_customer",
    {"id": "cus_123", "email": "new@acme.com"},
    run_id="billing_agent_1",
    force_dry_run=True,
)
executed = stripe_engine.approve(plan["plan_token"])
stripe_engine.undo_run("billing_agent_1")  # Restores exact prior customer fields via Idempotency-Key

# HubSpot protection (blocks GDPR purge; snapshots CRM contacts & deal stages)
hs_engine = SaasCtrlZEngine(HubSpotConnector(access_token="pat-na1-..."), journal)
hs_engine.execute("hubspot.update_deal_stage", {"id": "991", "dealstage": "closedlost"}, run_id="crm_1")
hs_engine.undo_run("crm_1")  # Restores prior dealstage via PATCH
```

---

## 6. CLI Command Reference

| Command | Purpose | Example |
| :--- | :--- | :--- |
| `ctrlz init` | Create `ctrlz.toml` + print MCP configs | `ctrlz init --dialect postgres --db "$CTRLZ_DSN"` |
| `ctrlz demo` | Run automated attack-block & cascade-undo test | `ctrlz demo` |
| `ctrlz demo --ui` | Launch pre-seeded interactive UI on `127.0.0.1:8787` | `ctrlz demo --ui --reset` |
| `ctrlz mcp` | Start stdio MCP server (`CTRLZ_DSN` supported) | `ctrlz mcp --db ./app.db` |
| `ctrlz ui` | Launch Web Control Plane for your live DB | `ctrlz ui --dialect postgres --dsn "$CTRLZ_DSN"` |
| `ctrlz query` | Run SQL through AST firewall + snapshot | `ctrlz query --db ./app.db "UPDATE ..."` |
| `ctrlz plan` / `approve` | Dry-run & consume HMAC plan token | `ctrlz approve --db ./app.db plan_...` |
| `ctrlz undo` | Undo `--run` or single `action_id` | `ctrlz undo --db ./app.db --run my_run` |
| `ctrlz verify-journal` | Verify SHA-256 hash chain + SQL integrity | `ctrlz verify-journal --journal ./.ctrlz/journal.db` |

---

## 7. Publishing `ctrlz-mcp` to PyPI (2 Minutes)

Our PyPI OIDC Trusted Publishing workflow template ([`docs/ci-workflows/release.yml`](ci-workflows/release.yml)) can be activated inside `.github/workflows/release.yml` (after refreshing OAuth with `gh auth refresh -h github.com -s workflow`):
1. Log into [pypi.org](https://pypi.org) &rarr; **Publishing** &rarr; **Add a new pending publisher**:
   - PyPI Project Name: `ctrlz-mcp`
   - Owner: `Abhinav-2002`
   - Repository: `ctrlz-mcp`
   - Workflow name: `release.yml`
2. On GitHub &rarr; **Releases** &rarr; **Draft a new release** with tag `v0.1.0` &rarr; **Publish release**. GitHub Actions builds, runs `twine check`, and publishes to PyPI automatically!
