# CtrlZ (`ctrlz-mcp`) — Production Architecture Specification

**CtrlZ** is a deterministic, self-hosted **Transactional Safety, Dry-Run & Rollback Control Plane** sitting between AI Agents (via MCP, CLI, or Python SDK) and stateful databases/APIs.

---

## 1. High-Level Request & Safety Pipeline

Every SQL tool call passes through a **fail-closed 6-stage pipeline**. An LLM can *never* bypass AST parsing, policy checks, or blast-radius snapshots through prompt wording.

```mermaid
flowchart LR
    A["AI Agent (MCP / CLI / SDK)"] --> B["SQLGlot AST Analyzer"]
    B -->|ParseError / Multi-Stmt / Mutating CTE| X["HARD DENY"]
    B -->|SELECT / EXPLAIN| R["Direct Read Execution"]
    B -->|INSERT / UPDATE / DELETE / DDL| P["Policy Evaluator (Pre-Check)"]
    P -->|Blocked Table / DDL / Triggers / Loop Cap| X
    P -->|Allowed| D["Zero-Side-Effect Dry-Run (ROLLBACK)"]
    D -->|Rows > hard_limit| X
    D -->|Rows > auto_approve & No Token| T["Mint HMAC Single-Use Plan Token (NEEDS_APPROVAL)"]
    D -->|Approved or Within Auto-Limit| E["Atomic Snapshot + Mutate (BEGIN IMMEDIATE / FOR UPDATE)"]
    E --> J["Tamper-Evident SHA-256 Hash-Chained Audit Journal"]
    E --> O["ExecutionResult + rollback action_id"]
```

---

## 2. Dry-Run, Approval Token & Rollback Lifecycle

```mermaid
sequenceDiagram
    participant Agent as AI Agent
    participant CtrlZ as CtrlZ Engine
    participant DB as Target DB (SQLite / Postgres)
    participant Journal as Isolated Audit Journal (WAL)

    Agent->>CtrlZ: db_plan("DELETE FROM customers WHERE id = 1")
    CtrlZ->>DB: BEGIN IMMEDIATE -> Snapshot Target + FK Cascades -> ROLLBACK
    DB-->>CtrlZ: 6 affected rows (1 customer, 2 orders, 3 order_items)
    CtrlZ->>Journal: Mint single-use HMAC plan_token (bound to sql_sha256 + TTL)
    CtrlZ-->>Agent: DryRunPlan + field-level diff + plan_token

    Agent->>CtrlZ: db_approve(plan_token)
    CtrlZ->>Journal: Verify HMAC, TTL, unused status, sql_sha256 match (mark used)
    CtrlZ->>DB: BEGIN IMMEDIATE -> Snapshot Target + Cascades -> Execute DELETE -> COMMIT
    CtrlZ->>Journal: Append ActionRecord (prev_hash -> entry_hash)
    CtrlZ-->>Agent: ExecutionResult (action_id, rollback_cmd)

    Note over Agent,Journal: Step fails later or human spots mistake
    Agent->>CtrlZ: db_undo(action_id, conflict_policy="ABORT")
    CtrlZ->>DB: BEGIN IMMEDIATE -> Verify current hashes vs after_hash
    CtrlZ->>DB: Restore DELETEs Parent->Child -> Revert UPDATEs -> Delete INSERTs Child->Parent -> COMMIT
    CtrlZ->>Journal: Record Rollback + generate AgentRewind rewind_summary
    CtrlZ-->>Agent: RollbackResult (restored_rows=6, rewind_summary)
```

---

## 3. Foreign-Key Cascade & Topological Restoration

When a parent row is deleted with `ON DELETE CASCADE` or `ON DELETE SET NULL`, naive snapshots miss child tables. CtrlZ discovers the schema's FK graph upfront and performs **breadth-first recursive snapshotting** before executing `DELETE`.

```mermaid
flowchart TD
    D["Target DELETE: customers(id=1)"] --> C1["Cascade Snapshot: orders(customer_id=1)"]
    C1 --> C2["Cascade Snapshot: order_items(order_id IN ...)"]
    C1 --> SN["Set-Null Snapshot: invoices(order_id -> captures pre-NULL FK)"]
    subgraph RestoreOrder ["Undo Restoration Order (Single Atomic Txn)"]
        R1["1. Re-insert customers (Parent)"] --> R2["2. Re-insert orders (Child)"]
        R2 --> R3["3. Re-insert order_items (Grandchild)"]
        R3 --> R4["4. Restore invoices.order_id (SET NULL recovery)"]
    end
```

---

## 4. Complete Edge-Case Matrix (12 Hard Engineering Cases Covered)

| # | Edge Case | Failure Mode in Naive Tools | How CtrlZ Solves It |
| :--- | :--- | :--- | :--- |
| **1** | **Mutating CTEs** (`WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d`) | Naive `sql.upper().startswith("SELECT")` treats query as read-only and skips snapshots/blocks. | `sqlglot` AST recursively checks **all** descendant nodes (`find_all`) for `Insert`, `Update`, `Delete`, `Merge`, `Drop`, `Alter`, `Create`, `Truncate`, `Grant`, `Revoke`. Classified `MUTATING_CTE` / `IRREVERSIBLE`. |
| **2** | **Stacked Multi-Statement SQL** (`SELECT 1; DROP TABLE customers;`) | First token looks safe; DB driver runs second destructive statement. | `sqlglot.parse()` counts statements; `len > 1` is rejected upfront (`is_multi_statement=True`, `CRITICAL`). |
| **3** | **Tautology `WHERE` Bypass** (`DELETE FROM users WHERE 1=1 OR id=5`) | Checks only `if "WHERE" in sql`, letting full-table wipes pass. | AST evaluates `WHERE` predicates recursively for constant boolean truths (`1=1`, `'a'='a'`, `TRUE`, `NOT FALSE`, `OR <tautology>`). |
| **4** | **Unparseable / Malformed SQL** | Falls through to DB execution on parser exception. | **Fail-closed:** any `ParseError` or unknown command returns `ReversibilityClass.UNKNOWN` and is denied. |
| **5** | **TOCTOU Race Between Snapshot & Write** | Reading `SELECT` before opening a write lock lets another user mutate rows in between. | SQLite executes snapshot + mutation inside `BEGIN IMMEDIATE`; PostgreSQL uses `BEGIN` + `SELECT ... FOR UPDATE` row locks. |
| **6** | **`ON DELETE CASCADE` Multi-Level Chains** | Snapshotting only the target table loses all cascaded child & grandchild rows forever. | BFS traversal over `fk_children` captures every descendant table (`cascade_depth = 1, 2, ...`) prior to `DELETE`, then restores in **Parent → Child** topological order. |
| **7** | **`ON DELETE SET NULL` FKs** | Deleting a parent silently sets child FK columns to `NULL`, breaking relationships even after parent re-insert. | Captures affected child rows' pre-null FK values as `CASCADE_SET_NULL` changes and restores them via `UPDATE` after parent re-insertion. |
| **8** | **Interleaved Human Edits (Optimistic Conflict Detection)** | Blind undo overwrites human edits made *after* the agent ran. | Stores canonical SHA-256 `after_hash` for every mutated row. During undo, compares current live row hash against `after_hash` under `ABORT` (default, atomic rollback of undo), `SKIP_CONFLICTS`, or `FORCE`. |
| **9** | **Composite PKs, No-PK Tables & `WITHOUT ROWID`** | Assumes single `id` column; crashes on composite PKs or silently corrupts PK-less tables. | Supports arbitrary multi-column composite PKs, falls back to SQLite `rowid` (`__ctrlz_rowid__`) when safe, and fails closed on PK-less `WITHOUT ROWID` tables. |
| **10** | **Generated / Computed Columns** (`GENERATED ALWAYS AS`) | Undo `INSERT`/`UPDATE` attempts to write read-only generated columns and crashes. | Introspects `table_xinfo` (`hidden in (2, 3)`) / `is_generated` and strips generated columns from restore SQL. |
| **11** | **Database Triggers (Hidden Side Effects)** | Triggers mutate secondary tables or fire external webhooks outside the snapshot. | Introspects `sqlite_master` / `pg_trigger` and blocks by default (`block_on_triggers=True`) so hidden side effects aren't silently missed. |
| **12** | **Tampered or Co-Located Audit Journal (PocketOS Trap)** | Storing undo logs inside the target DB lets a rogue command wipe backups too; plain logs can be altered. | Audit journal lives in a **separate isolated SQLite WAL file** with a **SHA-256 hash chain** (`prev_hash → entry_hash`) + `ctrlz verify-journal` integrity check + HMAC-signed single-use approval tokens. |
| **13** | **Lossless Typed Row Serialization** | Standard `json.dumps` breaks `bytes`/`BLOB`, `Decimal`, `datetime`, `UUID`, and `bool` vs `int`. | Typed wrapper serialization (`__ctrlz_type__`) preserves exact Python/SQL types across snapshot and restore, plus canonical hashing. |
| **14** | **Three-Valued Constant Folding (`NOT (1=2)`, `NULL IS NULL`)** | Shallow literal checks miss negated contradictions and constant `IS NULL` tautologies. | `eval_const_bool()` recursively folds `NOT`, `AND`, `OR`, `IS NULL`, and comparisons in three-valued logic. |
| **15** | **`INSERT OR REPLACE` & `ON CONFLICT DO UPDATE` Upserts** | Treated as pure `INSERT`, so `undo` deletes the replaced/updated row permanently instead of restoring the pre-existing row! | AST blocks `INSERT OR REPLACE` and `ON CONFLICT DO UPDATE` as `IRREVERSIBLE` (while permitting safe `ON CONFLICT DO NOTHING`). |
| **16** | **Multi-Table `UPDATE ... FROM` / `DELETE ... USING` Joins** | Naive `SELECT * FROM target WHERE ...` crashes on joined column references or snapshots non-target columns. | Builds target-qualified `DISTINCT` / `IN (...) FOR UPDATE` snapshot queries preserving full `FROM`/`USING`/`JOIN` clauses. |

---

## 5. Multi-Connector Extensibility (`ExternalConnector`)

Beyond SQL (`SQLiteConnector` and `PostgresConnector`), `src/ctrlz/connectors/base.py` defines `ExternalConnector` so SaaS connectors (Stripe, HubSpot, GitHub, Slack) plug into the exact same `CtrlZEngine` journal, dry-run diff, approval token, and LIFO rollback flow using `ReversibilityClass` (`REVERSIBLE` / `COMPENSATABLE` / `IRREVERSIBLE`).
