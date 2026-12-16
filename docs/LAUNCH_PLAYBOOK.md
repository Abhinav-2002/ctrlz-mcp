# CtrlZ (`ctrlz-mcp`) Launch Playbook & Commercial Strategy

## 1. Positioning & Wedge

- **One-liner:** Open-source, self-hosted **"Ctrl+Z" middleware for AI Agents** — fail-closed SQL AST firewall, zero-side-effect dry-run diffs, HMAC approval tokens, and conflict-safe FK-cascade undo over MCP, CLI, and Python SDK.
- **Why developers adopt immediately:** Gives every agent coding session or automation script a local seatbelt in 60 seconds (`ctrlz demo --ui`) without handing production DB credentials to a third-party proxy or paying $50K–$500K/yr for enterprise backup suites.

---

## 2. Open-Core -> Enterprise Monetization Architecture

| Tier | Target Buyer | Included Capabilities |
| :--- | :--- | :--- |
| **OSS Core (Apache-2.0)** | Solo devs, startups, OSS contributors | Full `sqlglot` AST firewall, SQLite + PostgreSQL connectors, local WAL SHA-256 journal, HMAC plan tokens, MCP server, FastAPI Control Plane, `ExternalConnector` SDK |
| **Team / Pro (Self-Hosted License)** | Seed–Series B engineering teams | Slack / Microsoft Teams interactive approval cards (`db_plan -> Approve button`), PostgreSQL multi-tenant central journal store, Stripe + HubSpot + Linear compensating connectors |
| **Enterprise VPC** | Regulated SaaS, Fintech, Healthcare | SAML SSO + RBAC policies per agent identity, Salesforce / Zendesk / Jira connectors, immutable WORM S3 Object-Lock journal shipping for SOC2 / HIPAA audit exports |

---

## 3. Ready-to-Post Community Copy

### Show HN Submission

- **Title:** `Show HN: CtrlZ – Open-source transactional "Ctrl+Z" and SQL firewall for MCP agents`
- **Body:**
  > After reading post-mortems like PocketOS (9-second DB wipe) and Replit's production drop incident, we noticed system-prompt guardrails don't stop LLM tool calls under pressure—and existing agent rewind tools are either closed hosted gateways or $50K+/yr enterprise contracts.
  >
  > So we built **CtrlZ (`ctrlz-mcp`)**, an Apache-2.0 self-hosted middleware that sits between MCP agents (Claude Code, Cursor, Antigravity) and SQLite/PostgreSQL:
  > - **Fail-closed `sqlglot` AST firewall:** blocks stacked SQL, mutating CTEs (`WITH d AS (DELETE ...) SELECT ...`), constant tautology wipes (`WHERE 1=1`, `NOT (1=2)`), and dangerous upserts (`INSERT OR REPLACE` / `DO UPDATE`).
  > - **Zero-side-effect dry-runs:** simulates writes via `ROLLBACK` / `SAVEPOINT`, counts cascaded child rows across `ON DELETE CASCADE` / `SET NULL`, and requires single-use HMAC approval tokens above your threshold.
  > - **Conflict-safe LIFO undo:** captures row snapshots inside `BEGIN IMMEDIATE` / `SELECT ... FOR UPDATE`, restores deleted trees Parent -> Child, and detects human edits made after the agent ran (`ABORT` / `SKIP_CONFLICTS` / `FORCE`).
  > - **Tamper-evident WAL journal:** SHA-256 hash chain isolated from the target DB + 1-click Web Control Plane (`ctrlz demo --ui`).
  >
  > Feedback on the PostgreSQL edge cases and SaaS connector interface (`ExternalConnector`) would be huge.

### Reddit (`r/ClaudeAI` / `r/LocalLLaMA`)

- **Title:** `I built an open-source "Ctrl+Z" MCP proxy so Claude/Cursor can never silently wipe your database`
- **Key hooks:** 10-second `ctrlz demo --ui` walkthrough showing `DROP TABLE` & `WHERE 1=1` getting blocked, an accidental multi-table cascade `DELETE` snapshotted across 4 tables, and restored in 1 click inside the local Control Plane UI.

### X / Launch Thread Outline

1. Prompt rules won't save your prod DB when an agent hallucinates a `DELETE`. Here's **CtrlZ (`ctrlz-mcp`)**: open-source transactional dry-run + 1-click rollback over MCP.
2. How the 6-stage pipeline stops `WITH d AS (DELETE ...) SELECT ...`, `WHERE NOT (1=2)`, and `INSERT OR REPLACE` traps cold.
3. Short screen recording of `ctrlz demo --ui`: trigger bulk approval -> inspect BEFORE/AFTER diff -> Undo multi-table FK cascade -> verify SHA-256 journal chain.
4. `pip install ctrlz-mcp && ctrlz demo --ui` — Apache-2.0, runs inside your VPC with zero credential sharing.
