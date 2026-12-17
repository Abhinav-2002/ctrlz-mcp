# Social Media, GitHub & Launch Copy Drafts (`ctrlz-mcp`)

All copy below is ready to paste when you publish. Media assets live in [`../assets/`](../assets/):
- **Video for LinkedIn & X/Twitter:** `assets/ctrlz-demo.mp4`
- **Animated GIF for README & Product Hunt:** `assets/ctrlz-demo.gif`
- **High-res Screenshots:** `assets/screenshot-approval.png`, `assets/screenshot-firewall-block.png`, `assets/screenshot-cascade-undo.png`

---

## 1. LinkedIn Launch Post (Attach `assets/ctrlz-demo.mp4`)

> Every week I kept reading the same post-mortem: someone connected an AI coding agent to a live database, wrote *"NEVER drop or wipe production tables"* in the system prompt, and watched the agent bypass prompts and delete live data anyway.
>
> System prompts are probabilistic. Databases aren't.
>
> So I built **CtrlZ (`ctrlz-mcp`)** — an open-source, self-hosted **"Ctrl+Z" transactional firewall and 1-click undo layer** for AI agents (MCP, CLI & Python SDK).
>
> Here is what happens in the 70-second video below:
> 1. An autonomous run executes `DELETE FROM customers WHERE id = 1`
> 2. CtrlZ traverses the foreign-key graph **before** running the query and snapshots all 6 linked rows across 4 tables (`customers`, `orders`, `order_items`, and `audit_notes`)
> 3. Destructive commands like `DROP TABLE` and `DELETE WHERE 1=1` fail closed at the SQL AST firewall (`sqlglot`)
> 4. Bulk edits pause cleanly for human diff review (`BEFORE → AFTER`) with single-use HMAC tokens
> 5. One click on **"Undo all steps"** restores every parent and child row in topological order while checking SHA-256 hashes so concurrent human edits are never overwritten
>
> Unlike enterprise tools that cost $50K+/yr, or hosted proxies that ask for your database password, or BaaS platforms that force you to migrate off your existing DB:
> - **100% self-hosted & VPC-native (Apache-2.0)**
> - **Bring your own PostgreSQL, SQLite, Stripe & HubSpot** — zero DB migration
> - **Tamper-evident SHA-256 hash-chained audit journal**
>
> Repo, live PostgreSQL 16 test suite, Docker, and 10-second `ctrlz demo --ui` are all in the first comment. Would love feedback from anyone wiring MCP agents to real databases!
>
> `#AIAgents #MCP #PostgreSQL #OpenSource #DevTools #AIEngineering`

**LinkedIn First Comment (post immediately after publishing):**
> GitHub repo (Apache-2.0): https://github.com/Abhinav-2002/ctrlz-mcp
>
> Try the live Control Plane locally in 10 seconds:
> ```bash
> git clone https://github.com/Abhinav-2002/ctrlz-mcp.git
> cd ctrlz-mcp
> pip install -e ".[dev]"
> ctrlz demo --ui
> ```
> Works with Claude Code, Cursor, Antigravity, Docker, and Python (`SaasCtrlZEngine` for Stripe & HubSpot included).

- **Verified Live Launch Post:** `https://www.linkedin.com/feed/update/urn:li:activity:7539166968017469440/`

---

## 1B. LinkedIn Follow-Up Post (3 SQL & Rollback Puzzles — Attach `assets/screenshot-firewall-block.png`)

*Scheduled for Friday, December 18, 2026 at 10:00 AM IST.*

> 3 SQL & Rollback Puzzles that break naive AI agent guardrails 🧩
>
> Yesterday I open-sourced CtrlZ (`ctrlz-mcp`), a self-hosted SQL firewall & 1-click "Ctrl+Z" rollback proxy for MCP agents. While hardening it against rogue agent loops, we had to solve 3 nasty edge cases where prompt rules and regex filters fail completely.
>
> How many of these would your current agent setup catch?
>
> 🔹 Level 1 — The Tautology Bypass
> A regex filter blocks `DROP TABLE` and `WHERE 1=1`.
> So an agent writes:
> `DELETE FROM customers WHERE NOT (1=2);`
> Or `WHERE NULL IS NULL`.
> Naive string checks let it straight through—wiping the whole table.
> ✅ CtrlZ parses every query with `sqlglot` and runs three-valued constant folding to fail closed before execution.
>
> 🔹 Level 2 — The Trojan "Read" & Silent Overwrite
> Looks like a harmless `SELECT`, right?
> `WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d;`
> Or an upsert like `INSERT OR REPLACE` / `ON CONFLICT DO UPDATE` that silently overwrites live rows without running `UPDATE` or `DELETE`.
> ✅ CtrlZ inspects the full AST for mutating CTEs and silent upsert overwrites and rejects them at parse time.
>
> 🔹 Level 3 — The Cascade + Human-Edit Race
> An agent runs `DELETE FROM customers WHERE id = 1`, cascading across `orders`, `order_items`, and `audit_notes` (`ON DELETE CASCADE` + `SET NULL`).
> Two minutes later, a human edits one surviving row—and then you click **Undo**.
> How do you restore all 4 tables in topological parent-to-child order *without* clobbering the human's edit?
> ✅ CtrlZ snapshots the full FK graph inside a transaction, hashes every row with SHA-256, and lets you enforce `ABORT`, `SKIP_CONFLICTS`, or `FORCE` at rollback time.
>
> You can test all 3 levels interactively in your browser in 10 seconds:
> ```bash
> git clone https://github.com/Abhinav-2002/ctrlz-mcp.git
> cd ctrlz-mcp && pip install -e ".[dev]" && ctrlz demo --ui
> ```
>
> GitHub: https://github.com/Abhinav-2002/ctrlz-mcp
>
> Which database edge case or SaaS rollback trap would be "Level 4" in your stack? Drop it in the comments 👇
>
> `#AIAgents #MCP #PostgreSQL #OpenSource #SQL #DevTools #AIEngineering`

---

## 2. LinkedIn 7-Slide Carousel Copy

- **Slide 1 (Cover):** **Prompt rules won't save your production DB.** Meet **CtrlZ** — open-source transactional "Ctrl+Z" for AI agents.
- **Slide 2 (The Problem):** 68% of production agents stop in <=10 steps (MAP, ICML 2026). Even deterministic temperature doesn't prevent state-drift bugs (`arXiv:2604.17849`).
- **Slide 3 (Why Existing Options Leave a Gap):**
  - Coding checkpoints (`Claude /rewind`, `StateCLI`) undo files — *not* Postgres cascades or Stripe writes.
  - Database branching (Dolt/Neon) works in sandboxes — *not* cleanly when humans write concurrently to prod.
  - Enterprise backups (Rubrik) cost $50K–$500K+/yr.
- **Slide 4 (How CtrlZ Works):** `Agent Query -> sqlglot AST Firewall -> Zero-Side-Effect Dry-Run -> SHA-256 Isolated Journal -> 1-Click Topological Undo`
- **Slide 5 (Hard Edge Cases Solved):** Mutating CTEs (`WITH ... DELETE`), `NOT (1=2)` tautologies, `INSERT OR REPLACE` / `DO UPDATE`, `ON DELETE CASCADE` + `SET NULL`, `GENERATED ALWAYS AS IDENTITY`, optimistic human-edit conflict detection (`ABORT` / `SKIP_CONFLICTS` / `FORCE`).
- **Slide 6 (SQL + SaaS Under One Roof):** PostgreSQL, SQLite, Stripe (`create_customer`, `update_customer`, `pause_subscription`), and HubSpot (`create_contact`, `update_contact`, `update_deal_stage`).
- **Slide 7 (Try It in 10 Seconds):** `ctrlz demo --ui` — Apache-2.0 open source (`github.com/Abhinav-2002/ctrlz-mcp`).

---

## 3. Show HN Post

- **Title:** `Show HN: CtrlZ – Open-source SQL firewall and 1-click "Ctrl+Z" undo layer for MCP agents`
- **Body:**
  > After reading post-mortems like the PocketOS 9-second DB wipe and Replit's production table deletion, it became clear that prompt guardrails (*"never drop tables"*) fail under long-horizon recovery loops.
  >
  > We looked at existing options: file-checkpoint tools (`StateCLI`, Claude Code `/rewind`) only revert local files; database branching (`Dolt`/`Neon`) works well in isolated sandboxes but isn't surgical on live shared branches with concurrent human traffic; BaaS/cloud platforms (`StitchDB`, `Gregale`) require moving onto their stack; and enterprise solutions (`Rubrik Agent Rewind`) start at five figures.
  >
  > So we built **CtrlZ (`ctrlz-mcp`)**: an Apache-2.0, self-hosted middleware sitting between MCP agents (Claude Code, Cursor, Antigravity) and your *existing* **PostgreSQL, SQLite, Stripe, or HubSpot**:
  >
  > 1. **Fail-closed `sqlglot` AST firewall:** blocks stacked queries, mutating CTEs (`WITH d AS (DELETE ...) SELECT ...`), three-valued constant tautologies (`WHERE NOT (1=2)`, `NULL IS NULL`), `INSERT OR REPLACE` / `ON CONFLICT DO UPDATE`, triggers, and blocked tables.
  > 2. **Zero-side-effect dry-run + HMAC single-use plan tokens:** simulates mutations inside `ROLLBACK`/`SAVEPOINT`, discovers FK descendants (`ON DELETE CASCADE` & `SET NULL`), and pauses above `max_rows_auto_approve`.
  > 3. **Atomic snapshot + surgical LIFO undo:** snapshots Parent->Child inside `BEGIN IMMEDIATE` / `SELECT ... FOR UPDATE`, restores `GENERATED ALWAYS AS IDENTITY` (`OVERRIDING SYSTEM VALUE`), excludes generated columns, and hashes live rows at undo time (`ABORT` / `SKIP_CONFLICTS` / `FORCE`) so interleaved human edits are never overwritten.
  > 4. **Isolated SHA-256 hash-chained WAL journal:** separate from the target database, verified end-to-end (`ctrlz verify-journal`), plus a lightweight local web UI (`ctrlz demo --ui`) and Postgres 16 CI integration suite.
  >
  > Repo: https://github.com/Abhinav-2002/ctrlz-mcp
  >
  > Curious what database dialects, FK quirks, or SaaS APIs (`ExternalConnector`) you'd want supported next!

---

## 4. Reddit (`r/ClaudeAI`, `r/LocalLLaMA`, `r/Python`)

- **Title:** `I built an open-source "Ctrl+Z" firewall and 1-click undo proxy for Claude Code / Cursor / MCP databases (SQLite, Postgres 16, Stripe, HubSpot)`
- **Body:**
  > Tools like `/rewind` undo local file edits, but they **don't** roll back SQL deletes across foreign-key cascades or Stripe/HubSpot API calls.
  >
  > I built **CtrlZ (`ctrlz-mcp`)** (Apache-2.0) to sit locally between any MCP agent and your existing SQLite/PostgreSQL database:
  > - Drops/wipes (`DROP TABLE`, `WHERE 1=1`, `WHERE NOT (1=2)`, `WITH d AS (DELETE...) SELECT`) are rejected at AST parse time.
  > - Bulk writes pause and mint a single-use HMAC plan token with an exact BEFORE -> AFTER row preview.
  > - If an agent deletes a parent customer and cascades across `orders`, `order_items`, and `audit_notes`, one click on **Undo** restores all 4 tables in topological order—and aborts safely if a human modified a row afterwards.
  > - Also includes `StripeConnector` and `HubSpotConnector` via `SaasCtrlZEngine` using the same SHA-256 audit journal.
  >
  > Try the visual sandbox UI locally in 10 seconds: `ctrlz demo --ui`
  > GitHub: https://github.com/Abhinav-2002/ctrlz-mcp

### 4B. Verified Reddit Community Eligibility Audit (Audited Dec 18, 2026 on `u/Even-Koala4027`, 15 Karma)

| Subreddit | Members | Status | Verified Rules & Guidance |
| :--- | :---: | :--- | :--- |
| **`r/mcp`** | ~135K | **ELIGIBLE (#1 Best Fit)** | Self-promotion allowed with clear authorship disclosure; use **`showcase`** flair; video/images enabled (`ctrlz-demo.mp4`); no karma `>15` or account-age blocker. |
| **`r/SideProject`** | ~944K | **ELIGIBLE (#2 Fit)** | No karma `>15` blocker; videos enabled (`allow_videos: true`, `allow_images: false`); follow title format `[Project name] - [Short description]`. |
| **`r/LocalLLaMA`** | — | **BORDERLINE** | No karma `>15` blocker and videos allowed, but must frame specifically around local/open-weight LLM agents + respect `<10%` self-promo ratio. |
| **`r/ClaudeCoding`** | — | **BORDERLINE** | Restricted specifically to Claude Code / Claude model / Claude CLI coding workflows; videos allowed. |
| **`r/ClaudeAI`** | 2.3M | **BLOCKED (Feed)** | **Rule 7** requires **`OP karma > 100`** for feed posts + detailed breakdown of how Claude helped build it (weekly pinned showcase thread available instead). |
| **`r/Python`** | — | **BLOCKED** | Rule 1 bans AI/API wrapper showcases outside dedicated threads; Rule 5 forbids video (`text` only); Rule 11 mandates strict section headings. |
| **`r/opensource`** | ~409K | **FILTERED / DO NOT REPOST** | Text/link only (`allow_videos: false`). Public rules allow OSI (`Apache-2.0`) projects under `Promotional` flair, but AutoModerator immediately filtered a test post referencing `Claude Code` as off-topic and explicitly warns not to resubmit. |

---

## 5. X / Twitter Launch Thread (Attach `assets/ctrlz-demo.mp4` on Tweet 1)

1. System prompts won't stop an AI agent from wiping your Postgres DB under error pressure.
   Meet **CtrlZ (`ctrlz-mcp`)** — an open-source, self-hosted **SQL firewall & 1-click "Ctrl+Z" undo proxy** for MCP agents (PostgreSQL, SQLite, Stripe, HubSpot).
   Watch it catch a 6-row cascade delete & undo it in 1 click 👇 [video: `assets/ctrlz-demo.mp4`]
2. Why existing tools weren't enough:
   • File checkpoints (`/rewind`) don't undo Postgres `ON DELETE CASCADE`
   • DB branches aren't surgical when humans edit concurrently
   • Hosted gateways ask for prod credentials
   CtrlZ wraps your *existing* DB locally under Apache-2.0.
3. Hard edge cases we engineered from day one:
   • Mutating CTE traps (`WITH d AS (DELETE...) SELECT`)
   • Three-valued tautologies (`NOT (1=2)`, `NULL IS NULL`)
   • Upsert overwrite traps (`INSERT OR REPLACE`, `DO UPDATE`)
   • Self-referential FKs, `GENERATED ALWAYS AS IDENTITY`, optimistic SHA-256 conflict detection (`ABORT` / `SKIP_CONFLICTS` / `FORCE`).
4. Not just SQL — the same engine protects external APIs via `StripeConnector` and `HubSpotConnector`: dry-run diffs, single-use HMAC approval tokens, idempotency keys, and LIFO compensation inside one tamper-evident SHA-256 WAL journal.
5. Run the interactive visual sandbox right now:
   `git clone https://github.com/Abhinav-2002/ctrlz-mcp && cd ctrlz-mcp && pip install -e ".[dev]" && ctrlz demo --ui`
   Repo + PostgreSQL 16 suite + architecture docs: https://github.com/Abhinav-2002/ctrlz-mcp

---

## 6. Product Hunt Tagline & Description

- **Tagline (60 chars):** `Transactional firewall & 1-click Ctrl+Z undo for AI agents`
- **Description:** Self-hosted MCP proxy, CLI, Python SDK & web control plane giving AI agents fail-closed SQL safety, zero-side-effect dry-run diffs, HMAC human approvals, FK-cascade row restoration (PostgreSQL 16 & SQLite), and compensating SaaS undo (Stripe & HubSpot) — Apache-2.0 with zero credential lock-in.

---

## 7. Design Partner / CTO Cold DM Template

> Hey [Name] — saw you're shipping autonomous agent workflows touching [Postgres / Stripe / HubSpot]. We just open-sourced **CtrlZ (`ctrlz-mcp`, Apache-2.0)**: a self-hosted MCP safety proxy that runs inside your VPC, blocks unselective SQL via `sqlglot` AST parsing, pauses bulk writes for HMAC approval diffs, and lets you 1-click undo multi-table FK cascades or Stripe/HubSpot updates without overwriting human edits.
>
> Would love 10 minutes of brutal feedback from your infra team on which connector (Salesforce, Slack approvals, or RBAC) would unlock agent write-access for you fastest: https://github.com/Abhinav-2002/ctrlz-mcp
