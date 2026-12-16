"""FastMCP stdio server for CtrlZ (`db_query`, `db_plan`, `db_approve`, `db_undo`, `db_history`, `db_schema`)."""

from __future__ import annotations

import json
from typing import Literal

try:
    from mcp.server.mcpserver import MCPServer as _ServerClass

    _MCP_V2 = True
except ImportError:  # pragma: no cover - fallback for mcp 1.x
    from mcp.server.fastmcp import FastMCP as _ServerClass  # type: ignore[no-redef]
    from mcp.server.fastmcp.server import Settings

    _MCP_V2 = False

from ..core.types import ConflictPolicy, redact_dsn
from ..engine.orchestrator import CtrlZEngine


def build_mcp_server(engine: CtrlZEngine, name: str = "ctrlz-db"):
    if not _MCP_V2:
        Settings.model_rebuild()
    mcp = _ServerClass(name)

    @mcp.tool()
    def db_schema() -> str:
        """Inspect target database tables, primary keys, generated columns, triggers, and FK cascades."""
        try:
            schema = engine.schema()
            return json.dumps({k: v.model_dump() for k, v in schema.items()}, default=str, indent=2)
        except Exception as exc:
            return json.dumps({"error": redact_dsn(str(exc))})

    @mcp.tool()
    def db_query(sql: str, run_id: str | None = None) -> str:
        """Execute a SQL statement through CtrlZ's AST firewall, snapshot engine, and audit journal.

        - Read queries (SELECT) run directly.
        - Safe writes within auto-approve limits are snapshotted atomically and executed.
        - Risky/large writes return NEEDS_APPROVAL with a diff and single-use plan_token.
        - Stacked queries, DDL, mutating CTEs, and unbounded DELETE/UPDATEs are denied.
        """
        res = engine.execute(sql, run_id=run_id, force_dry_run=False)
        return res.model_dump_json(indent=2)

    @mcp.tool()
    def db_plan(sql: str, run_id: str | None = None) -> str:
        """Dry-run a SQL mutation with zero database side effects and mint a single-use plan_token."""
        res = engine.execute(sql, run_id=run_id, force_dry_run=True)
        return res.model_dump_json(indent=2)

    @mcp.tool()
    def db_approve(plan_token: str) -> str:
        """Approve and atomically execute a dry-run plan using its single-use HMAC plan_token."""
        res = engine.approve(plan_token)
        return res.model_dump_json(indent=2)

    @mcp.tool()
    def db_undo(
        action_id: str | None = None,
        run_id: str | None = None,
        conflict_policy: Literal["ABORT", "SKIP_CONFLICTS", "FORCE"] = "ABORT",
    ) -> str:
        """Roll back a single action_id or an entire agent run_id in LIFO topological order."""
        policy = ConflictPolicy(conflict_policy)
        if action_id:
            res = engine.undo_action(action_id, conflict_policy=policy)
        elif run_id:
            res = engine.undo_run(run_id, conflict_policy=policy)
        else:
            return json.dumps({"status": "ERROR", "message": "Provide either action_id or run_id."})
        return res.model_dump_json(indent=2)

    @mcp.tool()
    def db_history(run_id: str | None = None, limit: int = 20) -> str:
        """List recent agent runs or inspect all recorded actions & diffs for a specific run_id."""
        if run_id:
            actions = engine.journal.get_run_actions(run_id, include_rolled_back=True)
            return json.dumps([a.model_dump() for a in actions], default=str, indent=2)
        runs = engine.journal.list_runs(limit=limit)
        ok, errs = engine.journal.verify_integrity()
        return json.dumps(
            {
                "journal_integrity_ok": ok,
                "integrity_errors": errs,
                "runs": [r.model_dump() for r in runs],
            },
            default=str,
            indent=2,
        )

    return mcp
