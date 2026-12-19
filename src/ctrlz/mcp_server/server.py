"""FastMCP stdio server for CtrlZ (`db_query`, `db_plan`, `db_approve`, `db_undo`, `db_history`, `db_schema`)."""

from __future__ import annotations

import json
from typing import Annotated, Literal

from mcp.types import ToolAnnotations
from pydantic import Field

try:
    from mcp.server.mcpserver import MCPServer as _ServerClass

    _MCP_V2 = True
except ImportError:  # pragma: no cover - fallback for mcp 1.x
    from mcp.server.fastmcp import FastMCP as _ServerClass  # type: ignore[no-redef]
    from mcp.server.fastmcp.server import Settings

    _MCP_V2 = False

from ..core.types import ConflictPolicy, redact_dsn
from ..engine.orchestrator import CtrlZEngine

_SERVER_INSTRUCTIONS = (
    "CtrlZ is a fail-closed SQL AST firewall, zero-side-effect dry-run gateway, and "
    "1-click LIFO rollback ('Ctrl+Z') proxy for PostgreSQL and SQLite databases. "
    "Always inspect tables with db_schema first, preview risky writes with db_plan, "
    "execute safe queries with db_query (providing a consistent run_id per task), "
    "approve paused plans with db_approve using the single-use HMAC plan_token, "
    "and recover mistakes via db_undo or audit via db_history."
)


def build_mcp_server(engine: CtrlZEngine, name: str = "ctrlz-db"):
    if not _MCP_V2:
        Settings.model_rebuild()
    server_kwargs: dict[str, object] = {"instructions": _SERVER_INSTRUCTIONS}
    if _MCP_V2:
        server_kwargs.update(
            {
                "title": "CtrlZ MCP Server",
                "description": (
                    "Self-hosted transactional SQL AST firewall, dry-run diff gateway, "
                    "and 1-click Ctrl+Z rollback proxy for PostgreSQL and SQLite."
                ),
                "website_url": "https://github.com/Abhinav-2002/ctrlz-mcp",
            }
        )
    mcp = _ServerClass(name, **server_kwargs)

    @mcp.tool(
        annotations=ToolAnnotations(
            title="Inspect Database Schema",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        )
    )
    def db_schema() -> str:
        """Inspect target database tables, primary keys, generated columns, triggers, and FK cascades."""
        try:
            schema = engine.schema()
            return json.dumps({k: v.model_dump() for k, v in schema.items()}, default=str, indent=2)
        except Exception as exc:
            return json.dumps({"error": redact_dsn(str(exc))})

    @mcp.tool(
        annotations=ToolAnnotations(
            title="Execute Guarded SQL Query",
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=False,
            open_world_hint=False,
        )
    )
    def db_query(
        sql: Annotated[str, Field(description="Single SQL statement to analyze and execute through CtrlZ's AST firewall.")],
        run_id: Annotated[str | None, Field(description="Optional agent run identifier grouping related writes for 1-click run undo.")] = None,
        agent_id: Annotated[str | None, Field(description="Optional agent identity (e.g. 'support-bot') for per-agent read scoping and connector inventory.")] = None,
    ) -> str:
        """Execute a SQL statement through CtrlZ's AST firewall, per-agent read scope, snapshot engine, and audit journal.

        - Read queries (SELECT) obey per-agent table/column scopes, PII masking, and row limits.
        - Safe writes within auto-approve limits are snapshotted atomically and executed.
        - Risky/large writes return NEEDS_APPROVAL with a diff and single-use plan_token.
        - Stacked queries, DDL, mutating CTEs, and unbounded DELETE/UPDATEs are denied.
        """
        res = engine.execute(sql, run_id=run_id, agent_id=agent_id, force_dry_run=False)
        return res.model_dump_json(indent=2)

    @mcp.tool(
        annotations=ToolAnnotations(
            title="Dry-Run SQL Mutation Plan",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        )
    )
    def db_plan(
        sql: Annotated[str, Field(description="Single SQL write statement to dry-run inside a rolled-back SAVEPOINT/transaction.")],
        run_id: Annotated[str | None, Field(description="Optional agent run identifier associated with this previewed plan.")] = None,
        agent_id: Annotated[str | None, Field(description="Optional agent identity for scope checks and audit attribution.")] = None,
    ) -> str:
        """Dry-run a SQL mutation with zero database side effects and mint a single-use plan_token."""
        res = engine.execute(sql, run_id=run_id, agent_id=agent_id, force_dry_run=True)
        return res.model_dump_json(indent=2)

    @mcp.tool(
        annotations=ToolAnnotations(
            title="Approve Dry-Run Plan Token",
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=False,
            open_world_hint=False,
        )
    )
    def db_approve(
        plan_token: Annotated[str, Field(description="Single-use HMAC approval token returned by db_query or db_plan.")],
    ) -> str:
        """Approve and atomically execute a dry-run plan using its single-use HMAC plan_token."""
        res = engine.approve(plan_token)
        return res.model_dump_json(indent=2)

    @mcp.tool(
        annotations=ToolAnnotations(
            title="Undo Action or Agent Run",
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=False,
        )
    )
    def db_undo(
        action_id: Annotated[str | None, Field(description="Specific action ID to roll back (mutually exclusive with run_id).")] = None,
        run_id: Annotated[str | None, Field(description="Agent run identifier whose actions should all be rolled back in LIFO order.")] = None,
        conflict_policy: Annotated[
            Literal["ABORT", "SKIP_CONFLICTS", "FORCE"],
            Field(description="How to handle rows edited by humans after the agent write: ABORT, SKIP_CONFLICTS, or FORCE."),
        ] = "ABORT",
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

    @mcp.tool(
        annotations=ToolAnnotations(
            title="Inspect Audit Journal History",
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        )
    )
    def db_history(
        run_id: Annotated[str | None, Field(description="Optional run_id to inspect action diffs; omit to list recent runs and verify SHA-256 chain.")] = None,
        limit: Annotated[int, Field(description="Maximum number of recent runs to return when run_id is omitted.")] = 20,
    ) -> str:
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
