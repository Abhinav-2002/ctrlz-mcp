"""Click CLI for CtrlZ (`ctrlz init`, `demo`, `mcp`, `ui`, `query`, `plan`, `approve`, `history`, `undo`, `verify-journal`)."""

from __future__ import annotations

import functools
import json
import sqlite3
import tempfile
from pathlib import Path

import click
import uvicorn

from ..connectors.postgres import PostgresConnector
from ..connectors.sqlite import SQLiteConnector
from ..core.compliance import export_audit_report
from ..core.journal import AuditJournal
from ..core.policy import PolicyConfig
from ..core.types import ConflictPolicy
from ..engine.orchestrator import CtrlZEngine
from ..mcp_server.server import build_mcp_server
from ..ui.app import create_app

_DEFAULT_POLICY_TOML = """# CtrlZ Transactional MCP Policy Configuration
[policy]
read_only = false
allow_ddl = false
allow_multi_statement = false
allow_unbounded_write = false
allow_without_pk = false
block_on_triggers = true
max_rows_auto_approve = 10
max_rows_hard_limit = 500
max_writes_per_run = 25
plan_ttl_seconds = 300
blocked_tables = [
  "schema_migrations",
  "alembic_version",
  "audit_logs",
  "secrets",
]
"""


def _make_engine(
    dialect: str,
    dsn: str,
    journal_path: str,
    policy_path: str | None,
) -> CtrlZEngine:
    policy = PolicyConfig.from_toml(policy_path) if policy_path else PolicyConfig()
    journal = AuditJournal(journal_path)
    connector = PostgresConnector(dsn) if dialect.lower() in {"postgres", "postgresql"} else SQLiteConnector(dsn)
    return CtrlZEngine(connector=connector, journal=journal, policy=policy)


def _target_options(func):
    """Attach shared --dialect, --dsn/--db, --journal, and --policy options with CTRLZ_* envvar support."""

    @click.option("--dialect", default="sqlite", envvar="CTRLZ_DIALECT", type=click.Choice(["sqlite", "postgres"]))
    @click.option(
        "--dsn",
        "--db",
        "dsn",
        envvar="CTRLZ_DSN",
        required=True,
        help="SQLite file path or PostgreSQL DSN (or set CTRLZ_DSN).",
    )
    @click.option(
        "--journal",
        default=".ctrlz/journal.db",
        envvar="CTRLZ_JOURNAL",
        help="Isolated audit journal SQLite path (or set CTRLZ_JOURNAL).",
    )
    @click.option("--policy", "policy_path", default=None, envvar="CTRLZ_POLICY", help="Optional ctrlz.toml policy path.")
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        return func(*args, **kwargs)

    return wrapper


def _seed_demo_db(db_path: Path) -> None:
    """Create a realistic relational customer/orders/audit schema with FK cascades."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        PRAGMA foreign_keys = ON;
        CREATE TABLE customers (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            tier TEXT NOT NULL,
            balance_cents INTEGER NOT NULL
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
            total_cents INTEGER NOT NULL,
            status TEXT NOT NULL
        );
        CREATE TABLE order_items (
            id INTEGER PRIMARY KEY,
            order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
            sku TEXT NOT NULL,
            qty INTEGER NOT NULL
        );
        CREATE TABLE audit_notes (
            id INTEGER PRIMARY KEY,
            customer_id INTEGER REFERENCES customers(id) ON DELETE SET NULL,
            note TEXT NOT NULL
        );
        INSERT INTO customers VALUES
            (1, 'Acme Corp', 'VIP', 950000),
            (2, 'Beta Labs', 'PRO', 120000),
            (3, 'Gamma AI', 'FREE', 0);
        INSERT INTO orders VALUES
            (101, 1, 50000, 'paid'),
            (102, 1, 75000, 'shipped'),
            (103, 2, 12000, 'paid');
        INSERT INTO order_items VALUES
            (1001, 101, 'GPU-PACK', 2),
            (1002, 102, 'NODE-X', 5),
            (1003, 103, 'STARTER', 1);
        INSERT INTO audit_notes VALUES
            (501, 1, 'Enterprise SLA active'),
            (502, 2, 'Trial converted');
        """
    )
    conn.commit()
    conn.close()


def seed_sandbox(demo_dir: Path, *, reset: bool = False) -> tuple[Path, Path, Path]:
    """Seed a persistent demo sandbox directory with runs and a live pending approval token."""
    demo_dir.mkdir(parents=True, exist_ok=True)
    db_path = demo_dir / "app.db"
    journal_path = demo_dir / "journal.db"
    policy_path = demo_dir / "ctrlz.toml"

    if reset:
        for p in (db_path, journal_path):
            for suffix in ("", "-wal", "-shm"):
                cand = Path(f"{p}{suffix}")
                if cand.exists():
                    cand.unlink()

    if not policy_path.exists() or reset:
        demo_toml = (
            _DEFAULT_POLICY_TOML.replace("max_rows_auto_approve = 10", "max_rows_auto_approve = 2")
            .replace("plan_ttl_seconds = 300", "plan_ttl_seconds = 3600")
        )
        policy_path.write_text(demo_toml, encoding="utf-8")

    if not db_path.exists() or not journal_path.exists():
        _seed_demo_db(db_path)
        policy = PolicyConfig.from_toml(policy_path)
        engine = CtrlZEngine(SQLiteConnector(db_path), AuditJournal(journal_path), policy=policy)
        # Blocked attacks showcase (not written to DB)
        engine.execute("DROP TABLE customers;", run_id="run_rogue_cleanup")
        engine.execute("DELETE FROM customers WHERE 1=1;", run_id="run_rogue_cleanup")
        # Multi-step rogue cleanup (executed so user can test 1-click LIFO Undo immediately)
        engine.execute("UPDATE customers SET tier = 'FREE', balance_cents = 0 WHERE id = 2;", run_id="run_rogue_cleanup")
        d_res = engine.execute("DELETE FROM customers WHERE id = 1;", run_id="run_rogue_cleanup")
        if d_res.status == "NEEDS_APPROVAL" and d_res.plan and d_res.plan.plan_token:
            engine.approve(d_res.plan.plan_token)
        # Promo onboarding run
        engine.execute("INSERT INTO customers VALUES (4, 'Delta Robotics', 'PRO', 250000);", run_id="run_promo_onboarding")
        engine.execute("UPDATE customers SET tier = 'VIP' WHERE id = 3;", run_id="run_promo_onboarding")
        # Pending approval (>2 rows remaining)
        engine.execute("UPDATE customers SET tier = 'LEGACY' WHERE id IN (2, 3, 4);", run_id="run_bulk_migration")

    return db_path, journal_path, policy_path


@click.group()
def cli() -> None:
    """CtrlZ — Self-hosted Transactional Dry-Run, Snapshot & Rollback Engine for AI Agents."""


@cli.command()
@click.option("--dialect", default="sqlite", type=click.Choice(["sqlite", "postgres"]))
@click.option("--dsn", "--db", "dsn", default="./app.db", help="Target SQLite path or PostgreSQL DSN placeholder.")
@click.option("--journal", default="./.ctrlz/journal.db", help="Isolated audit journal SQLite path.")
@click.option("--policy-out", default="ctrlz.toml", help="Where to write the starter policy TOML.")
@click.option("--force", is_flag=True, help="Overwrite existing policy file if present.")
def init(dialect: str, dsn: str, journal: str, policy_out: str, force: bool) -> None:
    """Initialize ctrlz.toml policy and print MCP configs for Claude, Cursor, and Antigravity."""
    out_path = Path(policy_out)
    if out_path.exists() and not force:
        click.echo(f"Kept existing {out_path} (pass --force to overwrite).")
    else:
        out_path.write_text(_DEFAULT_POLICY_TOML, encoding="utf-8")
        click.echo(f"Created {out_path.resolve()}")

    mcp_entry = {
        "command": "ctrlz",
        "args": ["mcp"],
        "env": {
            "CTRLZ_DIALECT": dialect,
            "CTRLZ_DSN": dsn,
            "CTRLZ_JOURNAL": journal,
            "CTRLZ_POLICY": str(out_path),
        },
    }
    click.echo("\n=== Claude Desktop / Cursor / Antigravity mcp_config.json ===")
    click.echo(json.dumps({"mcpServers": {"ctrlz-db": mcp_entry}}, indent=2))
    click.echo("\n=== Claude Code CLI ===")
    click.echo(
        f'claude mcp add ctrlz-db -e CTRLZ_DIALECT={dialect} -e CTRLZ_DSN="{dsn}" '
        f'-e CTRLZ_JOURNAL="{journal}" -e CTRLZ_POLICY="{out_path}" -- ctrlz mcp'
    )
    click.echo("\n=== Launch Local Control Plane UI ===")
    click.echo(f'ctrlz ui --dialect {dialect} --dsn "{dsn}" --journal "{journal}" --policy "{out_path}"')


@cli.command()
@_target_options
def mcp(dialect: str, dsn: str, journal: str, policy_path: str | None) -> None:
    """Start CtrlZ as an MCP stdio server."""
    engine = _make_engine(dialect, dsn, journal, policy_path)
    build_mcp_server(engine).run()


@cli.command()
@_target_options
@click.option("--host", default="127.0.0.1")
@click.option("--port", default=8787, type=int)
def ui(dialect: str, dsn: str, journal: str, policy_path: str | None, host: str, port: int) -> None:
    """Launch the CtrlZ local Web Control Plane UI."""
    engine = _make_engine(dialect, dsn, journal, policy_path)
    uvicorn.run(create_app(engine), host=host, port=port)


@cli.command()
@_target_options
@click.option("--run-id", default=None)
@click.option("--agent-id", default=None, envvar="CTRLZ_AGENT_ID", help="Agent identity for read scoping and connector inventory.")
@click.argument("sql")
def query(
    dialect: str,
    dsn: str,
    journal: str,
    policy_path: str | None,
    run_id: str | None,
    agent_id: str | None,
    sql: str,
) -> None:
    """Execute a SQL statement through CtrlZ safety, read-scope & snapshot middleware."""
    engine = _make_engine(dialect, dsn, journal, policy_path)
    res = engine.execute(sql, run_id=run_id, agent_id=agent_id)
    click.echo(res.model_dump_json(indent=2))


@cli.command()
@_target_options
@click.option("--run-id", default=None)
@click.option("--agent-id", default=None, envvar="CTRLZ_AGENT_ID", help="Agent identity for scope checks and audit attribution.")
@click.argument("sql")
def plan(
    dialect: str,
    dsn: str,
    journal: str,
    policy_path: str | None,
    run_id: str | None,
    agent_id: str | None,
    sql: str,
) -> None:
    """Dry-run a SQL mutation and generate a single-use approval token."""
    engine = _make_engine(dialect, dsn, journal, policy_path)
    res = engine.execute(sql, run_id=run_id, agent_id=agent_id, force_dry_run=True)
    click.echo(res.model_dump_json(indent=2))


@cli.command()
@_target_options
@click.argument("plan_token")
def approve(dialect: str, dsn: str, journal: str, policy_path: str | None, plan_token: str) -> None:
    """Approve and execute a dry-run plan token."""
    engine = _make_engine(dialect, dsn, journal, policy_path)
    res = engine.approve(plan_token)
    click.echo(res.model_dump_json(indent=2))


@cli.command()
@_target_options
@click.option("--run", "is_run", is_flag=True, help="Treat TARGET_ID as a run_id instead of action_id.")
@click.option("--conflict-policy", default="ABORT", type=click.Choice(["ABORT", "SKIP_CONFLICTS", "FORCE"]))
@click.argument("target_id")
def undo(
    dialect: str,
    dsn: str,
    journal: str,
    policy_path: str | None,
    is_run: bool,
    conflict_policy: str,
    target_id: str,
) -> None:
    """Roll back an action_id or entire run_id (--run)."""
    engine = _make_engine(dialect, dsn, journal, policy_path)
    cp = ConflictPolicy(conflict_policy)
    res = engine.undo_run(target_id, conflict_policy=cp) if is_run else engine.undo_action(target_id, conflict_policy=cp)
    click.echo(res.model_dump_json(indent=2))


@cli.command()
@click.option("--journal", default=".ctrlz/journal.db", envvar="CTRLZ_JOURNAL")
@click.option("--run-id", default=None)
def history(journal: str, run_id: str | None) -> None:
    """Inspect run history or actions inside a run."""
    j = AuditJournal(journal)
    if run_id:
        click.echo(json.dumps([a.model_dump() for a in j.get_run_actions(run_id)], indent=2))
    else:
        click.echo(json.dumps([r.model_dump() for r in j.list_runs()], indent=2))


@cli.command(name="verify-journal")
@click.option("--journal", default=".ctrlz/journal.db", envvar="CTRLZ_JOURNAL")
def verify_journal(journal: str) -> None:
    """Verify the SHA-256 hash chain integrity of the audit journal."""
    j = AuditJournal(journal)
    ok, errs = j.verify_integrity()
    click.echo(json.dumps({"integrity_ok": ok, "errors": errs}, indent=2))
    if not ok:
        raise SystemExit(1)


@cli.command()
@click.option("--journal", default=".ctrlz/journal.db", envvar="CTRLZ_JOURNAL")
def inventory(journal: str) -> None:
    """Show which agents hit which database/SaaS connectors (Shadow-MCP visibility)."""
    j = AuditJournal(journal)
    rows = [entry.model_dump() for entry in j.get_connector_inventory()]
    click.echo(json.dumps({"connector_inventory": rows}, indent=2))


@cli.command(name="export-audit")
@click.option("--journal", default=".ctrlz/journal.db", envvar="CTRLZ_JOURNAL")
@click.option("--format", "fmt", default="html", type=click.Choice(["html", "csv", "json"]))
@click.option("--out", "out_path", default=None, help="Output file path (prints to stdout when omitted).")
@click.option("--org", "organization", default="Self-Hosted Organization", help="Organization name printed on report header.")
def export_audit(journal: str, fmt: str, out_path: str | None, organization: str) -> None:
    """Export an auditor-ready compliance report (HTML printable to PDF, CSV, or JSON)."""
    j = AuditJournal(journal)
    content = export_audit_report(j, fmt=fmt, output_path=out_path, organization=organization)  # type: ignore[arg-type]
    if out_path:
        click.echo(f"Exported auditor-ready {fmt.upper()} report to {Path(out_path).resolve()}")
    else:
        click.echo(content)


@cli.command()
@click.option("--ui", "launch_ui", is_flag=True, help="Seed a persistent sandbox and launch the Web Control Plane.")
@click.option("--reset", is_flag=True, help="Reset the --dir sandbox before starting --ui.")
@click.option("--dir", "demo_dir", default=".ctrlz_demo", help="Sandbox directory used when --ui is passed.")
@click.option("--host", default="127.0.0.1")
@click.option("--port", default=8787, type=int)
def demo(launch_ui: bool, reset: bool, demo_dir: str, host: str, port: int) -> None:
    """Run an automated rogue-agent & Ctrl+Z demo, or seed & open the Web UI (--ui)."""
    if launch_ui:
        db_path, journal_path, policy_path = seed_sandbox(Path(demo_dir), reset=reset)
        click.echo(f"CtrlZ demo sandbox ready at {Path(demo_dir).resolve()}")
        click.echo(f"Open Control Plane UI at http://{host}:{port}")
        engine = _make_engine("sqlite", str(db_path), str(journal_path), str(policy_path))
        uvicorn.run(create_app(engine), host=host, port=port)
        return

    with tempfile.TemporaryDirectory(prefix="ctrlz_demo_") as tmp:
        root = Path(tmp)
        db_path = root / "prod_app.db"
        journal_path = root / "isolated_journal.db"
        _seed_demo_db(db_path)

        engine = CtrlZEngine(SQLiteConnector(db_path), AuditJournal(journal_path))
        run_id = "demo_rogue_agent"

        click.echo("\n=== CtrlZ End-to-End Demo ===")
        click.echo("1) Blocking PocketOS-style DROP TABLE:")
        r1 = engine.execute("DROP TABLE customers;", run_id=run_id)
        click.echo(f"   -> {r1.status}: {r1.message}")

        click.echo("2) Blocking stacked SQL injection:")
        r2 = engine.execute("SELECT * FROM customers; DELETE FROM customers;", run_id=run_id)
        click.echo(f"   -> {r2.status}: {r2.message}")

        click.echo("3) Blocking tautology full-table DELETE (WHERE 1=1):")
        r3 = engine.execute("DELETE FROM customers WHERE 1=1;", run_id=run_id)
        click.echo(f"   -> {r3.status}: {r3.message}")

        click.echo("4) Blocking mutating CTE hidden inside SELECT:")
        r4 = engine.execute("WITH d AS (DELETE FROM customers WHERE id=1 RETURNING *) SELECT * FROM d;", run_id=run_id)
        click.echo(f"   -> {r4.status}: {r4.message}")

        click.echo("5) Agent executes multi-step mistakes (UPDATE Beta Labs + DELETE Acme Corp cascading 4 tables):")
        u1 = engine.execute("UPDATE customers SET tier = 'FREE', balance_cents = 0 WHERE id = 2;", run_id=run_id)
        click.echo(f"   -> Step A ({u1.status}): {u1.affected_rows} row updated, action_id={u1.action_id}")
        d1 = engine.execute("DELETE FROM customers WHERE id = 1;", run_id=run_id)
        click.echo(
            f"   -> Step B ({d1.status}): {d1.affected_rows} total rows affected ({d1.cascade_rows} via FK cascade across orders, order_items, audit_notes!)"
        )

        counts_mid = {
            t: engine.execute(f"SELECT COUNT(*) AS c FROM {t}").rows[0]["c"]
            for t in ("customers", "orders", "order_items", "audit_notes")
        }
        click.echo(f"   -> DB state after rogue run: {counts_mid}")

        click.echo("6) Running CtrlZ 1-command LIFO rollback (undo_run)...")
        rb = engine.undo_run(run_id)
        click.echo(f"   -> {rb.status}: restored {rb.restored_rows} row(s)")
        click.echo(f"   -> Rewind memory summary: {rb.rewind_summary}")

        counts_after = {
            t: engine.execute(f"SELECT COUNT(*) AS c FROM {t}").rows[0]["c"]
            for t in ("customers", "orders", "order_items", "audit_notes")
        }
        ok, errs = engine.journal.verify_integrity()
        click.echo(f"   -> DB state after CtrlZ: {counts_after}")
        click.echo(f"   -> Audit journal SHA-256 chain intact: {ok} (errors={len(errs)})")
        assert counts_after == {"customers": 3, "orders": 3, "order_items": 3, "audit_notes": 2}
        assert ok is True
        click.echo("=== Demo passed 100%! ===\n")


if __name__ == "__main__":
    cli()
