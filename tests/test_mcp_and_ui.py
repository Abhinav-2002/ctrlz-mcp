"""Integration tests for FastMCP server tools and FastAPI Control Plane UI."""

import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ctrlz.connectors.sqlite import SQLiteConnector
from ctrlz.core.journal import AuditJournal
from ctrlz.core.policy import PolicyConfig
from ctrlz.engine.orchestrator import CtrlZEngine
from ctrlz.mcp_server.server import build_mcp_server
from ctrlz.ui.app import create_app


def _make_engine(tmp_path: Path) -> CtrlZEngine:
    db = tmp_path / "mcp_ui.db"
    jpath = tmp_path / "journal.db"
    conn = sqlite3.connect(str(db))
    conn.executescript(
        """
        PRAGMA foreign_keys = ON;
        CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL, role TEXT NOT NULL);
        INSERT INTO users VALUES (1, 'a@acme.com', 'admin'), (2, 'b@acme.com', 'user'), (3, 'c@acme.com', 'user');
        """
    )
    conn.commit()
    conn.close()
    return CtrlZEngine(
        SQLiteConnector(db),
        AuditJournal(jpath),
        policy=PolicyConfig(max_rows_auto_approve=1),
    )


def _extract_json(res):
    # Handle mcp 2.x CallToolResult (.content[0].text / .structuredContent) and mcp 1.x tuple
    if hasattr(res, "content") and res.content:
        return json.loads(res.content[0].text)
    if isinstance(res, tuple):
        _, body = res
        if isinstance(body, dict) and "result" in body:
            return json.loads(body["result"])
        return json.loads(body[0].text)
    raise AssertionError(f"Unexpected tool result: {res!r}")


@pytest.mark.asyncio
async def test_mcp_tools_end_to_end(tmp_path: Path):
    engine = _make_engine(tmp_path)
    mcp = build_mcp_server(engine)
    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}
    assert tool_names == {"db_schema", "db_query", "db_plan", "db_approve", "db_undo", "db_history"}

    # db_schema
    schema_res = await mcp.call_tool("db_schema", {})
    schema_data = _extract_json(schema_res)
    assert "users" in schema_data

    # db_query requiring approval (>1 row)
    q_res = await mcp.call_tool("db_query", {"sql": "UPDATE users SET role = 'guest' WHERE id IN (2, 3)", "run_id": "mcp1"})
    parsed = _extract_json(q_res)
    assert parsed["status"] == "NEEDS_APPROVAL"
    token = parsed["plan"]["plan_token"]

    # db_approve executes the planned update
    app_res = await mcp.call_tool("db_approve", {"plan_token": token})
    app_parsed = _extract_json(app_res)
    assert app_parsed["status"] == "EXECUTED"
    action_id = app_parsed["action_id"]

    # db_undo restores the rows
    undo_res = await mcp.call_tool("db_undo", {"action_id": action_id, "conflict_policy": "ABORT"})
    undo_parsed = _extract_json(undo_res)
    assert undo_parsed["status"] == "ROLLED_BACK"
    assert undo_parsed["restored_rows"] == 2


def test_fastapi_ui_endpoints(tmp_path: Path):
    engine = _make_engine(tmp_path)
    ex = engine.execute("DELETE FROM users WHERE id = 3", run_id="ui_run")
    assert ex.status == "EXECUTED"

    client = TestClient(create_app(engine))
    assert client.get("/").status_code == 200
    assert client.get("/api/verify").json()["ok"] is True

    runs = client.get("/api/runs").json()
    assert len(runs) == 1 and runs[0]["run_id"] == "ui_run"

    actions = client.get("/api/runs/ui_run").json()
    assert len(actions) == 1 and actions[0]["action_id"] == ex.action_id

    rb = client.post(f"/api/undo/action/{ex.action_id}", json={"conflict_policy": "ABORT"}).json()
    assert rb["status"] == "ROLLED_BACK"
    assert engine.execute("SELECT COUNT(*) AS c FROM users").rows[0]["c"] == 3


def test_ui_health_plans_reject_execute_rewind_and_xss_safety(tmp_path: Path):
    from ctrlz.ui.app import _DASHBOARD_HTML

    engine = _make_engine(tmp_path)
    client = TestClient(create_app(engine))

    # 1. /api/health and /api/tables
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"
    assert h.json()["dialect"] == "sqlite"
    t = client.get("/api/tables")
    assert t.status_code == 200
    assert "users" in t.json() and len(t.json()["users"]["rows"]) == 3

    # 2. XSS hardening checks in served HTML
    html = client.get("/").text
    assert 'onclick="undoRun(' not in html
    assert 'onclick="undoAction(' not in html
    assert "escapeHtml(a.action_id)" in _DASHBOARD_HTML
    assert "escapeHtml(p.sql)" in _DASHBOARD_HTML
    assert "replace(/'/g, '&#39;')" in _DASHBOARD_HTML

    # 3. /api/execute blocks DROP TABLE and approves >1 row plan
    blocked = client.post("/api/execute", json={"sql": "DROP TABLE users;", "run_id": "<script>alert(1)</script>"}).json()
    assert blocked["status"] == "DENIED"

    needs = client.post(
        "/api/execute",
        json={"sql": "UPDATE users SET role = 'member' WHERE id IN (2, 3)", "run_id": "ui_plan_run"},
    ).json()
    assert needs["status"] == "NEEDS_APPROVAL"
    tok_approve = needs["plan"]["plan_token"]

    plans = client.get("/api/plans").json()
    assert len(plans) == 1 and plans[0]["token"] == tok_approve and plans[0]["status"] == "PENDING"

    approved = client.post(f"/api/plans/{tok_approve}/approve").json()
    assert approved["status"] == "EXECUTED"
    assert engine.execute("SELECT role FROM users WHERE id = 2").rows[0]["role"] == "member"

    # 4. Reject flow blocks later approve()
    needs2 = client.post(
        "/api/execute",
        json={"sql": "DELETE FROM users WHERE id IN (2, 3)", "run_id": "ui_plan_reject"},
    ).json()
    tok_reject = needs2["plan"]["plan_token"]
    rej = client.post(f"/api/plans/{tok_reject}/reject")
    assert rej.status_code == 200 and rej.json()["status"] == "REJECTED"
    assert client.get("/api/plans").json() == []
    after_rej = client.post(f"/api/plans/{tok_reject}/approve").json()
    assert after_rej["status"] == "DENIED"
    assert "rejected" in after_rej["message"].lower()

    # 5. Rewind after seq inside multi-step run
    s1 = client.post("/api/execute", json={"sql": "INSERT INTO users VALUES (4, 'd@acme.com', 'user')", "run_id": "rw1"}).json()
    s2 = client.post("/api/execute", json={"sql": "UPDATE users SET role = 'vip' WHERE id = 4", "run_id": "rw1"}).json()
    assert s1["status"] == "EXECUTED" and s2["status"] == "EXECUTED"
    seq1 = client.get("/api/runs/rw1").json()[0]["seq"]
    rw = client.post(f"/api/rewind/rw1/{seq1}", json={"conflict_policy": "ABORT"}).json()
    assert rw["status"] == "ROLLED_BACK"
    assert engine.execute("SELECT role FROM users WHERE id = 4").rows[0]["role"] == "user"


@pytest.mark.asyncio
async def test_mcp_stdio_wire_subprocess(tmp_path: Path):
    import sys
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    db = tmp_path / "wire.db"
    jpath = tmp_path / "wire_journal.db"
    c = sqlite3.connect(str(db))
    c.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    c.execute("INSERT INTO items VALUES (1, 'Widget')")
    c.commit()
    c.close()

    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "ctrlz.cli.main", "mcp", "--dsn", str(db), "--journal", str(jpath)],
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            assert {t.name for t in tools.tools} == {
                "db_schema",
                "db_query",
                "db_plan",
                "db_approve",
                "db_undo",
                "db_history",
            }
            del_res = await session.call_tool("db_query", {"sql": "DELETE FROM items WHERE id = 1", "run_id": "wire"})
            del_json = json.loads(del_res.content[0].text)
            assert del_json["status"] == "EXECUTED"

            undo_res = await session.call_tool("db_undo", {"action_id": del_json["action_id"]})
            undo_json = json.loads(undo_res.content[0].text)
            assert undo_json["status"] == "ROLLED_BACK"
            assert undo_json["restored_rows"] == 1
