"""Live PostgreSQL 16 integration tests (executed in CI or when CTRLZ_TEST_PG_DSN is set)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from ctrlz import AuditJournal, ConflictPolicy, CtrlZEngine, PolicyConfig, PostgresConnector

PG_DSN = os.getenv("CTRLZ_TEST_PG_DSN")

pytestmark = pytest.mark.skipif(
    not PG_DSN,
    reason="Set CTRLZ_TEST_PG_DSN to run live PostgreSQL integration tests",
)


@pytest.fixture()
def pg_engine(tmp_path: Path):
    import psycopg

    with psycopg.connect(PG_DSN, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS pg_audit_notes, pg_order_items, pg_orders, pg_customers, pg_trig_log, pg_trig_src CASCADE;")
            cur.execute(
                """
                CREATE TABLE pg_customers (
                    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                    name TEXT NOT NULL,
                    tier TEXT NOT NULL,
                    balance_cents INTEGER NOT NULL,
                    display_label TEXT GENERATED ALWAYS AS (name || ' (' || tier || ')') STORED
                );
                CREATE TABLE pg_orders (
                    id INTEGER PRIMARY KEY,
                    customer_id INTEGER NOT NULL REFERENCES pg_customers(id) ON DELETE CASCADE,
                    total_cents INTEGER NOT NULL
                );
                CREATE TABLE pg_order_items (
                    id INTEGER PRIMARY KEY,
                    order_id INTEGER NOT NULL REFERENCES pg_orders(id) ON DELETE CASCADE,
                    sku TEXT NOT NULL
                );
                CREATE TABLE pg_audit_notes (
                    id INTEGER PRIMARY KEY,
                    customer_id INTEGER REFERENCES pg_customers(id) ON DELETE SET NULL,
                    note TEXT NOT NULL
                );
                CREATE TABLE pg_trig_src (id INTEGER PRIMARY KEY, val TEXT);
                CREATE TABLE pg_trig_log (msg TEXT);
                CREATE OR REPLACE FUNCTION pg_log_trig() RETURNS TRIGGER AS $$
                BEGIN
                    INSERT INTO pg_trig_log(msg) VALUES ('touched');
                    RETURN NEW;
                END;
                $$ LANGUAGE plpgsql;
                CREATE TRIGGER trg_src_ins AFTER INSERT ON pg_trig_src
                FOR EACH ROW EXECUTE FUNCTION pg_log_trig();

                INSERT INTO pg_customers(name, tier, balance_cents) VALUES
                    ('Acme Corp', 'VIP', 950000),
                    ('Beta Labs', 'PRO', 120000),
                    ('Gamma AI', 'FREE', 0);
                INSERT INTO pg_orders VALUES (101, 1, 50000), (102, 2, 12000);
                INSERT INTO pg_order_items VALUES (1001, 101, 'GPU-PACK'), (1002, 102, 'STARTER');
                INSERT INTO pg_audit_notes VALUES (501, 1, 'Enterprise SLA');
                """
            )

    connector = PostgresConnector(PG_DSN)
    journal = AuditJournal(tmp_path / "pg_journal.db")
    engine = CtrlZEngine(connector, journal, policy=PolicyConfig(max_rows_auto_approve=2))
    try:
        yield engine
    finally:
        with psycopg.connect(PG_DSN, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute("DROP TABLE IF EXISTS pg_audit_notes, pg_order_items, pg_orders, pg_customers, pg_trig_log, pg_trig_src CASCADE;")
                cur.execute("DROP FUNCTION IF EXISTS pg_log_trig();")


def test_postgres_cascade_generated_cols_identity_and_undo(pg_engine: CtrlZEngine):
    res = pg_engine.execute("DELETE FROM pg_customers WHERE id = 1", run_id="pg_casc")
    assert res.status == "EXECUTED"
    assert res.affected_rows == 4
    assert res.cascade_rows == 3

    rb = pg_engine.undo_run("pg_casc", conflict_policy=ConflictPolicy.ABORT)
    assert rb.status == "ROLLED_BACK"
    assert rb.restored_rows == 4

    cust = pg_engine.execute("SELECT id, name, tier, display_label FROM pg_customers WHERE id = 1").rows[0]
    assert cust == {"id": 1, "name": "Acme Corp", "tier": "VIP", "display_label": "Acme Corp (VIP)"}
    assert pg_engine.execute("SELECT customer_id FROM pg_audit_notes WHERE id = 501").rows[0]["customer_id"] == 1
    assert pg_engine.execute("SELECT COUNT(*) AS c FROM pg_order_items WHERE id = 1001").rows[0]["c"] == 1


def test_postgres_update_from_join_triggers_conflicts_and_approval(pg_engine: CtrlZEngine):
    # Trigger table blocked by fail-closed policy
    trig = pg_engine.execute("INSERT INTO pg_trig_src VALUES (1, 'x')", run_id="pg_trig")
    assert trig.status == "DENIED"
    assert "trigger" in trig.message.lower()

    # UPDATE ... FROM join snapshot and undo
    upd = pg_engine.execute(
        "UPDATE pg_customers AS c SET tier = 'GOLD' FROM pg_orders AS o WHERE o.customer_id = c.id AND o.id = 101",
        run_id="pg_join",
    )
    assert upd.status == "EXECUTED" and upd.affected_rows == 1
    rb_join = pg_engine.undo_action(upd.action_id)
    assert rb_join.status == "ROLLED_BACK"
    assert pg_engine.execute("SELECT tier FROM pg_customers WHERE id = 1").rows[0]["tier"] == "VIP"

    # Approval workflow (>2 rows)
    plan_res = pg_engine.execute("UPDATE pg_customers SET tier = 'LEGACY' WHERE id IN (1, 2, 3)", run_id="pg_bulk")
    assert plan_res.status == "NEEDS_APPROVAL"
    app_res = pg_engine.approve(plan_res.plan.plan_token)
    assert app_res.status == "EXECUTED" and app_res.affected_rows == 3

    # Interleaved human edit triggers ABORT conflict
    import psycopg

    with psycopg.connect(PG_DSN, autocommit=True) as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE pg_customers SET balance_cents = 999 WHERE id = 2")

    aborted = pg_engine.undo_action(app_res.action_id, conflict_policy=ConflictPolicy.ABORT)
    assert aborted.status == "ABORTED_CONFLICT"

    partial = pg_engine.undo_action(app_res.action_id, conflict_policy=ConflictPolicy.SKIP_CONFLICTS)
    assert partial.status == "PARTIAL"
    assert partial.restored_rows == 2 and partial.skipped_rows == 1
