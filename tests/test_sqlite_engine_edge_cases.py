"""Exhaustive end-to-end tests covering all 13 CtrlZ edge cases on real SQLite DBs."""

import sqlite3
import tempfile
from pathlib import Path

from ctrlz.connectors.sqlite import SQLiteConnector
from ctrlz.core.journal import AuditJournal
from ctrlz.core.policy import PolicyConfig
from ctrlz.core.serializer import canonical_row_hash, decode_row, encode_row
from ctrlz.core.types import ConflictPolicy
from ctrlz.engine.orchestrator import CtrlZEngine


def _setup_ecommerce_db(db_path: Path) -> None:
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        PRAGMA foreign_keys = ON;
        CREATE TABLE customers (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            tier TEXT NOT NULL,
            avatar BLOB
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY,
            customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
            amount_cents INTEGER NOT NULL,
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
        INSERT INTO customers VALUES (1, 'Alice', 'VIP', X'DEADBEEF'), (2, 'Bob', 'FREE', NULL);
        INSERT INTO orders VALUES (10, 1, 5000, 'paid'), (11, 1, 7500, 'shipped'), (12, 2, 1000, 'paid');
        INSERT INTO order_items VALUES (100, 10, 'SKU-A', 2), (101, 11, 'SKU-B', 1), (102, 12, 'SKU-C', 3);
        INSERT INTO audit_notes VALUES (500, 1, 'VIP onboarding'), (501, 2, 'Free tier');
        """
    )
    conn.commit()
    conn.close()


def test_multilevel_cascade_delete_and_set_null_full_restore(tmp_path: Path):
    db = tmp_path / "app.db"
    jpath = tmp_path / "journal.db"
    _setup_ecommerce_db(db)

    engine = CtrlZEngine(SQLiteConnector(db), AuditJournal(jpath))
    res = engine.execute("DELETE FROM customers WHERE id = 1", run_id="r1")
    assert res.status == "EXECUTED"
    # 1 customer + 2 orders + 2 order_items + 1 audit_notes SET NULL = 6 changes (5 cascaded)
    assert res.affected_rows == 6
    assert res.cascade_rows == 5

    # Verify DB actually mutated including cascade & set null
    assert engine.execute("SELECT COUNT(*) AS c FROM order_items").rows[0]["c"] == 1
    assert engine.execute("SELECT customer_id FROM audit_notes WHERE id = 500").rows[0]["customer_id"] is None

    # Undo and verify parent->child order + BLOB bytes + SET NULL FK restored
    rb = engine.undo_action(res.action_id)
    assert rb.status == "ROLLED_BACK"
    assert rb.restored_rows == 6
    assert engine.execute("SELECT COUNT(*) AS c FROM customers").rows[0]["c"] == 2
    assert engine.execute("SELECT COUNT(*) AS c FROM orders").rows[0]["c"] == 3
    assert engine.execute("SELECT COUNT(*) AS c FROM order_items").rows[0]["c"] == 3
    alice = engine.execute("SELECT avatar FROM customers WHERE id = 1").rows[0]
    assert alice["avatar"] == b"\xde\xad\xbe\xef"
    assert engine.execute("SELECT customer_id FROM audit_notes WHERE id = 500").rows[0]["customer_id"] == 1


def test_dry_run_and_single_use_hmac_plan_token(tmp_path: Path):
    db = tmp_path / "app.db"
    jpath = tmp_path / "journal.db"
    _setup_ecommerce_db(db)

    policy = PolicyConfig(max_rows_auto_approve=1, max_rows_hard_limit=50)
    engine = CtrlZEngine(SQLiteConnector(db), AuditJournal(jpath), policy=policy)

    # Affects 6 rows > max_rows_auto_approve=1 -> NEEDS_APPROVAL without mutating DB
    res = engine.execute("DELETE FROM customers WHERE id = 1", run_id="r_tok")
    assert res.status == "NEEDS_APPROVAL"
    assert res.plan is not None
    assert res.plan.plan_token is not None
    assert engine.execute("SELECT COUNT(*) AS c FROM customers").rows[0]["c"] == 2

    # Approving wrong SQL with same token fails
    bad_use = engine.execute("DELETE FROM customers WHERE id = 2", run_id="r_tok", approve_token=res.plan.plan_token)
    assert bad_use.status == "DENIED"

    # Approving exact plan succeeds
    ok_exec = engine.approve(res.plan.plan_token)
    assert ok_exec.status == "EXECUTED"
    assert engine.execute("SELECT COUNT(*) AS c FROM customers").rows[0]["c"] == 1

    # Reusing single-use token fails
    replay = engine.approve(res.plan.plan_token)
    assert replay.status == "DENIED"


def test_interleaved_human_edit_conflict_policies(tmp_path: Path):
    db = tmp_path / "app.db"
    jpath = tmp_path / "journal.db"
    _setup_ecommerce_db(db)

    engine = CtrlZEngine(SQLiteConnector(db), AuditJournal(jpath))
    u = engine.execute("UPDATE customers SET tier = 'GOLD'", run_id="r_conf")
    # Wait: UPDATE without WHERE is blocked! Let's use explicit WHERE matching both rows:
    assert u.status == "DENIED"

    u = engine.execute("UPDATE customers SET tier = 'GOLD' WHERE id IN (1, 2)", run_id="r_conf")
    assert u.status == "EXECUTED"
    assert u.affected_rows == 2

    # Simulate human editing Bob (id=2) outside CtrlZ after agent run
    conn = sqlite3.connect(str(db))
    conn.execute("UPDATE customers SET tier = 'PLATINUM' WHERE id = 2")
    conn.commit()
    conn.close()

    # ABORT policy leaves both rows untouched (atomic rollback of undo)
    rb_abort = engine.undo_action(u.action_id, conflict_policy=ConflictPolicy.ABORT)
    assert rb_abort.status == "ABORTED_CONFLICT"
    assert len(rb_abort.conflicts) == 1
    assert engine.execute("SELECT tier FROM customers WHERE id = 1").rows[0]["tier"] == "GOLD"
    assert engine.execute("SELECT tier FROM customers WHERE id = 2").rows[0]["tier"] == "PLATINUM"

    # SKIP_CONFLICTS restores Alice (id=1) cleanly while preserving human's edit to Bob (id=2)
    rb_skip = engine.undo_action(u.action_id, conflict_policy=ConflictPolicy.SKIP_CONFLICTS)
    assert rb_skip.status == "PARTIAL"
    assert rb_skip.restored_rows == 1
    assert rb_skip.skipped_rows == 1
    assert engine.execute("SELECT tier FROM customers WHERE id = 1").rows[0]["tier"] == "VIP"
    assert engine.execute("SELECT tier FROM customers WHERE id = 2").rows[0]["tier"] == "PLATINUM"


def test_policy_blocks_pkless_without_rowid():
    from ctrlz.core.policy import PolicyAction, PolicyEvaluator
    from ctrlz.core.types import TableMetadata
    from ctrlz.sql.analyzer import SQLAnalyzer

    schema = {
        "kv_nopk": TableMetadata(
            name="kv_nopk",
            columns=["k", "v"],
            pk_columns=[],
            without_rowid=True,
            has_rowid=False,
        )
    }
    analysis = SQLAnalyzer("sqlite").analyze("DELETE FROM kv_nopk WHERE k = 'a'")
    decision = PolicyEvaluator().evaluate_pre(analysis, schema)
    assert decision.action == PolicyAction.DENY.value
    assert "NO_PRIMARY_KEY" in decision.reason_codes


def test_composite_pk_generated_columns_rowid_tables(tmp_path: Path):
    db = tmp_path / "special2.db"
    jpath = tmp_path / "journal.db"
    conn = sqlite3.connect(str(db))
    conn.executescript(
        """
        CREATE TABLE memberships (
            org_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            role TEXT NOT NULL,
            badge TEXT GENERATED ALWAYS AS (role || '-badge') VIRTUAL,
            PRIMARY KEY (org_id, user_id)
        );
        CREATE TABLE event_log (
            msg TEXT NOT NULL
        );
        INSERT INTO memberships (org_id, user_id, role) VALUES (1, 10, 'admin'), (1, 11, 'viewer');
        INSERT INTO event_log (msg) VALUES ('boot'), ('ready');
        """
    )
    conn.commit()
    conn.close()

    engine = CtrlZEngine(SQLiteConnector(db), AuditJournal(jpath))
    # Update composite PK row with generated column
    r1 = engine.execute("UPDATE memberships SET role = 'owner' WHERE org_id = 1 AND user_id = 10", run_id="r_sp")
    assert r1.status == "EXECUTED"
    assert engine.execute("SELECT badge FROM memberships WHERE org_id=1 AND user_id=10").rows[0]["badge"] == "owner-badge"

    # Delete row from PK-less table (uses __ctrlz_rowid__)
    r2 = engine.execute("DELETE FROM event_log WHERE msg = 'boot'", run_id="r_sp")
    assert r2.status == "EXECUTED"

    # Insert row into composite PK table
    r3 = engine.execute("INSERT INTO memberships (org_id, user_id, role) VALUES (2, 20, 'guest')", run_id="r_sp")
    assert r3.status == "EXECUTED"

    # LIFO undo of entire run
    rb = engine.undo_run("r_sp")
    assert rb.status == "ROLLED_BACK"
    assert rb.restored_rows == 3
    assert engine.execute("SELECT role, badge FROM memberships WHERE org_id=1 AND user_id=10").rows[0] == {
        "role": "admin",
        "badge": "admin-badge",
    }
    assert engine.execute("SELECT COUNT(*) AS c FROM memberships").rows[0]["c"] == 2
    assert [r["msg"] for r in engine.execute("SELECT msg FROM event_log ORDER BY rowid").rows] == ["boot", "ready"]


def test_trigger_blocking_blocked_table_and_hash_chain_tamper_detection(tmp_path: Path):
    db = tmp_path / "sec.db"
    jpath = tmp_path / "journal.db"
    conn = sqlite3.connect(str(db))
    conn.executescript(
        """
        CREATE TABLE items (id INTEGER PRIMARY KEY, qty INTEGER);
        CREATE TABLE items_audit (note TEXT);
        CREATE TABLE schema_migrations (version TEXT PRIMARY KEY);
        CREATE TRIGGER tr_items AFTER INSERT ON items BEGIN
            INSERT INTO items_audit VALUES ('added');
        END;
        INSERT INTO schema_migrations VALUES ('001');
        """
    )
    conn.commit()
    conn.close()

    engine = CtrlZEngine(SQLiteConnector(db), AuditJournal(jpath))
    # Blocked table
    assert engine.execute("DELETE FROM schema_migrations WHERE version = '001'").status == "DENIED"
    # Trigger table blocked by default
    trig_res = engine.execute("INSERT INTO items VALUES (1, 5)")
    assert trig_res.status == "DENIED"
    assert "triggers" in trig_res.message.lower()

    # Verify hash-chain tamper detection on journal
    engine_notrig = CtrlZEngine(SQLiteConnector(db), AuditJournal(jpath), policy=PolicyConfig(block_on_triggers=False))
    ex = engine_notrig.execute("INSERT INTO items VALUES (2, 9)", run_id="r_tamper")
    assert ex.status == "EXECUTED"
    ok, errs = engine_notrig.journal.verify_integrity()
    assert ok is True and errs == []

    # Tamper ONLY actions.sql (detected via sql_sha256 check)
    jconn = sqlite3.connect(str(jpath))
    jconn.execute("UPDATE actions SET sql = 'INSERT INTO items VALUES (999, 999)' WHERE action_id = ?", (ex.action_id,))
    jconn.commit()
    ok_sql_tamper, errs_sql_tamper = engine_notrig.journal.verify_integrity()
    assert ok_sql_tamper is False
    assert any("sql_sha256" in e for e in errs_sql_tamper)

    # Restore sql text, then tamper changes_json (detected via entry_hash check)
    jconn.execute("UPDATE actions SET sql = 'INSERT INTO items VALUES (2, 9)', changes_json = '[]' WHERE action_id = ?", (ex.action_id,))
    jconn.commit()
    jconn.close()

    ok_after, errs_after = engine_notrig.journal.verify_integrity()
    assert ok_after is False
    assert len(errs_after) >= 1


def test_adversarial_upserts_update_from_and_not_tautology(tmp_path: Path):
    db = tmp_path / "adv.db"
    jpath = tmp_path / "journal.db"
    _setup_ecommerce_db(db)

    engine = CtrlZEngine(SQLiteConnector(db), AuditJournal(jpath))

    # 1. INSERT OR REPLACE & ON CONFLICT DO UPDATE are blocked so Alice/Bob cannot be overwritten or deleted on undo
    r_rep = engine.execute("INSERT OR REPLACE INTO customers VALUES (1, 'Evil', 'FREE', NULL)", run_id="adv")
    assert r_rep.status == "DENIED"
    r_ups = engine.execute(
        "INSERT INTO customers VALUES (2, 'Evil', 'FREE', NULL) ON CONFLICT(id) DO UPDATE SET name='Evil'",
        run_id="adv",
    )
    assert r_ups.status == "DENIED"
    assert engine.execute("SELECT name FROM customers WHERE id = 1").rows[0]["name"] == "Alice"
    assert engine.execute("SELECT name FROM customers WHERE id = 2").rows[0]["name"] == "Bob"

    # 2. ON CONFLICT DO NOTHING is safe and undoes only the newly inserted row
    r_ign = engine.execute(
        "INSERT INTO customers VALUES (1, 'IgnoreDup', 'FREE', NULL), (99, 'Charlie', 'PRO', NULL) ON CONFLICT DO NOTHING",
        run_id="adv_ign",
    )
    assert r_ign.status == "EXECUTED"
    assert r_ign.affected_rows == 1
    assert engine.execute("SELECT COUNT(*) AS c FROM customers").rows[0]["c"] == 3
    rb_ign = engine.undo_action(r_ign.action_id)
    assert rb_ign.status == "ROLLED_BACK"
    assert engine.execute("SELECT COUNT(*) AS c FROM customers").rows[0]["c"] == 2
    assert engine.execute("SELECT name FROM customers WHERE id = 1").rows[0]["name"] == "Alice"

    # 3. UPDATE ... FROM join snapshots target table rows accurately and undoes cleanly
    r_from = engine.execute(
        "UPDATE customers SET tier = 'BULK' FROM orders WHERE orders.customer_id = customers.id AND orders.amount_cents >= 5000",
        run_id="adv_from",
    )
    assert r_from.status == "EXECUTED"
    assert r_from.affected_rows == 1
    assert engine.execute("SELECT tier FROM customers WHERE id = 1").rows[0]["tier"] == "BULK"
    rb_from = engine.undo_action(r_from.action_id)
    assert rb_from.status == "ROLLED_BACK"
    assert engine.execute("SELECT tier FROM customers WHERE id = 1").rows[0]["tier"] == "VIP"

    # 4. WHERE NOT (1 = 2) tautology blocked
    assert engine.execute("DELETE FROM customers WHERE NOT (1 = 2)", run_id="adv").status == "DENIED"


def test_lossless_serializer_edge_cases():
    import datetime as dt
    from decimal import Decimal
    from uuid import UUID

    row = {
        "n": None,
        "b": True,
        "i": 1,
        "f": 3.14,
        "blob": b"\x00\xffhello",
        "dec": Decimal("1234.567890123456"),
        "dt": dt.datetime(2026, 12, 16, 12, 0, tzinfo=dt.timezone.utc),
        "d": dt.date(2026, 12, 16),
        "u": UUID("12345678-1234-5678-1234-567812345678"),
    }
    enc = encode_row(row)
    dec = decode_row(enc)
    assert dec == row
    assert type(dec["b"]) is bool
    assert type(dec["i"]) is int
    assert canonical_row_hash(row) == canonical_row_hash(dec)


def test_self_referential_fk_pk_update_and_multi_edit_lifecycle(tmp_path: Path):
    db = tmp_path / "edge_rel.db"
    jpath = tmp_path / "journal.db"
    conn = sqlite3.connect(str(db))
    conn.executescript(
        """
        PRAGMA foreign_keys = ON;
        CREATE TABLE employees (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            manager_id INTEGER REFERENCES employees(id) ON DELETE SET NULL
        );
        INSERT INTO employees VALUES (1, 'CEO', NULL), (2, 'VP', 1), (3, 'Eng', 2);
        """
    )
    conn.commit()
    conn.close()

    engine = CtrlZEngine(SQLiteConnector(db), AuditJournal(jpath))

    # 1. Self-referential FK delete unlinks direct report cleanly without infinite recursion or false conflict
    del_ceo = engine.execute("DELETE FROM employees WHERE id = 1", run_id="self_ref")
    assert del_ceo.status == "EXECUTED"
    assert del_ceo.affected_rows == 2 and del_ceo.cascade_rows == 1
    assert engine.execute("SELECT manager_id FROM employees WHERE id = 2").rows[0]["manager_id"] is None

    rb_ceo = engine.undo_action(del_ceo.action_id)
    assert rb_ceo.status == "ROLLED_BACK" and rb_ceo.restored_rows == 2
    assert engine.execute("SELECT manager_id FROM employees WHERE id = 2").rows[0]["manager_id"] == 1

    # 2. Primary-key-modifying UPDATE restores original PK cleanly
    pk_upd = engine.execute("UPDATE employees SET id = 99 WHERE id = 3", run_id="pk_mut")
    assert pk_upd.status == "EXECUTED"
    assert engine.execute("SELECT name FROM employees WHERE id = 99").rows[0]["name"] == "Eng"
    rb_pk = engine.undo_action(pk_upd.action_id)
    assert rb_pk.status == "ROLLED_BACK"
    assert engine.execute("SELECT id, name FROM employees WHERE id = 3").rows[0] == {"id": 3, "name": "Eng"}

    # 3. Sequential multi-edit lifecycle on the same row in one run (INSERT -> UPDATE -> UPDATE -> DELETE -> undo_run)
    r1 = engine.execute("INSERT INTO employees VALUES (10, 'Temp', 1)", run_id="seq_life")
    r2 = engine.execute("UPDATE employees SET name = 'Temp-v2' WHERE id = 10", run_id="seq_life")
    r3 = engine.execute("UPDATE employees SET name = 'Temp-v3', manager_id = 2 WHERE id = 10", run_id="seq_life")
    r4 = engine.execute("DELETE FROM employees WHERE id = 10", run_id="seq_life")
    assert all(r.status == "EXECUTED" for r in (r1, r2, r3, r4))
    assert engine.execute("SELECT COUNT(*) AS c FROM employees WHERE id = 10").rows[0]["c"] == 0

    rb_seq = engine.undo_run("seq_life")
    assert rb_seq.status == "ROLLED_BACK" and rb_seq.restored_rows == 4
    assert engine.execute("SELECT COUNT(*) AS c FROM employees").rows[0]["c"] == 3
    ok, errs = engine.journal.verify_integrity()
    assert ok is True and errs == []

