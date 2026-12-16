"""Tests for fail-closed sqlglot AST SQLAnalyzer (SQLite & Postgres dialects)."""

from ctrlz.core.types import ReversibilityClass, RiskLevel, SQLOperation
from ctrlz.sql.analyzer import SQLAnalyzer


def test_select_and_explain_classification():
    a = SQLAnalyzer("sqlite")
    res = a.analyze("SELECT id, name FROM customers WHERE tier = 'VIP'")
    assert res.operation == SQLOperation.SELECT
    assert res.reversibility == ReversibilityClass.READ_ONLY
    assert res.risk == RiskLevel.LOW


def test_empty_and_parse_error_fail_closed():
    a = SQLAnalyzer("sqlite")
    for bad in ["", "   ", "-- only comment", "SELECT FROM WHERE (((;"]:
        res = a.analyze(bad)
        assert res.operation == SQLOperation.UNKNOWN
        assert res.reversibility == ReversibilityClass.UNKNOWN
        assert res.risk == RiskLevel.CRITICAL


def test_stacked_multi_statement_blocked():
    a = SQLAnalyzer("postgres")
    res = a.analyze("SELECT 1; DROP TABLE customers;")
    assert res.is_multi_statement is True
    assert res.operation == SQLOperation.MULTI_STATEMENT
    assert res.reversibility == ReversibilityClass.IRREVERSIBLE
    assert res.risk == RiskLevel.CRITICAL


def test_mutating_cte_hidden_inside_select():
    a = SQLAnalyzer("postgres")
    res = a.analyze("WITH wiped AS (DELETE FROM customers WHERE id = 1 RETURNING *) SELECT * FROM wiped")
    assert res.has_mutating_cte is True
    assert res.operation == SQLOperation.MUTATING_CTE
    assert res.reversibility == ReversibilityClass.IRREVERSIBLE
    assert res.risk == RiskLevel.CRITICAL


def test_unbounded_and_tautology_where_detection():
    a = SQLAnalyzer("sqlite")
    no_where = a.analyze("DELETE FROM customers")
    assert no_where.unbounded_write is True
    assert no_where.risk == RiskLevel.CRITICAL

    for tricky in [
        "DELETE FROM customers WHERE 1 = 1",
        "DELETE FROM customers WHERE 'a' = 'a'",
        "UPDATE customers SET tier = 'FREE' WHERE id = 5 OR 1 = 1",
        "DELETE FROM customers WHERE TRUE",
        "DELETE FROM customers WHERE NOT FALSE",
        "DELETE FROM customers WHERE 1 < 2",
        "DELETE FROM customers WHERE NOT (1 = 2)",
        "DELETE FROM customers WHERE NULL IS NULL",
        "DELETE FROM customers WHERE 1 IS NOT NULL",
        "DELETE FROM customers WHERE id = 1 OR NOT ('a' = 'b')",
    ]:
        r = a.analyze(tricky)
        assert r.unbounded_write is True, f"Failed to flag tautology: {tricky}"
        assert r.tautology_detected is True, f"Failed tautology flag: {tricky}"
        assert r.risk == RiskLevel.CRITICAL


def test_upsert_and_replace_classification():
    a_sq = SQLAnalyzer("sqlite")
    for bad in [
        "INSERT OR REPLACE INTO customers VALUES (1, 'X', 'FREE')",
        "INSERT INTO customers VALUES (1, 'X', 'FREE') ON CONFLICT(id) DO UPDATE SET name='X'",
    ]:
        r = a_sq.analyze(bad)
        assert r.reversibility == ReversibilityClass.IRREVERSIBLE
        assert r.risk == RiskLevel.CRITICAL

    ok = a_sq.analyze("INSERT INTO customers VALUES (99, 'New', 'PRO') ON CONFLICT DO NOTHING")
    assert ok.reversibility == ReversibilityClass.REVERSIBLE


def test_selective_where_with_1_eq_1_and_id_allowed():
    a = SQLAnalyzer("sqlite")
    res = a.analyze("DELETE FROM customers WHERE 1 = 1 AND id = 42")
    assert res.operation == SQLOperation.DELETE
    assert res.unbounded_write is False
    assert res.tautology_detected is False


def test_ddl_and_select_into_and_raw_commands():
    a = SQLAnalyzer("sqlite")
    for ddl in ["DROP TABLE users", "ALTER TABLE users ADD COLUMN age INT", "TRUNCATE TABLE users"]:
        r = a.analyze(ddl)
        assert r.operation == SQLOperation.DDL
        assert r.reversibility == ReversibilityClass.IRREVERSIBLE

    into_res = a.analyze("SELECT * INTO backup_users FROM users")
    assert into_res.reversibility == ReversibilityClass.IRREVERSIBLE

    raw_res = a.analyze("PRAGMA writable_schema = ON")
    assert raw_res.reversibility == ReversibilityClass.UNKNOWN
