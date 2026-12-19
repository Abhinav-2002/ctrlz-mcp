"""Fail-closed sqlglot AST analyzer for SQL safety & reversibility classification."""

from __future__ import annotations

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from ..core.types import ReversibilityClass, RiskLevel, SQLAnalysis, SQLOperation

_MUTATING_NODES = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Merge,
    exp.Drop,
    exp.Alter,
    exp.Create,
    exp.TruncateTable,
    exp.Grant,
    exp.Revoke,
)

_DDL_NODES = (
    exp.Create,
    exp.Drop,
    exp.Alter,
    exp.TruncateTable,
    exp.Grant,
    exp.Revoke,
)

_TXN_NODES = (
    exp.Commit,
    exp.Rollback,
    exp.Transaction,
)


def _is_constant_expr(node: exp.Expression) -> bool:
    """True when an expression holds no column references or volatile calls."""
    if any(node.find_all(exp.Column)):
        return False
    for fn in node.find_all(exp.Anonymous, exp.Func):
        name = (fn.sql_name() or "").lower()
        if name in {"random", "rand", "uuid", "uuid_generate_v4", "now", "clock_timestamp"}:
            return False
    return True


def _literal_value(node: exp.Expression) -> tuple[bool, object]:
    if isinstance(node, exp.Paren):
        return _literal_value(node.this)
    if isinstance(node, exp.Neg) and isinstance(node.this, exp.Literal) and node.this.is_number:
        try:
            return True, -float(node.this.this)
        except ValueError:
            return False, None
    if isinstance(node, exp.Boolean):
        return True, bool(node.this)
    if isinstance(node, exp.Literal):
        if node.is_number:
            try:
                return True, float(node.this)
            except ValueError:
                return True, node.this
        return True, str(node.this)
    return False, None


def eval_const_bool(node: exp.Expression | None) -> bool | None:
    """Three-valued constant boolean evaluator for SQL WHERE predicates.

    Returns True (tautology), False (contradiction), or None (depends on row data).
    Catches expressions like NOT (1=2), NULL IS NULL, 1 IS NOT NULL, id=5 OR 1=1.
    """
    if node is None:
        return None
    if isinstance(node, exp.Paren):
        return eval_const_bool(node.this)
    if isinstance(node, exp.Boolean):
        return bool(node.this)
    if isinstance(node, exp.Not):
        inner = eval_const_bool(node.this)
        return (not inner) if inner is not None else None
    if isinstance(node, exp.Literal) and node.is_number:
        try:
            return float(node.this) != 0.0
        except ValueError:
            return None
    if isinstance(node, exp.Or):
        left = eval_const_bool(node.this)
        right = eval_const_bool(node.expression)
        if left is True or right is True:
            return True
        if left is False and right is False:
            return False
        return None
    if isinstance(node, exp.And):
        left = eval_const_bool(node.this)
        right = eval_const_bool(node.expression)
        if left is False or right is False:
            return False
        if left is True and right is True:
            return True
        return None
    if isinstance(node, exp.Is):
        if isinstance(node.expression, exp.Null):
            if isinstance(node.this, exp.Null):
                return True
            ok_l, _ = _literal_value(node.this)
            if ok_l:
                return False
        return None
    if isinstance(node, (exp.EQ, exp.NEQ, exp.GT, exp.LT, exp.GTE, exp.LTE)):
        ok_l, val_l = _literal_value(node.this)
        ok_r, val_r = _literal_value(node.expression)
        if ok_l and ok_r:
            if isinstance(node, exp.EQ):
                return val_l == val_r
            if isinstance(node, exp.NEQ):
                return val_l != val_r
            if isinstance(val_l, (int, float)) and isinstance(val_r, (int, float)) or (
                isinstance(val_l, str) and isinstance(val_r, str)
            ):
                if isinstance(node, exp.GT):
                    return val_l > val_r  # type: ignore[operator]
                if isinstance(node, exp.LT):
                    return val_l < val_r  # type: ignore[operator]
                if isinstance(node, exp.GTE):
                    return val_l >= val_r  # type: ignore[operator]
                if isinstance(node, exp.LTE):
                    return val_l <= val_r  # type: ignore[operator]
        if (
            isinstance(node.this, exp.Column)
            and isinstance(node.expression, exp.Column)
            and node.this.sql() == node.expression.sql()
        ) or (_is_constant_expr(node) and node.this.sql() == node.expression.sql()):
            if isinstance(node, (exp.EQ, exp.GTE, exp.LTE)):
                return True
            if isinstance(node, (exp.NEQ, exp.GT, exp.LT)):
                return False
    return None


def is_tautology(node: exp.Expression | None) -> bool:
    """Detect constant-true WHERE predicates (e.g. WHERE 1=1, WHERE NOT (1=2), WHERE id=1 OR 'a'='a')."""
    return eval_const_bool(node) is True


class SQLAnalyzer:
    """AST-based classifier for SQLite and PostgreSQL statements."""

    def __init__(self, dialect: str = "sqlite") -> None:
        self.dialect = "postgres" if dialect.lower() in {"postgres", "postgresql"} else "sqlite"

    def _extract_target_table(self, stmt: exp.Expression) -> tuple[str | None, str | None]:
        target = stmt.this
        if isinstance(target, exp.Schema):
            target = target.this
        if isinstance(target, exp.Table):
            return target.name or None, target.db or None
        return None, None

    def analyze(self, sql: str) -> SQLAnalysis:
        cleaned = (sql or "").strip()
        if not cleaned:
            return SQLAnalysis(
                sql=sql,
                dialect=self.dialect,
                operation=SQLOperation.UNKNOWN,
                reversibility=ReversibilityClass.UNKNOWN,
                risk=RiskLevel.CRITICAL,
                parse_error="Empty SQL input.",
                reasons=["Empty SQL input rejected."],
            )

        try:
            parsed_list = [s for s in sqlglot.parse(cleaned, read=self.dialect) if s is not None]
        except ParseError as exc:
            return SQLAnalysis(
                sql=sql,
                dialect=self.dialect,
                operation=SQLOperation.UNKNOWN,
                reversibility=ReversibilityClass.UNKNOWN,
                risk=RiskLevel.CRITICAL,
                parse_error=f"SQL parse error (fail-closed): {exc}",
                reasons=[f"SQL parse error: {exc}"],
            )

        if not parsed_list:
            return SQLAnalysis(
                sql=sql,
                dialect=self.dialect,
                operation=SQLOperation.UNKNOWN,
                reversibility=ReversibilityClass.UNKNOWN,
                risk=RiskLevel.CRITICAL,
                parse_error="No executable SQL statement found.",
                reasons=["No executable SQL statement found."],
            )

        if len(parsed_list) > 1:
            tables = sorted({t.name for s in parsed_list for t in s.find_all(exp.Table) if t.name})
            return SQLAnalysis(
                sql=sql,
                dialect=self.dialect,
                operation=SQLOperation.MULTI_STATEMENT,
                reversibility=ReversibilityClass.IRREVERSIBLE,
                risk=RiskLevel.CRITICAL,
                referenced_tables=tables,
                is_multi_statement=True,
                reasons=[f"Detected {len(parsed_list)} stacked SQL statements."],
            )

        stmt = parsed_list[0]
        cte_names = {c.alias_or_name.lower() for c in stmt.find_all(exp.CTE) if c.alias_or_name}
        referenced = sorted(
            {t.name for t in stmt.find_all(exp.Table) if t.name and t.name.lower() not in cte_names}
        )
        referenced_columns = sorted({c.name.lower() for c in stmt.find_all(exp.Column) if c.name})
        column_aliases: dict[str, str] = {}
        for alias_node in stmt.find_all(exp.Alias):
            alias_name = (alias_node.alias or "").lower()
            if not alias_name:
                continue
            inner_col = alias_node.this
            if isinstance(inner_col, exp.Column) and inner_col.name:
                column_aliases[alias_name] = inner_col.name.lower()
            else:
                cols_inside = sorted({c.name.lower() for c in inner_col.find_all(exp.Column) if c.name}) if inner_col is not None else []
                if cols_inside:
                    column_aliases[alias_name] = ",".join(cols_inside)
        has_wildcard_select = any(stmt.find_all(exp.Star))

        # Unparsed / raw Command nodes (e.g. PRAGMA, ATTACH, VACUUM, COPY)
        if isinstance(stmt, exp.Command):
            cmd_name = (stmt.this or "").upper() if isinstance(stmt.this, str) else "COMMAND"
            # Allow pure EXPLAIN SELECT ... only if it's strictly EXPLAIN on a clean SELECT? No, check Command text
            return SQLAnalysis(
                sql=sql,
                dialect=self.dialect,
                operation=SQLOperation.UNKNOWN,
                reversibility=ReversibilityClass.UNKNOWN,
                risk=RiskLevel.CRITICAL,
                referenced_tables=referenced,
                parse_error=f"Unclassified or raw command '{cmd_name}' blocked (fail-closed).",
                reasons=[f"Raw command '{cmd_name}' is blocked by fail-closed policy."],
            )

        if isinstance(stmt, _TXN_NODES):
            return SQLAnalysis(
                sql=sql,
                dialect=self.dialect,
                operation=SQLOperation.TRANSACTION_CTL,
                reversibility=ReversibilityClass.IRREVERSIBLE,
                risk=RiskLevel.HIGH,
                referenced_tables=referenced,
                reasons=["Manual transaction control statement detected."],
            )

        if isinstance(stmt, _DDL_NODES):
            target_table, target_schema = self._extract_target_table(stmt)
            return SQLAnalysis(
                sql=sql,
                dialect=self.dialect,
                operation=SQLOperation.DDL,
                reversibility=ReversibilityClass.IRREVERSIBLE,
                risk=RiskLevel.CRITICAL,
                target_table=target_table,
                target_schema=target_schema,
                referenced_tables=referenced,
                reasons=[f"DDL statement ({type(stmt).__name__}) is irreversible."],
            )

        if isinstance(stmt, exp.Merge):
            target_table, target_schema = self._extract_target_table(stmt)
            return SQLAnalysis(
                sql=sql,
                dialect=self.dialect,
                operation=SQLOperation.UNKNOWN,
                reversibility=ReversibilityClass.IRREVERSIBLE,
                risk=RiskLevel.CRITICAL,
                target_table=target_table,
                target_schema=target_schema,
                referenced_tables=referenced,
                reasons=["MERGE statement is treated as irreversible."],
            )

        # Check for SELECT / UNION / Subquery with hidden mutating CTEs or SELECT INTO
        if isinstance(stmt, (exp.Select, exp.Union, exp.Subquery)):
            mutating_inner = [n for n in stmt.find_all(*_MUTATING_NODES)]
            if mutating_inner:
                return SQLAnalysis(
                    sql=sql,
                    dialect=self.dialect,
                    operation=SQLOperation.MUTATING_CTE,
                    reversibility=ReversibilityClass.IRREVERSIBLE,
                    risk=RiskLevel.CRITICAL,
                    referenced_tables=referenced,
                    has_mutating_cte=True,
                    reasons=["Mutating CTE/subquery detected inside SELECT."],
                )
            if stmt.args.get("into") is not None:
                return SQLAnalysis(
                    sql=sql,
                    dialect=self.dialect,
                    operation=SQLOperation.DDL,
                    reversibility=ReversibilityClass.IRREVERSIBLE,
                    risk=RiskLevel.HIGH,
                    referenced_tables=referenced,
                    reasons=["SELECT ... INTO creates a persistent table and is treated as DDL."],
                )
            return SQLAnalysis(
                sql=sql,
                dialect=self.dialect,
                operation=SQLOperation.SELECT,
                reversibility=ReversibilityClass.READ_ONLY,
                risk=RiskLevel.LOW,
                referenced_tables=referenced,
                referenced_columns=referenced_columns,
                column_aliases=column_aliases,
                has_wildcard_select=has_wildcard_select,
            )

        # Standard DML: INSERT / UPDATE / DELETE
        if isinstance(stmt, (exp.Insert, exp.Update, exp.Delete)):
            # Check for nested mutating CTEs inside WITH clause
            with_clause = stmt.args.get("with")
            if with_clause is not None and any(with_clause.find_all(*_MUTATING_NODES)):
                return SQLAnalysis(
                    sql=sql,
                    dialect=self.dialect,
                    operation=SQLOperation.MUTATING_CTE,
                    reversibility=ReversibilityClass.IRREVERSIBLE,
                    risk=RiskLevel.CRITICAL,
                    referenced_tables=referenced,
                    has_mutating_cte=True,
                    reasons=["Nested mutating CTE detected inside WITH clause."],
                )

            target_table, target_schema = self._extract_target_table(stmt)
            where_node = stmt.args.get("where")
            where_sql = where_node.this.sql(dialect=self.dialect) if where_node and where_node.this else None

            if isinstance(stmt, exp.Insert):
                alt = str(stmt.args.get("alternative") or "").upper()
                overwrite = bool(stmt.args.get("overwrite"))
                conflict = stmt.args.get("conflict")
                conflict_action = ""
                if conflict is not None:
                    act = conflict.args.get("action")
                    conflict_action = (act.name if hasattr(act, "name") else str(act or "")).upper()
                is_upsert_overwrite = (
                    alt == "REPLACE"
                    or overwrite
                    or (conflict is not None and (conflict_action != "DO NOTHING" or bool(conflict.args.get("duplicate")) or bool(conflict.expressions)))
                )
                if is_upsert_overwrite:
                    return SQLAnalysis(
                        sql=sql,
                        dialect=self.dialect,
                        operation=SQLOperation.INSERT,
                        reversibility=ReversibilityClass.IRREVERSIBLE,
                        risk=RiskLevel.CRITICAL,
                        target_table=target_table,
                        target_schema=target_schema,
                        referenced_tables=referenced,
                        reasons=[
                            "UPSERT (ON CONFLICT DO UPDATE / INSERT OR REPLACE) can overwrite or cascade-delete existing rows without a pre-image snapshot; split into explicit UPDATE + INSERT or use ON CONFLICT DO NOTHING."
                        ],
                    )
                return SQLAnalysis(
                    sql=sql,
                    dialect=self.dialect,
                    operation=SQLOperation.INSERT,
                    reversibility=ReversibilityClass.REVERSIBLE,
                    risk=RiskLevel.MEDIUM,
                    target_table=target_table,
                    target_schema=target_schema,
                    referenced_tables=referenced,
                )

            op = SQLOperation.UPDATE if isinstance(stmt, exp.Update) else SQLOperation.DELETE
            reasons: list[str] = []
            unbounded = False
            tautology = False
            risk = RiskLevel.MEDIUM if op == SQLOperation.UPDATE else RiskLevel.HIGH

            if where_node is None:
                unbounded = True
                risk = RiskLevel.CRITICAL
                reasons.append(f"{op.value} statement has no WHERE clause (unbounded full-table write).")
            elif is_tautology(where_node.this):
                unbounded = True
                tautology = True
                risk = RiskLevel.CRITICAL
                reasons.append(f"{op.value} WHERE clause evaluates to a constant tautology ({where_sql}).")

            return SQLAnalysis(
                sql=sql,
                dialect=self.dialect,
                operation=op,
                reversibility=ReversibilityClass.REVERSIBLE,
                risk=risk,
                target_table=target_table,
                target_schema=target_schema,
                where_sql=where_sql,
                referenced_tables=referenced,
                unbounded_write=unbounded,
                tautology_detected=tautology,
                reasons=reasons,
            )

        return SQLAnalysis(
            sql=sql,
            dialect=self.dialect,
            operation=SQLOperation.UNKNOWN,
            reversibility=ReversibilityClass.UNKNOWN,
            risk=RiskLevel.CRITICAL,
            referenced_tables=referenced,
            parse_error=f"Unsupported AST statement type: {type(stmt).__name__}",
            reasons=[f"Unsupported SQL statement type '{type(stmt).__name__}' rejected (fail-closed)."],
        )
