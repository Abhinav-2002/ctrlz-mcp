"""PostgreSQL connector with SELECT ... FOR UPDATE locking, SAVEPOINT dry-run, and FK-cascade undo."""

from __future__ import annotations

import copy
from typing import Any

import sqlglot
from sqlglot import exp

from ..core.policy import PolicyConfig
from ..core.serializer import canonical_row_hash, decode_row, encode_row
from ..core.types import (
    ConflictDetail,
    ConflictPolicy,
    ForeignKeyEdge,
    RowChange,
    SQLAnalysis,
    SQLOperation,
    TableMetadata,
)
from .base import SQLConnector
from .fk_graph import cascade_descendants, topological_delete_order, topological_restore_order

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover - optional extra
    psycopg = None
    dict_row = None


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _qual_table(table: str, schema_name: str = "public") -> str:
    return f"{_quote_ident(schema_name)}.{_quote_ident(table)}"


def _pk_key(pk: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    return tuple((str(k), repr(v)) for k, v in sorted(pk.items()))


def _normalize_pg_val(val: Any) -> Any:
    if isinstance(val, memoryview):
        return bytes(val)
    return val


def _normalize_row(row: dict[str, Any]) -> dict[str, Any]:
    return {k: _normalize_pg_val(v) for k, v in row.items()}


def _pg_char(val: Any) -> str:
    """Decode PostgreSQL 'char' catalog flags cleanly across str/bytes drivers."""
    if isinstance(val, (bytes, bytearray, memoryview)):
        return bytes(val).decode("ascii", errors="ignore")
    return str(val or "")


class PostgresConnector(SQLConnector):
    dialect = "postgres"

    def __init__(self, dsn: str, default_schema: str = "public") -> None:
        self.dsn = dsn
        self.default_schema = default_schema

    def _connect(self):
        if psycopg is None:
            raise RuntimeError(
                "psycopg is not installed. Install PostgreSQL support with: pip install -e '.[postgres]'"
            )
        return psycopg.connect(self.dsn, autocommit=False, row_factory=dict_row)

    def introspect_schema(self) -> dict[str, TableMetadata]:
        with self._connect() as conn:
            return self._introspect_conn(conn)

    def _introspect_conn(self, conn) -> dict[str, TableMetadata]:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT table_schema, table_name, column_name, is_generated, is_identity, identity_generation
                FROM information_schema.columns
                WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
                ORDER BY table_schema, table_name, ordinal_position
                """
            )
            col_rows = cur.fetchall()

            schema: dict[str, TableMetadata] = {}
            for r in col_rows:
                tname = r["table_name"]
                sname = r["table_schema"]
                if tname not in schema:
                    schema[tname] = TableMetadata(name=tname, schema_name=sname, has_rowid=False)
                schema[tname].columns.append(r["column_name"])
                if str(r["is_generated"]).upper() == "ALWAYS":
                    schema[tname].generated_columns.append(r["column_name"])
                if (
                    str(r.get("is_identity") or "").upper() == "YES"
                    and str(r.get("identity_generation") or "").upper() == "ALWAYS"
                ):
                    schema[tname].has_always_identity = True

            # Primary keys via pg_index + pg_attribute
            cur.execute(
                """
                SELECT n.nspname AS table_schema, c.relname AS table_name, a.attname AS column_name,
                       array_position(i.indkey, a.attnum) AS ord
                FROM pg_index i
                JOIN pg_class c ON c.oid = i.indrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = ANY(i.indkey)
                WHERE i.indisprimary
                  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                ORDER BY c.relname, ord
                """
            )
            for r in cur.fetchall():
                if r["table_name"] in schema:
                    schema[r["table_name"]].pk_columns.append(r["column_name"])

            # Non-internal triggers
            cur.execute(
                """
                SELECT c.relname AS table_name, t.tgname AS trigger_name
                FROM pg_trigger t
                JOIN pg_class c ON c.oid = t.tgrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE NOT t.tgisinternal
                  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                ORDER BY t.tgname
                """
            )
            for r in cur.fetchall():
                if r["table_name"] in schema:
                    schema[r["table_name"]].triggers.append(r["trigger_name"])

            # Foreign keys + confdeltype ('a'=NO ACTION, 'r'=RESTRICT, 'c'=CASCADE, 'n'=SET NULL, 'd'=SET DEFAULT)
            cur.execute(
                """
                SELECT
                    con.conname,
                    child.relname AS child_table,
                    parent.relname AS parent_table,
                    con.confdeltype,
                    con.confupdtype,
                    ARRAY(
                        SELECT attname FROM pg_attribute
                        WHERE attrelid = con.conrelid AND attnum = ANY(con.conkey)
                        ORDER BY array_position(con.conkey, attnum)
                    ) AS child_columns,
                    ARRAY(
                        SELECT attname FROM pg_attribute
                        WHERE attrelid = con.confrelid AND attnum = ANY(con.confkey)
                        ORDER BY array_position(con.confkey, attnum)
                    ) AS parent_columns
                FROM pg_constraint con
                JOIN pg_class child ON child.oid = con.conrelid
                JOIN pg_class parent ON parent.oid = con.confrelid
                JOIN pg_namespace n ON n.oid = child.relnamespace
                WHERE con.contype = 'f'
                  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
                """
            )
            del_map = {"a": "NO ACTION", "r": "RESTRICT", "c": "CASCADE", "n": "SET NULL", "d": "SET DEFAULT"}
            for r in cur.fetchall():
                edge = ForeignKeyEdge(
                    child_table=r["child_table"],
                    child_columns=list(r["child_columns"]),
                    parent_table=r["parent_table"],
                    parent_columns=list(r["parent_columns"]),
                    on_delete=del_map.get(_pg_char(r["confdeltype"]), "NO ACTION"),
                    on_update=del_map.get(_pg_char(r["confupdtype"]), "NO ACTION"),
                )
                if r["child_table"] in schema:
                    schema[r["child_table"]].fk_parents.append(edge)
                if r["parent_table"] in schema:
                    schema[r["parent_table"]].fk_children.append(edge)

        return schema

    def execute_read(self, sql: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
                rows = [_normalize_row(dict(r)) for r in cur.fetchall()]
            conn.rollback()
            return rows

    def _extract_pk(self, row: dict[str, Any], meta: TableMetadata) -> dict[str, Any]:
        if not meta.pk_columns:
            raise ValueError(f"PostgreSQL table '{meta.name}' requires a PRIMARY KEY for lossless snapshots.")
        return {c: row[c] for c in meta.pk_columns}

    def _pk_where(self, pk: dict[str, Any]) -> tuple[str, list[Any]]:
        parts = [f"{_quote_ident(col)} = %s" for col in pk]
        return " AND ".join(parts), list(pk.values())

    def _fetch_row_by_pk(self, cur, meta: TableMetadata, pk: dict[str, Any]) -> dict[str, Any] | None:
        wsql, vals = self._pk_where(pk)
        cur.execute(f"SELECT * FROM {_qual_table(meta.name, meta.schema_name)} WHERE {wsql} FOR UPDATE", vals)
        row = cur.fetchone()
        return _normalize_row(dict(row)) if row else None

    def _returning_sql(self, sql: str) -> str:
        stmt = sqlglot.parse_one(sql, read="postgres")
        stmt.set("returning", exp.Returning(expressions=[exp.Star()]))
        return stmt.sql(dialect="postgres")

    def _build_snapshot_select_sql(self, sql: str, meta: TableMetadata, target_schema: str | None, where_sql: str | None) -> str:
        """Build a FOR UPDATE snapshot SELECT supporting aliases, UPDATE ... FROM, and DELETE ... USING."""
        stmt = sqlglot.parse_one(sql, read="postgres")
        alias = None
        if isinstance(stmt, (exp.Update, exp.Delete)) and isinstance(stmt.this, exp.Table):
            alias = stmt.this.alias or None
        qtable = _qual_table(meta.name, target_schema or meta.schema_name)
        from_expr = f"{qtable} AS {_quote_ident(alias)}" if alias else qtable
        target_ref = _quote_ident(alias or meta.name)

        extra_tables: list[str] = []
        if isinstance(stmt, exp.Update):
            from_node = stmt.args.get("from_")
            if from_node is not None:
                if from_node.this is not None:
                    extra_tables.append(from_node.this.sql(dialect="postgres"))
                for ex in from_node.args.get("expressions") or []:
                    extra_tables.append(ex.sql(dialect="postgres"))
        elif isinstance(stmt, exp.Delete):
            using_nodes = stmt.args.get("using")
            if isinstance(using_nodes, list):
                for u in using_nodes:
                    extra_tables.append(u.sql(dialect="postgres"))
            elif using_nodes is not None and not isinstance(using_nodes, bool):
                extra_tables.append(using_nodes.sql(dialect="postgres"))

        joins = stmt.args.get("joins") or []
        where_expr = f" WHERE {where_sql}" if where_sql else ""
        if not extra_tables and not joins:
            return f"SELECT * FROM {from_expr}{where_expr} FOR UPDATE"

        extra_from = (", " + ", ".join(extra_tables)) if extra_tables else ""
        join_sql = (" " + " ".join(j.sql(dialect="postgres") for j in joins)) if joins else ""
        pk_tuple = ", ".join(_quote_ident(c) for c in meta.pk_columns)
        ref_pk_tuple = ", ".join(f"{target_ref}.{_quote_ident(c)}" for c in meta.pk_columns)
        return (
            f"SELECT * FROM {qtable} WHERE ({pk_tuple}) IN "
            f"(SELECT {ref_pk_tuple} FROM {from_expr}{extra_from}{join_sql}{where_expr}) FOR UPDATE"
        )

    def _snapshot_cascades(
        self,
        cur,
        schema: dict[str, TableMetadata],
        root_table: str,
        root_rows: list[dict[str, Any]],
        max_rows_hard_limit: int,
    ) -> list[RowChange]:
        root_meta = schema[root_table]
        changes_by_table: dict[str, list[dict[str, Any]]] = {root_table: root_rows}
        seen_keys: set[tuple[str, tuple[tuple[str, str], ...]]] = {
            (root_table, _pk_key(self._extract_pk(r, root_meta))) for r in root_rows
        }
        cascade_changes: list[RowChange] = []

        for depth, edge in cascade_descendants(schema, root_table):
            parent_rows = changes_by_table.get(edge.parent_table, [])
            child_meta = schema.get(edge.child_table)
            if not parent_rows or not child_meta:
                continue

            seen_tuples: set[tuple[str, ...]] = set()
            matching: list[dict[str, Any]] = []
            for pr in parent_rows:
                vals = tuple(pr.get(pc) for pc in edge.parent_columns)
                if any(v is None for v in vals):
                    continue
                tk = tuple(repr(v) for v in vals)
                if tk in seen_tuples:
                    continue
                seen_tuples.add(tk)
                cond = " AND ".join(f"{_quote_ident(cc)} = %s" for cc in edge.child_columns)
                cur.execute(
                    f"SELECT * FROM {_qual_table(child_meta.name, child_meta.schema_name)} WHERE {cond} FOR UPDATE",
                    list(vals),
                )
                for r in cur.fetchall():
                    matching.append(_normalize_row(dict(r)))

            for crow in matching:
                pk = self._extract_pk(crow, child_meta)
                dedup = (child_meta.name, _pk_key(pk))
                if dedup in seen_keys:
                    continue
                seen_keys.add(dedup)
                if edge.on_delete.upper() == "CASCADE":
                    changes_by_table.setdefault(child_meta.name, []).append(crow)
                    cascade_changes.append(
                        RowChange(
                            table=child_meta.name,
                            schema_name=child_meta.schema_name,
                            op="CASCADE_DELETE",
                            pk=encode_row(pk),
                            before=encode_row(crow),
                            before_hash=canonical_row_hash(crow),
                            cascade_depth=depth,
                        )
                    )
                elif edge.on_delete.upper() == "SET NULL":
                    after_row = copy.deepcopy(crow)
                    for cc in edge.child_columns:
                        after_row[cc] = None
                    cascade_changes.append(
                        RowChange(
                            table=child_meta.name,
                            schema_name=child_meta.schema_name,
                            op="CASCADE_SET_NULL",
                            pk=encode_row(pk),
                            before=encode_row(crow),
                            after=encode_row(after_row),
                            before_hash=canonical_row_hash(crow),
                            after_hash=canonical_row_hash(after_row),
                            cascade_depth=depth,
                            set_null_columns=list(edge.child_columns),
                        )
                    )
                if len(root_rows) + len(cascade_changes) > max_rows_hard_limit:
                    raise ValueError(f"Blast radius exceeds max_rows_hard_limit ({max_rows_hard_limit}).")
        return cascade_changes

    def _run_mutation_in_tx(
        self, conn, analysis: SQLAnalysis, policy: PolicyConfig
    ) -> tuple[list[RowChange], list[str]]:
        schema = self._introspect_conn(conn)
        if not analysis.target_table or analysis.target_table not in schema:
            raise ValueError(f"Target table '{analysis.target_table}' not found in PostgreSQL schema.")
        meta = schema[analysis.target_table]
        if not meta.pk_columns:
            raise ValueError(f"PostgreSQL table '{meta.name}' has no primary key; cannot guarantee safe undo.")

        changes: list[RowChange] = []
        tables_affected = [meta.name]

        with conn.cursor() as cur:
            if analysis.operation == SQLOperation.INSERT:
                cur.execute(self._returning_sql(analysis.sql))
                rows = [_normalize_row(dict(r)) for r in cur.fetchall()]
                if len(rows) > policy.max_rows_hard_limit:
                    raise ValueError(f"INSERT exceeded max_rows_hard_limit ({policy.max_rows_hard_limit}).")
                for row in rows:
                    pk = self._extract_pk(row, meta)
                    changes.append(
                        RowChange(
                            table=meta.name,
                            schema_name=meta.schema_name,
                            op="INSERT",
                            pk=encode_row(pk),
                            after=encode_row(row),
                            after_hash=canonical_row_hash(row),
                        )
                    )
                return changes, tables_affected

            snap_sql = self._build_snapshot_select_sql(
                analysis.sql, meta, analysis.target_schema, analysis.where_sql
            )
            cur.execute(snap_sql)
            before_rows = [_normalize_row(dict(r)) for r in cur.fetchall()]
            if len(before_rows) > policy.max_rows_hard_limit:
                raise ValueError(f"{analysis.operation.value} exceeded max_rows_hard_limit ({policy.max_rows_hard_limit}).")

            if analysis.operation == SQLOperation.UPDATE:
                if not before_rows:
                    cur.execute(analysis.sql)
                    return [], tables_affected
                cur.execute(self._returning_sql(analysis.sql))
                after_rows = [_normalize_row(dict(r)) for r in cur.fetchall()]
                after_by_pk = {_pk_key(self._extract_pk(r, meta)): r for r in after_rows}
                for idx, brow in enumerate(before_rows):
                    bpk = _pk_key(self._extract_pk(brow, meta))
                    arow = after_by_pk.get(bpk) or (after_rows[idx] if idx < len(after_rows) else None)
                    if arow is None:
                        continue
                    pk = self._extract_pk(arow, meta)
                    changes.append(
                        RowChange(
                            table=meta.name,
                            schema_name=meta.schema_name,
                            op="UPDATE",
                            pk=encode_row(pk),
                            before=encode_row(brow),
                            after=encode_row(arow),
                            before_hash=canonical_row_hash(brow),
                            after_hash=canonical_row_hash(arow),
                        )
                    )
                return changes, tables_affected

            if analysis.operation == SQLOperation.DELETE:
                for brow in before_rows:
                    pk = self._extract_pk(brow, meta)
                    changes.append(
                        RowChange(
                            table=meta.name,
                            schema_name=meta.schema_name,
                            op="DELETE",
                            pk=encode_row(pk),
                            before=encode_row(brow),
                            before_hash=canonical_row_hash(brow),
                        )
                    )
                cascade_changes = self._snapshot_cascades(cur, schema, meta.name, before_rows, policy.max_rows_hard_limit)
                changes.extend(cascade_changes)
                for cc in cascade_changes:
                    if cc.table not in tables_affected:
                        tables_affected.append(cc.table)
                cur.execute(analysis.sql)
                return changes, tables_affected

        raise ValueError(f"Unsupported PostgreSQL mutation: {analysis.operation}")

    def dry_run_mutation(self, analysis: SQLAnalysis, policy: PolicyConfig) -> tuple[list[RowChange], list[str]]:
        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SAVEPOINT ctrlz_dry_run")
                return self._run_mutation_in_tx(conn, analysis, policy)
            finally:
                conn.rollback()

    def execute_mutation(self, analysis: SQLAnalysis, policy: PolicyConfig) -> list[RowChange]:
        with self._connect() as conn:
            try:
                changes, _ = self._run_mutation_in_tx(conn, analysis, policy)
                conn.commit()
                return changes
            except BaseException:
                conn.rollback()
                raise

    def rollback_changes(
        self,
        changes: list[RowChange],
        schema: dict[str, TableMetadata],
        conflict_policy: ConflictPolicy = ConflictPolicy.ABORT,
    ) -> tuple[int, int, list[ConflictDetail]]:
        deletes = [c for c in changes if c.op in {"DELETE", "CASCADE_DELETE"}]
        set_nulls = [c for c in changes if c.op == "CASCADE_SET_NULL"]
        updates = [c for c in changes if c.op == "UPDATE"]
        inserts = [c for c in changes if c.op == "INSERT"]

        restored = 0
        skipped = 0
        conflicts: list[ConflictDetail] = []

        with self._connect() as conn:
            try:
                with conn.cursor() as cur:
                    if deletes:
                        del_tables = topological_restore_order(schema, [c.table for c in deletes])
                        rank = {t: i for i, t in enumerate(del_tables)}
                        for ch in sorted(deletes, key=lambda c: (rank.get(c.table, 999), c.cascade_depth)):
                            meta = schema[ch.table]
                            pk = decode_row(ch.pk)
                            before = decode_row(ch.before or {})
                            existing = self._fetch_row_by_pk(cur, meta, pk)
                            if existing is not None:
                                conflicts.append(
                                    ConflictDetail(
                                        table=ch.table,
                                        pk=ch.pk,
                                        op=ch.op,
                                        reason="Row was re-created after agent deletion.",
                                        expected_hash=None,
                                        actual_hash=canonical_row_hash(existing),
                                    )
                                )
                                if conflict_policy == ConflictPolicy.ABORT:
                                    conn.rollback()
                                    return 0, 0, conflicts
                                if conflict_policy == ConflictPolicy.SKIP_CONFLICTS:
                                    skipped += 1
                                    continue
                                wsql, wvals = self._pk_where(pk)
                                cur.execute(f"DELETE FROM {_qual_table(meta.name, meta.schema_name)} WHERE {wsql}", wvals)

                            cols = meta.writable_columns
                            col_sql = ", ".join(_quote_ident(c) for c in cols)
                            ph_sql = ", ".join("%s" for _ in cols)
                            override_sql = "OVERRIDING SYSTEM VALUE " if meta.has_always_identity else ""
                            cur.execute(
                                f"INSERT INTO {_qual_table(meta.name, meta.schema_name)} ({col_sql}) {override_sql}VALUES ({ph_sql})",
                                [before.get(c) for c in cols],
                            )
                            restored += 1

                    for ch in set_nulls:
                        meta = schema[ch.table]
                        pk = decode_row(ch.pk)
                        before = decode_row(ch.before or {})
                        current = self._fetch_row_by_pk(cur, meta, pk)
                        actual_h = canonical_row_hash(current) if current is not None else None
                        if current is None or actual_h != ch.after_hash:
                            conflicts.append(
                                ConflictDetail(
                                    table=ch.table,
                                    pk=ch.pk,
                                    op=ch.op,
                                    reason="Child row modified after ON DELETE SET NULL.",
                                    expected_hash=ch.after_hash,
                                    actual_hash=actual_h,
                                )
                            )
                            if conflict_policy == ConflictPolicy.ABORT:
                                conn.rollback()
                                return 0, 0, conflicts
                            if conflict_policy == ConflictPolicy.SKIP_CONFLICTS or current is None:
                                skipped += 1
                                continue
                        fk_cols = ch.set_null_columns or []
                        if fk_cols:
                            set_sql = ", ".join(f"{_quote_ident(c)} = %s" for c in fk_cols)
                            wsql, wvals = self._pk_where(pk)
                            cur.execute(
                                f"UPDATE {_qual_table(meta.name, meta.schema_name)} SET {set_sql} WHERE {wsql}",
                                [before.get(c) for c in fk_cols] + wvals,
                            )
                            restored += 1

                    for ch in reversed(updates):
                        meta = schema[ch.table]
                        pk = decode_row(ch.pk)
                        before = decode_row(ch.before or {})
                        current = self._fetch_row_by_pk(cur, meta, pk)
                        actual_h = canonical_row_hash(current) if current is not None else None
                        if current is None or actual_h != ch.after_hash:
                            conflicts.append(
                                ConflictDetail(
                                    table=ch.table,
                                    pk=ch.pk,
                                    op=ch.op,
                                    reason="Row modified or deleted after agent UPDATE.",
                                    expected_hash=ch.after_hash,
                                    actual_hash=actual_h,
                                )
                            )
                            if conflict_policy == ConflictPolicy.ABORT:
                                conn.rollback()
                                return 0, 0, conflicts
                            if conflict_policy == ConflictPolicy.SKIP_CONFLICTS or current is None:
                                skipped += 1
                                continue
                        wcols = meta.writable_columns
                        set_sql = ", ".join(f"{_quote_ident(c)} = %s" for c in wcols)
                        wsql, wvals = self._pk_where(pk)
                        cur.execute(
                            f"UPDATE {_qual_table(meta.name, meta.schema_name)} SET {set_sql} WHERE {wsql}",
                            [before.get(c) for c in wcols] + wvals,
                        )
                        restored += 1

                    if inserts:
                        ins_tables = topological_delete_order(schema, [c.table for c in inserts])
                        rank = {t: i for i, t in enumerate(ins_tables)}
                        for ch in sorted(inserts, key=lambda c: rank.get(c.table, 999)):
                            meta = schema[ch.table]
                            pk = decode_row(ch.pk)
                            current = self._fetch_row_by_pk(cur, meta, pk)
                            actual_h = canonical_row_hash(current) if current is not None else None
                            if current is None or actual_h != ch.after_hash:
                                conflicts.append(
                                    ConflictDetail(
                                        table=ch.table,
                                        pk=ch.pk,
                                        op=ch.op,
                                        reason="Inserted row modified or already deleted.",
                                        expected_hash=ch.after_hash,
                                        actual_hash=actual_h,
                                    )
                                )
                                if conflict_policy == ConflictPolicy.ABORT:
                                    conn.rollback()
                                    return 0, 0, conflicts
                                if conflict_policy == ConflictPolicy.SKIP_CONFLICTS or current is None:
                                    skipped += 1
                                    continue
                            wsql, wvals = self._pk_where(pk)
                            cur.execute(
                                f"DELETE FROM {_qual_table(meta.name, meta.schema_name)} WHERE {wsql}",
                                wvals,
                            )
                            restored += 1

                conn.commit()
                return restored, skipped, conflicts
            except BaseException:
                conn.rollback()
                raise
