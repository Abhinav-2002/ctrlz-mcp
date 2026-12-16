"""Production SQLite connector with FK-cascade snapshotting, dry-run, and conflict-safe undo."""

from __future__ import annotations

import copy
import sqlite3
from pathlib import Path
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

_ROWID_ALIAS = "__ctrlz_rowid__"


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _pk_key(pk: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    return tuple((str(k), repr(v)) for k, v in sorted(pk.items()))


def _normalize_sqlite_val(val: Any) -> Any:
    """Ensure SQLite driver values serialize losslessly."""
    if isinstance(val, memoryview):
        return bytes(val)
    return val


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {k: _normalize_sqlite_val(row[k]) for k in row.keys()}


class SQLiteConnector(SQLConnector):
    dialect = "sqlite"

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        return conn

    def introspect_schema(self) -> dict[str, TableMetadata]:
        conn = self._connect()
        try:
            return self._introspect_conn(conn)
        finally:
            conn.close()

    def _introspect_conn(self, conn: sqlite3.Connection) -> dict[str, TableMetadata]:
        table_rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        schema: dict[str, TableMetadata] = {}

        for tr in table_rows:
            tname = tr["name"]
            qname = _quote_ident(tname)
            col_rows = conn.execute(f"PRAGMA table_xinfo({qname})").fetchall()
            columns: list[str] = []
            generated: list[str] = []
            pk_pairs: list[tuple[int, str]] = []
            for cr in col_rows:
                cname = cr["name"]
                hidden = int(cr["hidden"])
                columns.append(cname)
                if hidden in (2, 3):
                    generated.append(cname)
                pk_idx = int(cr["pk"])
                if pk_idx > 0:
                    pk_pairs.append((pk_idx, cname))
            pk_pairs.sort(key=lambda x: x[0])
            pk_columns = [c for _, c in pk_pairs]

            has_rowid = True
            try:
                conn.execute(f"SELECT rowid FROM {qname} LIMIT 0").fetchall()
            except sqlite3.OperationalError:
                has_rowid = False

            trig_rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ? ORDER BY name",
                (tname,),
            ).fetchall()

            schema[tname] = TableMetadata(
                name=tname,
                schema_name="main",
                columns=columns,
                pk_columns=pk_columns,
                generated_columns=generated,
                without_rowid=not has_rowid,
                has_rowid=has_rowid,
                triggers=[r["name"] for r in trig_rows],
            )

        # Populate FK edges across all tables
        for child_name, child_meta in schema.items():
            fk_rows = conn.execute(f"PRAGMA foreign_key_list({_quote_ident(child_name)})").fetchall()
            grouped: dict[int, list[sqlite3.Row]] = {}
            for fr in fk_rows:
                grouped.setdefault(int(fr["id"]), []).append(fr)
            for _fk_id, group in grouped.items():
                group.sort(key=lambda r: int(r["seq"]))
                parent_name = group[0]["table"]
                child_cols = [r["from"] for r in group]
                parent_cols = [r["to"] or child_cols[idx] for idx, r in enumerate(group)]
                on_delete = (group[0]["on_delete"] or "NO ACTION").upper()
                on_update = (group[0]["on_update"] or "NO ACTION").upper()
                edge = ForeignKeyEdge(
                    child_table=child_name,
                    child_columns=child_cols,
                    parent_table=parent_name,
                    parent_columns=parent_cols,
                    on_delete=on_delete,
                    on_update=on_update,
                )
                child_meta.fk_parents.append(edge)
                if parent_name in schema:
                    schema[parent_name].fk_children.append(edge)

        return schema

    def execute_read(self, sql: str) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            cur = conn.execute(sql)
            return [_row_to_dict(r) for r in cur.fetchall()]
        finally:
            conn.close()

    def _effective_pk_cols(self, meta: TableMetadata) -> list[str]:
        if meta.pk_columns:
            return meta.pk_columns
        if meta.has_rowid:
            return [_ROWID_ALIAS]
        raise ValueError(f"Table '{meta.name}' has no primary key and no rowid.")

    def _select_cols_sql(self, meta: TableMetadata) -> str:
        if meta.pk_columns or not meta.has_rowid:
            return "*"
        return f"rowid AS {_quote_ident(_ROWID_ALIAS)}, *"

    def _extract_pk(self, row: dict[str, Any], meta: TableMetadata) -> dict[str, Any]:
        cols = self._effective_pk_cols(meta)
        return {c: row[c] for c in cols}

    def _pk_where_clause(self, pk: dict[str, Any], meta: TableMetadata) -> tuple[str, list[Any]]:
        parts: list[str] = []
        vals: list[Any] = []
        for col, val in pk.items():
            db_col = "rowid" if col == _ROWID_ALIAS and not meta.pk_columns else _quote_ident(col)
            parts.append(f"{db_col} = ?")
            vals.append(val)
        return " AND ".join(parts), vals

    def _fetch_row_by_pk(self, conn: sqlite3.Connection, meta: TableMetadata, pk: dict[str, Any]) -> dict[str, Any] | None:
        where_sql, params = self._pk_where_clause(pk, meta)
        sql = f"SELECT {self._select_cols_sql(meta)} FROM {_quote_ident(meta.name)} WHERE {where_sql}"
        row = conn.execute(sql, params).fetchone()
        return _row_to_dict(row) if row else None

    def _build_snapshot_select_sql(self, sql: str, meta: TableMetadata, where_sql: str | None) -> str:
        """Build a snapshot SELECT that handles table aliases and UPDATE ... FROM / JOIN clauses."""
        stmt = sqlglot.parse_one(sql, read="sqlite")
        alias = None
        if isinstance(stmt, (exp.Update, exp.Delete)) and isinstance(stmt.this, exp.Table):
            alias = stmt.this.alias or None
        target_ref = _quote_ident(alias or meta.name)
        from_expr = f"{_quote_ident(meta.name)} AS {_quote_ident(alias)}" if alias else _quote_ident(meta.name)

        if not meta.pk_columns and meta.has_rowid:
            sel_cols = f"{target_ref}.rowid AS {_quote_ident(_ROWID_ALIAS)}, {target_ref}.*"
        else:
            sel_cols = f"{target_ref}.*"

        extra_tables: list[str] = []
        if isinstance(stmt, exp.Update):
            from_node = stmt.args.get("from_")
            if from_node is not None:
                if from_node.this is not None:
                    extra_tables.append(from_node.this.sql(dialect="sqlite"))
                for ex in from_node.args.get("expressions") or []:
                    extra_tables.append(ex.sql(dialect="sqlite"))
        elif isinstance(stmt, exp.Delete):
            using_nodes = stmt.args.get("using")
            if isinstance(using_nodes, list):
                for u in using_nodes:
                    extra_tables.append(u.sql(dialect="sqlite"))
            elif using_nodes is not None and not isinstance(using_nodes, bool):
                extra_tables.append(using_nodes.sql(dialect="sqlite"))

        joins = stmt.args.get("joins") or []
        extra_from = (", " + ", ".join(extra_tables)) if extra_tables else ""
        join_sql = (" " + " ".join(j.sql(dialect="sqlite") for j in joins)) if joins else ""
        distinct = "DISTINCT " if (extra_tables or joins) else ""
        where_expr = f" WHERE {where_sql}" if where_sql else ""
        return f"SELECT {distinct}{sel_cols} FROM {from_expr}{extra_from}{join_sql}{where_expr}"

    def _returning_sql(self, sql: str, meta: TableMetadata) -> str:
        stmt = sqlglot.parse_one(sql, read="sqlite")
        ret_exprs: list[exp.Expression] = []
        if not meta.pk_columns and meta.has_rowid:
            ret_exprs.append(exp.alias_(exp.column("rowid"), _ROWID_ALIAS, quoted=True))
        ret_exprs.append(exp.Star())
        stmt.set("returning", exp.Returning(expressions=ret_exprs))
        return stmt.sql(dialect="sqlite")

    def _snapshot_cascades(
        self,
        conn: sqlite3.Connection,
        schema: dict[str, TableMetadata],
        root_table: str,
        root_rows: list[dict[str, Any]],
        max_rows_hard_limit: int,
    ) -> list[RowChange]:
        root_meta = schema[root_table]
        changes_by_table_rows: dict[str, list[dict[str, Any]]] = {root_table: root_rows}
        seen_keys: set[tuple[str, tuple[tuple[str, str], ...]]] = {
            (root_table, _pk_key(self._extract_pk(r, root_meta))) for r in root_rows
        }
        cascade_changes: list[RowChange] = []

        edges = cascade_descendants(schema, root_table)
        for depth, edge in edges:
            parent_rows = changes_by_table_rows.get(edge.parent_table, [])
            if not parent_rows:
                continue
            child_meta = schema.get(edge.child_table)
            if not child_meta:
                continue

            # Collect distinct non-null parent tuple values
            tuples: list[tuple[Any, ...]] = []
            seen_tuples: set[tuple[str, ...]] = set()
            for pr in parent_rows:
                vals = tuple(pr.get(pc) for pc in edge.parent_columns)
                if any(v is None for v in vals):
                    continue
                tkey = tuple(repr(v) for v in vals)
                if tkey not in seen_tuples:
                    seen_tuples.add(tkey)
                    tuples.append(vals)

            if not tuples:
                continue

            # Query matching child rows safely in chunks
            matching_children: list[dict[str, Any]] = []
            sel_cols = self._select_cols_sql(child_meta)
            qchild = _quote_ident(child_meta.name)
            for tvals in tuples:
                cond = " AND ".join(f"{_quote_ident(cc)} = ?" for cc in edge.child_columns)
                rows = conn.execute(f"SELECT {sel_cols} FROM {qchild} WHERE {cond}", list(tvals)).fetchall()
                for r in rows:
                    matching_children.append(_row_to_dict(r))

            for crow in matching_children:
                pk = self._extract_pk(crow, child_meta)
                dedup = (child_meta.name, _pk_key(pk))
                if dedup in seen_keys:
                    continue
                seen_keys.add(dedup)
                if edge.on_delete.upper() == "CASCADE":
                    changes_by_table_rows.setdefault(child_meta.name, []).append(crow)
                    cascade_changes.append(
                        RowChange(
                            table=child_meta.name,
                            op="CASCADE_DELETE",
                            pk=encode_row(pk),
                            before=encode_row(crow),
                            after=None,
                            before_hash=canonical_row_hash(crow),
                            after_hash=None,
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
                    raise ValueError(
                        f"Blast radius exceeds max_rows_hard_limit ({max_rows_hard_limit}) during cascade snapshot."
                    )

        return cascade_changes

    def _run_mutation_in_tx(
        self,
        conn: sqlite3.Connection,
        analysis: SQLAnalysis,
        policy: PolicyConfig,
    ) -> tuple[list[RowChange], list[str]]:
        schema = self._introspect_conn(conn)
        if not analysis.target_table or analysis.target_table not in schema:
            raise ValueError(f"Target table '{analysis.target_table}' does not exist in SQLite schema.")
        meta = schema[analysis.target_table]

        changes: list[RowChange] = []
        tables_affected: list[str] = [meta.name]

        if analysis.operation == SQLOperation.INSERT:
            ret_sql = self._returning_sql(analysis.sql, meta)
            rows = [_row_to_dict(r) for r in conn.execute(ret_sql).fetchall()]
            if len(rows) > policy.max_rows_hard_limit:
                raise ValueError(
                    f"INSERT affected {len(rows)} rows, exceeding max_rows_hard_limit ({policy.max_rows_hard_limit})."
                )
            for row in rows:
                pk = self._extract_pk(row, meta)
                changes.append(
                    RowChange(
                        table=meta.name,
                        op="INSERT",
                        pk=encode_row(pk),
                        before=None,
                        after=encode_row(row),
                        before_hash=None,
                        after_hash=canonical_row_hash(row),
                        cascade_depth=0,
                    )
                )
            return changes, tables_affected

        snap_sql = self._build_snapshot_select_sql(analysis.sql, meta, analysis.where_sql)
        before_rows = [_row_to_dict(r) for r in conn.execute(snap_sql).fetchall()]
        if len(before_rows) > policy.max_rows_hard_limit:
            raise ValueError(
                f"{analysis.operation.value} affects {len(before_rows)} rows, exceeding max_rows_hard_limit ({policy.max_rows_hard_limit})."
            )

        if analysis.operation == SQLOperation.UPDATE:
            if not before_rows:
                conn.execute(analysis.sql)
                return [], tables_affected
            ret_sql = self._returning_sql(analysis.sql, meta)
            after_rows = [_row_to_dict(r) for r in conn.execute(ret_sql).fetchall()]
            if len(after_rows) > policy.max_rows_hard_limit:
                raise ValueError(
                    f"UPDATE affected {len(after_rows)} rows, exceeding max_rows_hard_limit ({policy.max_rows_hard_limit})."
                )
            # Pair by rowid on PK-less rowid tables, else by PK / positional match
            if not meta.pk_columns and meta.has_rowid:
                after_by_rid = {r[_ROWID_ALIAS]: r for r in after_rows}
                for brow in before_rows:
                    arow = after_by_rid.get(brow[_ROWID_ALIAS])
                    if arow is None:
                        continue
                    pk = self._extract_pk(arow, meta)
                    changes.append(
                        RowChange(
                            table=meta.name,
                            op="UPDATE",
                            pk=encode_row(pk),
                            before=encode_row(brow),
                            after=encode_row(arow),
                            before_hash=canonical_row_hash(brow),
                            after_hash=canonical_row_hash(arow),
                            cascade_depth=0,
                        )
                    )
            else:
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
                            op="UPDATE",
                            pk=encode_row(pk),
                            before=encode_row(brow),
                            after=encode_row(arow),
                            before_hash=canonical_row_hash(brow),
                            after_hash=canonical_row_hash(arow),
                            cascade_depth=0,
                        )
                    )
            return changes, tables_affected

        if analysis.operation == SQLOperation.DELETE:
            for brow in before_rows:
                pk = self._extract_pk(brow, meta)
                changes.append(
                    RowChange(
                        table=meta.name,
                        op="DELETE",
                        pk=encode_row(pk),
                        before=encode_row(brow),
                        after=None,
                        before_hash=canonical_row_hash(brow),
                        after_hash=None,
                        cascade_depth=0,
                    )
                )
            cascade_changes = self._snapshot_cascades(conn, schema, meta.name, before_rows, policy.max_rows_hard_limit)
            changes.extend(cascade_changes)
            for cc in cascade_changes:
                if cc.table not in tables_affected:
                    tables_affected.append(cc.table)
            conn.execute(analysis.sql)
            return changes, tables_affected

        raise ValueError(f"Unsupported mutation operation: {analysis.operation}")

    def dry_run_mutation(self, analysis: SQLAnalysis, policy: PolicyConfig) -> tuple[list[RowChange], list[str]]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            changes, tables_affected = self._run_mutation_in_tx(conn, analysis, policy)
            return changes, tables_affected
        finally:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            conn.close()

    def execute_mutation(self, analysis: SQLAnalysis, policy: PolicyConfig) -> list[RowChange]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            changes, _ = self._run_mutation_in_tx(conn, analysis, policy)
            conn.execute("COMMIT")
            return changes
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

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

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")

            # 1. Restore DELETE & CASCADE_DELETE in Parent -> Child topological order
            if deletes:
                del_tables = topological_restore_order(schema, [c.table for c in deletes])
                rank = {t: i for i, t in enumerate(del_tables)}
                deletes_sorted = sorted(deletes, key=lambda c: (rank.get(c.table, 999), c.cascade_depth))

                for ch in deletes_sorted:
                    meta = schema[ch.table]
                    pk = decode_row(ch.pk)
                    before = decode_row(ch.before or {})
                    existing = self._fetch_row_by_pk(conn, meta, pk)
                    if existing is not None:
                        actual_h = canonical_row_hash(existing)
                        conflicts.append(
                            ConflictDetail(
                                table=ch.table,
                                pk=ch.pk,
                                op=ch.op,
                                reason="Row was re-created after agent deletion.",
                                expected_hash=None,
                                actual_hash=actual_h,
                            )
                        )
                        if conflict_policy == ConflictPolicy.ABORT:
                            conn.execute("ROLLBACK")
                            return 0, 0, conflicts
                        if conflict_policy == ConflictPolicy.SKIP_CONFLICTS:
                            skipped += 1
                            continue
                        # FORCE: delete conflicting row then re-insert snapshot
                        w_sql, w_vals = self._pk_where_clause(pk, meta)
                        conn.execute(f"DELETE FROM {_quote_ident(meta.name)} WHERE {w_sql}", w_vals)

                    cols_to_insert = list(meta.writable_columns)
                    if not meta.pk_columns and meta.has_rowid and _ROWID_ALIAS in before:
                        cols_to_insert = ["rowid"] + cols_to_insert
                        vals = [before[_ROWID_ALIAS]] + [before.get(c) for c in meta.writable_columns]
                    else:
                        vals = [before.get(c) for c in cols_to_insert]
                    col_sql = ", ".join(_quote_ident(c) if c != "rowid" else "rowid" for c in cols_to_insert)
                    ph_sql = ", ".join("?" for _ in cols_to_insert)
                    conn.execute(f"INSERT INTO {_quote_ident(meta.name)} ({col_sql}) VALUES ({ph_sql})", vals)
                    restored += 1

            # 2. Restore CASCADE_SET_NULL child foreign keys
            for ch in set_nulls:
                meta = schema[ch.table]
                pk = decode_row(ch.pk)
                before = decode_row(ch.before or {})
                current = self._fetch_row_by_pk(conn, meta, pk)
                actual_h = canonical_row_hash(current) if current is not None else None
                if current is None or actual_h != ch.after_hash:
                    conflicts.append(
                        ConflictDetail(
                            table=ch.table,
                            pk=ch.pk,
                            op=ch.op,
                            reason="Child row was modified or deleted after ON DELETE SET NULL.",
                            expected_hash=ch.after_hash,
                            actual_hash=actual_h,
                        )
                    )
                    if conflict_policy == ConflictPolicy.ABORT:
                        conn.execute("ROLLBACK")
                        return 0, 0, conflicts
                    if conflict_policy == ConflictPolicy.SKIP_CONFLICTS:
                        skipped += 1
                        continue
                    if current is None:
                        skipped += 1
                        continue

                fk_cols = ch.set_null_columns or []
                if fk_cols:
                    set_sql = ", ".join(f"{_quote_ident(c)} = ?" for c in fk_cols)
                    set_vals = [before.get(c) for c in fk_cols]
                    w_sql, w_vals = self._pk_where_clause(pk, meta)
                    conn.execute(f"UPDATE {_quote_ident(meta.name)} SET {set_sql} WHERE {w_sql}", set_vals + w_vals)
                    restored += 1

            # 3. Revert UPDATEs (in reverse order)
            for ch in reversed(updates):
                meta = schema[ch.table]
                pk = decode_row(ch.pk)
                before = decode_row(ch.before or {})
                current = self._fetch_row_by_pk(conn, meta, pk)
                actual_h = canonical_row_hash(current) if current is not None else None
                if current is None or actual_h != ch.after_hash:
                    conflicts.append(
                        ConflictDetail(
                            table=ch.table,
                            pk=ch.pk,
                            op=ch.op,
                            reason="Row was modified or deleted after agent UPDATE (optimistic hash mismatch).",
                            expected_hash=ch.after_hash,
                            actual_hash=actual_h,
                        )
                    )
                    if conflict_policy == ConflictPolicy.ABORT:
                        conn.execute("ROLLBACK")
                        return 0, 0, conflicts
                    if conflict_policy == ConflictPolicy.SKIP_CONFLICTS:
                        skipped += 1
                        continue
                    if current is None:
                        skipped += 1
                        continue

                wcols = meta.writable_columns
                set_sql = ", ".join(f"{_quote_ident(c)} = ?" for c in wcols)
                set_vals = [before.get(c) for c in wcols]
                w_sql, w_vals = self._pk_where_clause(pk, meta)
                conn.execute(f"UPDATE {_quote_ident(meta.name)} SET {set_sql} WHERE {w_sql}", set_vals + w_vals)
                restored += 1

            # 4. Delete INSERTed rows in Child -> Parent topological order
            if inserts:
                ins_tables = topological_delete_order(schema, [c.table for c in inserts])
                rank = {t: i for i, t in enumerate(ins_tables)}
                inserts_sorted = sorted(inserts, key=lambda c: rank.get(c.table, 999))

                for ch in inserts_sorted:
                    meta = schema[ch.table]
                    pk = decode_row(ch.pk)
                    current = self._fetch_row_by_pk(conn, meta, pk)
                    actual_h = canonical_row_hash(current) if current is not None else None
                    if current is None or actual_h != ch.after_hash:
                        conflicts.append(
                            ConflictDetail(
                                table=ch.table,
                                pk=ch.pk,
                                op=ch.op,
                                reason="Inserted row was modified or already deleted before undo.",
                                expected_hash=ch.after_hash,
                                actual_hash=actual_h,
                            )
                        )
                        if conflict_policy == ConflictPolicy.ABORT:
                            conn.execute("ROLLBACK")
                            return 0, 0, conflicts
                        if conflict_policy == ConflictPolicy.SKIP_CONFLICTS:
                            skipped += 1
                            continue
                        if current is None:
                            skipped += 1
                            continue

                    w_sql, w_vals = self._pk_where_clause(pk, meta)
                    conn.execute(f"DELETE FROM {_quote_ident(meta.name)} WHERE {w_sql}", w_vals)
                    restored += 1

            conn.execute("COMMIT")
            return restored, skipped, conflicts
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()
