"""Unit tests for PostgresConnector SQL generation, FK graph topological sort, and optional driver behavior."""

from ctrlz.connectors.fk_graph import cascade_descendants, topological_delete_order, topological_restore_order
from ctrlz.connectors.postgres import PostgresConnector, _pg_char
from ctrlz.core.serializer import canonical_row_hash, encode_row
from ctrlz.core.types import ConflictPolicy, ForeignKeyEdge, RowChange, TableMetadata


def test_fk_topological_restore_and_delete_order_with_cycle_guard():
    schema = {
        "customers": TableMetadata(
            name="customers",
            pk_columns=["id"],
            fk_children=[
                ForeignKeyEdge(
                    child_table="orders",
                    child_columns=["customer_id"],
                    parent_table="customers",
                    parent_columns=["id"],
                    on_delete="CASCADE",
                )
            ],
        ),
        "orders": TableMetadata(
            name="orders",
            pk_columns=["id"],
            fk_parents=[
                ForeignKeyEdge(
                    child_table="orders",
                    child_columns=["customer_id"],
                    parent_table="customers",
                    parent_columns=["id"],
                    on_delete="CASCADE",
                )
            ],
            fk_children=[
                ForeignKeyEdge(
                    child_table="order_items",
                    child_columns=["order_id"],
                    parent_table="orders",
                    parent_columns=["id"],
                    on_delete="CASCADE",
                )
            ],
        ),
        "order_items": TableMetadata(
            name="order_items",
            pk_columns=["id"],
            fk_parents=[
                ForeignKeyEdge(
                    child_table="order_items",
                    child_columns=["order_id"],
                    parent_table="orders",
                    parent_columns=["id"],
                    on_delete="CASCADE",
                )
            ],
        ),
    }
    casc = cascade_descendants(schema, "customers")
    assert [(d, e.child_table) for d, e in casc] == [(1, "orders"), (2, "order_items")]

    restore = topological_restore_order(schema, ["order_items", "customers", "orders"])
    assert restore == ["customers", "orders", "order_items"]

    delete = topological_delete_order(schema, ["order_items", "customers", "orders"])
    assert delete == ["order_items", "orders", "customers"]


def test_postgres_connector_sql_helpers():
    pg = PostgresConnector("postgresql://user:secret@localhost:5432/app")
    assert pg.dialect == "postgres"
    assert pg._returning_sql("INSERT INTO public.users (name) VALUES ('a')").upper().endswith("RETURNING *")
    meta = TableMetadata(name="users", schema_name="public", pk_columns=["id"])
    snap_alias = pg._build_snapshot_select_sql(
        "UPDATE public.users AS u SET active = false WHERE u.id = 1", meta, "public", "u.id = 1"
    )
    assert snap_alias == 'SELECT * FROM "public"."users" AS "u" WHERE u.id = 1 FOR UPDATE'
    snap_from = pg._build_snapshot_select_sql(
        "UPDATE public.users SET tier = 'X' FROM orders WHERE orders.user_id = users.id",
        meta,
        "public",
        "orders.user_id = users.id",
    )
    assert 'IN (SELECT "users"."id" FROM "public"."users", orders WHERE orders.user_id = users.id) FOR UPDATE' in snap_from
    wsql, vals = pg._pk_where({"org_id": 10, "user_id": 20})
    assert wsql == '"org_id" = %s AND "user_id" = %s'
    assert vals == [10, 20]


def test_pg_char_and_overriding_system_value_restore(monkeypatch):
    assert _pg_char(b"c") == "c"
    assert _pg_char(bytearray(b"n")) == "n"
    assert _pg_char(memoryview(b"r")) == "r"
    assert _pg_char(None) == ""

    executed_sqls: list[tuple[str, list]] = []

    class _FakeCursor:
        def execute(self, sql, params=None):
            executed_sqls.append((sql, list(params or [])))

        def fetchone(self):
            return None

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class _FakeConn:
        def cursor(self):
            return _FakeCursor()

        def commit(self):
            pass

        def rollback(self):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    pg = PostgresConnector("postgresql://user:secret@localhost:5432/app")
    monkeypatch.setattr(pg, "_connect", lambda: _FakeConn())

    schema = {
        "customers": TableMetadata(
            name="customers",
            schema_name="public",
            columns=["id", "name", "display_label"],
            pk_columns=["id"],
            generated_columns=["display_label"],
            has_always_identity=True,
        )
    }
    row = {"id": 1, "name": "Acme Corp", "display_label": "Acme Corp (VIP)"}
    changes = [
        RowChange(
            table="customers",
            schema_name="public",
            op="DELETE",
            pk=encode_row({"id": 1}),
            before=encode_row(row),
            before_hash=canonical_row_hash(row),
        )
    ]
    restored, skipped, conflicts = pg.rollback_changes(changes, schema, ConflictPolicy.ABORT)
    assert (restored, skipped, conflicts) == (1, 0, [])
    insert_calls = [s for s, _ in executed_sqls if s.startswith("INSERT INTO")]
    assert len(insert_calls) == 1
    assert 'INSERT INTO "public"."customers" ("id", "name") OVERRIDING SYSTEM VALUE VALUES (%s, %s)' == insert_calls[0]

