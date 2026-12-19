"""Isolated SQLite WAL Audit Journal with SHA-256 hash chaining and HMAC plan tokens."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

from .types import (
    AccessEventRecord,
    ActionRecord,
    ConflictPolicy,
    ConnectorInventoryEntry,
    DryRunPlan,
    PendingPlanRecord,
    RollbackResult,
    RowChange,
    RunSummary,
)


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso(ts: dt.datetime | None = None) -> str:
    return (ts or _utcnow()).isoformat()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class AuditJournal:
    """Tamper-evident append-only audit journal stored separately from the target DB."""

    def __init__(self, journal_path: str | Path) -> None:
        self.path = Path(journal_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS meta (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS runs (
                        run_id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        write_count INTEGER NOT NULL DEFAULT 0,
                        status TEXT NOT NULL DEFAULT 'ACTIVE'
                    );
                    CREATE TABLE IF NOT EXISTS actions (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        action_id TEXT NOT NULL UNIQUE,
                        run_id TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        sql TEXT NOT NULL,
                        sql_sha256 TEXT NOT NULL,
                        operation TEXT NOT NULL,
                        reversibility TEXT NOT NULL,
                        risk TEXT NOT NULL,
                        target_table TEXT,
                        affected_rows INTEGER NOT NULL,
                        cascade_rows INTEGER NOT NULL,
                        changes_json TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'EXECUTED',
                        rolled_back_at TEXT,
                        prev_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL,
                        FOREIGN KEY(run_id) REFERENCES runs(run_id)
                    );
                    CREATE TABLE IF NOT EXISTS plan_tokens (
                        token TEXT PRIMARY KEY,
                        run_id TEXT NOT NULL,
                        sql_sha256 TEXT NOT NULL,
                        sql_text TEXT NOT NULL,
                        plan_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        expires_at TEXT NOT NULL,
                        used_at TEXT,
                        rejected_at TEXT,
                        agent_id TEXT
                    );
                    CREATE TABLE IF NOT EXISTS rollbacks (
                        rollback_id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        run_id TEXT,
                        action_ids_json TEXT NOT NULL,
                        conflict_policy TEXT NOT NULL,
                        status TEXT NOT NULL,
                        restored_rows INTEGER NOT NULL,
                        skipped_rows INTEGER NOT NULL,
                        conflicts_json TEXT NOT NULL,
                        rewind_summary TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS access_events (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_id TEXT NOT NULL UNIQUE,
                        created_at TEXT NOT NULL,
                        agent_id TEXT NOT NULL,
                        connector TEXT NOT NULL,
                        run_id TEXT NOT NULL,
                        operation TEXT NOT NULL,
                        resources_json TEXT NOT NULL,
                        decision TEXT NOT NULL,
                        row_count INTEGER NOT NULL DEFAULT 0,
                        masked_fields_json TEXT NOT NULL,
                        reason_codes_json TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_access_events_agent_conn ON access_events(agent_id, connector);
                    CREATE INDEX IF NOT EXISTS idx_access_events_run ON access_events(run_id);
                    """
                )
                pt_cols = {r["name"] for r in conn.execute("PRAGMA table_info(plan_tokens)").fetchall()}
                if "rejected_at" not in pt_cols:
                    conn.execute("ALTER TABLE plan_tokens ADD COLUMN rejected_at TEXT")
                if "agent_id" not in pt_cols:
                    conn.execute("ALTER TABLE plan_tokens ADD COLUMN agent_id TEXT")
                row = conn.execute("SELECT value FROM meta WHERE key = 'hmac_secret'").fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES ('hmac_secret', ?)",
                        (secrets.token_hex(32),),
                    )
            finally:
                conn.close()

    def _secret(self, conn: sqlite3.Connection) -> bytes:
        row = conn.execute("SELECT value FROM meta WHERE key = 'hmac_secret'").fetchone()
        assert row is not None
        return row["value"].encode("utf-8")

    @staticmethod
    def _compute_entry_hash(
        prev_hash: str,
        action_id: str,
        run_id: str,
        created_at: str,
        sql_sha256: str,
        operation: str,
        changes_json: str,
    ) -> str:
        payload = json.dumps(
            {
                "prev_hash": prev_hash,
                "action_id": action_id,
                "run_id": run_id,
                "created_at": created_at,
                "sql_sha256": sql_sha256,
                "operation": operation,
                "changes_json": changes_json,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def ensure_run(self, run_id: str | None = None) -> str:
        rid = run_id or f"run_{uuid.uuid4().hex[:12]}"
        now = _iso()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT OR IGNORE INTO runs(run_id, created_at, updated_at, write_count, status) VALUES (?, ?, ?, 0, 'ACTIVE')",
                    (rid, now, now),
                )
            finally:
                conn.close()
        return rid

    def get_run_write_count(self, run_id: str) -> int:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT write_count FROM runs WHERE run_id = ?", (run_id,)).fetchone()
                return int(row["write_count"]) if row else 0
            finally:
                conn.close()

    def append_action(
        self,
        *,
        run_id: str,
        sql: str,
        operation: str,
        reversibility: str,
        risk: str,
        target_table: str | None,
        changes: list[RowChange],
    ) -> ActionRecord:
        action_id = f"act_{uuid.uuid4().hex[:12]}"
        created_at = _iso()
        sql_sha256 = sha256_text(sql)
        changes_json = json.dumps([c.model_dump() for c in changes], sort_keys=True, separators=(",", ":"))
        affected_rows = len(changes)
        cascade_rows = sum(1 for c in changes if c.cascade_depth > 0)

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT OR IGNORE INTO runs(run_id, created_at, updated_at, write_count, status) VALUES (?, ?, ?, 0, 'ACTIVE')",
                    (run_id, created_at, created_at),
                )
                last = conn.execute("SELECT entry_hash FROM actions ORDER BY seq DESC LIMIT 1").fetchone()
                prev_hash = last["entry_hash"] if last else "GENESIS"
                entry_hash = self._compute_entry_hash(
                    prev_hash, action_id, run_id, created_at, sql_sha256, operation, changes_json
                )
                cur = conn.execute(
                    """
                    INSERT INTO actions(
                        action_id, run_id, created_at, sql, sql_sha256, operation,
                        reversibility, risk, target_table, affected_rows, cascade_rows,
                        changes_json, status, prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'EXECUTED', ?, ?)
                    """,
                    (
                        action_id,
                        run_id,
                        created_at,
                        sql,
                        sql_sha256,
                        operation,
                        reversibility,
                        risk,
                        target_table,
                        affected_rows,
                        cascade_rows,
                        changes_json,
                        prev_hash,
                        entry_hash,
                    ),
                )
                seq = int(cur.lastrowid)
                conn.execute(
                    "UPDATE runs SET write_count = write_count + 1, updated_at = ? WHERE run_id = ?",
                    (created_at, run_id),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

        return ActionRecord(
            seq=seq,
            action_id=action_id,
            run_id=run_id,
            created_at=created_at,
            sql=sql,
            sql_sha256=sql_sha256,
            operation=operation,
            reversibility=reversibility,
            risk=risk,
            target_table=target_table,
            affected_rows=affected_rows,
            cascade_rows=cascade_rows,
            changes=changes,
            status="EXECUTED",
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    @staticmethod
    def _row_to_action(row: sqlite3.Row) -> ActionRecord:
        raw_changes = json.loads(row["changes_json"])
        return ActionRecord(
            seq=int(row["seq"]),
            action_id=row["action_id"],
            run_id=row["run_id"],
            created_at=row["created_at"],
            sql=row["sql"],
            sql_sha256=row["sql_sha256"],
            operation=row["operation"],
            reversibility=row["reversibility"],
            risk=row["risk"],
            target_table=row["target_table"],
            affected_rows=int(row["affected_rows"]),
            cascade_rows=int(row["cascade_rows"]),
            changes=[RowChange.model_validate(c) for c in raw_changes],
            status=row["status"],
            rolled_back_at=row["rolled_back_at"],
            prev_hash=row["prev_hash"],
            entry_hash=row["entry_hash"],
        )

    def get_action(self, action_id: str) -> ActionRecord | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM actions WHERE action_id = ?", (action_id,)).fetchone()
                return self._row_to_action(row) if row else None
            finally:
                conn.close()

    def get_run_actions(self, run_id: str, *, include_rolled_back: bool = True) -> list[ActionRecord]:
        with self._lock:
            conn = self._connect()
            try:
                if include_rolled_back:
                    rows = conn.execute("SELECT * FROM actions WHERE run_id = ? ORDER BY seq ASC", (run_id,)).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM actions WHERE run_id = ? AND status = 'EXECUTED' ORDER BY seq ASC",
                        (run_id,),
                    ).fetchall()
                return [self._row_to_action(r) for r in rows]
            finally:
                conn.close()

    def list_runs(self, limit: int = 50) -> list[RunSummary]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    """
                    SELECT
                        r.run_id, r.created_at, r.updated_at, r.write_count, r.status,
                        COALESCE(SUM(CASE WHEN a.status IN ('ROLLED_BACK', 'PARTIAL_ROLLED_BACK') THEN 1 ELSE 0 END), 0) AS rolled_back_count,
                        COALESCE(SUM(a.affected_rows), 0) AS total_affected_rows
                    FROM runs r
                    LEFT JOIN actions a ON a.run_id = r.run_id
                    GROUP BY r.run_id
                    ORDER BY r.updated_at DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
                return [
                    RunSummary(
                        run_id=r["run_id"],
                        created_at=r["created_at"],
                        updated_at=r["updated_at"],
                        write_count=int(r["write_count"]),
                        rolled_back_count=int(r["rolled_back_count"]),
                        total_affected_rows=int(r["total_affected_rows"]),
                        status=r["status"],
                    )
                    for r in rows
                ]
            finally:
                conn.close()

    def mark_action_rolled_back(self, action_id: str, partial: bool = False) -> None:
        status = "PARTIAL_ROLLED_BACK" if partial else "ROLLED_BACK"
        now = _iso()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE actions SET status = ?, rolled_back_at = ? WHERE action_id = ?",
                    (status, now, action_id),
                )
            finally:
                conn.close()

    def record_rollback(self, res: RollbackResult) -> str:
        rid = f"rb_{uuid.uuid4().hex[:12]}"
        now = _iso()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO rollbacks(
                        rollback_id, created_at, run_id, action_ids_json, conflict_policy,
                        status, restored_rows, skipped_rows, conflicts_json, rewind_summary
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rid,
                        now,
                        res.run_id,
                        json.dumps(res.action_ids),
                        res.conflict_policy.value,
                        res.status,
                        res.restored_rows,
                        res.skipped_rows,
                        json.dumps([c.model_dump() for c in res.conflicts]),
                        res.rewind_summary,
                    ),
                )
            finally:
                conn.close()
        return rid

    def create_plan_token(
        self,
        *,
        run_id: str,
        sql: str,
        plan_json: str,
        ttl_seconds: int = 300,
        agent_id: str | None = None,
    ) -> tuple[str, str]:
        now = _utcnow()
        exp = now + dt.timedelta(seconds=ttl_seconds)
        sql_hash = sha256_text(sql)
        nonce = secrets.token_hex(12)
        with self._lock:
            conn = self._connect()
            try:
                sig = hmac.new(
                    self._secret(conn),
                    f"{nonce}:{run_id}:{sql_hash}:{exp.isoformat()}".encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()[:24]
                token = f"plan_{nonce}_{sig}"
                conn.execute(
                    """
                    INSERT INTO plan_tokens(token, run_id, sql_sha256, sql_text, plan_json, created_at, expires_at, agent_id)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (token, run_id, sql_hash, sql, plan_json, _iso(now), _iso(exp), agent_id),
                )
                return token, _iso(exp)
            finally:
                conn.close()

    def peek_plan_token(self, token: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM plan_tokens WHERE token = ?", (token,)).fetchone()
                return dict(row) if row else None
            finally:
                conn.close()

    def list_pending_plans(self, limit: int = 50, include_closed: bool = False) -> list[PendingPlanRecord]:
        now = _utcnow()
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM plan_tokens ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            finally:
                conn.close()

        items: list[PendingPlanRecord] = []
        for row in rows:
            if row["used_at"] is not None:
                status = "APPROVED"
            elif row["rejected_at"] is not None:
                status = "REJECTED"
            elif now > dt.datetime.fromisoformat(row["expires_at"]):
                status = "EXPIRED"
            else:
                status = "PENDING"
            if not include_closed and status != "PENDING":
                continue
            plan = DryRunPlan.model_validate_json(row["plan_json"])
            plan.plan_token = row["token"]
            plan.expires_at = row["expires_at"]
            items.append(
                PendingPlanRecord(
                    token=row["token"],
                    run_id=row["run_id"],
                    sql=row["sql_text"],
                    created_at=row["created_at"],
                    expires_at=row["expires_at"],
                    status=status,
                    plan=plan,
                )
            )
        return items

    def reject_plan_token(self, token: str) -> tuple[bool, str]:
        now = _utcnow()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute("SELECT used_at, rejected_at FROM plan_tokens WHERE token = ?", (token,)).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    return False, "Unknown plan approval token."
                if row["used_at"] is not None:
                    conn.execute("ROLLBACK")
                    return False, "Plan approval token has already been used."
                if row["rejected_at"] is not None:
                    conn.execute("ROLLBACK")
                    return False, "Plan approval token was already rejected."
                conn.execute("UPDATE plan_tokens SET rejected_at = ? WHERE token = ?", (_iso(now), token))
                conn.execute("COMMIT")
                return True, "Plan approval token rejected."
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    def consume_plan_token(self, token: str, *, expected_sql: str | None = None) -> tuple[bool, str, dict[str, Any] | None]:
        """Verify HMAC signature, expiry, SQL hash match, and single-use flag."""
        now = _utcnow()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute("SELECT * FROM plan_tokens WHERE token = ?", (token,)).fetchone()
                if row is None:
                    conn.execute("ROLLBACK")
                    return False, "Unknown plan approval token.", None
                if row["used_at"] is not None:
                    conn.execute("ROLLBACK")
                    return False, "Plan approval token has already been used (single-use enforced).", None
                if row["rejected_at"] is not None:
                    conn.execute("ROLLBACK")
                    return False, "Plan approval token was rejected.", None
                exp = dt.datetime.fromisoformat(row["expires_at"])
                if now > exp:
                    conn.execute("ROLLBACK")
                    return False, "Plan approval token has expired.", None
                if expected_sql is not None and sha256_text(expected_sql) != row["sql_sha256"]:
                    conn.execute("ROLLBACK")
                    return False, "SQL statement does not match the approved plan token.", None
                parts = token.split("_")
                if len(parts) != 3:
                    conn.execute("ROLLBACK")
                    return False, "Malformed plan approval token.", None
                nonce, sig = parts[1], parts[2]
                expected_sig = hmac.new(
                    self._secret(conn),
                    f"{nonce}:{row['run_id']}:{row['sql_sha256']}:{row['expires_at']}".encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()[:24]
                if not hmac.compare_digest(sig, expected_sig):
                    conn.execute("ROLLBACK")
                    return False, "Invalid plan approval token signature.", None
                conn.execute("UPDATE plan_tokens SET used_at = ? WHERE token = ?", (_iso(now), token))
                conn.execute("COMMIT")
                return True, "OK", dict(row)
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()

    @staticmethod
    def _compute_access_event_hash(
        prev_hash: str,
        event_id: str,
        created_at: str,
        agent_id: str,
        connector: str,
        run_id: str,
        operation: str,
        resources_json: str,
        decision: str,
        row_count: int,
        masked_fields_json: str,
        reason_codes_json: str,
        summary: str,
    ) -> str:
        payload = json.dumps(
            {
                "prev_hash": prev_hash,
                "event_id": event_id,
                "created_at": created_at,
                "agent_id": agent_id,
                "connector": connector,
                "run_id": run_id,
                "operation": operation,
                "resources_json": resources_json,
                "decision": decision,
                "row_count": row_count,
                "masked_fields_json": masked_fields_json,
                "reason_codes_json": reason_codes_json,
                "summary": summary,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def append_access_event(
        self,
        *,
        agent_id: str,
        connector: str,
        run_id: str,
        operation: str,
        resources: list[str] | None = None,
        decision: str = "ALLOW",
        row_count: int = 0,
        masked_fields: list[str] | None = None,
        reason_codes: list[str] | None = None,
        summary: str = "",
    ) -> AccessEventRecord:
        event_id = f"evt_{uuid.uuid4().hex[:14]}"
        now = _iso()
        res_list = sorted({r for r in (resources or []) if r})
        mask_list = sorted({m for m in (masked_fields or []) if m})
        code_list = list(dict.fromkeys(c for c in (reason_codes or []) if c))
        res_json = json.dumps(res_list, sort_keys=True)
        mask_json = json.dumps(mask_list, sort_keys=True)
        code_json = json.dumps(code_list)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                last = conn.execute("SELECT entry_hash FROM access_events ORDER BY seq DESC LIMIT 1").fetchone()
                prev_hash = last["entry_hash"] if last else "GENESIS"
                entry_hash = self._compute_access_event_hash(
                    prev_hash,
                    event_id,
                    now,
                    agent_id,
                    connector,
                    run_id,
                    operation,
                    res_json,
                    decision,
                    int(row_count),
                    mask_json,
                    code_json,
                    summary,
                )
                cur = conn.execute(
                    """
                    INSERT INTO access_events(
                        event_id, created_at, agent_id, connector, run_id, operation,
                        resources_json, decision, row_count, masked_fields_json,
                        reason_codes_json, summary, prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event_id,
                        now,
                        agent_id,
                        connector,
                        run_id,
                        operation,
                        res_json,
                        decision,
                        int(row_count),
                        mask_json,
                        code_json,
                        summary,
                        prev_hash,
                        entry_hash,
                    ),
                )
                seq = int(cur.lastrowid or 0)
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return AccessEventRecord(
            seq=seq,
            event_id=event_id,
            created_at=now,
            agent_id=agent_id,
            connector=connector,
            run_id=run_id,
            operation=operation,
            resources=res_list,
            decision=decision,
            row_count=int(row_count),
            masked_fields=mask_list,
            reason_codes=code_list,
            summary=summary,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def get_run_read_row_count(self, run_id: str, agent_id: str | None = None) -> int:
        with self._lock:
            conn = self._connect()
            try:
                if agent_id:
                    row = conn.execute(
                        """
                        SELECT COALESCE(SUM(row_count), 0) AS total
                        FROM access_events
                        WHERE run_id = ? AND agent_id = ? AND decision = 'ALLOW'
                          AND (operation = 'SELECT' OR operation = 'READ' OR operation LIKE '%.get_%' OR operation LIKE '%.query_%' OR operation LIKE '%.list_%')
                        """,
                        (run_id, agent_id),
                    ).fetchone()
                else:
                    row = conn.execute(
                        """
                        SELECT COALESCE(SUM(row_count), 0) AS total
                        FROM access_events
                        WHERE run_id = ? AND decision = 'ALLOW'
                          AND (operation = 'SELECT' OR operation = 'READ' OR operation LIKE '%.get_%' OR operation LIKE '%.query_%' OR operation LIKE '%.list_%')
                        """,
                        (run_id,),
                    ).fetchone()
                return int(row["total"]) if row else 0
            finally:
                conn.close()

    def list_access_events(
        self,
        *,
        limit: int = 500,
        agent_id: str | None = None,
        connector: str | None = None,
        decision: str | None = None,
    ) -> list[AccessEventRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if connector:
            clauses.append("connector = ?")
            params.append(connector)
        if decision:
            clauses.append("decision = ?")
            params.append(decision)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    f"SELECT * FROM access_events {where} ORDER BY seq DESC LIMIT ?",
                    params,
                ).fetchall()
            finally:
                conn.close()
        return [
            AccessEventRecord(
                seq=r["seq"],
                event_id=r["event_id"],
                created_at=r["created_at"],
                agent_id=r["agent_id"],
                connector=r["connector"],
                run_id=r["run_id"],
                operation=r["operation"],
                resources=json.loads(r["resources_json"]),
                decision=r["decision"],
                row_count=r["row_count"],
                masked_fields=json.loads(r["masked_fields_json"]),
                reason_codes=json.loads(r["reason_codes_json"]),
                summary=r["summary"],
                prev_hash=r["prev_hash"],
                entry_hash=r["entry_hash"],
            )
            for r in rows
        ]

    def get_connector_inventory(self) -> list[ConnectorInventoryEntry]:
        """Aggregate every observed (agent_id, connector) pair for Shadow-MCP & compliance inventory."""
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM access_events ORDER BY seq ASC").fetchall()
            finally:
                conn.close()
        buckets: dict[tuple[str, str], dict[str, Any]] = {}
        for r in rows:
            key = (r["agent_id"], r["connector"])
            b = buckets.get(key)
            if b is None:
                b = {
                    "agent_id": r["agent_id"],
                    "connector": r["connector"],
                    "first_seen": r["created_at"],
                    "last_seen": r["created_at"],
                    "read_count": 0,
                    "write_count": 0,
                    "denied_count": 0,
                    "approval_count": 0,
                    "rollback_count": 0,
                    "total_rows_read": 0,
                    "resources": set(),
                }
                buckets[key] = b
            b["last_seen"] = r["created_at"]
            for res in json.loads(r["resources_json"]):
                b["resources"].add(res)
            op = r["operation"]
            dec = r["decision"]
            is_read = op in {"SELECT", "EXPLAIN", "READ"} or any(
                tag in op.lower() for tag in (".get_", ".query_", ".list_", ".read_")
            )
            if dec == "DENY":
                b["denied_count"] += 1
            elif dec == "REQUIRE_APPROVAL":
                b["approval_count"] += 1
            elif dec == "ROLLBACK":
                b["rollback_count"] += 1
            elif dec == "ALLOW":
                if is_read:
                    b["read_count"] += 1
                    b["total_rows_read"] += int(r["row_count"])
                else:
                    b["write_count"] += 1
        return [
            ConnectorInventoryEntry(
                agent_id=v["agent_id"],
                connector=v["connector"],
                first_seen=v["first_seen"],
                last_seen=v["last_seen"],
                read_count=v["read_count"],
                write_count=v["write_count"],
                denied_count=v["denied_count"],
                approval_count=v["approval_count"],
                rollback_count=v["rollback_count"],
                total_rows_read=v["total_rows_read"],
                resources=sorted(v["resources"]),
            )
            for v in sorted(buckets.values(), key=lambda x: (x["agent_id"], x["connector"]))
        ]

    def list_all_actions(self, limit: int = 500) -> list[ActionRecord]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM actions ORDER BY seq DESC LIMIT ?", (limit,)).fetchall()
            finally:
                conn.close()
        return [self._row_to_action(r) for r in rows]

    def list_rollbacks(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM rollbacks ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
            finally:
                conn.close()
        return [
            {
                "rollback_id": r["rollback_id"],
                "created_at": r["created_at"],
                "run_id": r["run_id"],
                "action_ids": json.loads(r["action_ids_json"]),
                "conflict_policy": r["conflict_policy"],
                "status": r["status"],
                "restored_rows": r["restored_rows"],
                "skipped_rows": r["skipped_rows"],
                "conflicts": json.loads(r["conflicts_json"]),
                "rewind_summary": r["rewind_summary"],
            }
            for r in rows
        ]

    def get_chain_heads(self) -> dict[str, str]:
        with self._lock:
            conn = self._connect()
            try:
                a = conn.execute("SELECT entry_hash FROM actions ORDER BY seq DESC LIMIT 1").fetchone()
                e = conn.execute("SELECT entry_hash FROM access_events ORDER BY seq DESC LIMIT 1").fetchone()
                return {
                    "actions_head": a["entry_hash"] if a else "GENESIS",
                    "access_events_head": e["entry_hash"] if e else "GENESIS",
                }
            finally:
                conn.close()

    def verify_integrity(self) -> tuple[bool, list[str]]:
        """Recompute the SHA-256 hash chains across every action and access_event record from GENESIS."""
        errors: list[str] = []
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM actions ORDER BY seq ASC").fetchall()
                expected_prev = "GENESIS"
                for r in rows:
                    if sha256_text(r["sql"]) != r["sql_sha256"]:
                        errors.append(
                            f"seq={r['seq']} ({r['action_id']}): sql text does not match sql_sha256 (tampered/corrupted)"
                        )
                    if r["prev_hash"] != expected_prev:
                        errors.append(
                            f"seq={r['seq']} ({r['action_id']}): prev_hash mismatch (expected {expected_prev[:12]}..., got {r['prev_hash'][:12]}...)"
                        )
                    recomputed = self._compute_entry_hash(
                        r["prev_hash"],
                        r["action_id"],
                        r["run_id"],
                        r["created_at"],
                        r["sql_sha256"],
                        r["operation"],
                        r["changes_json"],
                    )
                    if r["entry_hash"] != recomputed:
                        errors.append(
                            f"seq={r['seq']} ({r['action_id']}): entry_hash tampered/corrupted"
                        )
                    expected_prev = r["entry_hash"]

                ev_rows = conn.execute("SELECT * FROM access_events ORDER BY seq ASC").fetchall()
                ev_prev = "GENESIS"
                for r in ev_rows:
                    if r["prev_hash"] != ev_prev:
                        errors.append(
                            f"access_event seq={r['seq']} ({r['event_id']}): prev_hash mismatch"
                        )
                    recomputed_ev = self._compute_access_event_hash(
                        r["prev_hash"],
                        r["event_id"],
                        r["created_at"],
                        r["agent_id"],
                        r["connector"],
                        r["run_id"],
                        r["operation"],
                        r["resources_json"],
                        r["decision"],
                        int(r["row_count"]),
                        r["masked_fields_json"],
                        r["reason_codes_json"],
                        r["summary"],
                    )
                    if r["entry_hash"] != recomputed_ev:
                        errors.append(
                            f"access_event seq={r['seq']} ({r['event_id']}): entry_hash tampered/corrupted"
                        )
                    ev_prev = r["entry_hash"]
            finally:
                conn.close()
        return len(errors) == 0, errors
