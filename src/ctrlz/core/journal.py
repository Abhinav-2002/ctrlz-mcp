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

from .types import ActionRecord, ConflictPolicy, DryRunPlan, PendingPlanRecord, RollbackResult, RowChange, RunSummary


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
                        rejected_at TEXT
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
                    """
                )
                pt_cols = {r["name"] for r in conn.execute("PRAGMA table_info(plan_tokens)").fetchall()}
                if "rejected_at" not in pt_cols:
                    conn.execute("ALTER TABLE plan_tokens ADD COLUMN rejected_at TEXT")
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

    def create_plan_token(self, *, run_id: str, sql: str, plan_json: str, ttl_seconds: int = 300) -> tuple[str, str]:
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
                    INSERT INTO plan_tokens(token, run_id, sql_sha256, sql_text, plan_json, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (token, run_id, sql_hash, sql, plan_json, _iso(now), _iso(exp)),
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

    def verify_integrity(self) -> tuple[bool, list[str]]:
        """Recompute the SHA-256 hash chain across every action record from GENESIS."""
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
            finally:
                conn.close()
        return len(errors) == 0, errors
