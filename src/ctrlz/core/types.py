"""Core Pydantic v2 domain models for CtrlZ."""

from __future__ import annotations

import re
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

_DSN_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/@\s]+:)([^@\s]+)(@)")


def redact_dsn(text: str) -> str:
    """Scrub embedded passwords from database connection strings before logging/returning errors."""
    return _DSN_CRED_RE.sub(r"\1***\3", text)


class ReversibilityClass(str, Enum):
    READ_ONLY = "READ_ONLY"
    REVERSIBLE = "REVERSIBLE"
    COMPENSATABLE = "COMPENSATABLE"
    IRREVERSIBLE = "IRREVERSIBLE"
    UNKNOWN = "UNKNOWN"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ConflictPolicy(str, Enum):
    ABORT = "ABORT"
    SKIP_CONFLICTS = "SKIP_CONFLICTS"
    FORCE = "FORCE"


class SQLOperation(str, Enum):
    SELECT = "SELECT"
    EXPLAIN = "EXPLAIN"
    INSERT = "INSERT"
    UPDATE = "UPDATE"
    DELETE = "DELETE"
    DDL = "DDL"
    MUTATING_CTE = "MUTATING_CTE"
    MULTI_STATEMENT = "MULTI_STATEMENT"
    TRANSACTION_CTL = "TRANSACTION_CTL"
    UNKNOWN = "UNKNOWN"


class ForeignKeyEdge(BaseModel):
    child_table: str
    child_columns: list[str]
    parent_table: str
    parent_columns: list[str]
    on_delete: str = "NO ACTION"
    on_update: str = "NO ACTION"


class TableMetadata(BaseModel):
    name: str
    schema_name: str = "main"
    columns: list[str] = Field(default_factory=list)
    pk_columns: list[str] = Field(default_factory=list)
    generated_columns: list[str] = Field(default_factory=list)
    without_rowid: bool = False
    has_rowid: bool = True
    has_always_identity: bool = False
    triggers: list[str] = Field(default_factory=list)
    fk_children: list[ForeignKeyEdge] = Field(default_factory=list)
    fk_parents: list[ForeignKeyEdge] = Field(default_factory=list)

    @property
    def writable_columns(self) -> list[str]:
        gen = set(self.generated_columns)
        return [c for c in self.columns if c not in gen]


class SQLAnalysis(BaseModel):
    sql: str
    dialect: str
    operation: SQLOperation
    reversibility: ReversibilityClass
    risk: RiskLevel
    target_table: str | None = None
    target_schema: str | None = None
    where_sql: str | None = None
    referenced_tables: list[str] = Field(default_factory=list)
    referenced_columns: list[str] = Field(default_factory=list)
    column_aliases: dict[str, str] = Field(default_factory=dict)
    has_wildcard_select: bool = False
    is_multi_statement: bool = False
    has_mutating_cte: bool = False
    unbounded_write: bool = False
    tautology_detected: bool = False
    parse_error: str | None = None
    reasons: list[str] = Field(default_factory=list)


class RowChange(BaseModel):
    table: str
    op: str  # INSERT | UPDATE | DELETE | CASCADE_DELETE | CASCADE_SET_NULL
    pk: dict[str, Any]
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None
    before_hash: str | None = None
    after_hash: str | None = None
    cascade_depth: int = 0
    schema_name: str = "main"
    set_null_columns: list[str] = Field(default_factory=list)


class PolicyDecision(BaseModel):
    action: str  # ALLOW | REQUIRE_APPROVAL | DENY
    reasons: list[str] = Field(default_factory=list)
    reason_codes: list[str] = Field(default_factory=list)


class DryRunPlan(BaseModel):
    sql: str
    operation: SQLOperation
    reversibility: ReversibilityClass
    risk: RiskLevel
    target_table: str | None = None
    total_rows_affected: int = 0
    cascade_rows_affected: int = 0
    tables_affected: list[str] = Field(default_factory=list)
    changes: list[RowChange] = Field(default_factory=list)
    requires_approval: bool = False
    plan_token: str | None = None
    expires_at: str | None = None
    policy_decision: PolicyDecision | None = None


class ExecutionResult(BaseModel):
    status: str  # EXECUTED | READ_OK | NEEDS_APPROVAL | DENIED | DRY_RUN_ONLY | ERROR
    run_id: str
    agent_id: str | None = None
    action_id: str | None = None
    operation: SQLOperation
    risk: RiskLevel
    reversibility: ReversibilityClass
    rows: list[dict[str, Any]] | None = None
    row_count: int = 0
    masked_columns: list[str] = Field(default_factory=list)
    affected_rows: int = 0
    cascade_rows: int = 0
    plan: DryRunPlan | None = None
    changes: list[RowChange] = Field(default_factory=list)
    message: str = ""
    reasons: list[str] = Field(default_factory=list)
    rollback_command: str | None = None


class ConflictDetail(BaseModel):
    table: str
    pk: dict[str, Any]
    op: str
    reason: str
    expected_hash: str | None = None
    actual_hash: str | None = None


class RollbackResult(BaseModel):
    status: str  # ROLLED_BACK | PARTIAL | ABORTED_CONFLICT | ALREADY_ROLLED_BACK | NOT_FOUND | ERROR
    run_id: str | None = None
    action_ids: list[str] = Field(default_factory=list)
    restored_rows: int = 0
    skipped_rows: int = 0
    conflicts: list[ConflictDetail] = Field(default_factory=list)
    conflict_policy: ConflictPolicy = ConflictPolicy.ABORT
    rewind_summary: str = ""
    message: str = ""


class ActionRecord(BaseModel):
    seq: int
    action_id: str
    run_id: str
    created_at: str
    sql: str
    sql_sha256: str
    operation: str
    reversibility: str
    risk: str
    target_table: str | None = None
    affected_rows: int = 0
    cascade_rows: int = 0
    changes: list[RowChange] = Field(default_factory=list)
    status: str = "EXECUTED"  # EXECUTED | ROLLED_BACK | PARTIAL_ROLLED_BACK
    rolled_back_at: str | None = None
    prev_hash: str = ""
    entry_hash: str = ""


class RunSummary(BaseModel):
    run_id: str
    created_at: str
    updated_at: str
    write_count: int
    rolled_back_count: int = 0
    total_affected_rows: int = 0
    status: str = "ACTIVE"


class PendingPlanRecord(BaseModel):
    token: str
    run_id: str
    sql: str
    created_at: str
    expires_at: str
    status: str  # PENDING | APPROVED | REJECTED | EXPIRED
    plan: DryRunPlan


class AccessEventRecord(BaseModel):
    seq: int
    event_id: str
    created_at: str
    agent_id: str
    connector: str
    run_id: str
    operation: str
    resources: list[str] = Field(default_factory=list)
    decision: str  # ALLOW | DENY | REQUIRE_APPROVAL | ROLLBACK
    row_count: int = 0
    masked_fields: list[str] = Field(default_factory=list)
    reason_codes: list[str] = Field(default_factory=list)
    summary: str = ""
    prev_hash: str = ""
    entry_hash: str = ""


class ConnectorInventoryEntry(BaseModel):
    agent_id: str
    connector: str
    first_seen: str
    last_seen: str
    read_count: int = 0
    write_count: int = 0
    denied_count: int = 0
    approval_count: int = 0
    rollback_count: int = 0
    total_rows_read: int = 0
    resources: list[str] = Field(default_factory=list)
