"""Declarative safety policy configuration and two-phase evaluator."""

from __future__ import annotations

import tomllib
from enum import Enum
from pathlib import Path

from pydantic import BaseModel, Field

from .types import (
    DryRunPlan,
    PolicyDecision,
    ReversibilityClass,
    SQLAnalysis,
    SQLOperation,
    TableMetadata,
)


class PolicyAction(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


class PolicyConfig(BaseModel):
    read_only: bool = False
    allow_ddl: bool = False
    allow_multi_statement: bool = False
    allow_unbounded_write: bool = False
    allow_without_pk: bool = False
    block_on_triggers: bool = True
    max_rows_auto_approve: int = 10
    max_rows_hard_limit: int = 500
    max_writes_per_run: int = 25
    plan_ttl_seconds: int = 300
    blocked_tables: list[str] = Field(
        default_factory=lambda: [
            "schema_migrations",
            "alembic_version",
            "audit_logs",
            "secrets",
        ]
    )

    @classmethod
    def from_toml(cls, path: str | Path) -> "PolicyConfig":
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        section = data.get("policy", data)
        return cls.model_validate(section)


class PolicyEvaluator:
    """Evaluates SQL mutations before and after zero-side-effect dry-run."""

    def __init__(self, config: PolicyConfig | None = None) -> None:
        self.config = config or PolicyConfig()

    def _blocked_set(self) -> set[str]:
        return {t.lower() for t in self.config.blocked_tables}

    def evaluate_pre(
        self,
        analysis: SQLAnalysis,
        schema: dict[str, TableMetadata],
        writes_in_run: int = 0,
        cascade_tables: list[str] | None = None,
    ) -> PolicyDecision:
        reasons: list[str] = []
        codes: list[str] = []

        if analysis.operation in (SQLOperation.SELECT, SQLOperation.EXPLAIN) and not analysis.has_mutating_cte:
            return PolicyDecision(action=PolicyAction.ALLOW.value)

        # Fail closed on unknown, unparseable, or multi-statement queries
        if analysis.parse_error or analysis.operation == SQLOperation.UNKNOWN or analysis.reversibility == ReversibilityClass.UNKNOWN:
            return PolicyDecision(
                action=PolicyAction.DENY.value,
                reasons=[analysis.parse_error or "Unparseable or unknown SQL rejected (fail-closed)."],
                reason_codes=["PARSE_OR_UNKNOWN"],
            )

        if analysis.is_multi_statement and not self.config.allow_multi_statement:
            return PolicyDecision(
                action=PolicyAction.DENY.value,
                reasons=["Multi-statement SQL queries are blocked to prevent stacked-query injection."],
                reason_codes=["MULTI_STATEMENT_BLOCKED"],
            )

        if analysis.operation == SQLOperation.TRANSACTION_CTL:
            return PolicyDecision(
                action=PolicyAction.DENY.value,
                reasons=["Manual transaction control statements cannot bypass CtrlZ transaction wrapping."],
                reason_codes=["TRANSACTION_CTL_BLOCKED"],
            )

        if self.config.read_only:
            return PolicyDecision(
                action=PolicyAction.DENY.value,
                reasons=["Policy is in strict read-only mode."],
                reason_codes=["READ_ONLY_MODE"],
            )

        if analysis.has_mutating_cte or analysis.operation == SQLOperation.MUTATING_CTE:
            return PolicyDecision(
                action=PolicyAction.DENY.value,
                reasons=["Mutating CTEs (WITH ... INSERT/UPDATE/DELETE) are blocked because they cannot be safely snapshotted."],
                reason_codes=["MUTATING_CTE_BLOCKED"],
            )

        if analysis.operation == SQLOperation.DDL and not self.config.allow_ddl:
            return PolicyDecision(
                action=PolicyAction.DENY.value,
                reasons=["DDL statements (CREATE/DROP/ALTER/TRUNCATE) are blocked by policy."],
                reason_codes=["DDL_BLOCKED"],
            )

        if analysis.reversibility == ReversibilityClass.IRREVERSIBLE and analysis.operation != SQLOperation.DDL:
            return PolicyDecision(
                action=PolicyAction.DENY.value,
                reasons=analysis.reasons or ["Irreversible SQL operation blocked by policy."],
                reason_codes=["IRREVERSIBLE_BLOCKED"],
            )

        if writes_in_run >= self.config.max_writes_per_run:
            return PolicyDecision(
                action=PolicyAction.DENY.value,
                reasons=[f"Run circuit breaker tripped: {writes_in_run} >= max_writes_per_run ({self.config.max_writes_per_run})."],
                reason_codes=["MAX_WRITES_EXCEEDED"],
            )

        blocked = self._blocked_set()
        touched_tables = list(dict.fromkeys(([analysis.target_table] if analysis.target_table else []) + (cascade_tables or [])))
        for tbl in touched_tables:
            if tbl.lower() in blocked:
                return PolicyDecision(
                    action=PolicyAction.DENY.value,
                    reasons=[f"Table '{tbl}' is protected by blocked_tables policy."],
                    reason_codes=["BLOCKED_TABLE"],
                )

        if analysis.unbounded_write and not self.config.allow_unbounded_write:
            return PolicyDecision(
                action=PolicyAction.DENY.value,
                reasons=analysis.reasons or ["Unbounded UPDATE/DELETE without a selective WHERE clause is blocked."],
                reason_codes=["UNBOUNDED_WRITE_BLOCKED"],
            )

        if analysis.target_table and analysis.target_table in schema:
            meta = schema[analysis.target_table]
            if not meta.pk_columns and not meta.has_rowid and not self.config.allow_without_pk:
                return PolicyDecision(
                    action=PolicyAction.DENY.value,
                    reasons=[f"Table '{meta.name}' has no primary key and no rowid (WITHOUT ROWID); cannot guarantee lossless undo."],
                    reason_codes=["NO_PRIMARY_KEY"],
                )

        if self.config.block_on_triggers:
            for tbl in touched_tables:
                meta = schema.get(tbl)
                if meta and meta.triggers:
                    return PolicyDecision(
                        action=PolicyAction.DENY.value,
                        reasons=[
                            f"Table '{tbl}' has database triggers ({', '.join(meta.triggers)}) whose hidden side effects cannot be automatically undone."
                        ],
                        reason_codes=["TRIGGER_BLOCKED"],
                    )

        if reasons:
            return PolicyDecision(action=PolicyAction.DENY.value, reasons=reasons, reason_codes=codes)
        return PolicyDecision(action=PolicyAction.ALLOW.value)

    def evaluate_post(self, plan: DryRunPlan, has_valid_token: bool) -> PolicyDecision:
        if plan.total_rows_affected > self.config.max_rows_hard_limit:
            return PolicyDecision(
                action=PolicyAction.DENY.value,
                reasons=[
                    f"Blast radius ({plan.total_rows_affected} rows across {', '.join(plan.tables_affected)}) exceeds max_rows_hard_limit ({self.config.max_rows_hard_limit})."
                ],
                reason_codes=["HARD_ROW_LIMIT_EXCEEDED"],
            )

        needs_approval = plan.total_rows_affected > self.config.max_rows_auto_approve
        if needs_approval and not has_valid_token:
            return PolicyDecision(
                action=PolicyAction.REQUIRE_APPROVAL.value,
                reasons=[
                    f"Mutation affects {plan.total_rows_affected} rows ({plan.cascade_rows_affected} via FK cascade), exceeding max_rows_auto_approve ({self.config.max_rows_auto_approve}). Approval required."
                ],
                reason_codes=["BLAST_RADIUS_APPROVAL_REQUIRED"],
            )

        return PolicyDecision(action=PolicyAction.ALLOW.value)
