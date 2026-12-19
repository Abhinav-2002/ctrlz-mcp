"""Declarative safety policy configuration, per-agent read/write scoping, PII masking, and two-phase evaluator."""

from __future__ import annotations

import tomllib
from enum import Enum
from pathlib import Path
from typing import Any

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


class AgentScopePolicy(BaseModel):
    """Per-agent read/write scope, PII redaction, and read-volume circuit breaker."""

    read_only: bool = False
    allowed_tables: list[str] | None = None
    denied_tables: list[str] = Field(default_factory=list)
    allowed_tools: list[str] | None = None
    denied_tools: list[str] = Field(default_factory=list)
    denied_columns: list[str] = Field(default_factory=list)
    masked_columns: list[str] = Field(default_factory=list)
    max_read_rows: int | None = None
    max_read_rows_per_run: int | None = None
    max_writes_per_run: int | None = None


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
    # Enterprise read-scoping, PII masking & agent attribution controls (all backward-compatible defaults)
    require_registered_agent: bool = False
    block_reads_on_blocked_tables: bool = False
    blocked_read_tables: list[str] = Field(default_factory=list)
    denied_columns: list[str] = Field(default_factory=list)
    masked_columns: list[str] = Field(default_factory=list)
    max_read_rows: int | None = None
    max_read_rows_per_run: int | None = None
    agents: dict[str, AgentScopePolicy] = Field(default_factory=dict)

    @classmethod
    def from_toml(cls, path: str | Path) -> "PolicyConfig":
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        section = dict(data.get("policy", data))
        if "agents" in data and "agents" not in section:
            section["agents"] = data["agents"]
        return cls.model_validate(section)


def mask_rows(
    rows: list[dict[str, Any]],
    masked_columns: set[str],
    column_aliases: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Redact configured PII/sensitive fields across SQL result rows (including aliased expressions)."""
    if not masked_columns or not rows:
        return rows, []
    lowered_mask = {c.lower() for c in masked_columns}
    aliases = column_aliases or {}
    redacted_keys: set[str] = set()
    out: list[dict[str, Any]] = []
    for row in rows:
        clean_row: dict[str, Any] = {}
        for k, v in row.items():
            kl = k.lower()
            matched_col: str | None = None
            if kl in lowered_mask:
                matched_col = kl
            elif kl in aliases:
                sources = [s.strip().lower() for s in aliases[kl].split(",") if s.strip()]
                for src in sources:
                    if src in lowered_mask:
                        matched_col = src
                        break
            if matched_col is not None and v is not None:
                clean_row[k] = f"[REDACTED:{matched_col}]"
                redacted_keys.add(k)
            else:
                clean_row[k] = v
        out.append(clean_row)
    return out, sorted(redacted_keys)


def mask_dict_recursive(data: Any, masked_columns: set[str]) -> tuple[Any, list[str]]:
    """Recursively mask sensitive fields in SaaS payloads (Salesforce records, HubSpot properties, Stripe objects)."""
    if not masked_columns:
        return data, []
    lowered_mask = {c.lower() for c in masked_columns}
    redacted: set[str] = set()

    def _walk(obj: Any) -> Any:
        if isinstance(obj, dict):
            res: dict[str, Any] = {}
            for k, v in obj.items():
                if k.lower() in lowered_mask and v is not None and not isinstance(v, (dict, list)):
                    res[k] = f"[REDACTED:{k}]"
                    redacted.add(k)
                else:
                    res[k] = _walk(v)
            return res
        if isinstance(obj, list):
            return [_walk(item) for item in obj]
        return obj

    return _walk(data), sorted(redacted)


class PolicyEvaluator:
    """Evaluates SQL reads, SQL mutations, and SaaS calls with per-agent scoping."""

    def __init__(self, config: PolicyConfig | None = None) -> None:
        self.config = config or PolicyConfig()

    def _blocked_set(self) -> set[str]:
        return {t.lower() for t in self.config.blocked_tables}

    def resolve_agent_scope(self, agent_id: str | None) -> tuple[AgentScopePolicy | None, PolicyDecision | None]:
        """Look up per-agent scope policy; fail closed when require_registered_agent is enabled."""
        if agent_id and agent_id in self.config.agents:
            return self.config.agents[agent_id], None
        if self.config.require_registered_agent:
            who = agent_id or "anonymous"
            return None, PolicyDecision(
                action=PolicyAction.DENY.value,
                reasons=[f"Agent '{who}' is not registered in policy.agents (require_registered_agent=true)."],
                reason_codes=["UNREGISTERED_AGENT"],
            )
        return None, None

    def effective_read_limits(self, agent_id: str | None) -> tuple[int | None, int | None]:
        scope = self.config.agents.get(agent_id) if agent_id else None
        candidates_q = [x for x in (self.config.max_read_rows, scope.max_read_rows if scope else None) if x is not None]
        candidates_r = [
            x for x in (self.config.max_read_rows_per_run, scope.max_read_rows_per_run if scope else None) if x is not None
        ]
        return (min(candidates_q) if candidates_q else None, min(candidates_r) if candidates_r else None)

    def effective_masked_columns(self, agent_id: str | None) -> set[str]:
        cols = {c.lower() for c in self.config.masked_columns}
        scope = self.config.agents.get(agent_id) if agent_id else None
        if scope:
            cols.update(c.lower() for c in scope.masked_columns)
        return cols

    def evaluate_read_sql(
        self,
        analysis: SQLAnalysis,
        schema: dict[str, TableMetadata],
        agent_id: str | None = None,
    ) -> PolicyDecision:
        """Enforce per-agent table allowlists/denylists and denied-column DLP on SELECT/EXPLAIN."""
        scope, reg_deny = self.resolve_agent_scope(agent_id)
        if reg_deny is not None:
            return reg_deny

        denied_tables = {t.lower() for t in self.config.blocked_read_tables}
        if self.config.block_reads_on_blocked_tables:
            denied_tables.update(self._blocked_set())
        if scope:
            denied_tables.update(t.lower() for t in scope.denied_tables)

        allowed_tables = {t.lower() for t in scope.allowed_tables} if (scope and scope.allowed_tables is not None) else None

        for tbl in analysis.referenced_tables:
            tl = tbl.lower()
            if tl in denied_tables:
                return PolicyDecision(
                    action=PolicyAction.DENY.value,
                    reasons=[f"Read access to table '{tbl}' is denied for agent '{agent_id or 'default-agent'}'."],
                    reason_codes=["READ_TABLE_DENIED"],
                )
            if allowed_tables is not None and tl not in allowed_tables:
                return PolicyDecision(
                    action=PolicyAction.DENY.value,
                    reasons=[
                        f"Table '{tbl}' is outside allowed read scope for agent '{agent_id or 'default-agent'}' "
                        f"(allowed: {', '.join(sorted(allowed_tables)) or 'none'})."
                    ],
                    reason_codes=["TABLE_NOT_IN_AGENT_SCOPE"],
                )

        denied_cols = {c.lower() for c in self.config.denied_columns}
        if scope:
            denied_cols.update(c.lower() for c in scope.denied_columns)

        if denied_cols:
            for col in analysis.referenced_columns:
                if col.lower() in denied_cols:
                    return PolicyDecision(
                        action=PolicyAction.DENY.value,
                        reasons=[f"Column '{col}' is restricted by denied_columns policy for agent '{agent_id or 'default-agent'}'."],
                        reason_codes=["DENIED_COLUMN_ACCESS"],
                    )
            if analysis.has_wildcard_select:
                schema_by_lower = {k.lower(): v for k, v in schema.items()}
                for tbl in analysis.referenced_tables:
                    meta = schema_by_lower.get(tbl.lower())
                    if meta:
                        hit = sorted({c for c in meta.columns if c.lower() in denied_cols})
                        if hit:
                            return PolicyDecision(
                                action=PolicyAction.DENY.value,
                                reasons=[
                                    f"Wildcard SELECT (*) on '{tbl}' would expose restricted column(s): {', '.join(hit)}."
                                ],
                                reason_codes=["DENIED_COLUMN_WILDCARD"],
                            )

        return PolicyDecision(action=PolicyAction.ALLOW.value)

    def evaluate_saas_access(
        self,
        tool_name: str,
        resource_name: str | None,
        *,
        is_read: bool,
        agent_id: str | None = None,
    ) -> PolicyDecision:
        """Enforce per-agent tool & object/table allowlists/denylists on SaaS connectors (Salesforce, Stripe, HubSpot)."""
        scope, reg_deny = self.resolve_agent_scope(agent_id)
        if reg_deny is not None:
            return reg_deny

        who = agent_id or "default-agent"
        if not is_read and (self.config.read_only or (scope and scope.read_only)):
            return PolicyDecision(
                action=PolicyAction.DENY.value,
                reasons=[f"Agent '{who}' is restricted to read-only access."],
                reason_codes=["READ_ONLY_MODE"],
            )

        if scope:
            denied_tools = {t.lower() for t in scope.denied_tools}
            if tool_name.lower() in denied_tools:
                return PolicyDecision(
                    action=PolicyAction.DENY.value,
                    reasons=[f"Tool '{tool_name}' is denied for agent '{who}'."],
                    reason_codes=["TOOL_DENIED"],
                )
            if scope.allowed_tools is not None:
                allowed_tools = {t.lower() for t in scope.allowed_tools}
                if tool_name.lower() not in allowed_tools:
                    return PolicyDecision(
                        action=PolicyAction.DENY.value,
                        reasons=[f"Tool '{tool_name}' is outside allowed_tools for agent '{who}'."],
                        reason_codes=["TOOL_NOT_IN_AGENT_SCOPE"],
                    )

        if resource_name:
            rl = resource_name.lower()
            denied_tables = {t.lower() for t in (self.config.blocked_read_tables if is_read else self.config.blocked_tables)}
            if is_read and self.config.block_reads_on_blocked_tables:
                denied_tables.update(self._blocked_set())
            if scope:
                denied_tables.update(t.lower() for t in scope.denied_tables)
            if rl in denied_tables:
                return PolicyDecision(
                    action=PolicyAction.DENY.value,
                    reasons=[f"Access to resource '{resource_name}' is denied for agent '{who}'."],
                    reason_codes=["READ_TABLE_DENIED" if is_read else "BLOCKED_TABLE"],
                )
            if scope and scope.allowed_tables is not None:
                allowed_tables = {t.lower() for t in scope.allowed_tables}
                if rl not in allowed_tables:
                    return PolicyDecision(
                        action=PolicyAction.DENY.value,
                        reasons=[
                            f"Resource '{resource_name}' is outside allowed scope for agent '{who}' "
                            f"(allowed: {', '.join(sorted(allowed_tables)) or 'none'})."
                        ],
                        reason_codes=["TABLE_NOT_IN_AGENT_SCOPE"],
                    )

        return PolicyDecision(action=PolicyAction.ALLOW.value)

    def evaluate_pre(
        self,
        analysis: SQLAnalysis,
        schema: dict[str, TableMetadata],
        writes_in_run: int = 0,
        cascade_tables: list[str] | None = None,
        agent_id: str | None = None,
    ) -> PolicyDecision:
        reasons: list[str] = []
        codes: list[str] = []

        if analysis.operation in (SQLOperation.SELECT, SQLOperation.EXPLAIN) and not analysis.has_mutating_cte:
            return self.evaluate_read_sql(analysis, schema, agent_id=agent_id)

        scope, reg_deny = self.resolve_agent_scope(agent_id)
        if reg_deny is not None:
            return reg_deny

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

        if self.config.read_only or (scope and scope.read_only):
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

        effective_max_writes = self.config.max_writes_per_run
        if scope and scope.max_writes_per_run is not None:
            effective_max_writes = min(effective_max_writes, scope.max_writes_per_run)
        if writes_in_run >= effective_max_writes:
            return PolicyDecision(
                action=PolicyAction.DENY.value,
                reasons=[f"Run circuit breaker tripped: {writes_in_run} >= max_writes_per_run ({effective_max_writes})."],
                reason_codes=["MAX_WRITES_EXCEEDED"],
            )

        blocked = self._blocked_set()
        if scope:
            blocked.update(t.lower() for t in scope.denied_tables)
        allowed_tables = {t.lower() for t in scope.allowed_tables} if (scope and scope.allowed_tables is not None) else None

        touched_tables = list(dict.fromkeys(([analysis.target_table] if analysis.target_table else []) + (cascade_tables or [])))
        for tbl in touched_tables:
            if tbl.lower() in blocked:
                return PolicyDecision(
                    action=PolicyAction.DENY.value,
                    reasons=[f"Table '{tbl}' is protected by blocked_tables policy."],
                    reason_codes=["BLOCKED_TABLE"],
                )
            if allowed_tables is not None and tbl.lower() not in allowed_tables:
                return PolicyDecision(
                    action=PolicyAction.DENY.value,
                    reasons=[f"Table '{tbl}' is outside allowed scope for agent '{agent_id or 'default-agent'}'."],
                    reason_codes=["TABLE_NOT_IN_AGENT_SCOPE"],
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
