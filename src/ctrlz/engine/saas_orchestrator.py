"""SaasCtrlZEngine: wraps ExternalConnector with fail-closed classification, per-agent read scoping, PII masking, dry-run approvals, SHA-256 journal, and LIFO compensation."""

from __future__ import annotations

import json
import os
from typing import Any

from ..connectors.base import ExternalConnector
from ..core.journal import AuditJournal
from ..core.policy import PolicyAction, PolicyConfig, PolicyEvaluator, mask_dict_recursive
from ..core.serializer import canonical_row_hash, decode_row, encode_row
from ..core.types import (
    ConflictDetail,
    ConflictPolicy,
    DryRunPlan,
    ReversibilityClass,
    RiskLevel,
    RollbackResult,
    RowChange,
    SQLOperation,
    redact_dsn,
)


def _infer_saas_resource(connector: ExternalConnector, tool_name: str, args: dict[str, Any]) -> str | None:
    resolver = getattr(connector, "resource_name", None)
    if callable(resolver):
        try:
            res = resolver(tool_name, args)
            if res:
                return str(res)
        except Exception:
            return None
    if args.get("sobject"):
        return str(args["sobject"])
    lower = tool_name.lower()
    if "customer" in lower:
        return "customers"
    if "subscription" in lower:
        return "subscriptions"
    if "contact" in lower:
        return "contacts"
    if "deal" in lower:
        return "deals"
    if "payout" in lower:
        return "payouts"
    return None


def _count_saas_read_rows(data: Any) -> int:
    if isinstance(data, dict):
        if isinstance(data.get("records"), list):
            return len(data["records"])
        if isinstance(data.get("results"), list):
            return len(data["results"])
        if isinstance(data.get("data"), list):
            return len(data["data"])
        return 1
    if isinstance(data, list):
        return len(data)
    return 0 if data is None else 1


class SaasCtrlZEngine:
    """Unified read-scoping, dry-run, HMAC approval, hash-chained audit, and compensating undo engine for SaaS APIs."""

    def __init__(
        self,
        connector: ExternalConnector,
        journal: AuditJournal,
        policy: PolicyConfig | None = None,
    ) -> None:
        self.connector = connector
        self.journal = journal
        self.policy = policy or PolicyConfig()
        self.policy_evaluator = PolicyEvaluator(self.policy)

    @staticmethod
    def _canonical_call(tool_name: str, args: dict[str, Any]) -> str:
        return json.dumps({"tool": tool_name, "args": args}, sort_keys=True, separators=(",", ":"), default=str)

    @staticmethod
    def _resolve_agent_id(agent_id: str | None) -> str:
        return (agent_id or os.environ.get("CTRLZ_AGENT_ID") or "default-agent").strip() or "default-agent"

    def execute(
        self,
        tool_name: str,
        args: dict[str, Any] | None = None,
        *,
        run_id: str | None = None,
        agent_id: str | None = None,
        approve_token: str | None = None,
        force_dry_run: bool = False,
        require_approval: bool = False,
    ) -> dict[str, Any]:
        payload = dict(args or {})
        rid = self.journal.ensure_run(run_id)
        aid = self._resolve_agent_id(agent_id)
        rev = self.connector.classify(tool_name, payload)

        # Validate connector-specific resource identifiers fail-closed (e.g. invalid Salesforce sObject)
        resource_resolver = getattr(self.connector, "resource_name", None)
        resource: str | None = None
        if callable(resource_resolver):
            try:
                resource = resource_resolver(tool_name, payload)
            except Exception as exc:
                msg = redact_dsn(str(exc))
                self.journal.append_access_event(
                    agent_id=aid,
                    connector=self.connector.name,
                    run_id=rid,
                    operation=tool_name,
                    resources=[],
                    decision="DENY",
                    reason_codes=["INVALID_RESOURCE"],
                    summary=msg,
                )
                return {
                    "status": "DENIED",
                    "run_id": rid,
                    "agent_id": aid,
                    "tool": tool_name,
                    "reversibility": rev.value,
                    "message": msg,
                }
        else:
            resource = _infer_saas_resource(self.connector, tool_name, payload)

        resources = [resource] if resource else [tool_name]

        if rev in {ReversibilityClass.UNKNOWN, ReversibilityClass.IRREVERSIBLE}:
            msg = f"Blocked by CtrlZ fail-closed policy: '{tool_name}' is classified as {rev.value}."
            self.journal.append_access_event(
                agent_id=aid,
                connector=self.connector.name,
                run_id=rid,
                operation=tool_name,
                resources=resources,
                decision="DENY",
                reason_codes=[f"SAAS_{rev.value}"],
                summary=msg,
            )
            return {
                "status": "DENIED",
                "run_id": rid,
                "agent_id": aid,
                "tool": tool_name,
                "reversibility": rev.value,
                "message": msg,
            }

        is_read = rev == ReversibilityClass.READ_ONLY
        access_decision = self.policy_evaluator.evaluate_saas_access(
            tool_name,
            resource,
            is_read=is_read,
            agent_id=aid,
        )
        if access_decision.action == PolicyAction.DENY.value:
            msg = "; ".join(access_decision.reasons)
            self.journal.append_access_event(
                agent_id=aid,
                connector=self.connector.name,
                run_id=rid,
                operation=tool_name,
                resources=resources,
                decision="DENY",
                reason_codes=access_decision.reason_codes,
                summary=msg,
            )
            return {
                "status": "DENIED",
                "run_id": rid,
                "agent_id": aid,
                "tool": tool_name,
                "reversibility": rev.value,
                "reason_codes": access_decision.reason_codes,
                "message": msg,
            }

        if is_read:
            reader = getattr(self.connector, "execute_read", None)
            if reader is None:
                return {"status": "ERROR", "run_id": rid, "agent_id": aid, "tool": tool_name, "message": "Connector lacks execute_read."}
            try:
                data = reader(tool_name, payload)
            except Exception as exc:
                msg = redact_dsn(str(exc))
                self.journal.append_access_event(
                    agent_id=aid,
                    connector=self.connector.name,
                    run_id=rid,
                    operation=tool_name,
                    resources=resources,
                    decision="DENY",
                    reason_codes=["READ_EXECUTION_ERROR"],
                    summary=msg,
                )
                return {
                    "status": "DENIED",
                    "run_id": rid,
                    "agent_id": aid,
                    "tool": tool_name,
                    "reversibility": rev.value,
                    "message": msg,
                }

            row_count = _count_saas_read_rows(data)
            max_q, max_run = self.policy_evaluator.effective_read_limits(aid)
            if max_q is not None and row_count > max_q:
                msg = f"Read returned {row_count} record(s), exceeding max_read_rows ({max_q}) for agent '{aid}'."
                self.journal.append_access_event(
                    agent_id=aid,
                    connector=self.connector.name,
                    run_id=rid,
                    operation=tool_name,
                    resources=resources,
                    decision="DENY",
                    row_count=row_count,
                    reason_codes=["READ_ROW_LIMIT_EXCEEDED"],
                    summary=msg,
                )
                return {
                    "status": "DENIED",
                    "run_id": rid,
                    "agent_id": aid,
                    "tool": tool_name,
                    "reversibility": rev.value,
                    "reason_codes": ["READ_ROW_LIMIT_EXCEEDED"],
                    "message": msg,
                }

            if max_run is not None:
                prior_read = self.journal.get_run_read_row_count(rid, agent_id=aid)
                if prior_read + row_count > max_run:
                    msg = (
                        f"Cumulative read volume ({prior_read + row_count} records) exceeds "
                        f"max_read_rows_per_run ({max_run}) for agent '{aid}'."
                    )
                    self.journal.append_access_event(
                        agent_id=aid,
                        connector=self.connector.name,
                        run_id=rid,
                        operation=tool_name,
                        resources=resources,
                        decision="DENY",
                        row_count=row_count,
                        reason_codes=["RUN_READ_LIMIT_EXCEEDED"],
                        summary=msg,
                    )
                    return {
                        "status": "DENIED",
                        "run_id": rid,
                        "agent_id": aid,
                        "tool": tool_name,
                        "reversibility": rev.value,
                        "reason_codes": ["RUN_READ_LIMIT_EXCEEDED"],
                        "message": msg,
                    }

            masked_cols = self.policy_evaluator.effective_masked_columns(aid)
            safe_data, redacted_fields = mask_dict_recursive(data, masked_cols)
            self.journal.append_access_event(
                agent_id=aid,
                connector=self.connector.name,
                run_id=rid,
                operation=tool_name,
                resources=resources,
                decision="ALLOW",
                row_count=row_count,
                masked_fields=redacted_fields,
                summary=f"Read {row_count} record(s) from {self.connector.name}:{resource or tool_name}.",
            )
            return {
                "status": "READ_OK",
                "run_id": rid,
                "agent_id": aid,
                "tool": tool_name,
                "reversibility": rev.value,
                "row_count": row_count,
                "masked_columns": redacted_fields,
                "data": safe_data,
            }

        writes_in_run = self.journal.get_run_write_count(rid)
        scope = self.policy.agents.get(aid)
        effective_max_writes = self.policy.max_writes_per_run
        if scope and scope.max_writes_per_run is not None:
            effective_max_writes = min(effective_max_writes, scope.max_writes_per_run)
        if writes_in_run >= effective_max_writes:
            msg = f"Run circuit breaker tripped ({writes_in_run} >= {effective_max_writes})."
            self.journal.append_access_event(
                agent_id=aid,
                connector=self.connector.name,
                run_id=rid,
                operation=tool_name,
                resources=resources,
                decision="DENY",
                reason_codes=["MAX_WRITES_EXCEEDED"],
                summary=msg,
            )
            return {
                "status": "DENIED",
                "run_id": rid,
                "agent_id": aid,
                "tool": tool_name,
                "reversibility": rev.value,
                "message": msg,
            }

        canonical_sql = self._canonical_call(tool_name, payload)
        try:
            preview = self.connector.dry_run(tool_name, payload)
        except Exception as exc:
            msg = redact_dsn(str(exc))
            self.journal.append_access_event(
                agent_id=aid,
                connector=self.connector.name,
                run_id=rid,
                operation=tool_name,
                resources=resources,
                decision="DENY",
                reason_codes=["DRY_RUN_ERROR"],
                summary=msg,
            )
            return {
                "status": "DENIED",
                "run_id": rid,
                "agent_id": aid,
                "tool": tool_name,
                "reversibility": rev.value,
                "message": msg,
            }

        resource_table = f"{self.connector.name}:{preview.get('resource_type', 'object')}"
        resource_pk = {"id": str(preview.get("resource_id") or "pending")}
        preview_change = RowChange(
            table=resource_table,
            schema_name=self.connector.name,
            op=tool_name,
            pk=encode_row(resource_pk),
            before=encode_row(preview.get("before")) if preview.get("before") is not None else None,
            after=encode_row(preview.get("after")) if preview.get("after") is not None else None,
        )
        risk = RiskLevel.HIGH if rev == ReversibilityClass.COMPENSATABLE else RiskLevel.MEDIUM
        plan = DryRunPlan(
            sql=canonical_sql,
            operation=SQLOperation.UPDATE if preview.get("before") is not None else SQLOperation.INSERT,
            reversibility=rev,
            risk=risk,
            target_table=resource_table,
            total_rows_affected=1,
            tables_affected=[resource_table],
            changes=[preview_change],
        )

        needs_gate = force_dry_run or require_approval or (rev == ReversibilityClass.COMPENSATABLE)
        if force_dry_run or (needs_gate and approve_token is None):
            token, exp = self.journal.create_plan_token(
                run_id=rid,
                sql=canonical_sql,
                plan_json=plan.model_dump_json(),
                ttl_seconds=self.policy.plan_ttl_seconds,
            )
            plan.requires_approval = not force_dry_run
            plan.plan_token = token
            plan.expires_at = exp
            self.journal.append_access_event(
                agent_id=aid,
                connector=self.connector.name,
                run_id=rid,
                operation=tool_name,
                resources=resources,
                decision="REQUIRE_APPROVAL",
                row_count=1,
                reason_codes=["APPROVAL_REQUIRED"],
                summary=f"Paused {tool_name} on {resource_table} for human approval.",
            )
            return {
                "status": "DRY_RUN_ONLY" if force_dry_run else "NEEDS_APPROVAL",
                "run_id": rid,
                "agent_id": aid,
                "tool": tool_name,
                "reversibility": rev.value,
                "preview": preview,
                "plan_token": token,
                "expires_at": exp,
                "message": f"Dry-run diff ready for {tool_name}. Token expires at {exp}.",
            }

        if approve_token is not None:
            ok, msg, _ = self.journal.consume_plan_token(approve_token, expected_sql=canonical_sql)
            if not ok:
                self.journal.append_access_event(
                    agent_id=aid,
                    connector=self.connector.name,
                    run_id=rid,
                    operation=tool_name,
                    resources=resources,
                    decision="DENY",
                    reason_codes=["INVALID_APPROVAL_TOKEN"],
                    summary=msg,
                )
                return {
                    "status": "DENIED",
                    "run_id": rid,
                    "agent_id": aid,
                    "tool": tool_name,
                    "reversibility": rev.value,
                    "message": msg,
                }

        result_data, snapshot = self.connector.execute_and_snapshot(tool_name, payload)
        snap_before = snapshot.get("before")
        snap_after = snapshot.get("after")
        stored_before = {**snapshot}
        change = RowChange(
            table=resource_table,
            schema_name=self.connector.name,
            op=tool_name,
            pk=encode_row({"id": str(snapshot.get("resource_id") or "")}),
            before=encode_row(stored_before),
            after=encode_row(snap_after) if isinstance(snap_after, dict) else None,
            before_hash=canonical_row_hash(snap_before) if isinstance(snap_before, dict) else None,
            after_hash=canonical_row_hash(snap_after) if isinstance(snap_after, dict) else None,
        )
        record = self.journal.append_action(
            run_id=rid,
            sql=canonical_sql,
            operation=plan.operation.value,
            reversibility=rev.value,
            risk=risk.value,
            target_table=resource_table,
            changes=[change],
        )
        self.journal.append_access_event(
            agent_id=aid,
            connector=self.connector.name,
            run_id=rid,
            operation=tool_name,
            resources=resources,
            decision="ALLOW",
            row_count=1,
            summary=f"Executed {tool_name} on {resource_table} (action_id={record.action_id}).",
        )
        return {
            "status": "EXECUTED",
            "run_id": rid,
            "agent_id": aid,
            "action_id": record.action_id,
            "tool": tool_name,
            "reversibility": rev.value,
            "data": result_data,
            "snapshot": snapshot,
            "message": f"Executed {tool_name} safely (action_id={record.action_id}).",
        }

    def approve(self, plan_token: str, *, agent_id: str | None = None) -> dict[str, Any]:
        row = self.journal.peek_plan_token(plan_token)
        if row is None:
            return {"status": "DENIED", "message": "Unknown plan approval token."}
        spec = json.loads(row["sql_text"])
        return self.execute(
            spec["tool"],
            spec.get("args") or {},
            run_id=row["run_id"],
            agent_id=agent_id,
            approve_token=plan_token,
            force_dry_run=False,
        )

    def undo_action(
        self,
        action_id: str,
        *,
        conflict_policy: ConflictPolicy = ConflictPolicy.ABORT,
        agent_id: str | None = None,
    ) -> RollbackResult:
        aid = self._resolve_agent_id(agent_id)
        rec = self.journal.get_action(action_id)
        if rec is None:
            return RollbackResult(
                status="NOT_FOUND",
                action_ids=[action_id],
                conflict_policy=conflict_policy,
                message=f"Action '{action_id}' not found in audit journal.",
            )
        if rec.status == "ROLLED_BACK":
            return RollbackResult(
                status="ALREADY_ROLLED_BACK",
                run_id=rec.run_id,
                action_ids=[action_id],
                conflict_policy=conflict_policy,
                message=f"Action '{action_id}' was already rolled back at {rec.rolled_back_at}.",
            )
        if not rec.changes or rec.changes[0].before is None:
            return RollbackResult(
                status="ERROR",
                run_id=rec.run_id,
                action_ids=[action_id],
                conflict_policy=conflict_policy,
                message="No SaaS snapshot found for action.",
            )

        snapshot = decode_row(rec.changes[0].before)
        expected_after_hash = rec.changes[0].after_hash
        fetcher = getattr(self.connector, "fetch_current", None)
        if (
            callable(fetcher)
            and expected_after_hash
            and conflict_policy != ConflictPolicy.FORCE
        ):
            live_state = fetcher(snapshot)
            if isinstance(live_state, dict):
                live_hash = canonical_row_hash(live_state)
                if live_hash != expected_after_hash:
                    detail = ConflictDetail(
                        table=rec.target_table or self.connector.name,
                        pk=rec.changes[0].pk,
                        op=rec.changes[0].op,
                        reason="Live SaaS record was modified after agent write (optimistic hash mismatch).",
                        expected_hash=expected_after_hash,
                        actual_hash=live_hash,
                    )
                    status = "ABORTED_CONFLICT" if conflict_policy == ConflictPolicy.ABORT else "PARTIAL"
                    res = RollbackResult(
                        status=status,
                        run_id=rec.run_id,
                        action_ids=[action_id],
                        restored_rows=0,
                        skipped_rows=1 if conflict_policy == ConflictPolicy.SKIP_CONFLICTS else 0,
                        conflicts=[detail],
                        conflict_policy=conflict_policy,
                        rewind_summary=f"Conflict detected rolling back {action_id} on {rec.target_table}; skipped/aborted safely.",
                        message=detail.reason,
                    )
                    self.journal.record_rollback(res)
                    return res

        ok, msg = self.connector.compensate(snapshot)
        if not ok:
            res = RollbackResult(
                status="ERROR",
                run_id=rec.run_id,
                action_ids=[action_id],
                conflicts=[
                    ConflictDetail(
                        table=rec.target_table or self.connector.name,
                        pk=rec.changes[0].pk,
                        op=rec.changes[0].op,
                        reason=msg,
                    )
                ],
                conflict_policy=conflict_policy,
                rewind_summary=msg,
                message=msg,
            )
            self.journal.record_rollback(res)
            return res

        self.journal.mark_action_rolled_back(action_id, partial=False)
        res = RollbackResult(
            status="ROLLED_BACK",
            run_id=rec.run_id,
            action_ids=[action_id],
            restored_rows=1,
            conflict_policy=conflict_policy,
            rewind_summary=f"Compensated {action_id}: {msg}",
            message=msg,
        )
        self.journal.record_rollback(res)
        self.journal.append_access_event(
            agent_id=aid,
            connector=self.connector.name,
            run_id=rec.run_id,
            operation="UNDO",
            resources=[str(snapshot.get("resource_type") or rec.target_table or self.connector.name)],
            decision="ROLLBACK",
            row_count=1,
            summary=f"Compensated {action_id}: {msg}",
        )
        return res

    def undo_run(
        self,
        run_id: str,
        *,
        conflict_policy: ConflictPolicy = ConflictPolicy.ABORT,
        agent_id: str | None = None,
    ) -> RollbackResult:
        actions = self.journal.get_run_actions(run_id, include_rolled_back=False)
        if not actions:
            return RollbackResult(
                status="NOT_FOUND",
                run_id=run_id,
                conflict_policy=conflict_policy,
                message=f"No active executed actions to roll back for run '{run_id}'.",
            )
        done_ids: list[str] = []
        restored = 0
        summaries: list[str] = []
        for act in reversed(actions):
            step = self.undo_action(act.action_id, conflict_policy=conflict_policy, agent_id=agent_id)
            done_ids.append(act.action_id)
            if step.status != "ROLLED_BACK":
                return RollbackResult(
                    status=step.status,
                    run_id=run_id,
                    action_ids=done_ids,
                    restored_rows=restored,
                    conflicts=step.conflicts,
                    conflict_policy=conflict_policy,
                    rewind_summary=" | ".join(summaries + [step.rewind_summary]),
                    message=step.message,
                )
            restored += step.restored_rows
            summaries.append(step.rewind_summary)
        return RollbackResult(
            status="ROLLED_BACK",
            run_id=run_id,
            action_ids=done_ids,
            restored_rows=restored,
            conflict_policy=conflict_policy,
            rewind_summary=" | ".join(summaries),
            message=f"Compensated {len(done_ids)} SaaS action(s) in LIFO order.",
        )
