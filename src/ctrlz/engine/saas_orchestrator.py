"""SaasCtrlZEngine: wraps ExternalConnector with fail-closed classification, dry-run approvals, SHA-256 journal, and LIFO compensation."""

from __future__ import annotations

import json
from typing import Any

from ..connectors.base import ExternalConnector
from ..core.journal import AuditJournal
from ..core.policy import PolicyConfig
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


class SaasCtrlZEngine:
    """Unified dry-run, HMAC approval, hash-chained audit, and compensating undo engine for SaaS APIs."""

    def __init__(
        self,
        connector: ExternalConnector,
        journal: AuditJournal,
        policy: PolicyConfig | None = None,
    ) -> None:
        self.connector = connector
        self.journal = journal
        self.policy = policy or PolicyConfig()

    @staticmethod
    def _canonical_call(tool_name: str, args: dict[str, Any]) -> str:
        return json.dumps({"tool": tool_name, "args": args}, sort_keys=True, separators=(",", ":"), default=str)

    def execute(
        self,
        tool_name: str,
        args: dict[str, Any] | None = None,
        *,
        run_id: str | None = None,
        approve_token: str | None = None,
        force_dry_run: bool = False,
        require_approval: bool = False,
    ) -> dict[str, Any]:
        payload = dict(args or {})
        rid = self.journal.ensure_run(run_id)
        rev = self.connector.classify(tool_name, payload)

        if rev in {ReversibilityClass.UNKNOWN, ReversibilityClass.IRREVERSIBLE}:
            return {
                "status": "DENIED",
                "run_id": rid,
                "tool": tool_name,
                "reversibility": rev.value,
                "message": f"Blocked by CtrlZ fail-closed policy: '{tool_name}' is classified as {rev.value}.",
            }

        if rev == ReversibilityClass.READ_ONLY:
            reader = getattr(self.connector, "execute_read", None)
            if reader is None:
                return {"status": "ERROR", "run_id": rid, "tool": tool_name, "message": "Connector lacks execute_read."}
            data = reader(tool_name, payload)
            return {
                "status": "READ_OK",
                "run_id": rid,
                "tool": tool_name,
                "reversibility": rev.value,
                "data": data,
            }

        if self.policy.read_only:
            return {
                "status": "DENIED",
                "run_id": rid,
                "tool": tool_name,
                "reversibility": rev.value,
                "message": "Policy is in strict read-only mode.",
            }

        writes_in_run = self.journal.get_run_write_count(rid)
        if writes_in_run >= self.policy.max_writes_per_run:
            return {
                "status": "DENIED",
                "run_id": rid,
                "tool": tool_name,
                "reversibility": rev.value,
                "message": f"Run circuit breaker tripped ({writes_in_run} >= {self.policy.max_writes_per_run}).",
            }

        canonical_sql = self._canonical_call(tool_name, payload)
        try:
            preview = self.connector.dry_run(tool_name, payload)
        except Exception as exc:
            return {
                "status": "DENIED",
                "run_id": rid,
                "tool": tool_name,
                "reversibility": rev.value,
                "message": redact_dsn(str(exc)),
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
            return {
                "status": "DRY_RUN_ONLY" if force_dry_run else "NEEDS_APPROVAL",
                "run_id": rid,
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
                return {
                    "status": "DENIED",
                    "run_id": rid,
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
        return {
            "status": "EXECUTED",
            "run_id": rid,
            "action_id": record.action_id,
            "tool": tool_name,
            "reversibility": rev.value,
            "data": result_data,
            "snapshot": snapshot,
            "message": f"Executed {tool_name} safely (action_id={record.action_id}).",
        }

    def approve(self, plan_token: str) -> dict[str, Any]:
        row = self.journal.peek_plan_token(plan_token)
        if row is None:
            return {"status": "DENIED", "message": "Unknown plan approval token."}
        spec = json.loads(row["sql_text"])
        return self.execute(
            spec["tool"],
            spec.get("args") or {},
            run_id=row["run_id"],
            approve_token=plan_token,
            force_dry_run=False,
        )

    def undo_action(self, action_id: str) -> RollbackResult:
        rec = self.journal.get_action(action_id)
        if rec is None:
            return RollbackResult(
                status="NOT_FOUND",
                action_ids=[action_id],
                message=f"Action '{action_id}' not found in audit journal.",
            )
        if rec.status == "ROLLED_BACK":
            return RollbackResult(
                status="ALREADY_ROLLED_BACK",
                run_id=rec.run_id,
                action_ids=[action_id],
                message=f"Action '{action_id}' was already rolled back at {rec.rolled_back_at}.",
            )
        if not rec.changes or rec.changes[0].before is None:
            return RollbackResult(
                status="ERROR",
                run_id=rec.run_id,
                action_ids=[action_id],
                message="No SaaS snapshot found for action.",
            )

        snapshot = decode_row(rec.changes[0].before)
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
                conflict_policy=ConflictPolicy.ABORT,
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
            conflict_policy=ConflictPolicy.ABORT,
            rewind_summary=f"Compensated {action_id}: {msg}",
            message=msg,
        )
        self.journal.record_rollback(res)
        return res

    def undo_run(self, run_id: str) -> RollbackResult:
        actions = self.journal.get_run_actions(run_id, include_rolled_back=False)
        if not actions:
            return RollbackResult(
                status="NOT_FOUND",
                run_id=run_id,
                message=f"No active executed actions to roll back for run '{run_id}'.",
            )
        done_ids: list[str] = []
        restored = 0
        summaries: list[str] = []
        for act in reversed(actions):
            step = self.undo_action(act.action_id)
            done_ids.append(act.action_id)
            if step.status != "ROLLED_BACK":
                return RollbackResult(
                    status=step.status,
                    run_id=run_id,
                    action_ids=done_ids,
                    restored_rows=restored,
                    conflicts=step.conflicts,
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
            rewind_summary=" | ".join(summaries),
            message=f"Compensated {len(done_ids)} SaaS action(s) in LIFO order.",
        )
