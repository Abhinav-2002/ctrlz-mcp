"""CtrlZEngine: AST analysis -> policy -> dry-run -> atomic snapshot+mutate -> conflict-safe undo."""

from __future__ import annotations

from ..connectors.base import SQLConnector
from ..connectors.fk_graph import cascade_descendants
from ..core.journal import AuditJournal
from ..core.policy import PolicyAction, PolicyConfig, PolicyEvaluator
from ..core.types import (
    ConflictDetail,
    ConflictPolicy,
    DryRunPlan,
    ExecutionResult,
    RollbackResult,
    SQLOperation,
    redact_dsn,
)
from ..sql.analyzer import SQLAnalyzer


class CtrlZEngine:
    """Self-hosted transactional control plane wrapping a SQLConnector and AuditJournal."""

    def __init__(
        self,
        connector: SQLConnector,
        journal: AuditJournal,
        policy: PolicyConfig | None = None,
    ) -> None:
        self.connector = connector
        self.journal = journal
        self.policy = policy or PolicyConfig()
        self.policy_evaluator = PolicyEvaluator(self.policy)
        self.analyzer = SQLAnalyzer(dialect=connector.dialect)

    def schema(self):
        return self.connector.introspect_schema()

    def execute(
        self,
        sql: str,
        *,
        run_id: str | None = None,
        approve_token: str | None = None,
        force_dry_run: bool = False,
    ) -> ExecutionResult:
        rid = self.journal.ensure_run(run_id)
        analysis = self.analyzer.analyze(sql)
        schema = self.connector.introspect_schema()

        cascade_tables: list[str] = []
        if analysis.operation == SQLOperation.DELETE and analysis.target_table and analysis.target_table in schema:
            cascade_tables = list(
                dict.fromkeys(edge.child_table for _d, edge in cascade_descendants(schema, analysis.target_table))
            )

        writes_in_run = self.journal.get_run_write_count(rid)
        pre_decision = self.policy_evaluator.evaluate_pre(
            analysis,
            schema,
            writes_in_run=writes_in_run,
            cascade_tables=cascade_tables,
        )

        if pre_decision.action == PolicyAction.DENY.value:
            return ExecutionResult(
                status="DENIED",
                run_id=rid,
                operation=analysis.operation,
                risk=analysis.risk,
                reversibility=analysis.reversibility,
                message="; ".join(pre_decision.reasons),
                reasons=pre_decision.reasons,
            )

        if analysis.operation in (SQLOperation.SELECT, SQLOperation.EXPLAIN) and not analysis.has_mutating_cte:
            try:
                rows = self.connector.execute_read(sql)
                return ExecutionResult(
                    status="READ_OK",
                    run_id=rid,
                    operation=analysis.operation,
                    risk=analysis.risk,
                    reversibility=analysis.reversibility,
                    rows=rows,
                    row_count=len(rows),
                    message=f"Returned {len(rows)} row(s).",
                )
            except Exception as exc:
                msg = redact_dsn(str(exc))
                return ExecutionResult(
                    status="ERROR",
                    run_id=rid,
                    operation=analysis.operation,
                    risk=analysis.risk,
                    reversibility=analysis.reversibility,
                    message=msg,
                    reasons=[msg],
                )

        # Mutating statement: always simulate first inside a rolled-back transaction
        try:
            sim_changes, tables_affected = self.connector.dry_run_mutation(analysis, self.policy)
        except Exception as exc:
            msg = redact_dsn(str(exc))
            return ExecutionResult(
                status="DENIED",
                run_id=rid,
                operation=analysis.operation,
                risk=analysis.risk,
                reversibility=analysis.reversibility,
                message=msg,
                reasons=[msg],
            )

        cascade_count = sum(1 for c in sim_changes if c.cascade_depth > 0)
        plan = DryRunPlan(
            sql=sql,
            operation=analysis.operation,
            reversibility=analysis.reversibility,
            risk=analysis.risk,
            target_table=analysis.target_table,
            total_rows_affected=len(sim_changes),
            cascade_rows_affected=cascade_count,
            tables_affected=tables_affected,
            changes=sim_changes,
        )

        if force_dry_run:
            token, exp = self.journal.create_plan_token(
                run_id=rid,
                sql=sql,
                plan_json=plan.model_dump_json(),
                ttl_seconds=self.policy.plan_ttl_seconds,
            )
            plan.requires_approval = len(sim_changes) > self.policy.max_rows_auto_approve
            plan.plan_token = token
            plan.expires_at = exp
            return ExecutionResult(
                status="DRY_RUN_ONLY",
                run_id=rid,
                operation=analysis.operation,
                risk=analysis.risk,
                reversibility=analysis.reversibility,
                affected_rows=len(sim_changes),
                cascade_rows=cascade_count,
                plan=plan,
                changes=sim_changes,
                message=f"Dry-run simulated {len(sim_changes)} row change(s) ({cascade_count} via FK cascade). Token valid until {exp}.",
            )

        token_valid = False
        if approve_token is not None:
            ok, msg, _tok_row = self.journal.consume_plan_token(approve_token, expected_sql=sql)
            if not ok:
                return ExecutionResult(
                    status="DENIED",
                    run_id=rid,
                    operation=analysis.operation,
                    risk=analysis.risk,
                    reversibility=analysis.reversibility,
                    plan=plan,
                    message=msg,
                    reasons=[msg],
                )
            token_valid = True

        post_decision = self.policy_evaluator.evaluate_post(plan, has_valid_token=token_valid)
        plan.policy_decision = post_decision

        if post_decision.action == PolicyAction.DENY.value:
            return ExecutionResult(
                status="DENIED",
                run_id=rid,
                operation=analysis.operation,
                risk=analysis.risk,
                reversibility=analysis.reversibility,
                affected_rows=len(sim_changes),
                cascade_rows=cascade_count,
                plan=plan,
                message="; ".join(post_decision.reasons),
                reasons=post_decision.reasons,
            )

        if post_decision.action == PolicyAction.REQUIRE_APPROVAL.value:
            token, exp = self.journal.create_plan_token(
                run_id=rid,
                sql=sql,
                plan_json=plan.model_dump_json(),
                ttl_seconds=self.policy.plan_ttl_seconds,
            )
            plan.requires_approval = True
            plan.plan_token = token
            plan.expires_at = exp
            return ExecutionResult(
                status="NEEDS_APPROVAL",
                run_id=rid,
                operation=analysis.operation,
                risk=analysis.risk,
                reversibility=analysis.reversibility,
                affected_rows=len(sim_changes),
                cascade_rows=cascade_count,
                plan=plan,
                changes=sim_changes,
                message=f"Approval required ({len(sim_changes)} rows affected, {cascade_count} cascaded). Call db_approve('{token}') to execute.",
                reasons=post_decision.reasons,
            )

        # Execute atomically and append to hash-chained audit journal
        try:
            real_changes = self.connector.execute_mutation(analysis, self.policy)
        except Exception as exc:
            msg = redact_dsn(str(exc))
            return ExecutionResult(
                status="ERROR",
                run_id=rid,
                operation=analysis.operation,
                risk=analysis.risk,
                reversibility=analysis.reversibility,
                message=msg,
                reasons=[msg],
            )

        record = self.journal.append_action(
            run_id=rid,
            sql=sql,
            operation=analysis.operation.value,
            reversibility=analysis.reversibility.value,
            risk=analysis.risk.value,
            target_table=analysis.target_table,
            changes=real_changes,
        )
        return ExecutionResult(
            status="EXECUTED",
            run_id=rid,
            action_id=record.action_id,
            operation=analysis.operation,
            risk=analysis.risk,
            reversibility=analysis.reversibility,
            affected_rows=record.affected_rows,
            cascade_rows=record.cascade_rows,
            changes=real_changes,
            message=f"Executed {record.operation} ({record.affected_rows} row(s), {record.cascade_rows} cascaded). action_id={record.action_id}",
            rollback_command=f"ctrlz undo {record.action_id}",
        )

    def approve(self, plan_token: str) -> ExecutionResult:
        row = self.journal.peek_plan_token(plan_token)
        if row is None:
            return ExecutionResult(
                status="DENIED",
                run_id="unknown",
                operation=SQLOperation.UNKNOWN,
                risk=self.analyzer.analyze("").risk,
                reversibility=self.analyzer.analyze("").reversibility,
                message="Unknown plan approval token.",
                reasons=["Unknown plan approval token."],
            )
        return self.execute(row["sql_text"], run_id=row["run_id"], approve_token=plan_token, force_dry_run=False)

    def reject_plan(self, plan_token: str) -> dict[str, str]:
        """Explicitly reject a pending dry-run approval token so it can never be executed."""
        ok, msg = self.journal.reject_plan_token(plan_token)
        return {
            "status": "REJECTED" if ok else "ERROR",
            "token": plan_token,
            "message": msg,
        }

    def undo_action(
        self,
        action_id: str,
        conflict_policy: ConflictPolicy = ConflictPolicy.ABORT,
    ) -> RollbackResult:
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

        schema = self.connector.introspect_schema()
        restored, skipped, conflicts = self.connector.rollback_changes(rec.changes, schema, conflict_policy)

        if conflicts and conflict_policy == ConflictPolicy.ABORT:
            res = RollbackResult(
                status="ABORTED_CONFLICT",
                run_id=rec.run_id,
                action_ids=[action_id],
                restored_rows=0,
                skipped_rows=0,
                conflicts=conflicts,
                conflict_policy=conflict_policy,
                rewind_summary=(
                    f"Aborted rollback of {action_id} ({rec.operation} on {rec.target_table}) due to "
                    f"{len(conflicts)} interleaved modification conflict(s)."
                ),
                message=f"Rollback aborted cleanly: {len(conflicts)} conflict(s) detected; target DB left untouched.",
            )
            self.journal.record_rollback(res)
            return res

        partial = skipped > 0
        self.journal.mark_action_rolled_back(action_id, partial=partial)
        status = "PARTIAL" if partial else "ROLLED_BACK"
        summary = (
            f"Rewound {action_id} ({rec.operation} on {rec.target_table}): restored {restored} row(s)"
            + (f", skipped {skipped} conflict(s)" if skipped else "")
            + f". Original SQL reverted: {rec.sql}"
        )
        res = RollbackResult(
            status=status,
            run_id=rec.run_id,
            action_ids=[action_id],
            restored_rows=restored,
            skipped_rows=skipped,
            conflicts=conflicts,
            conflict_policy=conflict_policy,
            rewind_summary=summary,
            message=summary,
        )
        self.journal.record_rollback(res)
        return res

    def _undo_actions_lifo(
        self,
        run_id: str,
        actions: list,
        conflict_policy: ConflictPolicy,
        scope_label: str,
    ) -> RollbackResult:
        if not actions:
            return RollbackResult(
                status="NOT_FOUND",
                run_id=run_id,
                conflict_policy=conflict_policy,
                message=f"No active executed actions to roll back for {scope_label}.",
            )

        total_restored = 0
        total_skipped = 0
        all_conflicts: list[ConflictDetail] = []
        done_ids: list[str] = []
        summaries: list[str] = []

        for act in reversed(actions):
            step_res = self.undo_action(act.action_id, conflict_policy=conflict_policy)
            done_ids.append(act.action_id)
            if step_res.status == "ABORTED_CONFLICT":
                return RollbackResult(
                    status="ABORTED_CONFLICT",
                    run_id=run_id,
                    action_ids=done_ids,
                    restored_rows=total_restored,
                    skipped_rows=total_skipped,
                    conflicts=step_res.conflicts,
                    conflict_policy=conflict_policy,
                    rewind_summary=f"Stopped LIFO rollback at {act.action_id}: {step_res.rewind_summary}",
                    message=step_res.message,
                )
            total_restored += step_res.restored_rows
            total_skipped += step_res.skipped_rows
            all_conflicts.extend(step_res.conflicts)
            summaries.append(step_res.rewind_summary)

        status = "PARTIAL" if total_skipped > 0 else "ROLLED_BACK"
        return RollbackResult(
            status=status,
            run_id=run_id,
            action_ids=done_ids,
            restored_rows=total_restored,
            skipped_rows=total_skipped,
            conflicts=all_conflicts,
            conflict_policy=conflict_policy,
            rewind_summary=" | ".join(summaries),
            message=f"Rolled back {len(done_ids)} action(s) in LIFO order ({total_restored} row(s) restored).",
        )

    def undo_run(
        self,
        run_id: str,
        conflict_policy: ConflictPolicy = ConflictPolicy.ABORT,
    ) -> RollbackResult:
        actions = self.journal.get_run_actions(run_id, include_rolled_back=False)
        return self._undo_actions_lifo(run_id, actions, conflict_policy, f"run '{run_id}'")

    def rewind_to(
        self,
        run_id: str,
        step_seq: int,
        conflict_policy: ConflictPolicy = ConflictPolicy.ABORT,
    ) -> RollbackResult:
        actions = [a for a in self.journal.get_run_actions(run_id, include_rolled_back=False) if a.seq > step_seq]
        return self._undo_actions_lifo(run_id, actions, conflict_policy, f"run '{run_id}' after seq={step_seq}")
