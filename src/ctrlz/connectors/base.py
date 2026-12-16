"""Pluggable Connector abstractions for SQL databases and external SaaS APIs."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from ..core.policy import PolicyConfig
from ..core.types import (
    ConflictDetail,
    ConflictPolicy,
    ReversibilityClass,
    RowChange,
    SQLAnalysis,
    TableMetadata,
)


class SQLConnector(ABC):
    """Contract implemented by SQLiteConnector and PostgresConnector."""

    dialect: str

    @abstractmethod
    def introspect_schema(self) -> dict[str, TableMetadata]:
        """Discover tables, PKs, generated columns, triggers, and FK cascade edges."""

    @abstractmethod
    def execute_read(self, sql: str) -> list[dict[str, Any]]:
        """Execute a validated read-only SELECT query and return rows."""

    @abstractmethod
    def dry_run_mutation(
        self, analysis: SQLAnalysis, policy: PolicyConfig
    ) -> tuple[list[RowChange], list[str]]:
        """Simulate mutation inside a rolled-back transaction to compute exact RowChanges."""

    @abstractmethod
    def execute_mutation(
        self, analysis: SQLAnalysis, policy: PolicyConfig
    ) -> list[RowChange]:
        """Atomically snapshot pre-mutation state (including FK cascades) and execute write."""

    @abstractmethod
    def rollback_changes(
        self,
        changes: list[RowChange],
        schema: dict[str, TableMetadata],
        conflict_policy: ConflictPolicy = ConflictPolicy.ABORT,
    ) -> tuple[int, int, list[ConflictDetail]]:
        """Revert RowChanges inside an atomic transaction with optimistic hash conflict checks.

        Returns (restored_rows, skipped_rows, conflicts).
        """


class ExternalConnector(ABC):
    """Contract for external SaaS/API connectors (Stripe, HubSpot, GitHub, Gmail).

    Follows the same 6-stage safety contract: classify -> dry_run -> snapshot ->
    execute -> compensate -> detect_conflict.
    """

    name: str

    @abstractmethod
    def classify(self, tool_name: str, args: dict[str, Any]) -> ReversibilityClass:
        """Return READ_ONLY, REVERSIBLE, COMPENSATABLE, or IRREVERSIBLE."""

    @abstractmethod
    def dry_run(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        """Compute field-level before/after diff without modifying external state."""

    @abstractmethod
    def execute_and_snapshot(self, tool_name: str, args: dict[str, Any]) -> tuple[Any, dict[str, Any]]:
        """Capture pre-mutation external object snapshot, apply change, and return (result, snapshot)."""

    @abstractmethod
    def compensate(self, snapshot: dict[str, Any]) -> tuple[bool, str]:
        """Execute compensating inverse action (or report irreversible side effects)."""


def compute_field_diff(
    before: dict[str, Any] | None,
    planned: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Return a clean field-level {field: {before, after}} diff for dry-run previews."""
    prev = before or {}
    diff: dict[str, dict[str, Any]] = {}
    for key, after_val in planned.items():
        if prev.get(key) != after_val:
            diff[key] = {"before": prev.get(key), "after": after_val}
    return diff
