"""Pluggable Salesforce CRM SaaS connector implementing ExternalConnector with structured SOQL safety."""

from __future__ import annotations

import re
from typing import Any

import httpx

from ..core.types import ReversibilityClass
from .base import ExternalConnector, compute_field_diff

_SOBJECT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,80}$")
_FIELD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.]{0,80}$")


def _validate_sobject(name: Any) -> str:
    s = str(name or "").strip()
    if not _SOBJECT_RE.match(s):
        raise ValueError(f"Invalid Salesforce sObject name '{s}' (fail-closed).")
    return s


def _validate_fields(fields: Any) -> list[str]:
    if not isinstance(fields, list) or not fields:
        raise ValueError("Salesforce 'fields' must be a non-empty list of valid field names.")
    out: list[str] = []
    for f in fields:
        s = str(f or "").strip()
        if not _FIELD_RE.match(s):
            raise ValueError(f"Invalid Salesforce field identifier '{s}' (fail-closed).")
        out.append(s)
    return out


def _escape_soql_literal(val: Any) -> str:
    if val is None:
        return "NULL"
    if isinstance(val, bool):
        return "TRUE" if val else "FALSE"
    if isinstance(val, (int, float)):
        return str(val)
    text = str(val).replace("\\", "\\\\").replace("'", "\\'")
    return f"'{text}'"


class SalesforceConnector(ExternalConnector):
    """Fail-closed transactional undo & scoped-read proxy for Salesforce CRM sObjects.

    Enforces structured query parameters (blocking raw arbitrary SOQL injection) so per-agent
    read scoping, PII masking, and read-row limits apply deterministically per sObject.
    """

    name = "salesforce"

    _READ_TOOLS = {"salesforce.get_record", "salesforce.query_records"}
    _REVERSIBLE_TOOLS = {"salesforce.create_record", "salesforce.update_record"}
    _IRREVERSIBLE_TOOLS = {
        "salesforce.delete_record",
        "salesforce.bulk_export",
        "salesforce.update_permissions",
        "salesforce.raw_soql",
    }

    def __init__(
        self,
        instance_url: str,
        access_token: str,
        *,
        api_version: str = "v60.0",
        transport: httpx.BaseTransport | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.api_version = api_version
        self._client = httpx.Client(
            base_url=instance_url.rstrip("/"),
            headers={
                "Authorization": f"Bearer {access_token}",
                "Content-Type": "application/json",
            },
            transport=transport,
            timeout=timeout,
        )

    def classify(self, tool_name: str, args: dict[str, Any]) -> ReversibilityClass:
        if tool_name in self._READ_TOOLS:
            return ReversibilityClass.READ_ONLY
        if tool_name in self._REVERSIBLE_TOOLS:
            return ReversibilityClass.REVERSIBLE
        if tool_name in self._IRREVERSIBLE_TOOLS:
            return ReversibilityClass.IRREVERSIBLE
        return ReversibilityClass.UNKNOWN

    def resource_name(self, tool_name: str, args: dict[str, Any]) -> str | None:
        if "sobject" in args and args["sobject"]:
            return _validate_sobject(args["sobject"])
        return None

    def _sobject_path(self, sobject: str, record_id: str | None = None) -> str:
        base = f"/services/data/{self.api_version}/sobjects/{sobject}"
        return f"{base}/{record_id}" if record_id else base

    def _get_record(self, sobject: str, record_id: str, fields: list[str] | None = None) -> dict[str, Any]:
        params = {"fields": ",".join(_validate_fields(fields))} if fields else None
        resp = self._client.get(self._sobject_path(sobject, record_id), params=params)
        resp.raise_for_status()
        return resp.json()

    def execute_read(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        sobject = _validate_sobject(args.get("sobject"))
        if tool_name == "salesforce.get_record":
            rec_id = str(args["id"]).strip()
            if not rec_id:
                raise ValueError("Salesforce get_record requires a non-empty 'id'.")
            fields = args.get("fields")
            return self._get_record(sobject, rec_id, fields)

        if tool_name == "salesforce.query_records":
            fields = _validate_fields(args.get("fields") or ["Id"])
            limit = int(args.get("limit", 50))
            if limit < 1 or limit > 2000:
                raise ValueError("Salesforce query_records 'limit' must be between 1 and 2000.")
            soql = f"SELECT {', '.join(fields)} FROM {sobject}"
            filters = args.get("filters") or {}
            if not isinstance(filters, dict):
                raise ValueError("Salesforce query_records 'filters' must be a dict of field -> value.")
            if filters:
                clauses: list[str] = []
                for k, v in filters.items():
                    fk = _validate_fields([k])[0]
                    clauses.append(f"{fk} = {_escape_soql_literal(v)}")
                soql += " WHERE " + " AND ".join(clauses)
            soql += f" LIMIT {limit}"
            resp = self._client.get(f"/services/data/{self.api_version}/query", params={"q": soql})
            resp.raise_for_status()
            return resp.json()

        raise ValueError(f"Unsupported Salesforce read tool: {tool_name}")

    def dry_run(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        rev = self.classify(tool_name, args)
        sobject = _validate_sobject(args.get("sobject"))
        fields_dict = dict(args.get("fields") or {})
        if not fields_dict:
            raise ValueError(f"Salesforce '{tool_name}' requires non-empty 'fields' dict.")
        _validate_fields(list(fields_dict.keys()))

        if tool_name == "salesforce.create_record":
            return {
                "tool": tool_name,
                "resource_type": sobject,
                "resource_id": None,
                "reversibility": rev.value,
                "before": None,
                "after": fields_dict,
                "diff": compute_field_diff(None, fields_dict),
            }

        if tool_name == "salesforce.update_record":
            rec_id = str(args["id"]).strip()
            current = self._get_record(sobject, rec_id, list(fields_dict.keys()))
            before_subset = {k: current.get(k) for k in fields_dict}
            return {
                "tool": tool_name,
                "resource_type": sobject,
                "resource_id": rec_id,
                "reversibility": rev.value,
                "before": before_subset,
                "after": fields_dict,
                "diff": compute_field_diff(before_subset, fields_dict),
            }

        raise ValueError(f"Tool '{tool_name}' cannot be dry-run (classification={rev.value}).")

    def execute_and_snapshot(self, tool_name: str, args: dict[str, Any]) -> tuple[Any, dict[str, Any]]:
        sobject = _validate_sobject(args.get("sobject"))
        fields_dict = dict(args.get("fields") or {})
        _validate_fields(list(fields_dict.keys()))

        if tool_name == "salesforce.create_record":
            resp = self._client.post(self._sobject_path(sobject), json=fields_dict)
            resp.raise_for_status()
            created = resp.json()
            rec_id = str(created["id"])
            return created, {
                "tool": tool_name,
                "resource_type": sobject,
                "resource_id": rec_id,
                "before": None,
                "after": fields_dict,
            }

        if tool_name == "salesforce.update_record":
            rec_id = str(args["id"]).strip()
            current = self._get_record(sobject, rec_id, list(fields_dict.keys()))
            before_subset = {k: current.get(k) for k in fields_dict}
            resp = self._client.patch(self._sobject_path(sobject, rec_id), json=fields_dict)
            resp.raise_for_status()
            updated = resp.json() if resp.content else {"id": rec_id, **fields_dict}
            return updated, {
                "tool": tool_name,
                "resource_type": sobject,
                "resource_id": rec_id,
                "before": before_subset,
                "after": fields_dict,
            }

        raise ValueError(f"Unsupported Salesforce write tool: {tool_name}")

    def fetch_current(self, snapshot: dict[str, Any]) -> dict[str, Any] | None:
        sobject = _validate_sobject(snapshot.get("resource_type"))
        rec_id = str(snapshot.get("resource_id") or "").strip()
        if not rec_id:
            return None
        after = snapshot.get("after") or {}
        fields = list(after.keys()) if isinstance(after, dict) and after else None
        resp = self._client.get(
            self._sobject_path(sobject, rec_id),
            params={"fields": ",".join(fields)} if fields else None,
        )
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        body = resp.json()
        return {k: body.get(k) for k in fields} if fields else body

    def compensate(self, snapshot: dict[str, Any]) -> tuple[bool, str]:
        tool = snapshot.get("tool")
        sobject = _validate_sobject(snapshot.get("resource_type"))
        rec_id = str(snapshot.get("resource_id") or "").strip()

        if tool == "salesforce.create_record":
            resp = self._client.delete(self._sobject_path(sobject, rec_id))
            resp.raise_for_status()
            return True, f"Deleted Salesforce {sobject} {rec_id}."

        if tool == "salesforce.update_record":
            before = snapshot.get("before") or {}
            resp = self._client.patch(self._sobject_path(sobject, rec_id), json=before)
            resp.raise_for_status()
            return True, f"Restored Salesforce {sobject} {rec_id} fields ({', '.join(sorted(before.keys()))})."

        return False, f"No compensating action registered for '{tool}'."
