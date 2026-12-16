"""Pluggable HubSpot CRM SaaS connector implementing ExternalConnector."""

from __future__ import annotations

from typing import Any

import httpx

from ..core.types import ReversibilityClass
from .base import ExternalConnector, compute_field_diff


class HubSpotConnector(ExternalConnector):
    """Fail-closed transactional undo proxy for HubSpot CRM Contacts & Deals."""

    name = "hubspot"

    _READ_TOOLS = {"hubspot.get_contact", "hubspot.get_deal"}
    _REVERSIBLE_TOOLS = {"hubspot.create_contact", "hubspot.update_contact", "hubspot.update_deal_stage"}
    _IRREVERSIBLE_TOOLS = {"hubspot.gdpr_purge_contact"}

    def __init__(
        self,
        access_token: str,
        *,
        base_url: str = "https://api.hubapi.com",
        transport: httpx.BaseTransport | None = None,
        timeout: float = 30.0,
    ) -> None:
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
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

    def _get_object(self, obj_type: str, obj_id: str, properties: list[str] | None = None) -> dict[str, Any]:
        params = {"properties": ",".join(properties)} if properties else None
        resp = self._client.get(f"/crm/v3/objects/{obj_type}/{obj_id}", params=params)
        resp.raise_for_status()
        return resp.json()

    def execute_read(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        props = args.get("properties")
        if tool_name == "hubspot.get_contact":
            return self._get_object("contacts", str(args["id"]), props)
        if tool_name == "hubspot.get_deal":
            return self._get_object("deals", str(args["id"]), props)
        raise ValueError(f"Unsupported HubSpot read tool: {tool_name}")

    @staticmethod
    def _extract_update_props(tool_name: str, args: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
        if tool_name == "hubspot.update_contact":
            return "contacts", str(args["id"]), dict(args.get("properties") or {})
        if tool_name == "hubspot.update_deal_stage":
            props = dict(args.get("properties") or {})
            if "dealstage" in args:
                props["dealstage"] = args["dealstage"]
            return "deals", str(args["id"]), props
        raise ValueError(f"Not an update tool: {tool_name}")

    def dry_run(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        rev = self.classify(tool_name, args)
        if tool_name == "hubspot.create_contact":
            props = dict(args.get("properties") or {})
            return {
                "tool": tool_name,
                "resource_type": "contacts",
                "resource_id": None,
                "reversibility": rev.value,
                "before": None,
                "after": props,
                "diff": compute_field_diff(None, props),
            }
        if tool_name in {"hubspot.update_contact", "hubspot.update_deal_stage"}:
            obj_type, obj_id, planned_props = self._extract_update_props(tool_name, args)
            current = self._get_object(obj_type, obj_id, list(planned_props.keys()))
            cur_props = current.get("properties") or {}
            before_subset = {k: cur_props.get(k) for k in planned_props}
            return {
                "tool": tool_name,
                "resource_type": obj_type,
                "resource_id": obj_id,
                "reversibility": rev.value,
                "before": before_subset,
                "after": planned_props,
                "diff": compute_field_diff(before_subset, planned_props),
            }
        raise ValueError(f"Tool '{tool_name}' cannot be dry-run (classification={rev.value}).")

    def execute_and_snapshot(self, tool_name: str, args: dict[str, Any]) -> tuple[Any, dict[str, Any]]:
        if tool_name == "hubspot.create_contact":
            props = dict(args.get("properties") or {})
            resp = self._client.post("/crm/v3/objects/contacts", json={"properties": props})
            resp.raise_for_status()
            created = resp.json()
            return created, {
                "tool": tool_name,
                "resource_type": "contacts",
                "resource_id": str(created["id"]),
                "before": None,
                "after": created.get("properties") or props,
            }

        if tool_name in {"hubspot.update_contact", "hubspot.update_deal_stage"}:
            obj_type, obj_id, planned_props = self._extract_update_props(tool_name, args)
            current = self._get_object(obj_type, obj_id, list(planned_props.keys()))
            cur_props = current.get("properties") or {}
            before_subset = {k: cur_props.get(k) for k in planned_props}
            resp = self._client.patch(
                f"/crm/v3/objects/{obj_type}/{obj_id}",
                json={"properties": planned_props},
            )
            resp.raise_for_status()
            updated = resp.json()
            return updated, {
                "tool": tool_name,
                "resource_type": obj_type,
                "resource_id": obj_id,
                "before": before_subset,
                "after": (updated.get("properties") or planned_props),
            }

        raise ValueError(f"Tool '{tool_name}' is not permitted for execution.")

    def compensate(self, snapshot: dict[str, Any]) -> tuple[bool, str]:
        tool = snapshot.get("tool")
        obj_type = snapshot.get("resource_type") or "contacts"
        rid = snapshot.get("resource_id")
        before = snapshot.get("before") or {}

        if tool == "hubspot.create_contact" and rid:
            resp = self._client.delete(f"/crm/v3/objects/contacts/{rid}")
            resp.raise_for_status()
            return True, f"Archived created HubSpot contact {rid}."

        if tool in {"hubspot.update_contact", "hubspot.update_deal_stage"} and rid:
            restore_props = {k: ("" if v is None else v) for k, v in before.items()}
            resp = self._client.patch(
                f"/crm/v3/objects/{obj_type}/{rid}",
                json={"properties": restore_props},
            )
            resp.raise_for_status()
            return True, f"Restored HubSpot {obj_type}/{rid} properties ({', '.join(before.keys())})."

        return False, f"No automatic inverse compensation available for '{tool}' ({rid})."
