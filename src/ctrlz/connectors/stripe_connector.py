"""Pluggable Stripe SaaS connector implementing ExternalConnector (classify -> dry_run -> snapshot -> compensate)."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import httpx

from ..core.types import ReversibilityClass
from .base import ExternalConnector, compute_field_diff


def _flatten_form(data: dict[str, Any], prefix: str = "") -> dict[str, str]:
    """Encode nested Stripe API parameters cleanly into bracketed form-urlencoded pairs."""
    flat: dict[str, str] = {}
    for k, v in data.items():
        if v is None:
            continue
        key = f"{prefix}[{k}]" if prefix else str(k)
        if isinstance(v, dict):
            flat.update(_flatten_form(v, key))
        elif isinstance(v, bool):
            flat[key] = "true" if v else "false"
        else:
            flat[key] = str(v)
    return flat


class StripeConnector(ExternalConnector):
    """Fail-closed transactional undo proxy for Stripe Billing & Customers."""

    name = "stripe"

    _READ_TOOLS = {"stripe.get_customer", "stripe.list_customers", "stripe.get_subscription"}
    _REVERSIBLE_TOOLS = {"stripe.create_customer", "stripe.update_customer", "stripe.pause_subscription"}
    _COMPENSATABLE_TOOLS = {"stripe.create_refund"}
    _IRREVERSIBLE_TOOLS = {"stripe.delete_customer", "stripe.send_payout", "stripe.finalize_invoice"}

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = "https://api.stripe.com",
        transport: httpx.BaseTransport | None = None,
        timeout: float = 30.0,
    ) -> None:
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers={"Authorization": f"Bearer {api_key}"},
            transport=transport,
            timeout=timeout,
        )

    def classify(self, tool_name: str, args: dict[str, Any]) -> ReversibilityClass:
        if tool_name in self._READ_TOOLS:
            return ReversibilityClass.READ_ONLY
        if tool_name in self._REVERSIBLE_TOOLS:
            return ReversibilityClass.REVERSIBLE
        if tool_name in self._COMPENSATABLE_TOOLS:
            return ReversibilityClass.COMPENSATABLE
        if tool_name in self._IRREVERSIBLE_TOOLS:
            return ReversibilityClass.IRREVERSIBLE
        return ReversibilityClass.UNKNOWN

    def _get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        resp = self._client.get(path, params=params)
        resp.raise_for_status()
        return resp.json()

    def _idempotency_key(self, tool_name: str, args: dict[str, Any]) -> str:
        payload = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, default=str)
        return "ctrlz_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]

    def execute_read(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool_name == "stripe.get_customer":
            return self._get(f"/v1/customers/{args['id']}")
        if tool_name == "stripe.list_customers":
            return self._get("/v1/customers", params={"limit": args.get("limit", 10)})
        if tool_name == "stripe.get_subscription":
            return self._get(f"/v1/subscriptions/{args['id']}")
        raise ValueError(f"Unsupported Stripe read tool: {tool_name}")

    def dry_run(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
        rev = self.classify(tool_name, args)
        if tool_name == "stripe.create_customer":
            planned = {k: v for k, v in args.items()}
            return {
                "tool": tool_name,
                "resource_type": "customer",
                "resource_id": None,
                "reversibility": rev.value,
                "before": None,
                "after": planned,
                "diff": compute_field_diff(None, planned),
            }
        if tool_name == "stripe.update_customer":
            cid = args["id"]
            before = self._get(f"/v1/customers/{cid}")
            updates = {k: v for k, v in args.items() if k != "id"}
            after = {**before, **updates}
            return {
                "tool": tool_name,
                "resource_type": "customer",
                "resource_id": cid,
                "reversibility": rev.value,
                "before": {k: before.get(k) for k in updates},
                "after": updates,
                "diff": compute_field_diff(before, updates),
            }
        if tool_name == "stripe.pause_subscription":
            sid = args["id"]
            before = self._get(f"/v1/subscriptions/{sid}")
            pause_cfg = {"behavior": args.get("behavior", "mark_uncollectible")}
            return {
                "tool": tool_name,
                "resource_type": "subscription",
                "resource_id": sid,
                "reversibility": rev.value,
                "before": {"pause_collection": before.get("pause_collection")},
                "after": {"pause_collection": pause_cfg},
                "diff": compute_field_diff({"pause_collection": before.get("pause_collection")}, {"pause_collection": pause_cfg}),
            }
        if tool_name == "stripe.create_refund":
            return {
                "tool": tool_name,
                "resource_type": "refund",
                "resource_id": args.get("payment_intent") or args.get("charge"),
                "reversibility": rev.value,
                "before": None,
                "after": dict(args),
                "diff": compute_field_diff(None, args),
            }
        raise ValueError(f"Tool '{tool_name}' cannot be dry-run (classification={rev.value}).")

    def execute_and_snapshot(self, tool_name: str, args: dict[str, Any]) -> tuple[Any, dict[str, Any]]:
        idem_headers = {"Idempotency-Key": str(args.get("idempotency_key") or self._idempotency_key(tool_name, args))}

        if tool_name == "stripe.create_customer":
            payload = {k: v for k, v in args.items() if k != "idempotency_key"}
            resp = self._client.post("/v1/customers", data=_flatten_form(payload), headers=idem_headers)
            resp.raise_for_status()
            created = resp.json()
            return created, {
                "tool": tool_name,
                "resource_type": "customer",
                "resource_id": created["id"],
                "before": None,
                "after": created,
            }

        if tool_name == "stripe.update_customer":
            cid = args["id"]
            full_before = self._get(f"/v1/customers/{cid}")
            updates = {k: v for k, v in args.items() if k not in {"id", "idempotency_key"}}
            prior_subset = {k: full_before.get(k) for k in updates}
            resp = self._client.post(f"/v1/customers/{cid}", data=_flatten_form(updates), headers=idem_headers)
            resp.raise_for_status()
            updated = resp.json()
            return updated, {
                "tool": tool_name,
                "resource_type": "customer",
                "resource_id": cid,
                "before": prior_subset,
                "after": {k: updated.get(k) for k in updates},
            }

        if tool_name == "stripe.pause_subscription":
            sid = args["id"]
            full_before = self._get(f"/v1/subscriptions/{sid}")
            prior_pause = full_before.get("pause_collection")
            pause_cfg = {"behavior": args.get("behavior", "mark_uncollectible")}
            resp = self._client.post(
                f"/v1/subscriptions/{sid}",
                data=_flatten_form({"pause_collection": pause_cfg}),
                headers=idem_headers,
            )
            resp.raise_for_status()
            updated = resp.json()
            return updated, {
                "tool": tool_name,
                "resource_type": "subscription",
                "resource_id": sid,
                "before": {"pause_collection": prior_pause},
                "after": {"pause_collection": updated.get("pause_collection")},
            }

        if tool_name == "stripe.create_refund":
            payload = {k: v for k, v in args.items() if k != "idempotency_key"}
            resp = self._client.post("/v1/refunds", data=_flatten_form(payload), headers=idem_headers)
            resp.raise_for_status()
            refund = resp.json()
            return refund, {
                "tool": tool_name,
                "resource_type": "refund",
                "resource_id": refund["id"],
                "before": None,
                "after": refund,
            }

        raise ValueError(f"Tool '{tool_name}' is not permitted for execution.")

    def compensate(self, snapshot: dict[str, Any]) -> tuple[bool, str]:
        tool = snapshot.get("tool")
        rid = snapshot.get("resource_id")
        before = snapshot.get("before") or {}

        if tool == "stripe.create_customer" and rid:
            resp = self._client.delete(f"/v1/customers/{rid}")
            resp.raise_for_status()
            return True, f"Deleted created Stripe customer {rid}."

        if tool == "stripe.update_customer" and rid:
            restore_form: dict[str, str] = {}
            for k, val in before.items():
                if isinstance(val, dict):
                    restore_form.update(_flatten_form(val, k))
                else:
                    restore_form[k] = "" if val is None else str(val)
            resp = self._client.post(f"/v1/customers/{rid}", data=restore_form)
            resp.raise_for_status()
            return True, f"Restored Stripe customer {rid} fields ({', '.join(before.keys())})."

        if tool == "stripe.pause_subscription" and rid:
            prev_pause = before.get("pause_collection")
            data = {"pause_collection": ""} if prev_pause is None else _flatten_form({"pause_collection": prev_pause})
            resp = self._client.post(f"/v1/subscriptions/{rid}", data=data)
            resp.raise_for_status()
            return True, f"Restored subscription {rid} pause state."

        return False, f"No automatic inverse compensation available for '{tool}' ({rid})."
