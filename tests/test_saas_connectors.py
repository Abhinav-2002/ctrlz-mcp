"""Deterministic end-to-end tests for StripeConnector, HubSpotConnector, and SaasCtrlZEngine."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs

import httpx

from ctrlz import AuditJournal, HubSpotConnector, SaasCtrlZEngine, StripeConnector


def test_stripe_connector_firewall_dryrun_approval_idempotency_and_undo(tmp_path: Path):
    customers: dict[str, dict] = {
        "cus_existing": {"id": "cus_existing", "email": "old@acme.com", "name": "Acme Old", "tier": "free"},
    }
    subscriptions: dict[str, dict] = {
        "sub_1": {"id": "sub_1", "pause_collection": None},
    }
    seen_idempotency: list[str] = []
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if "idempotency-key" in request.headers:
            seen_idempotency.append(request.headers["idempotency-key"])

        path = request.url.path
        if request.method == "GET" and path.startswith("/v1/customers/"):
            cid = path.rsplit("/", 1)[-1]
            return httpx.Response(200, json=customers[cid])
        if request.method == "POST" and path == "/v1/customers":
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            cid = "cus_created_1"
            customers[cid] = {"id": cid, **form}
            return httpx.Response(200, json=customers[cid])
        if request.method == "POST" and path.startswith("/v1/customers/"):
            cid = path.rsplit("/", 1)[-1]
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            customers[cid].update(form)
            return httpx.Response(200, json=customers[cid])
        if request.method == "DELETE" and path.startswith("/v1/customers/"):
            cid = path.rsplit("/", 1)[-1]
            customers.pop(cid, None)
            return httpx.Response(200, json={"id": cid, "deleted": True})
        if request.method == "GET" and path.startswith("/v1/subscriptions/"):
            sid = path.rsplit("/", 1)[-1]
            return httpx.Response(200, json=subscriptions[sid])
        if request.method == "POST" and path.startswith("/v1/subscriptions/"):
            sid = path.rsplit("/", 1)[-1]
            form = {k: v[0] for k, v in parse_qs(request.content.decode(), keep_blank_values=True).items()}
            if form.get("pause_collection") == "":
                subscriptions[sid]["pause_collection"] = None
            elif "pause_collection[behavior]" in form:
                subscriptions[sid]["pause_collection"] = {"behavior": form["pause_collection[behavior]"]}
            return httpx.Response(200, json=subscriptions[sid])
        if request.method == "POST" and path == "/v1/refunds":
            return httpx.Response(200, json={"id": "re_1", "amount": 500})
        return httpx.Response(404, json={"error": "not found"})

    stripe = StripeConnector("sk_test_dummy", transport=httpx.MockTransport(handler))
    journal = AuditJournal(tmp_path / "saas_journal.db")
    engine = SaasCtrlZEngine(stripe, journal)

    # 1. Fail-closed blocks on irreversible financial/deletion operations
    for blocked_tool in ("stripe.send_payout", "stripe.delete_customer", "stripe.unknown_tool"):
        res = engine.execute(blocked_tool, {"id": "cus_existing"}, run_id="st_block")
        assert res["status"] == "DENIED"

    # 2. Read query passes directly
    got = engine.execute("stripe.get_customer", {"id": "cus_existing"}, run_id="st_read")
    assert got["status"] == "READ_OK" and got["data"]["email"] == "old@acme.com"

    # 3. create_customer + single-action undo deletes created customer cleanly
    created = engine.execute(
        "stripe.create_customer",
        {"email": "new@startup.io", "name": "New Co"},
        run_id="st_create",
    )
    assert created["status"] == "EXECUTED"
    assert "cus_created_1" in customers
    rb_create = engine.undo_action(created["action_id"])
    assert rb_create.status == "ROLLED_BACK"
    assert "cus_created_1" not in customers

    # 4. update_customer dry-run -> HMAC approve -> undo_run restores exact old fields + pause_subscription restores unpaused
    plan = engine.execute(
        "stripe.update_customer",
        {"id": "cus_existing", "email": "rogue@evil.com", "name": "Hacked"},
        run_id="st_multi",
        force_dry_run=True,
    )
    assert plan["status"] == "DRY_RUN_ONLY"
    assert plan["preview"]["diff"]["email"] == {"before": "old@acme.com", "after": "rogue@evil.com"}
    assert customers["cus_existing"]["email"] == "old@acme.com"

    approved = engine.approve(plan["plan_token"])
    assert approved["status"] == "EXECUTED"
    assert customers["cus_existing"]["email"] == "rogue@evil.com"
    assert len(seen_idempotency) >= 2

    paused = engine.execute("stripe.pause_subscription", {"id": "sub_1"}, run_id="st_multi")
    assert paused["status"] == "EXECUTED"
    assert subscriptions["sub_1"]["pause_collection"] == {"behavior": "mark_uncollectible"}

    rb_multi = engine.undo_run("st_multi")
    assert rb_multi.status == "ROLLED_BACK"
    assert rb_multi.restored_rows == 2
    assert customers["cus_existing"]["email"] == "old@acme.com"
    assert customers["cus_existing"]["name"] == "Acme Old"
    assert subscriptions["sub_1"]["pause_collection"] is None

    # 5. COMPENSATABLE refund requires approval token first
    ref = engine.execute("stripe.create_refund", {"payment_intent": "pi_1", "amount": 500}, run_id="st_ref")
    assert ref["status"] == "NEEDS_APPROVAL"
    ref_ok = engine.approve(ref["plan_token"])
    assert ref_ok["status"] == "EXECUTED"

    ok, errs = journal.verify_integrity()
    assert ok is True and errs == []


def test_hubspot_connector_crm_snapshot_and_lifo_undo(tmp_path: Path):
    contacts: dict[str, dict] = {
        "101": {"id": "101", "properties": {"email": "alice@corp.io", "lifecyclestage": "customer"}},
    }
    deals: dict[str, dict] = {
        "201": {"id": "201", "properties": {"dealname": "Enterprise Q4", "dealstage": "contractsent"}},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET" and path.startswith("/crm/v3/objects/contacts/"):
            return httpx.Response(200, json=contacts[path.rsplit("/", 1)[-1]])
        if request.method == "GET" and path.startswith("/crm/v3/objects/deals/"):
            return httpx.Response(200, json=deals[path.rsplit("/", 1)[-1]])
        if request.method == "POST" and path == "/crm/v3/objects/contacts":
            body = json.loads(request.content.decode())
            contacts["102"] = {"id": "102", "properties": body["properties"]}
            return httpx.Response(201, json=contacts["102"])
        if request.method == "DELETE" and path.startswith("/crm/v3/objects/contacts/"):
            contacts.pop(path.rsplit("/", 1)[-1], None)
            return httpx.Response(204)
        if request.method == "PATCH" and path.startswith("/crm/v3/objects/contacts/"):
            cid = path.rsplit("/", 1)[-1]
            body = json.loads(request.content.decode())
            contacts[cid]["properties"].update(body["properties"])
            return httpx.Response(200, json=contacts[cid])
        if request.method == "PATCH" and path.startswith("/crm/v3/objects/deals/"):
            did = path.rsplit("/", 1)[-1]
            body = json.loads(request.content.decode())
            deals[did]["properties"].update(body["properties"])
            return httpx.Response(200, json=deals[did])
        return httpx.Response(404)

    hs = HubSpotConnector("pat-dummy", transport=httpx.MockTransport(handler))
    journal = AuditJournal(tmp_path / "hs_journal.db")
    engine = SaasCtrlZEngine(hs, journal)

    assert engine.execute("hubspot.gdpr_purge_contact", {"id": "101"}, run_id="hs_run")["status"] == "DENIED"

    c_new = engine.execute(
        "hubspot.create_contact",
        {"properties": {"email": "bob@new.io", "lifecyclestage": "lead"}},
        run_id="hs_run",
    )
    assert c_new["status"] == "EXECUTED" and "102" in contacts

    c_upd = engine.execute(
        "hubspot.update_contact",
        {"id": "101", "properties": {"lifecyclestage": "evangelist"}},
        run_id="hs_run",
    )
    assert c_upd["status"] == "EXECUTED"

    d_upd = engine.execute(
        "hubspot.update_deal_stage",
        {"id": "201", "dealstage": "closedlost"},
        run_id="hs_run",
    )
    assert d_upd["status"] == "EXECUTED"
    assert deals["201"]["properties"]["dealstage"] == "closedlost"

    rb = engine.undo_run("hs_run")
    assert rb.status == "ROLLED_BACK" and rb.restored_rows == 3
    assert "102" not in contacts
    assert contacts["101"]["properties"]["lifecyclestage"] == "customer"
    assert deals["201"]["properties"]["dealstage"] == "contractsent"
    ok, errs = journal.verify_integrity()
    assert ok is True and errs == []
