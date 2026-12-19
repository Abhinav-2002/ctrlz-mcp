"""Auditor-ready compliance report generator (printable HTML, formula-safe CSV, and structured JSON)."""

from __future__ import annotations

import csv
import datetime as dt
import html
import io
import json
from pathlib import Path
from typing import Any, Literal

from .journal import AuditJournal

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_csv_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def build_audit_bundle(
    journal: AuditJournal,
    *,
    organization: str = "Self-Hosted Organization",
    event_limit: int = 1000,
    action_limit: int = 500,
) -> dict[str, Any]:
    """Assemble a complete, cryptographically verified audit bundle directly from AuditJournal."""
    integrity_ok, integrity_errors = journal.verify_integrity()
    chain_heads = journal.get_chain_heads()
    inventory = [entry.model_dump() for entry in journal.get_connector_inventory()]
    events = [ev.model_dump() for ev in journal.list_access_events(limit=event_limit)]
    actions = [act.model_dump() for act in journal.list_all_actions(limit=action_limit)]
    rollbacks = journal.list_rollbacks(limit=action_limit)
    blocked = [ev for ev in events if ev["decision"] == "DENY"]

    unique_agents = sorted({row["agent_id"] for row in inventory})
    unique_connectors = sorted({row["connector"] for row in inventory})

    return {
        "schema_version": "1.0",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "organization": organization,
        "journal_path": str(journal.path),
        "integrity": {
            "status": "VERIFIED" if integrity_ok else "TAMPERED",
            "ok": integrity_ok,
            "errors": integrity_errors,
            "actions_chain_head_sha256": chain_heads["actions_head"],
            "access_events_chain_head_sha256": chain_heads["access_events_head"],
        },
        "summary": {
            "total_agents": len(unique_agents),
            "total_connectors": len(unique_connectors),
            "total_access_events": len(events),
            "total_reads_allowed": sum(r["read_count"] for r in inventory),
            "total_rows_read": sum(r["total_rows_read"] for r in inventory),
            "total_writes_executed": len(actions),
            "total_blocked_attempts": len(blocked),
            "total_rollbacks": len(rollbacks),
        },
        "inventory": inventory,
        "blocked_events": blocked,
        "access_events": events,
        "actions": actions,
        "rollbacks": rollbacks,
    }


def render_audit_csv(bundle: dict[str, Any]) -> str:
    """Render a flat, formula-injection-safe CSV spreadsheet ready for external auditors."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "Timestamp (UTC)",
            "Record Type",
            "Agent ID",
            "Connector",
            "Run ID",
            "Operation",
            "Resources",
            "Decision / Status",
            "Rows",
            "Masked PII Fields",
            "Reason Codes",
            "Summary",
            "SHA-256 Entry Hash",
            "Journal Verified",
        ]
    )
    verified_label = bundle["integrity"]["status"]
    for ev in bundle["access_events"]:
        writer.writerow(
            [
                _safe_csv_cell(ev["created_at"]),
                "ACCESS_EVENT",
                _safe_csv_cell(ev["agent_id"]),
                _safe_csv_cell(ev["connector"]),
                _safe_csv_cell(ev["run_id"]),
                _safe_csv_cell(ev["operation"]),
                _safe_csv_cell(", ".join(ev.get("resources") or [])),
                _safe_csv_cell(ev["decision"]),
                _safe_csv_cell(ev["row_count"]),
                _safe_csv_cell(", ".join(ev.get("masked_fields") or [])),
                _safe_csv_cell(", ".join(ev.get("reason_codes") or [])),
                _safe_csv_cell(ev.get("summary") or ""),
                _safe_csv_cell(ev.get("entry_hash") or ""),
                verified_label,
            ]
        )
    for act in bundle["actions"]:
        writer.writerow(
            [
                _safe_csv_cell(act["created_at"]),
                "MUTATION_ACTION",
                "",
                "",
                _safe_csv_cell(act["run_id"]),
                _safe_csv_cell(act["operation"]),
                _safe_csv_cell(act.get("target_table") or ""),
                _safe_csv_cell(act["status"]),
                _safe_csv_cell(act["affected_rows"]),
                "",
                _safe_csv_cell(act["risk"]),
                _safe_csv_cell(f"action_id={act['action_id']} | {act['sql'][:160]}"),
                _safe_csv_cell(act.get("entry_hash") or ""),
                verified_label,
            ]
        )
    return buf.getvalue()


def render_audit_html(bundle: dict[str, Any]) -> str:
    """Render a clean, self-contained, print-to-PDF executive compliance report (zero raw JSON noise)."""
    integrity = bundle["integrity"]
    summary = bundle["summary"]
    badge_bg = "#ecfdf5" if integrity["ok"] else "#fef2f2"
    badge_fg = "#15803d" if integrity["ok"] else "#b91c1c"
    badge_border = "#bbf7d0" if integrity["ok"] else "#fecaca"

    inv_rows = []
    for row in bundle["inventory"]:
        inv_rows.append(
            "<tr>"
            f"<td><strong>{_esc(row['agent_id'])}</strong></td>"
            f"<td><code>{_esc(row['connector'])}</code></td>"
            f"<td>{_esc(', '.join(row['resources']) or '—')}</td>"
            f"<td class='num'>{row['read_count']} ({row['total_rows_read']} rows)</td>"
            f"<td class='num'>{row['write_count']}</td>"
            f"<td class='num'>{row['denied_count']}</td>"
            f"<td class='num'>{row['rollback_count']}</td>"
            f"<td class='mono'>{_esc(row['last_seen'][:19])}Z</td>"
            "</tr>"
        )
    inv_html = "\n".join(inv_rows) or "<tr><td colspan='8' class='empty'>No agent connector activity recorded yet.</td></tr>"

    blocked_rows = []
    for ev in bundle["blocked_events"]:
        blocked_rows.append(
            "<tr>"
            f"<td class='mono'>{_esc(ev['created_at'][:19])}Z</td>"
            f"<td><strong>{_esc(ev['agent_id'])}</strong></td>"
            f"<td><code>{_esc(ev['connector'])}</code></td>"
            f"<td>{_esc(ev['operation'])}</td>"
            f"<td>{_esc(', '.join(ev['resources']) or '—')}</td>"
            f"<td><code>{_esc(', '.join(ev['reason_codes']) or 'DENIED')}</code></td>"
            f"<td>{_esc(ev['summary'])}</td>"
            "</tr>"
        )
    blocked_html = (
        "\n".join(blocked_rows)
        or "<tr><td colspan='7' class='empty'>No blocked exfiltration or policy violations recorded.</td></tr>"
    )

    action_rows = []
    for act in bundle["actions"]:
        action_rows.append(
            "<tr>"
            f"<td class='mono'>{_esc(act['created_at'][:19])}Z</td>"
            f"<td><code>{_esc(act['action_id'])}</code></td>"
            f"<td>{_esc(act['run_id'])}</td>"
            f"<td>{_esc(act['operation'])}</td>"
            f"<td>{_esc(act.get('target_table') or '—')}</td>"
            f"<td class='num'>{act['affected_rows']} ({act['cascade_rows']} cascade)</td>"
            f"<td><span class='pill'>{_esc(act['status'])}</span></td>"
            f"<td class='mono'>{_esc((act.get('entry_hash') or '')[:14])}…</td>"
            "</tr>"
        )
    action_html = (
        "\n".join(action_rows)
        or "<tr><td colspan='8' class='empty'>No mutating database or SaaS actions recorded yet.</td></tr>"
    )

    err_banner = ""
    if not integrity["ok"]:
        err_items = "".join(f"<li>{_esc(e)}</li>" for e in integrity["errors"])
        err_banner = f"<div class='alert'><strong>Integrity Violations Detected:</strong><ul>{err_items}</ul></div>"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>CtrlZ AI Agent Security &amp; Audit Report — {_esc(bundle['organization'])}</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #18181b; background: #faf9f6; margin: 0; padding: 32px; line-height: 1.5; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; background: #ffffff; border: 1px solid #e6e2d8; border-radius: 14px; padding: 32px 36px; overflow: hidden; }}
  .header {{ display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 1px solid #e6e2d8; padding-bottom: 20px; margin-bottom: 24px; flex-wrap: wrap; }}
  h1 {{ margin: 0 0 6px 0; font-size: 22px; letter-spacing: -0.02em; }}
  .meta {{ color: #57534e; font-size: 13px; }}
  .cert {{ background: {badge_bg}; color: {badge_fg}; border: 1px solid {badge_border}; border-radius: 10px; padding: 10px 14px; font-size: 12.5px; text-align: right; }}
  .cert strong {{ display: block; font-size: 14px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 28px; }}
  .kpi {{ background: #faf9f6; border: 1px solid #e6e2d8; border-radius: 10px; padding: 12px 14px; }}
  .kpi .lbl {{ font-size: 11.5px; color: #78716c; text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi .val {{ font-size: 22px; font-weight: 700; margin-top: 2px; }}
  h2 {{ font-size: 16px; margin: 28px 0 10px 0; border-bottom: 1px solid #f0ece3; padding-bottom: 6px; }}
  .table-wrap {{ width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; margin-bottom: 12px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #f0ece3; vertical-align: top; word-break: break-word; }}
  th {{ font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.03em; color: #57534e; background: #faf9f6; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .mono, code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11.5px; background: #f4f1ea; border: 1px solid #e6e2d8; }}
  .empty {{ text-align: center; color: #78716c; padding: 18px; }}
  .alert {{ background: #fef2f2; border: 1px solid #fecaca; color: #b91c1c; border-radius: 10px; padding: 12px 16px; margin-bottom: 20px; font-size: 13px; }}
  .footer {{ margin-top: 28px; padding-top: 14px; border-top: 1px solid #e6e2d8; font-size: 12px; color: #78716c; display: flex; justify-content: space-between; gap: 16px; flex-wrap: wrap; }}
  @media print {{ body {{ background: #fff; padding: 0; }} .wrap {{ border: 0; padding: 0; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div>
      <h1>CtrlZ AI Agent Access, Read-Scope &amp; Change Audit Report</h1>
      <div class="meta">
        Organization: <strong>{_esc(bundle['organization'])}</strong> &middot;
        Generated (UTC): <span class="mono">{_esc(bundle['generated_at_utc'][:19])}Z</span>
      </div>
    </div>
    <div class="cert">
      <strong>SHA-256 Chain: {_esc(integrity['status'])}</strong>
      Actions Head: <span class="mono">{_esc(integrity['actions_chain_head_sha256'][:14])}…</span><br />
      Access Head: <span class="mono">{_esc(integrity['access_events_chain_head_sha256'][:14])}…</span>
    </div>
  </div>
  {err_banner}
  <div class="kpis">
    <div class="kpi"><div class="lbl">Active Agents</div><div class="val">{summary['total_agents']}</div></div>
    <div class="kpi"><div class="lbl">Connectors Hit</div><div class="val">{summary['total_connectors']}</div></div>
    <div class="kpi"><div class="lbl">Reads Allowed</div><div class="val">{summary['total_reads_allowed']}</div></div>
    <div class="kpi"><div class="lbl">Blocked Attempts</div><div class="val">{summary['total_blocked_attempts']}</div></div>
    <div class="kpi"><div class="lbl">Writes / Rollbacks</div><div class="val">{summary['total_writes_executed']} / {summary['total_rollbacks']}</div></div>
  </div>

  <h2>1. Agent-to-Connector Inventory (Shadow-MCP Visibility)</h2>
  <div class="table-wrap"><table>
    <thead>
      <tr><th>Agent ID</th><th>Connector</th><th>Resources Touched</th><th class="num">Reads</th><th class="num">Writes</th><th class="num">Denied</th><th class="num">Undos</th><th>Last Seen (UTC)</th></tr>
    </thead>
    <tbody>{inv_html}</tbody>
  </table></div>

  <h2>2. Blocked Exfiltration Attempts &amp; Policy Violations</h2>
  <div class="table-wrap"><table>
    <thead>
      <tr><th>Time (UTC)</th><th>Agent</th><th>Connector</th><th>Operation</th><th>Resources</th><th>Reason Codes</th><th>Details</th></tr>
    </thead>
    <tbody>{blocked_html}</tbody>
  </table></div>

  <h2>3. Database &amp; SaaS Mutation / Rollback Ledger</h2>
  <div class="table-wrap"><table>
    <thead>
      <tr><th>Time (UTC)</th><th>Action ID</th><th>Run ID</th><th>Op</th><th>Target</th><th class="num">Blast Radius</th><th>Status</th><th>Entry Hash</th></tr>
    </thead>
    <tbody>{action_html}</tbody>
  </table></div>

  <div class="footer">
    <span>Generated by CtrlZ (ctrlz-mcp) — Self-Hosted AI Agent Firewall &amp; Rollback Proxy (Apache-2.0)</span>
    <span class="mono">Total Access Events: {summary['total_access_events']} &middot; Total Rows Read: {summary['total_rows_read']}</span>
  </div>
</div>
</body>
</html>
"""


def export_audit_report(
    journal: AuditJournal,
    *,
    fmt: Literal["html", "csv", "json"] = "html",
    output_path: str | Path | None = None,
    organization: str = "Self-Hosted Organization",
) -> str:
    """Generate and optionally save an auditor-ready compliance report (HTML, CSV, or JSON)."""
    bundle = build_audit_bundle(journal, organization=organization)
    fmt_l = fmt.lower()
    if fmt_l == "html":
        content = render_audit_html(bundle)
    elif fmt_l == "csv":
        content = render_audit_csv(bundle)
    elif fmt_l == "json":
        content = json.dumps(bundle, indent=2, default=str)
    else:
        raise ValueError(f"Unsupported audit export format: {fmt}")

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(content, encoding="utf-8")
    return content
