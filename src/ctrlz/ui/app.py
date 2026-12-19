"""Local FastAPI web control plane for CtrlZ."""

from __future__ import annotations

import json
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel

from .. import __version__
from ..core.compliance import build_audit_bundle, export_audit_report
from ..core.types import ConflictPolicy
from ..engine.orchestrator import CtrlZEngine

_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>CtrlZ — Safe Undo for AI Databases</title>
<style>
  :root {
    --bg: #faf9f6;
    --card: #ffffff;
    --stone: #f4f1ea;
    --stone-hover: #ede9de;
    --border: #e6e2d8;
    --border-strong: #d4cfc3;
    --ink: #18181b;
    --muted: #57534e;
    --caption: #78716c;
    --green-ink: #15803d;
    --green-bg: #ecfdf5;
    --green-border: #bbf7d0;
    --amber-ink: #b45309;
    --amber-bg: #fffbeb;
    --amber-border: #fde68a;
    --red-ink: #b91c1c;
    --red-bg: #fef2f2;
    --red-border: #fecaca;
    --indigo-ink: #3730a3;
    --indigo-bg: #eef2ff;
    --indigo-border: #c7d2fe;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: var(--sans);
    background: var(--bg);
    color: var(--ink);
    font-size: 14px;
    line-height: 1.5;
    font-variant-numeric: tabular-nums;
    -webkit-font-smoothing: antialiased;
  }

  /* Header */
  header {
    position: sticky;
    top: 0;
    z-index: 30;
    background: rgba(250, 249, 246, 0.94);
    backdrop-filter: blur(8px);
    border-bottom: 1px solid var(--border);
  }
  .header-inner {
    max-width: 1240px;
    margin: 0 auto;
    padding: 0 24px;
    height: 62px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-shrink: 0;
  }
  .brand-mark {
    width: 30px;
    height: 30px;
    border-radius: 8px;
    background: var(--ink);
    color: #fff;
    display: grid;
    place-items: center;
  }
  .brand-name {
    font-weight: 700;
    font-size: 15.5px;
    letter-spacing: -0.02em;
  }
  .brand-sub {
    font-size: 12px;
    color: var(--caption);
    display: block;
    line-height: 1.1;
  }

  .nav-tabs {
    display: flex;
    align-items: center;
    gap: 4px;
    height: 100%;
  }
  .nav-tab {
    background: transparent;
    border: 0;
    border-bottom: 2px solid transparent;
    height: 100%;
    padding: 0 12px;
    font-size: 13.5px;
    font-weight: 500;
    color: var(--muted);
    cursor: pointer;
    border-radius: 0;
    transition: color 0.12s ease, border-color 0.12s ease;
  }
  .nav-tab:hover { color: var(--ink); }
  .nav-tab.active {
    color: var(--ink);
    font-weight: 600;
    border-bottom-color: var(--ink);
  }

  .header-controls {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .badge {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 9px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 500;
    border: 1px solid var(--border);
    background: var(--card);
    color: var(--muted);
    white-space: nowrap;
  }
  .badge.ok { color: var(--green-ink); background: var(--green-bg); border-color: var(--green-border); }
  .badge.bad { color: var(--red-ink); background: var(--red-bg); border-color: var(--red-border); }
  .badge.warn { color: var(--amber-ink); background: var(--amber-bg); border-color: var(--amber-border); }
  .badge.undo { color: var(--indigo-ink); background: var(--indigo-bg); border-color: var(--indigo-border); }

  select, input[type="text"], textarea {
    font-family: inherit;
    font-size: 13px;
    color: var(--ink);
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 6px 10px;
  }
  select:focus, input[type="text"]:focus, textarea:focus {
    outline: none;
    border-color: var(--ink);
  }
  textarea {
    width: 100%;
    min-height: 74px;
    font-family: var(--mono);
    padding: 10px 12px;
    resize: vertical;
  }

  button {
    font-family: inherit;
    font-size: 13px;
    font-weight: 500;
    border-radius: 8px;
    padding: 6px 12px;
    cursor: pointer;
    border: 1px solid var(--border);
    background: var(--card);
    color: var(--ink);
    transition: background 0.12s ease, border-color 0.12s ease, opacity 0.12s ease;
  }
  button:hover:not(:disabled) {
    background: var(--stone);
    border-color: var(--border-strong);
  }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  button.btn-primary {
    background: var(--ink);
    color: #fff;
    border-color: var(--ink);
  }
  button.btn-primary:hover:not(:disabled) { background: #27272a; }
  button.btn-approve {
    background: var(--green-ink);
    color: #fff;
    border-color: var(--green-ink);
  }
  button.btn-approve:hover:not(:disabled) { background: #166534; }
  button.btn-reject {
    background: var(--card);
    color: var(--red-ink);
    border-color: var(--red-border);
  }
  button.btn-reject:hover:not(:disabled) { background: var(--red-bg); }
  button.btn-subtle {
    background: transparent;
    border-color: transparent;
    color: var(--muted);
    padding: 5px 8px;
  }
  button.btn-subtle:hover:not(:disabled) {
    background: var(--stone);
    border-color: transparent;
    color: var(--ink);
  }

  /* Page container */
  .page {
    max-width: 1240px;
    margin: 0 auto;
    padding: 22px 24px 48px;
  }
  .summary-strip {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 13px 18px;
    margin-bottom: 20px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    flex-wrap: wrap;
    box-shadow: 0 1px 2px rgba(24, 24, 27, 0.03);
  }
  .summary-text { font-size: 13.5px; color: var(--ink); }
  .summary-text strong { font-weight: 600; }
  .steps-inline {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    color: var(--caption);
    flex-wrap: wrap;
  }
  .steps-inline span {
    background: var(--stone);
    padding: 3px 9px;
    border-radius: 999px;
    color: var(--muted);
  }

  /* Two-column Workspace */
  .workspace {
    display: grid;
    grid-template-columns: 290px 1fr;
    gap: 24px;
    align-items: start;
  }
  .rail-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--caption);
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin: 18px 0 8px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  .rail-title:first-child { margin-top: 0; }
  .rail-item {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 11px 13px;
    margin-bottom: 8px;
    cursor: pointer;
    transition: border-color 0.12s ease, box-shadow 0.12s ease;
  }
  .rail-item:hover { border-color: var(--border-strong); }
  .rail-item.active {
    border-color: var(--ink);
    box-shadow: 0 1px 4px rgba(24, 24, 27, 0.08);
  }
  .rail-item.pending {
    border-left: 3px solid var(--amber-ink);
  }
  .rail-item-title {
    font-weight: 600;
    font-size: 13.5px;
    color: var(--ink);
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 6px;
  }
  .rail-item-meta {
    font-size: 12px;
    color: var(--caption);
    margin-top: 3px;
  }
  .empty-note {
    background: var(--card);
    border: 1px dashed var(--border-strong);
    border-radius: 10px;
    padding: 12px;
    font-size: 12.5px;
    color: var(--muted);
  }

  /* Main Cards */
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px 20px;
    margin-bottom: 14px;
    box-shadow: 0 1px 2px rgba(24, 24, 27, 0.03);
  }
  .card.approval-focus {
    border-color: var(--amber-border);
    box-shadow: 0 2px 10px rgba(180, 83, 9, 0.06);
  }
  .row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
  }
  .section-header {
    margin-bottom: 14px;
  }
  .section-header h2 {
    margin: 0;
    font-size: 18px;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
  .muted { color: var(--muted); font-size: 12.5px; }
  .caption { color: var(--caption); font-size: 12px; }

  /* Readable Diffs */
  .change-block {
    margin-top: 12px;
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
    background: #fcfbf9;
  }
  .change-block-head {
    padding: 8px 12px;
    background: var(--stone);
    border-bottom: 1px solid var(--border);
    font-size: 12.5px;
    font-weight: 600;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  table.clean-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 12.5px;
    background: var(--card);
  }
  .clean-table th, .clean-table td {
    text-align: left;
    padding: 8px 12px;
    border-bottom: 1px solid #f0ede6;
    vertical-align: top;
  }
  .clean-table tr:last-child td { border-bottom: 0; }
  .clean-table th {
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--caption);
    background: #faf8f4;
  }
  .mono { font-family: var(--mono); font-size: 12px; }
  .diff-old {
    background: var(--red-bg);
    color: var(--red-ink);
    padding: 1px 6px;
    border-radius: 5px;
    text-decoration: line-through;
    font-family: var(--mono);
    font-size: 12px;
  }
  .diff-new {
    background: var(--green-bg);
    color: var(--green-ink);
    padding: 1px 6px;
    border-radius: 5px;
    font-family: var(--mono);
    font-size: 12px;
    font-weight: 600;
  }
  .cascade-group {
    margin-top: 12px;
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 14px;
    background: #fcfbf9;
  }
  .cascade-item {
    padding: 7px 10px;
    border-radius: 8px;
    margin-top: 6px;
    background: var(--card);
    border: 1px solid var(--border);
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    font-size: 12.5px;
  }
  .cascade-item.child {
    margin-left: 18px;
    border-left: 3px solid var(--border-strong);
  }
  .cascade-item.deleted { border-left: 3px solid var(--red-ink); }
  .cascade-item.inserted { border-left: 3px solid var(--green-ink); }
  .cascade-item.setnull { border-left: 3px solid var(--amber-ink); }

  details.tech-details {
    margin-top: 12px;
    font-size: 12px;
    color: var(--caption);
  }
  details.tech-details summary {
    cursor: pointer;
    user-select: none;
    font-weight: 500;
  }
  pre {
    background: var(--stone);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
    font-family: var(--mono);
    font-size: 12px;
    overflow-x: auto;
    color: var(--ink);
    margin: 8px 0 0;
  }

  /* Try It Live Grid */
  .try-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 14px;
    margin-bottom: 18px;
  }
  .try-card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 12px;
  }
  .try-card h3 { margin: 0 0 4px; font-size: 14.5px; }
  .try-actions { display: flex; gap: 8px; flex-wrap: wrap; }
  .result-banner {
    margin-top: 12px;
    padding: 12px 14px;
    border-radius: 10px;
    border: 1px solid var(--border);
    background: var(--stone);
    font-size: 13px;
  }
  .result-banner.ok { background: var(--green-bg); border-color: var(--green-border); color: var(--green-ink); }
  .result-banner.warn { background: var(--amber-bg); border-color: var(--amber-border); color: var(--amber-ink); }
  .result-banner.bad { background: var(--red-bg); border-color: var(--red-border); color: var(--red-ink); }

  .toast {
    position: fixed;
    bottom: 20px;
    right: 20px;
    padding: 12px 16px;
    border-radius: 10px;
    background: var(--card);
    border: 1px solid var(--border-strong);
    box-shadow: 0 8px 24px rgba(24, 24, 27, 0.12);
    max-width: 440px;
    display: none;
    z-index: 60;
    font-size: 13px;
  }
  @media (max-width: 920px) {
    .workspace { grid-template-columns: 1fr; }
    .try-grid { grid-template-columns: 1fr; }
    .header-inner { height: auto; padding: 12px 16px; flex-wrap: wrap; }
    .nav-tab { height: 36px; }
  }
</style>
</head>
<body>
<header>
  <div class="header-inner">
    <div class="brand">
      <div class="brand-mark" aria-hidden="true">
        <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round">
          <path d="M9 14 4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 0 11H11"/>
        </svg>
      </div>
      <div>
        <span class="brand-name">CtrlZ</span>
        <span class="brand-sub" id="dialect-sub">Safe Undo for AI Databases</span>
      </div>
    </div>

    <nav class="nav-tabs" aria-label="Primary sections">
      <button id="tab-timeline" class="nav-tab active" data-action="switch-tab" data-tab="timeline">Activity &amp; Undo</button>
      <button id="tab-tables" class="nav-tab" data-action="switch-tab" data-tab="tables">Live Database</button>
      <button id="tab-playground" class="nav-tab" data-action="switch-tab" data-tab="playground">Try It Live</button>
    </nav>

    <div class="header-controls">
      <span id="integrity-pill" class="badge">Checking journal...</span>
      <select id="conflict-policy" aria-label="Conflict policy when humans also edited rows">
        <option value="ABORT">If human edited: Stop safely (ABORT)</option>
        <option value="SKIP_CONFLICTS">If human edited: Skip those rows</option>
        <option value="FORCE">If human edited: Force restore</option>
      </select>
      <a href="/api/audit-export?format=html" target="_blank" style="text-decoration:none;border:1px solid var(--border-strong);background:var(--card);color:var(--ink);padding:6px 11px;border-radius:8px;font-size:13px;font-weight:500;">Audit Report</a>
      <button data-action="refresh">Refresh</button>
    </div>
  </div>
</header>

<div class="page">
  <div class="summary-strip">
    <div class="summary-text" id="summary-text">Loading live database protection status...</div>
    <div class="steps-inline">
      <span>1. Blocks unsafe SQL</span>
      <span>2. Snapshots linked rows</span>
      <span>3. One-click Undo</span>
    </div>
  </div>

  <div id="timeline-pane">
    <div class="workspace">
      <aside>
        <div class="rail-title">
          <span>Waiting for approval</span>
          <span id="pending-count-badge" class="badge">0</span>
        </div>
        <div id="plans-list"></div>

        <div class="rail-title">
          <span>Agent activity</span>
          <span id="runs-count-badge" class="badge">0</span>
        </div>
        <div id="runs-list"></div>
      </aside>

      <main id="run-detail">
        <div class="card muted">Select an approval item or agent run on the left to inspect changes and undo safely.</div>
      </main>
    </div>
  </div>

  <div id="tables-pane" style="display:none;">
    <div class="card" style="margin-bottom:16px;">
      <div class="row">
        <div>
          <strong>Live Database Tables</strong>
          <div class="muted">Real rows right now. Click <strong>Undo</strong> in Activity &amp; Undo, then open this tab to see deleted or changed rows return.</div>
        </div>
        <button data-action="refresh">Reload Rows</button>
      </div>
    </div>
    <div id="tables-container"><div class="muted">Loading tables...</div></div>
  </div>

  <div id="playground-pane" style="display:none;">
    <div class="try-grid">
      <div class="try-card">
        <div>
          <h3>1. Test the SQL Firewall</h3>
          <div class="muted">Simulate dangerous AI commands like dropping a table or wiping every row without a filter. CtrlZ blocks them cold.</div>
        </div>
        <div class="try-actions">
          <button data-action="quick-run" data-preset="drop">Try DROP TABLE</button>
          <button data-action="quick-run" data-preset="tautology">Try WHERE 1=1</button>
        </div>
      </div>
      <div class="try-card">
        <div>
          <h3>2. Test Human Approval</h3>
          <div class="muted">Run an update touching more than 2 rows. CtrlZ pauses it, previews the exact BEFORE &rarr; AFTER diff, and waits for you.</div>
        </div>
        <div class="try-actions">
          <button class="btn-primary" data-action="quick-run" data-preset="bulk">Try 3-Row Bulk Update</button>
        </div>
      </div>
      <div class="try-card">
        <div>
          <h3>3. Test Safe Write &amp; Undo</h3>
          <div class="muted">Insert a sample customer row, inspect the snapshot recorded in the hash-chained journal, and undo it in one click.</div>
        </div>
        <div class="try-actions">
          <button data-action="quick-run" data-preset="insert">Add Sample Customer</button>
        </div>
      </div>
    </div>

    <section class="card">
      <div class="row" style="margin-bottom:10px;">
        <div>
          <strong>Custom SQL Runner</strong>
          <div class="muted">Run any SQL query or simulate a dry-run without changing the database.</div>
        </div>
        <button class="btn-subtle" data-action="preset" data-preset="select">Load sample SELECT</button>
      </div>
      <textarea id="pg-sql" placeholder="Type any SQL query to test through CtrlZ...">SELECT id, name, tier, balance_cents FROM customers ORDER BY id;</textarea>
      <div class="row" style="margin-top:10px;">
        <div class="row">
          <label class="muted" for="pg-run-id">Run label:</label>
          <input id="pg-run-id" type="text" value="playground_live" />
        </div>
        <div class="row">
          <button data-action="pg-dry-run">Dry-Run Only (Preview)</button>
          <button class="btn-primary" data-action="pg-execute">Run Through CtrlZ</button>
        </div>
      </div>
      <div id="pg-output" class="result-banner" style="display:none;"></div>
    </section>
  </div>
</div>

<div id="toast" class="toast"></div>
<script>
let viewMode = null; // 'run' | 'plan'
let mainTab = 'timeline';
let selectedRun = null;
let selectedPlanToken = null;
let cachedPlans = [];

const PRESETS = {
  drop: 'DROP TABLE customers;',
  tautology: 'DELETE FROM customers WHERE 1=1;',
  cte: 'WITH d AS (DELETE FROM customers WHERE id=1 RETURNING *) SELECT * FROM d;',
  bulk: "UPDATE customers SET tier = 'ENTERPRISE' WHERE id IN (2, 3, 4);",
  insert: "INSERT INTO customers VALUES (99, 'Demo Startup', 'PRO', 50000);",
  select: 'SELECT id, name, tier, balance_cents FROM customers ORDER BY id;'
};

function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtScalar(v) {
  if (v === null || v === undefined) return 'NULL';
  if (typeof v === 'object') return JSON.stringify(v);
  return String(v);
}

function summarizeRow(row) {
  if (!row) return '';
  const preferred = ['name', 'tier', 'sku', 'total_cents', 'status', 'note', 'balance_cents'];
  const parts = [];
  for (const k of preferred) {
    if (row[k] !== undefined) parts.push(k + ': ' + fmtScalar(row[k]));
  }
  if (!parts.length) {
    for (const [k, v] of Object.entries(row).slice(0, 4)) {
      parts.push(k + ': ' + fmtScalar(v));
    }
  }
  return parts.join(' · ');
}

function showToast(msg, ok = true, showDbLink = false) {
  const el = document.getElementById('toast');
  const link = showDbLink ? ' <button class="btn-subtle" data-action="switch-tab" data-tab="tables">View Live Database &rarr;</button>' : '';
  el.innerHTML = '<span>' + escapeHtml(msg) + '</span>' + link;
  el.style.borderColor = ok ? '#15803d' : '#b91c1c';
  el.style.display = 'flex';
  el.style.alignItems = 'center';
  el.style.justifyContent = 'space-between';
  el.style.gap = '10px';
  setTimeout(() => { el.style.display = 'none'; }, 5500);
}

function describeAction(a) {
  const casc = a.cascade_rows > 0 ? ` (+ ${a.cascade_rows} linked cascade row${a.cascade_rows === 1 ? '' : 's'})` : '';
  if (a.operation === 'DELETE') return `Deleted row(s) in ${a.target_table || 'table'}${casc}`;
  if (a.operation === 'UPDATE') return `Updated ${a.affected_rows} row${a.affected_rows === 1 ? '' : 's'} in ${a.target_table || 'table'}`;
  if (a.operation === 'INSERT') return `Added ${a.affected_rows} row${a.affected_rows === 1 ? '' : 's'} to ${a.target_table || 'table'}`;
  return `${a.operation} on ${a.target_table || 'table'}`;
}

function renderDiffs(changes) {
  if (!changes || !changes.length) return '';
  const updates = changes.filter(c => c.op === 'UPDATE');
  const others = changes.filter(c => c.op !== 'UPDATE');
  let html = '';

  if (updates.length) {
    html += `<div class="change-block">
      <div class="change-block-head"><span>Field Changes (${updates.length} row${updates.length === 1 ? '' : 's'})</span><span class="caption">Exact snapshot captured</span></div>
      <table class="clean-table">
        <thead><tr><th>Record</th><th>Column</th><th>Before &rarr; After</th></tr></thead>
        <tbody>`;
    for (const c of updates.slice(0, 8)) {
      const before = c.before || {};
      const after = c.after || {};
      const keys = Object.keys(after).filter(k => JSON.stringify(before[k]) !== JSON.stringify(after[k]));
      const label = (after.name || before.name || c.table) + ' (PK ' + Object.values(c.pk || {}).join(', ') + ')';
      const colsToShow = keys.length ? keys : Object.keys(after).slice(0, 3);
      colsToShow.forEach((k, idx) => {
        html += `<tr>
          <td>${idx === 0 ? '<strong>' + escapeHtml(label) + '</strong>' : ''}</td>
          <td class="mono">${escapeHtml(k)}</td>
          <td><span class="diff-old">${escapeHtml(fmtScalar(before[k]))}</span> &rarr; <span class="diff-new">${escapeHtml(fmtScalar(after[k]))}</span></td>
        </tr>`;
      });
    }
    html += '</tbody></table></div>';
  }

  if (others.length) {
    const direct = others.filter(c => c.cascade_depth === 0);
    const linked = others.filter(c => c.cascade_depth > 0);
    html += `<div class="cascade-group">
      <div class="row" style="margin-bottom:4px;">
        <strong>Affected Rows (${others.length})</strong>
        <span class="caption">${linked.length ? 'Includes ' + linked.length + ' automatically linked child row(s)' : 'Single-table snapshot'}</span>
      </div>`;
    for (const c of others.slice(0, 10)) {
      const isChild = c.cascade_depth > 0;
      const isInsert = c.op === 'INSERT';
      const isSetNull = c.op === 'CASCADE_SET_NULL';
      const cls = isInsert ? 'inserted' : (isSetNull ? 'setnull' : 'deleted');
      const pkTxt = Object.entries(c.pk || {}).map(([k, v]) => `${k}=${v}`).join(', ');
      let detail = '';
      if (isSetNull) {
        const cols = (c.set_null_columns || []).map(col => `${col}: ${fmtScalar((c.before || {})[col])} -> NULL`).join(', ');
        detail = 'FK unlinked (' + cols + ')';
      } else {
        detail = summarizeRow(isInsert ? c.after : c.before);
      }
      const badgeText = isInsert ? 'Added' : (isSetNull ? 'Link cleared (SET NULL)' : (isChild ? 'Cascaded delete' : 'Deleted'));
      const badgeCls = isInsert ? 'ok' : (isSetNull ? 'warn' : 'bad');
      html += `<div class="cascade-item ${cls}${isChild ? ' child' : ''}">
        <div><strong>${escapeHtml(c.table)}</strong> <span class="mono">(${escapeHtml(pkTxt)})</span><div class="caption">${escapeHtml(detail)}</div></div>
        <span class="badge ${badgeCls}">${escapeHtml(badgeText)}</span>
      </div>`;
    }
    if (others.length > 10) {
      html += `<div class="caption" style="margin-top:6px;">...and ${others.length - 10} more row(s).</div>`;
    }
    html += '</div>';
  }
  return html;
}

function renderTables(tables) {
  const container = document.getElementById('tables-container');
  const names = Object.keys(tables || {});
  if (!names.length) {
    container.innerHTML = '<div class="card muted">No tables found in database.</div>';
    return;
  }
  let html = '';
  for (const name of names) {
    const info = tables[name];
    const rows = info.rows || [];
    const cols = info.columns || (rows[0] ? Object.keys(rows[0]) : []);
    html += `<div class="card" style="padding:0; overflow:hidden;">
      <div class="change-block-head" style="padding:11px 16px;">
        <span>${escapeHtml(name)}</span>
        <span class="caption">${rows.length} row${rows.length === 1 ? '' : 's'}</span>
      </div>`;
    if (!rows.length) {
      html += '<div class="muted" style="padding:14px 16px;">Table is currently empty.</div></div>';
      continue;
    }
    html += `<table class="clean-table"><thead><tr>${cols.map(col => `<th>${escapeHtml(col)}</th>`).join('')}</tr></thead><tbody>`;
    for (const row of rows) {
      html += `<tr>${cols.map(col => `<td class="mono">${escapeHtml(fmtScalar(row[col]))}</td>`).join('')}</tr>`;
    }
    html += '</tbody></table></div>';
  }
  container.innerHTML = html;
}

async function refreshAll() {
  const [hRes, vRes, pRes, rRes, tRes] = await Promise.all([
    fetch('/api/health'),
    fetch('/api/verify'),
    fetch('/api/plans'),
    fetch('/api/runs'),
    fetch('/api/tables')
  ]);
  const health = await hRes.json();
  const v = await vRes.json();
  const plans = await pRes.json();
  const runs = await rRes.json();
  const tables = await tRes.json();
  cachedPlans = plans;

  document.getElementById('dialect-sub').textContent = `Safe Undo for ${health.dialect.toUpperCase()} & AI Agents`;
  const pill = document.getElementById('integrity-pill');
  pill.textContent = v.ok ? 'Journal verified ✓' : `Journal tampered (${v.errors.length})`;
  pill.className = 'badge ' + (v.ok ? 'ok' : 'bad');

  const tableNames = Object.keys(tables);
  const totalWrites = runs.reduce((acc, r) => acc + (r.write_count || 0), 0);
  const totalUndone = runs.reduce((acc, r) => acc + (r.rolled_back_count || 0), 0);
  const activeWrites = Math.max(0, totalWrites - totalUndone);
  document.getElementById('summary-text').innerHTML =
    `Watching <strong>${tableNames.length}</strong> table${tableNames.length === 1 ? '' : 's'} · ` +
    `<strong>${plans.length}</strong> waiting for approval · ` +
    `<strong>${activeWrites}</strong> undoable change${activeWrites === 1 ? '' : 's'} (${totalUndone} already undone).`;

  document.getElementById('pending-count-badge').textContent = String(plans.length);
  document.getElementById('runs-count-badge').textContent = String(runs.length);
  renderTables(tables);

  const plansList = document.getElementById('plans-list');
  plansList.innerHTML = '';
  if (!plans.length) {
    plansList.innerHTML = '<div class="empty-note">Nothing waiting right now. <button class="btn-subtle" data-action="switch-tab" data-tab="playground" style="padding:0;text-decoration:underline;">Test a bulk edit &rarr;</button></div>';
  } else {
    for (const p of plans) {
      const div = document.createElement('div');
      div.className = 'rail-item pending' + (viewMode === 'plan' && p.token === selectedPlanToken ? ' active' : '');
      div.dataset.action = 'select-plan';
      div.dataset.token = p.token;
      div.innerHTML = `
        <div class="rail-item-title">
          <span>${escapeHtml(p.plan.operation)} &middot; ${escapeHtml(p.plan.target_table || 'table')}</span>
          <span class="badge warn">${p.plan.total_rows_affected} rows</span>
        </div>
        <div class="rail-item-meta">${escapeHtml(p.run_id)} &middot; Needs your OK</div>
      `;
      plansList.appendChild(div);
    }
  }

  const list = document.getElementById('runs-list');
  list.innerHTML = '';
  if (!runs.length) {
    list.innerHTML = '<div class="empty-note">No agent activity recorded yet.</div>';
  } else {
    for (const r of runs) {
      const undoneAll = r.write_count > 0 && r.rolled_back_count >= r.write_count;
      const statusText = r.write_count === 0 ? 'Pending' : (undoneAll ? 'Undone' : 'Active');
      const badgeCls = r.write_count === 0 ? 'warn' : (undoneAll ? 'undo' : 'ok');
      const div = document.createElement('div');
      div.className = 'rail-item' + (viewMode === 'run' && r.run_id === selectedRun ? ' active' : '');
      div.dataset.action = 'select-run';
      div.dataset.run = r.run_id;
      div.innerHTML = `
        <div class="rail-item-title">
          <span>${escapeHtml(r.run_id)}</span>
          <span class="badge ${badgeCls}">${escapeHtml(statusText)}</span>
        </div>
        <div class="rail-item-meta">${r.write_count} ${r.write_count === 1 ? 'change' : 'changes'} &middot; ${r.total_affected_rows} ${r.total_affected_rows === 1 ? 'row' : 'rows'} touched</div>
      `;
      list.appendChild(div);
    }
  }

  if (viewMode === 'plan' && plans.some(p => p.token === selectedPlanToken)) {
    renderSelectedPlan();
    return;
  }
  if (viewMode === 'run' && runs.some(r => r.run_id === selectedRun)) {
    await loadRun(selectedRun);
    return;
  }
  if (plans.length > 0) {
    viewMode = 'plan';
    selectedPlanToken = plans[0].token;
    refreshSelectionHighlight();
    renderSelectedPlan();
  } else if (runs.length > 0) {
    viewMode = 'run';
    selectedRun = runs[0].run_id;
    refreshSelectionHighlight();
    await loadRun(selectedRun);
  }
}

function refreshSelectionHighlight() {
  document.querySelectorAll('[data-action="select-plan"]').forEach(el => {
    el.classList.toggle('active', viewMode === 'plan' && el.dataset.token === selectedPlanToken);
  });
  document.querySelectorAll('[data-action="select-run"]').forEach(el => {
    el.classList.toggle('active', viewMode === 'run' && el.dataset.run === selectedRun);
  });
}

function setTab(tab) {
  mainTab = tab;
  document.getElementById('tab-timeline').classList.toggle('active', tab === 'timeline');
  document.getElementById('tab-tables').classList.toggle('active', tab === 'tables');
  document.getElementById('tab-playground').classList.toggle('active', tab === 'playground');
  document.getElementById('timeline-pane').style.display = tab === 'timeline' ? 'block' : 'none';
  document.getElementById('tables-pane').style.display = tab === 'tables' ? 'block' : 'none';
  document.getElementById('playground-pane').style.display = tab === 'playground' ? 'block' : 'none';
}

function renderSelectedPlan() {
  const p = cachedPlans.find(item => item.token === selectedPlanToken);
  if (!p) return;
  const main = document.getElementById('run-detail');
  main.innerHTML = `
    <div class="card approval-focus">
      <div class="row section-header">
        <div>
          <h2>Review paused change: ${escapeHtml(p.plan.operation)} on ${escapeHtml(p.plan.target_table || 'table')}</h2>
          <div class="muted">Run <strong>${escapeHtml(p.run_id)}</strong> &middot; Affects ${p.plan.total_rows_affected} row(s) (${p.plan.cascade_rows_affected} linked) &middot; Nothing has changed yet.</div>
        </div>
        <div class="row">
          <button class="btn-reject" data-action="reject-plan" data-token="${escapeHtml(p.token)}">Reject</button>
          <button class="btn-approve" data-action="approve-plan" data-token="${escapeHtml(p.token)}">Approve &amp; run</button>
        </div>
      </div>
      ${renderDiffs(p.plan.changes)}
      <details class="tech-details">
        <summary>View raw SQL &amp; approval token</summary>
        <pre>${escapeHtml(p.sql)}</pre>
        <div class="caption" style="margin-top:6px;">Token: <span class="mono">${escapeHtml(p.token)}</span> &middot; Expires: ${escapeHtml(p.expires_at)}</div>
      </details>
    </div>
  `;
}

async function loadRun(runId) {
  const res = await fetch('/api/runs/' + encodeURIComponent(runId));
  const actions = await res.json();
  const main = document.getElementById('run-detail');
  const activeCount = actions.filter(a => a.status === 'EXECUTED').length;

  let html = `<div class="row section-header">
    <div>
      <h2>${escapeHtml(runId)}</h2>
      <div class="muted">${actions.length} logged change(s) &middot; ${activeCount} currently active</div>
    </div>
    <button class="btn-primary" ${activeCount === 0 ? 'disabled' : ''} data-action="undo-run" data-run="${escapeHtml(runId)}">Undo all steps (${activeCount})</button>
  </div>`;

  if (!actions.length) {
    html += '<div class="card muted">This run has a pending change waiting for your approval above before execution.</div>';
  }

  for (const a of actions) {
    const rb = a.status !== 'EXECUTED';
    const statusLabel = rb ? 'Undone' : 'Active in DB';
    html += `<div class="card">
      <div class="row">
        <div>
          <strong>#${a.seq} &middot; ${escapeHtml(describeAction(a))}</strong>
          <div class="caption" style="margin-top:2px;">
            <span class="badge ${rb ? 'undo' : 'ok'}">${statusLabel}</span>
            &nbsp;Risk: ${escapeHtml(a.risk)}
          </div>
        </div>
        <div class="row">
          <button class="btn-subtle" data-action="rewind-to" data-run="${escapeHtml(runId)}" data-seq="${a.seq}">Undo steps after this</button>
          <button class="btn-primary" ${rb ? 'disabled' : ''} data-action="undo-action" data-id="${escapeHtml(a.action_id)}">${rb ? 'Already undone' : 'Undo this step'}</button>
        </div>
      </div>
      ${renderDiffs(a.changes)}
      <details class="tech-details">
        <summary>View raw SQL &amp; integrity hash</summary>
        <pre>${escapeHtml(a.sql)}</pre>
        <div class="caption" style="margin-top:6px;">Action ID: <span class="mono">${escapeHtml(a.action_id)}</span> &middot; Hash: <span class="mono">${escapeHtml(a.entry_hash.slice(0, 16))}...</span></div>
      </details>
    </div>`;
  }
  main.innerHTML = html;
}

async function runSqlQuery(sql, runId, dryRun) {
  const r = await fetch('/api/execute', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({sql, run_id: runId, dry_run: dryRun})
  });
  const d = await r.json();
  const out = document.getElementById('pg-output');
  out.style.display = 'block';
  const cls = (d.status === 'EXECUTED' || d.status === 'READ_OK')
    ? 'ok'
    : ((d.status === 'NEEDS_APPROVAL' || d.status === 'DRY_RUN_ONLY') ? 'warn' : 'bad');
  out.className = 'result-banner ' + cls;

  const friendlyTitle = d.status === 'DENIED'
    ? 'Blocked safely by CtrlZ Firewall'
    : (d.status === 'NEEDS_APPROVAL'
      ? 'Paused for your approval'
      : (d.status === 'EXECUTED' ? 'Executed and snapshotted' : d.status));

  let body = `<div><strong>${escapeHtml(friendlyTitle)}</strong> (${escapeHtml(d.operation)})</div>`;
  if (d.message) body += `<div style="margin-top:4px;">${escapeHtml(d.message)}</div>`;
  if (d.rows && d.rows.length) body += `<pre>${escapeHtml(JSON.stringify(d.rows.slice(0, 10), null, 2))}</pre>`;
  out.innerHTML = body;

  if (d.status === 'NEEDS_APPROVAL' || d.status === 'DRY_RUN_ONLY') {
    viewMode = 'plan';
    selectedPlanToken = d.plan ? d.plan.plan_token : null;
    setTab('timeline');
  } else if (d.status === 'EXECUTED') {
    viewMode = 'run';
    selectedRun = d.run_id;
    setTab('timeline');
  }
  await refreshAll();
}

document.addEventListener('click', async (ev) => {
  const target = ev.target.closest('[data-action]');
  if (!target) return;
  const act = target.dataset.action;
  const policy = document.getElementById('conflict-policy').value;

  if (act === 'refresh') {
    await refreshAll();
  } else if (act === 'switch-tab') {
    setTab(target.dataset.tab);
  } else if (act === 'preset') {
    document.getElementById('pg-sql').value = PRESETS[target.dataset.preset] || '';
  } else if (act === 'quick-run') {
    const sql = PRESETS[target.dataset.preset] || '';
    document.getElementById('pg-sql').value = sql;
    await runSqlQuery(sql, 'playground_live', false);
  } else if (act === 'pg-dry-run') {
    await runSqlQuery(
      document.getElementById('pg-sql').value,
      document.getElementById('pg-run-id').value.trim() || 'playground_live',
      true
    );
  } else if (act === 'pg-execute') {
    await runSqlQuery(
      document.getElementById('pg-sql').value,
      document.getElementById('pg-run-id').value.trim() || 'playground_live',
      false
    );
  } else if (act === 'select-plan') {
    viewMode = 'plan';
    selectedPlanToken = target.dataset.token;
    setTab('timeline');
    await refreshAll();
  } else if (act === 'select-run') {
    viewMode = 'run';
    selectedRun = target.dataset.run;
    setTab('timeline');
    await refreshAll();
  } else if (act === 'approve-plan') {
    const r = await fetch('/api/plans/' + encodeURIComponent(target.dataset.token) + '/approve', {method: 'POST'});
    const d = await r.json();
    showToast(d.message || d.status, d.status === 'EXECUTED', d.status === 'EXECUTED');
    if (d.status === 'EXECUTED') {
      viewMode = 'run';
      selectedRun = d.run_id;
    }
    await refreshAll();
  } else if (act === 'reject-plan') {
    const r = await fetch('/api/plans/' + encodeURIComponent(target.dataset.token) + '/reject', {method: 'POST'});
    const d = await r.json();
    showToast(d.message || d.status, d.status === 'REJECTED');
    viewMode = null;
    await refreshAll();
  } else if (act === 'undo-action') {
    const r = await fetch('/api/undo/action/' + encodeURIComponent(target.dataset.id), {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({conflict_policy: policy})
    });
    const d = await r.json();
    showToast(d.message || d.status, d.status === 'ROLLED_BACK', d.status === 'ROLLED_BACK');
    await refreshAll();
  } else if (act === 'undo-run') {
    const r = await fetch('/api/undo/run/' + encodeURIComponent(target.dataset.run), {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({conflict_policy: policy})
    });
    const d = await r.json();
    showToast(d.message || d.status, d.status === 'ROLLED_BACK', d.status === 'ROLLED_BACK');
    await refreshAll();
  } else if (act === 'rewind-to') {
    const seq = Number(target.dataset.seq);
    const r = await fetch('/api/rewind/' + encodeURIComponent(target.dataset.run) + '/' + seq, {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({conflict_policy: policy})
    });
    const d = await r.json();
    showToast(d.message || d.status, d.status === 'ROLLED_BACK', d.status === 'ROLLED_BACK');
    await refreshAll();
  }
});

refreshAll();
</script>
</body>
</html>
"""


class UndoRequest(BaseModel):
    conflict_policy: Literal["ABORT", "SKIP_CONFLICTS", "FORCE"] = "ABORT"


class ExecuteRequest(BaseModel):
    sql: str
    run_id: str | None = None
    dry_run: bool = False


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def create_app(engine: CtrlZEngine) -> FastAPI:
    app = FastAPI(title="CtrlZ Control Plane", version=__version__)

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> str:
        return _DASHBOARD_HTML

    @app.get("/api/health")
    def health():
        return {"status": "ok", "dialect": engine.connector.dialect, "version": __version__}

    @app.get("/api/verify")
    def verify_journal():
        ok, errors = engine.journal.verify_integrity()
        return {"ok": ok, "errors": errors}

    @app.get("/api/inventory")
    def connector_inventory(limit: int = 200):
        return {
            "inventory": [e.model_dump() for e in engine.journal.get_connector_inventory()],
            "access_events": [e.model_dump() for e in engine.journal.list_access_events(limit=limit)],
        }

    @app.get("/api/audit-export")
    def audit_export(format: Literal["html", "csv", "json"] = "html", org: str = "Self-Hosted Organization"):
        if format == "json":
            return JSONResponse(content=build_audit_bundle(engine.journal, organization=org))
        content = export_audit_report(engine.journal, fmt=format, organization=org)
        if format == "csv":
            return Response(
                content=content,
                media_type="text/csv; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="ctrlz-audit-report.csv"'},
            )
        return HTMLResponse(content=content)

    @app.get("/api/tables")
    def list_tables():
        schema = engine.connector.introspect_schema()
        out: dict[str, dict[str, Any]] = {}
        for tname in list(schema.keys())[:12]:
            meta = schema[tname]
            qtable = (
                f"{_quote_ident(meta.schema_name)}.{_quote_ident(tname)}"
                if engine.connector.dialect == "postgres" and meta.schema_name
                else _quote_ident(tname)
            )
            rows = engine.connector.execute_read(f"SELECT * FROM {qtable} LIMIT 50")
            out[tname] = {"columns": meta.columns, "rows": rows}
        return JSONResponse(content=json.loads(json.dumps(out, default=str)))

    @app.get("/api/runs")
    def list_runs(limit: int = 50):
        return [r.model_dump() for r in engine.journal.list_runs(limit=limit)]

    @app.get("/api/runs/{run_id}")
    def get_run(run_id: str):
        actions = engine.journal.get_run_actions(run_id, include_rolled_back=True)
        return [a.model_dump() for a in actions]

    @app.get("/api/plans")
    def list_plans(include_closed: bool = False, limit: int = 50):
        plans = engine.journal.list_pending_plans(limit=limit, include_closed=include_closed)
        return [p.model_dump() for p in plans]

    @app.post("/api/plans/{token}/approve")
    def approve_plan(token: str):
        res = engine.approve(token)
        if res.status == "DENIED" and "Unknown" in res.message:
            raise HTTPException(status_code=404, detail=res.message)
        return res.model_dump()

    @app.post("/api/plans/{token}/reject")
    def reject_plan(token: str):
        res = engine.reject_plan(token)
        if res["status"] != "REJECTED":
            code = 404 if "Unknown" in res["message"] else 409
            raise HTTPException(status_code=code, detail=res["message"])
        return res

    @app.post("/api/execute")
    def execute_sql(body: ExecuteRequest):
        res = engine.execute(
            body.sql,
            run_id=body.run_id or "playground",
            force_dry_run=body.dry_run,
        )
        return res.model_dump()

    @app.post("/api/undo/action/{action_id}")
    def undo_action(action_id: str, body: UndoRequest | None = None):
        policy = ConflictPolicy((body.conflict_policy if body else "ABORT"))
        res = engine.undo_action(action_id, conflict_policy=policy)
        if res.status == "NOT_FOUND":
            raise HTTPException(status_code=404, detail=res.message)
        return res.model_dump()

    @app.post("/api/undo/run/{run_id}")
    def undo_run(run_id: str, body: UndoRequest | None = None):
        policy = ConflictPolicy((body.conflict_policy if body else "ABORT"))
        res = engine.undo_run(run_id, conflict_policy=policy)
        if res.status == "NOT_FOUND":
            raise HTTPException(status_code=404, detail=res.message)
        return res.model_dump()

    @app.post("/api/rewind/{run_id}/{step_seq}")
    def rewind_to_step(run_id: str, step_seq: int, body: UndoRequest | None = None):
        policy = ConflictPolicy((body.conflict_policy if body else "ABORT"))
        res = engine.rewind_to(run_id, step_seq, conflict_policy=policy)
        if res.status == "NOT_FOUND":
            raise HTTPException(status_code=404, detail=res.message)
        return res.model_dump()

    return app
