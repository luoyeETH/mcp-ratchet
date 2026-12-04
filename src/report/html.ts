import type { AuditReport, SecuritySeverity } from "../types.js";

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function severityClass(sev: SecuritySeverity): string {
  return `sev-${sev.toLowerCase()}`;
}

/**
 * Generates a self-contained, zero-CDN, dark-mode interactive HTML audit report.
 * All dynamic server metadata is strictly HTML-escaped to prevent XSS from
 * poisoned MCP tool descriptions.
 */
export function generateHtmlReport(report: AuditReport): string {
  const server = report.snapshot.server;
  const sec = report.security;
  const budget = report.budget;
  const diff = report.diff;
  const fuzz = report.fuzz;
  const maxToolTokens = Math.max(1, ...budget.tools.map((t) => t.totalTokens));

  const findingsRows =
    sec.findings.length === 0
      ? `<tr><td colspan="4" class="empty-cell">No security findings detected across ${sec.scannedEntities.tools} tools, ${sec.scannedEntities.resources} resources, and ${sec.scannedEntities.prompts} prompts.</td></tr>`
      : sec.findings
          .map(
            (f) => `<tr data-severity="${escapeHtml(f.severity)}" data-search="${escapeHtml(
              `${f.ruleId} ${f.location} ${f.message} ${f.evidence} ${f.decodedPayload ?? ""}`.toLowerCase()
            )}">
              <td><span class="badge ${severityClass(f.severity)}">${escapeHtml(f.severity)}</span></td>
              <td class="mono">${escapeHtml(f.ruleId)}</td>
              <td class="mono">${escapeHtml(f.location)}</td>
              <td>
                <div class="finding-msg">${escapeHtml(f.message)}</div>
                ${
                  f.decodedPayload
                    ? `<div class="decoded-box"><strong>Decoded Hidden Payload:</strong> <code>${escapeHtml(f.decodedPayload)}</code></div>`
                    : `<div class="evidence-line"><code>${escapeHtml(f.evidence)}</code></div>`
                }
                <div class="remediation-line">${escapeHtml(f.remediation)}</div>
              </td>
            </tr>`
          )
          .join("\n");

  const toolBarsHtml = budget.tools
    .map((t) => {
      const descPct = (t.descriptionTokens / maxToolTokens) * 100;
      const schemaPct = (t.schemaTokens / maxToolTokens) * 100;
      const namePct = (t.nameTokens / maxToolTokens) * 100;
      return `<tr>
        <td class="mono">${escapeHtml(t.name)}${
          t.exceedsToolBudget ? ' <span class="badge sev-high">OVER</span>' : ""
        }</td>
        <td class="num">${t.totalTokens}</td>
        <td class="num">${t.descriptionTokens}</td>
        <td class="num">${t.schemaTokens}</td>
        <td class="num">${t.sharePercent.toFixed(1)}%</td>
        <td class="bar-cell">
          <div class="stacked-bar" title="name=${t.nameTokens}, desc=${t.descriptionTokens}, schema=${t.schemaTokens}">
            <span class="seg-name" style="width:${namePct.toFixed(2)}%"></span>
            <span class="seg-desc" style="width:${descPct.toFixed(2)}%"></span>
            <span class="seg-schema" style="width:${schemaPct.toFixed(2)}%"></span>
          </div>
        </td>
      </tr>`;
    })
    .join("\n");

  const ambiguityHtml =
    budget.ambiguousPairs.length === 0
      ? `<p class="muted">No confusable or overlapping tool pairs detected.</p>`
      : `<table class="data-table">
          <thead><tr><th>Tool A</th><th>Tool B</th><th>Combined</th><th>Breakdown</th><th>Reason</th></tr></thead>
          <tbody>
            ${budget.ambiguousPairs
              .map(
                (p) => `<tr>
                  <td class="mono">${escapeHtml(p.toolA)}</td>
                  <td class="mono">${escapeHtml(p.toolB)}</td>
                  <td class="num"><strong>${(p.combinedScore * 100).toFixed(0)}%</strong></td>
                  <td class="mono">name=${(p.nameSimilarity * 100).toFixed(0)}% desc=${(p.descriptionSimilarity * 100).toFixed(0)}% schema=${(p.schemaOverlap * 100).toFixed(0)}%</td>
                  <td>${escapeHtml(p.reason)}${
                    p.sharedKeywords.length > 0
                      ? ` <span class="muted">(${escapeHtml(p.sharedKeywords.join(", "))})</span>`
                      : ""
                  }</td>
                </tr>`
              )
              .join("\n")}
          </tbody>
        </table>`;

  const diffSectionHtml = diff
    ? `<section class="panel">
        <div class="panel-header">
          <h2>Contract Lockfile Diff</h2>
          <span class="meta">Recommended SemVer bump: <code>${escapeHtml(diff.recommendedBump)}</code> · ${diff.counts.BREAKING} breaking · ${diff.counts.SUSPICIOUS} suspicious · ${diff.counts.MINOR} minor · ${diff.counts.PATCH} patch</span>
        </div>
        ${
          diff.changes.length === 0
            ? `<p class="ok-line">Lockfile matches baseline exactly (${escapeHtml(diff.currentServer.serverHash)}).</p>`
            : `<table class="data-table">
                <thead><tr><th>Severity</th><th>Code</th><th>Path</th><th>Message</th></tr></thead>
                <tbody>
                  ${diff.changes
                    .map(
                      (c) => `<tr>
                        <td><span class="badge diff-${c.severity.toLowerCase()}">${escapeHtml(c.severity)}</span></td>
                        <td class="mono">${escapeHtml(c.code)}</td>
                        <td class="mono">${escapeHtml(c.path)}</td>
                        <td>${escapeHtml(c.message)}</td>
                      </tr>`
                    )
                    .join("\n")}
                </tbody>
              </table>`
        }
      </section>`
    : "";

  const fuzzSectionHtml = fuzz
    ? `<section class="panel">
        <div class="panel-header">
          <h2>Schema Boundary Fuzzer</h2>
          <span class="meta">${fuzz.passedCases}/${fuzz.totalCases} passed · ${fuzz.countsByOutcome.crash} crash · ${fuzz.countsByOutcome.timeout} timeout · ${fuzz.countsByOutcome["validation-bypass"]} validation-bypass · seed=${fuzz.seed}</span>
        </div>
        <table class="data-table">
          <thead><tr><th>Outcome</th><th>Tool</th><th>Category</th><th>Case</th><th>Detail</th></tr></thead>
          <tbody>
            ${fuzz.results
              .map(
                (r) => `<tr>
                  <td><span class="badge ${r.outcome === "pass" ? "badge-pass" : "sev-critical"}">${escapeHtml(r.outcome.toUpperCase())}</span></td>
                  <td class="mono">${escapeHtml(r.tool)}</td>
                  <td class="mono">${escapeHtml(r.category)}</td>
                  <td>${escapeHtml(r.caseLabel)}</td>
                  <td class="muted">${escapeHtml(r.detail)}</td>
                </tr>`
              )
              .join("\n")}
          </tbody>
        </table>
      </section>`
    : "";

  const failureBanner =
    report.failureReasons.length > 0
      ? `<section class="panel failure-panel">
          <h2>CI Gate Failures</h2>
          <ul>${report.failureReasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>
        </section>`
      : "";

  const inventoryRows = Object.values(report.snapshot.tools)
    .map(
      (t) => `<tr>
        <td class="mono">${escapeHtml(t.name)}</td>
        <td class="mono small">${escapeHtml(t.hashes.schemaHash.slice(0, 19))}</td>
        <td class="mono small">${escapeHtml(t.hashes.descriptionHash.slice(0, 19))}</td>
        <td class="mono small">${escapeHtml(t.hashes.combinedHash.slice(0, 19))}</td>
        <td class="muted">${escapeHtml(t.description.slice(0, 140))}${t.description.length > 140 ? "…" : ""}</td>
      </tr>`
    )
    .join("\n");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>mcp-ratchet Audit — ${escapeHtml(server.name)}@${escapeHtml(server.version)}</title>
<style>
  :root {
    --bg: #0a0e14;
    --surface: #111722;
    --surface-2: #172030;
    --border: #233044;
    --text: #e6edf3;
    --muted: #8b9bb4;
    --accent: #38bdf8;
    --pass: #22c55e;
    --warn: #f59e0b;
    --high: #f97316;
    --crit: #ef4444;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.5;
    padding: 28px 24px 64px;
  }
  .container { max-width: 1200px; margin: 0 auto; }
  header.hero {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    padding-bottom: 20px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 24px;
  }
  .title-block h1 { margin: 0; font-size: 22px; letter-spacing: -0.02em; }
  .title-block .sub { color: var(--muted); font-size: 13px; margin-top: 4px; font-family: var(--mono); }
  .verdict-pill {
    font-family: var(--mono);
    font-weight: 700;
    font-size: 14px;
    padding: 8px 16px;
    border-radius: 6px;
    letter-spacing: 0.06em;
  }
  .verdict-pass { background: rgba(34, 197, 94, 0.14); color: var(--pass); border: 1px solid rgba(34, 197, 94, 0.45); }
  .verdict-fail { background: rgba(239, 68, 68, 0.16); color: var(--crit); border: 1px solid rgba(239, 68, 68, 0.5); }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 14px;
    margin-bottom: 24px;
  }
  .kpi {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
  }
  .kpi .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
  .kpi .value { font-size: 26px; font-weight: 700; font-family: var(--mono); margin-top: 6px; }
  .kpi .detail { font-size: 12px; color: var(--muted); margin-top: 4px; }
  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 18px 20px;
    margin-bottom: 20px;
  }
  .failure-panel { border-color: rgba(239, 68, 68, 0.5); background: rgba(239, 68, 68, 0.06); }
  .failure-panel ul { margin: 8px 0 0; padding-left: 20px; color: #fca5a5; }
  .panel-header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: 12px;
    margin-bottom: 14px;
  }
  .panel h2 { margin: 0; font-size: 16px; letter-spacing: -0.01em; }
  .meta { font-size: 12px; color: var(--muted); }
  .filter-bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; }
  .filter-btn {
    background: var(--surface-2);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 5px 10px;
    border-radius: 5px;
    font-family: var(--mono);
    font-size: 12px;
    cursor: pointer;
  }
  .filter-btn.active { border-color: var(--accent); color: var(--accent); }
  .search-input {
    margin-left: auto;
    background: var(--bg);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 6px 10px;
    border-radius: 5px;
    font-size: 12px;
    min-width: 220px;
  }
  .data-table { width: 100%; border-collapse: collapse; font-size: 13px; }
  .data-table th {
    text-align: left;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--muted);
    padding: 8px 10px;
    border-bottom: 1px solid var(--border);
  }
  .data-table td {
    padding: 10px;
    border-bottom: 1px solid rgba(35, 48, 68, 0.55);
    vertical-align: top;
  }
  .data-table tr:last-child td { border-bottom: none; }
  .mono { font-family: var(--mono); }
  .small { font-size: 12px; }
  .num { text-align: right; font-family: var(--mono); white-space: nowrap; }
  .muted { color: var(--muted); }
  .empty-cell { color: var(--pass); text-align: center; padding: 20px !important; }
  .ok-line { color: var(--pass); margin: 4px 0 0; }
  .badge {
    display: inline-block;
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 4px;
    white-space: nowrap;
  }
  .badge-pass { background: rgba(34, 197, 94, 0.16); color: var(--pass); }
  .sev-critical, .diff-breaking { background: rgba(239, 68, 68, 0.2); color: #f87171; }
  .sev-high, .diff-suspicious { background: rgba(249, 115, 22, 0.2); color: #fb923c; }
  .sev-medium, .diff-minor { background: rgba(245, 158, 11, 0.18); color: #fbbf24; }
  .sev-low, .diff-patch { background: rgba(56, 189, 248, 0.16); color: var(--accent); }
  .finding-msg { font-weight: 500; }
  .evidence-line { margin-top: 4px; font-size: 12px; color: var(--muted); word-break: break-word; }
  .remediation-line { margin-top: 4px; font-size: 12px; color: #93c5fd; }
  .decoded-box {
    margin-top: 6px;
    padding: 8px 10px;
    background: rgba(239, 68, 68, 0.12);
    border-left: 3px solid var(--crit);
    font-size: 12px;
    word-break: break-word;
  }
  .bar-cell { width: 240px; }
  .stacked-bar {
    display: flex;
    height: 10px;
    background: var(--bg);
    border-radius: 4px;
    overflow: hidden;
    border: 1px solid var(--border);
  }
  .seg-name { background: #64748b; }
  .seg-desc { background: #38bdf8; }
  .seg-schema { background: #818cf8; }
  .legend { display: flex; gap: 14px; font-size: 12px; color: var(--muted); margin-bottom: 10px; }
  .dot { display: inline-block; width: 9px; height: 9px; border-radius: 2px; margin-right: 5px; }
  footer { text-align: center; color: var(--muted); font-size: 12px; margin-top: 32px; font-family: var(--mono); }
  code { font-family: var(--mono); font-size: 0.92em; }
</style>
</head>
<body>
<div class="container">
  <header class="hero">
    <div class="title-block">
      <h1>mcp-ratchet Audit — ${escapeHtml(server.name)}@${escapeHtml(server.version)}</h1>
      <div class="sub">protocol=${escapeHtml(server.protocolVersion)} · fingerprint=${escapeHtml(report.snapshot.integrity.serverHash)} · audited=${escapeHtml(report.auditedAt)} (${report.durationMs}ms)</div>
    </div>
    <div class="verdict-pill ${report.passed ? "verdict-pass" : "verdict-fail"}">${report.passed ? "CI GATE PASS" : "CI GATE FAIL"}</div>
  </header>

  <section class="kpi-grid">
    <div class="kpi">
      <div class="label">Security Risk Score</div>
      <div class="value" style="color:${sec.riskScore >= 50 ? "var(--crit)" : sec.riskScore > 0 ? "var(--warn)" : "var(--pass)"}">${sec.riskScore}/100</div>
      <div class="detail">${sec.counts.CRITICAL} critical · ${sec.counts.HIGH} high · ${sec.counts.MEDIUM} medium · ${sec.counts.LOW} low</div>
    </div>
    <div class="kpi">
      <div class="label">Context-Tax Budget</div>
      <div class="value" style="color:${budget.withinBudget ? "var(--accent)" : "var(--crit)"}">${budget.totalTokens} tok</div>
      <div class="detail">${budget.contextWindowShares.window128k}% of 128k · ${budget.contextWindowShares.window32k}% of 32k${budget.maxTokens !== undefined ? ` · cap ${budget.maxTokens}` : ""}</div>
    </div>
    <div class="kpi">
      <div class="label">MCP Surface</div>
      <div class="value">${sec.scannedEntities.tools} tools</div>
      <div class="detail">${sec.scannedEntities.resources} resources · ${sec.scannedEntities.prompts} prompts · ${budget.ambiguousPairs.length} confusable pairs</div>
    </div>
    <div class="kpi">
      <div class="label">Lockfile Drift</div>
      <div class="value" style="color:${diff && (diff.hasBreaking || diff.hasSuspicious) ? "var(--crit)" : "var(--pass)"}">${diff ? (diff.identical ? "LOCKED" : `${diff.counts.BREAKING}B / ${diff.counts.SUSPICIOUS}S`) : "SNAPSHOT"}</div>
      <div class="detail">${diff ? `recommended bump: ${diff.recommendedBump}` : "no baseline lockfile supplied"}</div>
    </div>
  </section>

  ${failureBanner}

  <section class="panel">
    <div class="panel-header">
      <h2>Security &amp; Rug-Pull Findings (${sec.findings.length})</h2>
      <span class="meta">Fail threshold: <code>${escapeHtml(sec.failOn)}</code></span>
    </div>
    <div class="filter-bar">
      <button class="filter-btn active" data-filter="ALL">ALL (${sec.findings.length})</button>
      <button class="filter-btn" data-filter="CRITICAL">CRITICAL (${sec.counts.CRITICAL})</button>
      <button class="filter-btn" data-filter="HIGH">HIGH (${sec.counts.HIGH})</button>
      <button class="filter-btn" data-filter="MEDIUM">MEDIUM (${sec.counts.MEDIUM})</button>
      <button class="filter-btn" data-filter="LOW">LOW (${sec.counts.LOW})</button>
      <input class="search-input" id="finding-search" type="search" placeholder="Filter findings by rule, tool, payload..." />
    </div>
    <table class="data-table" id="findings-table">
      <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Detail &amp; Remediation</th></tr></thead>
      <tbody>${findingsRows}</tbody>
    </table>
  </section>

  ${diffSectionHtml}

  <section class="panel">
    <div class="panel-header">
      <h2>Context-Tax Breakdown</h2>
      <span class="meta">tools=${budget.toolsTokens} · resources=${budget.resourcesTokens} · prompts=${budget.promptsTokens} · framing=${budget.framingOverheadTokens}</span>
    </div>
    <div class="legend">
      <span><i class="dot" style="background:#64748b"></i>Name</span>
      <span><i class="dot" style="background:#38bdf8"></i>Description Prose</span>
      <span><i class="dot" style="background:#818cf8"></i>JSON Schema</span>
    </div>
    <table class="data-table">
      <thead><tr><th>Tool</th><th class="num">Total</th><th class="num">Desc</th><th class="num">Schema</th><th class="num">Share</th><th>Token Distribution</th></tr></thead>
      <tbody>${toolBarsHtml}</tbody>
    </table>
  </section>

  <section class="panel">
    <div class="panel-header">
      <h2>Tool Ambiguity &amp; Routing Collision Audit</h2>
      <span class="meta">${budget.ambiguousPairs.length} pair(s) above similarity threshold</span>
    </div>
    ${ambiguityHtml}
  </section>

  ${fuzzSectionHtml}

  <section class="panel">
    <div class="panel-header">
      <h2>Canonical Lockfile Inventory</h2>
      <span class="meta">SHA-256 structural vs description fingerprints</span>
    </div>
    <table class="data-table">
      <thead><tr><th>Tool</th><th>Schema Hash</th><th>Description Hash</th><th>Combined Hash</th><th>Description Preview</th></tr></thead>
      <tbody>${inventoryRows}</tbody>
    </table>
  </section>

  <footer>Generated by mcp-ratchet v${escapeHtml(report.ratchetVersion)} — Zero-LLM Deterministic MCP CI Gate</footer>
</div>
<script>
(function() {
  const buttons = document.querySelectorAll('.filter-btn');
  const search = document.getElementById('finding-search');
  const rows = document.querySelectorAll('#findings-table tbody tr[data-severity]');
  let active = 'ALL';
  function apply() {
    const q = (search ? search.value : '').trim().toLowerCase();
    rows.forEach((row) => {
      const sev = row.getAttribute('data-severity');
      const hay = row.getAttribute('data-search') || '';
      const sevOk = active === 'ALL' || sev === active;
      const qOk = !q || hay.includes(q);
      row.style.display = sevOk && qOk ? '' : 'none';
    });
  }
  buttons.forEach((btn) => {
    btn.addEventListener('click', () => {
      buttons.forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      active = btn.getAttribute('data-filter') || 'ALL';
      apply();
    });
  });
  if (search) search.addEventListener('input', apply);
})();
</script>
</body>
</html>
`;
}
