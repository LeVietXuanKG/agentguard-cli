import { computePostureGrade } from "./doctor.mjs";

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function buildDailyCostSvg(byDay) {
  const entries = Object.entries(byDay || {}).sort(([a], [b]) =>
    a.localeCompare(b),
  );
  if (entries.length === 0) return "";
  const maxVal = Math.max(...entries.map(([, v]) => v), 0.0001);
  const width = Math.max(420, entries.length * 76 + 48);
  const height = 148;
  const barW = Math.min(44, Math.floor((width - 64) / entries.length) - 10);

  const bars = entries
    .map(([day, val], i) => {
      const h = Math.max(6, Math.round((val / maxVal) * 86));
      const x = 32 + i * (barW + 18);
      const y = 108 - h;
      return `<g>
        <rect x="${x}" y="${y}" width="${barW}" height="${h}" rx="5" fill="#38bdf8" opacity="0.9"/>
        <text x="${x + barW / 2}" y="${y - 6}" text-anchor="middle" fill="#e2e8f0" font-size="10" font-family="ui-monospace,monospace">$${val.toFixed(2)}</text>
        <text x="${x + barW / 2}" y="128" text-anchor="middle" fill="#94a3b8" font-size="10" font-family="ui-monospace,monospace">${escapeHtml(day.slice(5))}</text>
      </g>`;
    })
    .join("");

  return `<div style="overflow-x:auto;margin:14px 0 18px;">
    <svg viewBox="0 0 ${width} ${height}" width="100%" style="max-width:${width}px;height:auto;background:#070b14;border:1px solid #1f2937;border-radius:10px;" role="img" aria-label="Daily AI Agent Spend">
      <line x1="20" y1="108" x2="${width - 20}" y2="108" stroke="#334155" stroke-width="1"/>
      ${bars}
    </svg>
  </div>`;
}

/**
 * Generate a self-contained, printable, interactive dark-mode Executive HTML Security & Cost Audit Report.
 * @param {object} scanResult Output of `scanDirectory()` (or `doctorResult.scan`).
 * @param {object|null} [costResult] Optional output of `analyzeCosts()`.
 * @param {object|null} [mcpResult] Optional output of `auditMcpConfigs()`.
 * @param {object|null} [lockResult] Optional output of `verifyMcpLockfile()`.
 * @returns {string}
 */
export function generateHtmlReport(
  scanResult,
  costResult = null,
  mcpResult = null,
  lockResult = null,
) {
  const { summary, findings, filesScanned, scannedAt, target } = scanResult;
  const mcpFindings = mcpResult?.findings ?? [];
  const lockFindings = lockResult?.findings ?? [];
  const allFindings = [...findings, ...mcpFindings, ...lockFindings];

  const mergedSummary = {
    critical:
      summary.critical +
      (mcpResult?.summary?.critical ?? 0) +
      lockFindings.filter((f) => f.severity === "critical").length,
    high:
      summary.high +
      (mcpResult?.summary?.high ?? 0) +
      lockFindings.filter((f) => f.severity === "high").length,
    medium:
      summary.medium +
      (mcpResult?.summary?.medium ?? 0) +
      lockFindings.filter((f) => f.severity === "medium").length,
    low:
      summary.low +
      (mcpResult?.summary?.low ?? 0) +
      lockFindings.filter((f) => f.severity === "low").length,
    secrets: summary.secrets,
    injections: summary.injections,
    mcp: mcpFindings.length + lockFindings.length,
  };

  const riskScore = Math.min(
    100,
    mergedSummary.critical * 30 +
      mergedSummary.high * 15 +
      mergedSummary.medium * 6 +
      mergedSummary.low * 2,
  );
  const grade = computePostureGrade(riskScore);
  const riskColor =
    riskScore === 0
      ? "#10b981"
      : riskScore <= 25
        ? "#38bdf8"
        : riskScore <= 55
          ? "#f59e0b"
          : "#ef4444";

  const rowsHtml = allFindings
    .map(
      (f) => `<tr data-sev="${escapeHtml(f.severity)}" data-cat="${escapeHtml(f.category)}">
  <td><span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td>
  <td><code>${escapeHtml(f.ruleId)}</code><div class="sub">${escapeHtml(f.ruleName)}</div></td>
  <td><code>${escapeHtml(f.file)}${f.server ? ` (${escapeHtml(f.server)}:${f.line || 1})` : `:${f.line}:${f.column}`}</code></td>
  <td><code class="snip">${escapeHtml(f.snippet)}</code></td>
  <td>${escapeHtml(f.remediation)}</td>
</tr>`,
    )
    .join("\n");

  const modelRowsHtml = costResult
    ? Object.entries(costResult.byModel)
        .map(
          ([model, m]) => `<tr>
  <td><code>${escapeHtml(model)}</code></td>
  <td>${m.events.toLocaleString()}</td>
  <td>${m.input.toLocaleString()}</td>
  <td>${m.output.toLocaleString()}</td>
  <td>${m.cacheRead.toLocaleString()}</td>
  <td><strong>$${m.costUsd.toFixed(4)}</strong></td>
</tr>`,
        )
        .join("\n")
    : "";

  const costHtml = costResult
    ? `<section class="card">
  <h2>AI Agent Spend &amp; Prompt-Cache Savings</h2>
  <div class="grid">
    <div class="stat"><div class="label">Estimated Spend</div><div class="val">$${costResult.totalCostUsd.toFixed(4)}</div></div>
    <div class="stat"><div class="label">Prompt Cache Saved</div><div class="val" style="color:#10b981">$${(costResult.cacheSavingsUsd ?? 0).toFixed(4)}</div></div>
    <div class="stat"><div class="label">Total Tokens</div><div class="val">${costResult.totalTokens.toLocaleString()}</div></div>
    <div class="stat"><div class="label">High-Spend Alerts</div><div class="val">${costResult.alerts.length}</div></div>
  </div>
  ${buildDailyCostSvg(costResult.byDay)}
  ${
    modelRowsHtml
      ? `<table><thead><tr><th>Model</th><th>Calls</th><th>Input</th><th>Output</th><th>Cache Read</th><th>Cost (USD)</th></tr></thead><tbody>${modelRowsHtml}</tbody></table>`
      : ""
  }
</section>`
    : "";

  const lockBadge = lockResult
    ? lockResult.ok
      ? `<span class="badge sev-clean">LOCK VERIFIED (${lockResult.serverCount} servers)</span>`
      : `<span class="badge sev-critical">LOCK DRIFT DETECTED</span>`
    : "";

  const csvPayload = [
    ["severity", "category", "ruleId", "ruleName", "location", "snippet", "remediation"],
    ...allFindings.map((f) => [
      f.severity,
      f.category,
      f.ruleId,
      f.ruleName,
      `${f.file}:${f.line || 1}`,
      f.snippet,
      f.remediation,
    ]),
  ]
    .map((row) =>
      row.map((cell) => `"${String(cell).replace(/"/g, '""')}"`).join(","),
    )
    .join("\n");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AgentGuard Security Audit Report — Grade ${escapeHtml(grade)}</title>
<style>
  :root { --bg: #0b0f17; --card: #111827; --border: #1f2937; --text: #f3f4f6; --muted: #9ca3af; --accent: #38bdf8; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
  .wrap { max-width: 1180px; margin: 0 auto; padding: 32px 20px 64px; }
  header { display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; border-bottom: 1px solid var(--border); padding-bottom: 20px; margin-bottom: 24px; }
  h1 { margin: 0; font-size: 26px; letter-spacing: -0.02em; }
  h2 { margin: 0 0 14px; font-size: 18px; }
  .meta { color: var(--muted); font-size: 13px; margin-top: 6px; display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
  .score-box { display: flex; align-items: center; gap: 14px; background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 12px 18px; }
  .grade { font-size: 34px; font-weight: 900; color: ${riskColor}; line-height: 1; padding-right: 12px; border-right: 1px solid var(--border); }
  .score-num { font-size: 20px; font-weight: 700; color: ${riskColor}; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .stat { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
  .label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }
  .val { font-size: 24px; font-weight: 700; margin-top: 6px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 20px; margin-bottom: 24px; }
  .controls { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-bottom: 16px; }
  button.flt, button.action { background: #1f2937; color: var(--text); border: 1px solid #374151; border-radius: 8px; padding: 6px 12px; cursor: pointer; font-size: 13px; }
  button.flt.active { background: var(--accent); color: #0b0f17; border-color: var(--accent); font-weight: 600; }
  button.action { border-color: rgba(56,189,248,.4); color: var(--accent); }
  input.search { margin-left: auto; background: #0b0f17; color: var(--text); border: 1px solid #374151; border-radius: 8px; padding: 7px 12px; min-width: 220px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; text-transform: uppercase; font-size: 11px; letter-spacing: 0.05em; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
  .snip { background: #0b0f17; padding: 3px 6px; border-radius: 6px; color: #fca5a5; display: inline-block; word-break: break-all; }
  .sub { color: var(--muted); font-size: 12px; margin-top: 2px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .sev-critical { background: rgba(239,68,68,.2); color: #f87171; border: 1px solid rgba(239,68,68,.4); }
  .sev-high { background: rgba(245,158,11,.2); color: #fbbf24; border: 1px solid rgba(245,158,11,.4); }
  .sev-medium { background: rgba(56,189,248,.2); color: #38bdf8; border: 1px solid rgba(56,189,248,.4); }
  .sev-low { background: rgba(156,163,175,.2); color: #d1d5db; border: 1px solid rgba(156,163,175,.4); }
  .sev-clean { background: rgba(16,185,129,.2); color: #34d399; border: 1px solid rgba(16,185,129,.4); }
  .empty { text-align: center; padding: 36px; color: #10b981; font-weight: 600; }
  @media print {
    body { background: #fff; color: #111827; }
    .card, .stat, .score-box { background: #fff; border-color: #d1d5db; }
    .controls { display: none; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>AgentGuard Security Audit Report</h1>
      <div class="meta">
        <span>Target: <code>${escapeHtml(target)}</code></span>
        <span>&bull; Scanned: ${escapeHtml(scannedAt)}</span>
        <span>&bull; Files: ${filesScanned}</span>
        ${mcpResult ? `<span>&bull; MCP Servers: ${mcpResult.serversAudited}</span>` : ""}
        ${lockBadge}
      </div>
    </div>
    <div class="score-box">
      <div class="grade">${escapeHtml(grade)}</div>
      <div>
        <div class="label">Risk Score</div>
        <div class="score-num">${riskScore}/100</div>
      </div>
    </div>
  </header>

  <section class="grid">
    <div class="stat"><div class="label">Total Findings</div><div class="val">${allFindings.length}</div></div>
    <div class="stat"><div class="label">Critical</div><div class="val" style="color:#f87171">${mergedSummary.critical}</div></div>
    <div class="stat"><div class="label">High</div><div class="val" style="color:#fbbf24">${mergedSummary.high}</div></div>
    <div class="stat"><div class="label">Secrets</div><div class="val">${mergedSummary.secrets}</div></div>
    <div class="stat"><div class="label">Prompt Injections</div><div class="val">${mergedSummary.injections}</div></div>
    <div class="stat"><div class="label">MCP &amp; Hook Risks</div><div class="val">${mergedSummary.mcp}</div></div>
  </section>

  ${costHtml}

  <section class="card">
    <h2>Findings</h2>
    <div class="controls">
      <button class="flt active" data-filter="all" type="button">All (${allFindings.length})</button>
      <button class="flt" data-filter="critical" type="button">Critical (${mergedSummary.critical})</button>
      <button class="flt" data-filter="high" type="button">High (${mergedSummary.high})</button>
      <button class="flt" data-filter="medium" type="button">Medium (${mergedSummary.medium})</button>
      <button class="flt" data-filter="mcp" type="button">MCP/Hooks (${mergedSummary.mcp})</button>
      <button class="action" id="exportCsv" type="button">Export CSV</button>
      <button class="action" onclick="window.print()" type="button">Print / PDF</button>
      <input class="search" id="search" type="search" placeholder="Filter by file, rule, or snippet..." />
    </div>
    ${
      allFindings.length === 0
        ? `<div class="empty">Grade A+ — Zero secrets, prompt-injection traps, or MCP security risks detected across ${filesScanned} scanned files.</div>`
        : `<table>
      <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Masked Match</th><th>Remediation</th></tr></thead>
      <tbody id="tbody">${rowsHtml}</tbody>
    </table>`
    }
  </section>
</div>
<script>
  const buttons = document.querySelectorAll("button.flt");
  const search = document.getElementById("search");
  const rows = Array.from(document.querySelectorAll("#tbody tr"));
  const csvData = ${JSON.stringify(csvPayload)};
  let activeFilter = "all";
  function apply() {
    const q = (search?.value || "").toLowerCase();
    for (const r of rows) {
      const okFilter =
        activeFilter === "all" ||
        (activeFilter === "mcp" ? r.dataset.cat === "mcp" : r.dataset.sev === activeFilter);
      const okQ = !q || r.textContent.toLowerCase().includes(q);
      r.style.display = okFilter && okQ ? "" : "none";
    }
  }
  buttons.forEach((b) => b.addEventListener("click", () => {
    buttons.forEach((x) => x.classList.remove("active"));
    b.classList.add("active");
    activeFilter = b.dataset.filter;
    apply();
  }));
  search?.addEventListener("input", apply);
  document.getElementById("exportCsv")?.addEventListener("click", () => {
    const blob = new Blob([csvData], { type: "text/csv;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "agentguard-findings.csv";
    a.click();
    URL.revokeObjectURL(a.href);
  });
</script>
</body>
</html>`;
}
