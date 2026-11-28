#!/usr/bin/env node
/**
 * AgentGuard Team Pack — Multi-Repository Org-Wide Compliance Auditor.
 * Walks a root directory containing multiple git repositories, runs `runDoctor()` on each,
 * and exports `org-compliance-matrix.csv` + `org-scorecard.md`.
 *
 * Usage:
 *   node org-audit.mjs <repos-parent-dir> [--out <output-dir>] [--fail-on high]
 */
import fs from "node:fs";
import path from "node:path";
import { SEVERITY_RANK, runDoctor } from "../../src/index.mjs";

const args = process.argv.slice(2);
const parentDir = path.resolve(args[0] || ".");
const outIdx = args.indexOf("--out");
const outDir = path.resolve(outIdx !== -1 && args[outIdx + 1] ? args[outIdx + 1] : ".");
const failIdx = args.indexOf("--fail-on");
const failOn = failIdx !== -1 ? args[failIdx + 1] : null;

const entries = fs.readdirSync(parentDir, { withFileTypes: true });
const repoDirs = entries
  .filter((e) => e.isDirectory() && fs.existsSync(path.join(parentDir, e.name, ".git")))
  .map((e) => ({ name: e.name, dir: path.join(parentDir, e.name) }));

if (repoDirs.length === 0) {
  console.log(`No git repositories found directly under ${parentDir}`);
  process.exit(0);
}

const rows = [];
let hasFailure = false;
const minRank = failOn ? SEVERITY_RANK[failOn.toLowerCase()] || 0 : 0;

for (const { name, dir } of repoDirs) {
  const doc = runDoctor(dir);
  rows.push({
    repo: name,
    grade: doc.grade,
    riskScore: doc.riskScore,
    filesScanned: doc.filesScanned,
    mcpServers: doc.mcpServersAudited,
    lockfile: doc.lockfileStatus,
    critical: doc.summary.critical,
    high: doc.summary.high,
    medium: doc.summary.medium,
    low: doc.summary.low,
    totalFindings: doc.findings.length,
  });
  if (minRank > 0 && doc.findings.some((f) => (SEVERITY_RANK[f.severity] || 0) >= minRank)) {
    hasFailure = true;
  }
}

rows.sort((a, b) => b.riskScore - a.riskScore || a.repo.localeCompare(b.repo));

fs.mkdirSync(outDir, { recursive: true });
const csvHeader = [
  "repo",
  "grade",
  "riskScore",
  "filesScanned",
  "mcpServers",
  "lockfile",
  "critical",
  "high",
  "medium",
  "low",
  "totalFindings",
];
const csvLines = [
  csvHeader.join(","),
  ...rows.map((r) => csvHeader.map((k) => `"${String(r[k]).replace(/"/g, '""')}"`).join(",")),
];
fs.writeFileSync(path.join(outDir, "org-compliance-matrix.csv"), `${csvLines.join("\n")}\n`, "utf8");

const mdLines = [
  `# AgentGuard Organization Security Scorecard`,
  ``,
  `Scanned **${rows.length}** repositories under \`${parentDir}\` at \`${new Date().toISOString()}\`.`,
  ``,
  `| Repository | Grade | Risk | Files | MCP Servers | Lockfile | Critical | High | Medium | Low |`,
  `|---|---:|---:|---:|---:|---|---:|---:|---:|---:|`,
  ...rows.map(
    (r) =>
      `| \`${r.repo}\` | **${r.grade}** | ${r.riskScore}/100 | ${r.filesScanned} | ${r.mcpServers} | \`${r.lockfile}\` | ${r.critical} | ${r.high} | ${r.medium} | ${r.low} |`,
  ),
];
fs.writeFileSync(path.join(outDir, "org-scorecard.md"), `${mdLines.join("\n")}\n`, "utf8");

console.log(`Org audit complete: ${rows.length} repos -> ${path.join(outDir, "org-compliance-matrix.csv")}`);
if (hasFailure) process.exit(2);
