import fs from "node:fs";
import path from "node:path";
import { analyzeCosts } from "./cost.mjs";
import { auditMcpConfigs } from "./mcp-audit.mjs";
import { DEFAULT_LOCKFILE_NAME, verifyMcpLockfile } from "./mcp-lock.mjs";
import { SEVERITY_RANK } from "./rules.mjs";
import { scanDirectory } from "./scanner.mjs";

export function computePostureGrade(riskScore) {
  if (riskScore === 0) return "A+";
  if (riskScore <= 10) return "A";
  if (riskScore <= 25) return "B";
  if (riskScore <= 45) return "C";
  if (riskScore <= 70) return "D";
  return "F";
}

/**
 * Unified one-command security posture audit (`agentguard doctor`):
 * Runs Repo Scan (secrets + prompt injections + optional PII), Deep MCP/Claude-Hook/Codex/VSCode Audit,
 * MCP Lockfile Drift Check (when lockfile exists), and optional Token Cost Analysis.
 * @param {string} [targetPath=process.cwd()]
 * @param {object} [options]
 */
export function runDoctor(targetPath = process.cwd(), options = {}) {
  const absTarget = path.resolve(targetPath);
  const stat = fs.statSync(absTarget);
  const rootDir = stat.isDirectory() ? absTarget : path.dirname(absTarget);

  const scanResult = scanDirectory(absTarget, {
    secrets: options.secrets !== false,
    injections: options.injections !== false,
    pii: Boolean(options.pii),
  });

  const mcpResult = options.noMcp ? null : auditMcpConfigs(absTarget);

  const lockFilePath = path.join(rootDir, DEFAULT_LOCKFILE_NAME);
  let lockResult = null;
  if (!options.noMcp && (options.verifyLock || fs.existsSync(lockFilePath))) {
    lockResult = verifyMcpLockfile(rootDir, options.lockPath || lockFilePath);
  }

  const costResult = options.costPath
    ? analyzeCosts(options.costPath, {
        alertThresholdUsd: options.alertThresholdUsd ?? 5,
      })
    : null;

  const allFindings = [
    ...scanResult.findings,
    ...(mcpResult ? mcpResult.findings : []),
    ...(lockResult ? lockResult.findings : []),
  ].sort(
    (a, b) =>
      (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0) ||
      String(a.file).localeCompare(String(b.file)) ||
      (a.line || 1) - (b.line || 1),
  );

  const summary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    secrets: 0,
    injections: 0,
    pii: 0,
    mcp: 0,
  };
  for (const f of allFindings) {
    summary[f.severity] = (summary[f.severity] || 0) + 1;
    if (f.category === "secret") summary.secrets++;
    else if (f.category === "pii") summary.pii++;
    else if (f.category === "mcp") summary.mcp++;
    else summary.injections++;
  }

  const riskScore = Math.min(
    100,
    summary.critical * 30 +
      summary.high * 15 +
      summary.medium * 6 +
      summary.low * 2,
  );
  const grade = computePostureGrade(riskScore);

  return {
    target: absTarget,
    auditedAt: new Date().toISOString(),
    grade,
    riskScore,
    filesScanned: scanResult.filesScanned,
    filesSkipped: scanResult.filesSkipped,
    mcpConfigsAudited: mcpResult?.configsAudited ?? 0,
    mcpServersAudited: mcpResult?.serversAudited ?? 0,
    lockfileStatus: lockResult
      ? lockResult.ok
        ? "verified"
        : lockResult.exists
          ? "drift"
          : "missing"
      : "not-configured",
    summary,
    customRules: scanResult.customRules || [],
    scan: scanResult,
    mcp: mcpResult,
    lock: lockResult,
    cost: costResult,
    findings: allFindings,
  };
}
