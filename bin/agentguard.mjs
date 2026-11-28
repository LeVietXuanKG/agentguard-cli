#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import {
  SEVERITY_RANK,
  analyzeCosts,
  auditMcpConfigs,
  discoverAgentArtifacts,
  generateHtmlReport,
  installPreCommitHook,
  redactFile,
  scanDirectory,
  scanGitStaged,
  toSarif,
} from "../src/index.mjs";

const VERSION = "1.1.0";

const HELP = `AgentGuard v${VERSION} — Security, MCP Audit, Transcript Redaction & Cost CLI for AI Coding Agents

Usage:
  agentguard scan [path]       [--staged] [--format table|json|sarif] [--fail-on critical|high|medium|low] [--pii] [--no-secrets] [--no-injections] [--quiet]
  agentguard mcp-audit [path]  [--format table|json] [--fail-on critical|high|medium|low] [--quiet]
  agentguard discover [dir]    [--home <dir>] [--format table|json]
  agentguard redact <file>     [--out <file> | --in-place] [--dry-run] [--strip-pii] [--redact <literal>]
  agentguard cost [path]       [--threshold <usd>] [--fail-above <usd>] [--format table|json]
  agentguard report [path]     [--out agentguard-report.html] [--cost <log-path>] [--no-mcp]
  agentguard init-hook [dir]   Install a local .git/hooks/pre-commit security guard

Examples:
  agentguard scan . --fail-on high
  agentguard scan --staged --fail-on high
  agentguard scan . --format sarif > agentguard.sarif
  agentguard mcp-audit . --fail-on high
  agentguard discover
  agentguard redact transcript.jsonl --strip-pii --out transcript.clean.jsonl
  agentguard cost ~/.claude/projects --threshold 5 --fail-above 25
  agentguard report . --out audit-report.html
`;

const BOOLEAN_FLAGS = new Set([
  "dry-run",
  "in-place",
  "quiet",
  "no-secrets",
  "no-injections",
  "no-mcp",
  "pii",
  "strip-pii",
  "staged",
]);

function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok === "--help" || tok === "-h") {
      flags.help = true;
    } else if (tok === "--version" || tok === "-v") {
      flags.version = true;
    } else if (tok.startsWith("--")) {
      const key = tok.slice(2);
      const next = argv[i + 1];
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
      } else if (next !== undefined && !next.startsWith("--")) {
        if (key === "redact") {
          flags.redact = flags.redact || [];
          flags.redact.push(next);
        } else {
          flags[key] = next;
        }
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(tok);
    }
  }
  return { positional, flags };
}

function checkFailOn(findings, failOnValue) {
  if (!failOnValue) return;
  const minRank = SEVERITY_RANK[String(failOnValue).toLowerCase()];
  if (!minRank) {
    throw new Error(
      `Invalid --fail-on severity: ${failOnValue} (expected critical|high|medium|low)`,
    );
  }
  const hit = findings.some((f) => SEVERITY_RANK[f.severity] >= minRank);
  if (hit) process.exit(2);
}

function printScanTable(res) {
  console.log(`\nAgentGuard Scan — ${res.target}`);
  console.log(
    `Files scanned: ${res.filesScanned} | Risk score: ${res.riskScore}/100 | Findings: ${res.findings.length} (Critical: ${res.summary.critical}, High: ${res.summary.high}, Medium: ${res.summary.medium}, Low: ${res.summary.low})\n`,
  );
  if (res.findings.length === 0) {
    console.log("PASS: No leaked secrets or prompt-injection traps detected.");
    return;
  }
  for (const f of res.findings) {
    console.log(
      `[${f.severity.toUpperCase()}] ${f.ruleId} ${f.ruleName} @ ${f.file}:${f.line}:${f.column}`,
    );
    console.log(`   Match: ${f.snippet}`);
    console.log(`   Fix:   ${f.remediation}`);
  }
}

function printMcpTable(res) {
  console.log(`\nAgentGuard MCP Security Audit — ${res.target}`);
  console.log(
    `Configs audited: ${res.configsAudited} | MCP servers: ${res.serversAudited} | Risk score: ${res.riskScore}/100 | Findings: ${res.findings.length}\n`,
  );
  if (res.findings.length === 0) {
    console.log("PASS: No MCP security misconfigurations detected.");
    return;
  }
  for (const f of res.findings) {
    console.log(
      `[${f.severity.toUpperCase()}] ${f.ruleId} ${f.ruleName} @ ${f.file} (server: ${f.server})`,
    );
    console.log(`   Detail: ${f.snippet}`);
    console.log(`   Fix:    ${f.remediation}`);
  }
}

function printDiscoverTable(res) {
  console.log(`\nAgentGuard Artifact Discovery`);
  console.log(`Workspace: ${res.workspaceDir}`);
  console.log(`Found ${res.totalLocations} AI agent config / transcript locations:\n`);
  if (res.locations.length === 0) {
    console.log("No AI agent configs or transcripts found in standard locations.");
    return;
  }
  for (const loc of res.locations) {
    const kb = (loc.bytes / 1024).toFixed(1);
    console.log(
      `  [${loc.scope.toUpperCase()}] ${loc.agent} (${loc.kind}) -> ${loc.path} (${loc.files} file(s), ${kb} KB)`,
    );
  }
}

function printCostTable(res) {
  console.log(`\nAgentGuard Cost Audit — ${res.target}`);
  console.log(
    `Files: ${res.filesAnalyzed} | Events: ${res.eventsParsed} | Total Tokens: ${res.totalTokens.toLocaleString()} | Estimated Spend: $${res.totalCostUsd.toFixed(4)} | Cache Saved: $${res.cacheSavingsUsd.toFixed(4)}\n`,
  );
  const models = Object.entries(res.byModel);
  if (models.length === 0) {
    console.log("No token usage records found.");
    return;
  }
  console.log("By Model:");
  for (const [model, m] of models) {
    console.log(
      `  - ${model}: $${m.costUsd.toFixed(4)} (${m.events} calls, in=${m.input.toLocaleString()}, out=${m.output.toLocaleString()}, cacheRead=${m.cacheRead.toLocaleString()})`,
    );
  }
  if (res.alerts.length > 0) {
    console.log(`\nAlerts (>= $${res.alertThresholdUsd}):`);
    for (const s of res.alerts) {
      console.log(`  ! ${s.file}: $${s.costUsd.toFixed(4)} (${s.events} events)`);
    }
  }
}

function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  if (flags.version) {
    console.log(VERSION);
    return;
  }
  const cmd = positional[0];
  if (!cmd || flags.help) {
    console.log(HELP);
    return;
  }

  try {
    if (cmd === "scan") {
      const target = positional[1] || ".";
      const format = (flags.format || "table").toLowerCase();
      const scanOpts = {
        secrets: !flags["no-secrets"],
        injections: !flags["no-injections"],
        pii: Boolean(flags.pii),
      };
      const result = flags.staged
        ? scanGitStaged(target, scanOpts)
        : scanDirectory(target, scanOpts);

      if (!flags.quiet) {
        if (format === "json") {
          console.log(JSON.stringify(result, null, 2));
        } else if (format === "sarif") {
          console.log(JSON.stringify(toSarif(result), null, 2));
        } else {
          printScanTable(result);
        }
      }

      checkFailOn(result.findings, flags["fail-on"]);
      return;
    }

    if (cmd === "mcp-audit") {
      const target = positional[1] || ".";
      const format = (flags.format || "table").toLowerCase();
      const result = auditMcpConfigs(target);

      if (!flags.quiet) {
        if (format === "json") {
          console.log(JSON.stringify(result, null, 2));
        } else {
          printMcpTable(result);
        }
      }

      checkFailOn(result.findings, flags["fail-on"]);
      return;
    }

    if (cmd === "discover") {
      const workspaceDir = positional[1] || ".";
      const res = discoverAgentArtifacts({
        homeDir: flags.home,
        workspaceDir,
      });
      if ((flags.format || "table").toLowerCase() === "json") {
        console.log(JSON.stringify(res, null, 2));
      } else {
        printDiscoverTable(res);
      }
      return;
    }

    if (cmd === "redact") {
      const input = positional[1];
      if (!input) throw new Error("Missing <file> argument for redact.");
      const res = redactFile(input, {
        outPath: flags.out,
        inPlace: Boolean(flags["in-place"]),
        dryRun: Boolean(flags["dry-run"]) || (!flags.out && !flags["in-place"]),
        stripPii: Boolean(flags["strip-pii"]),
        extraLiterals: flags.redact || [],
      });
      console.log(JSON.stringify(res, null, 2));
      return;
    }

    if (cmd === "cost") {
      const target = positional[1] || ".";
      const threshold = flags.threshold ? Number(flags.threshold) : 5;
      const res = analyzeCosts(target, { alertThresholdUsd: threshold });
      if ((flags.format || "table").toLowerCase() === "json") {
        console.log(JSON.stringify(res, null, 2));
      } else {
        printCostTable(res);
      }
      if (flags["fail-above"] !== undefined) {
        const cap = Number(flags["fail-above"]);
        if (!Number.isFinite(cap) || cap < 0) {
          throw new Error(`Invalid --fail-above amount: ${flags["fail-above"]}`);
        }
        if (res.totalCostUsd > cap) process.exit(2);
      }
      return;
    }

    if (cmd === "report") {
      const target = positional[1] || ".";
      const outPath = path.resolve(flags.out || "agentguard-report.html");
      const scanRes = scanDirectory(target);
      const costRes = flags.cost ? analyzeCosts(flags.cost) : null;
      const mcpRes = flags["no-mcp"] ? null : auditMcpConfigs(target);
      const html = generateHtmlReport(scanRes, costRes, mcpRes);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, html, "utf8");
      const totalFindings =
        scanRes.findings.length + (mcpRes ? mcpRes.findings.length : 0);
      console.log(
        `Report written to ${outPath} (${totalFindings} total findings across repo & MCP configs).`,
      );
      return;
    }

    if (cmd === "init-hook") {
      const dir = positional[1] || ".";
      const res = installPreCommitHook(dir);
      console.log(`AgentGuard pre-commit hook ${res.status}: ${res.hookPath}`);
      return;
    }

    throw new Error(`Unknown command: ${cmd}. Run 'agentguard --help'.`);
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

main();
