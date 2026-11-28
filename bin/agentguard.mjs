#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import {
  SEVERITY_RANK,
  analyzeCosts,
  auditMcpConfigs,
  discoverAgentArtifacts,
  evaluateGuardEvent,
  generateHtmlReport,
  installClaudeFirewallHook,
  installPreCommitHook,
  redactFile,
  runDoctor,
  scanDirectory,
  scanGitStaged,
  suggestMcpFixes,
  toSarif,
  verifyMcpLockfile,
  writeMcpLockfile,
} from "../src/index.mjs";

const VERSION = "2.0.0";

const HELP = `AgentGuard Audit v${VERSION} — Zero-Dependency Security, MCP Lockfile, Claude Firewall & Cost CLI for AI Coding Agents

Usage:
  agentguard doctor [path]          [--format table|json|sarif] [--fail-on critical|high|medium|low] [--pii] [--cost <path>] [--html <out.html>] [--verify-lock] [--no-mcp] [--quiet]
  agentguard scan [path]            [--staged] [--format table|json|sarif] [--fail-on critical|high|medium|low] [--pii] [--no-secrets] [--no-injections] [--quiet]
  agentguard mcp-audit [path]       [--format table|json|sarif] [--fail-on critical|high|medium|low] [--suggest-fixes] [--quiet]
  agentguard mcp-lock [dir]         [--write | --verify] [--lock <file>] [--format table|json]
  agentguard guard-stdin            [--block-on critical|high|medium|low]   (Real-time Claude Code PreToolUse firewall reading stdin JSON)
  agentguard discover [dir]         [--home <dir>] [--format table|json]
  agentguard redact <file>          [--out <file> | --in-place] [--dry-run] [--strip-pii] [--redact <literal>]
  agentguard cost [path]            [--threshold <usd>] [--fail-above <usd>] [--format table|json]
  agentguard report [path]          [--out agentguard-report.html] [--cost <log-path>] [--no-mcp]
  agentguard init-hook [dir]        Install a local .git/hooks/pre-commit security guard
  agentguard init-claude-hook [dir] Install a real-time Claude Code PreToolUse firewall into .claude/settings.local.json

Examples:
  agentguard doctor . --fail-on high
  agentguard scan --staged --fail-on high
  agentguard mcp-audit . --format sarif > mcp.sarif
  agentguard mcp-lock . --write && agentguard mcp-lock . --verify
  agentguard redact transcript.jsonl --strip-pii --out transcript.clean.jsonl
  agentguard cost ~/.claude/projects --threshold 5 --fail-above 25
  agentguard init-claude-hook .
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
  "write",
  "verify",
  "verify-lock",
  "suggest-fixes",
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
  const hit = findings.some((f) => (SEVERITY_RANK[f.severity] || 0) >= minRank);
  if (hit) process.exit(2);
}

function printDoctorTable(res) {
  console.log(`\nAgentGuard Doctor — ${res.target}`);
  console.log(
    `Grade: ${res.grade} | Risk Score: ${res.riskScore}/100 | Files: ${res.filesScanned} | MCP Configs: ${res.mcpConfigsAudited} (${res.mcpServersAudited} servers) | Lockfile: ${res.lockfileStatus}`,
  );
  console.log(
    `Findings: ${res.findings.length} (Critical: ${res.summary.critical}, High: ${res.summary.high}, Medium: ${res.summary.medium}, Low: ${res.summary.low})\n`,
  );
  if (res.cost) {
    console.log(
      `Token Spend: $${res.cost.totalCostUsd.toFixed(4)} (Cache Saved: $${res.cost.cacheSavingsUsd.toFixed(4)}, ${res.cost.totalTokens.toLocaleString()} tokens)\n`,
    );
  }
  if (res.findings.length === 0) {
    console.log("PASS: Grade A+ — zero security risks detected.");
    return;
  }
  for (const f of res.findings) {
    const loc = f.server
      ? `${f.file} (server: ${f.server}, line ${f.line || 1})`
      : `${f.file}:${f.line}:${f.column}`;
    console.log(`[${f.severity.toUpperCase()}] ${f.ruleId} ${f.ruleName} @ ${loc}`);
    console.log(`   Match: ${f.snippet}`);
    console.log(`   Fix:   ${f.remediation}`);
  }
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
  console.log(`\nAgentGuard MCP & Agent-Config Security Audit — ${res.target}`);
  console.log(
    `Configs audited: ${res.configsAudited} | MCP servers: ${res.serversAudited} | Risk score: ${res.riskScore}/100 | Findings: ${res.findings.length}\n`,
  );
  if (res.findings.length === 0) {
    console.log("PASS: No MCP or agent-hook security misconfigurations detected.");
    return;
  }
  for (const f of res.findings) {
    console.log(
      `[${f.severity.toUpperCase()}] ${f.ruleId} ${f.ruleName} @ ${f.file}:${f.line || 1} (${f.server})`,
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
    if (cmd === "doctor") {
      const target = positional[1] || ".";
      const format = (flags.format || "table").toLowerCase();
      const res = runDoctor(target, {
        pii: Boolean(flags.pii),
        noMcp: Boolean(flags["no-mcp"]),
        verifyLock: Boolean(flags["verify-lock"]),
        lockPath: flags.lock,
        costPath: flags.cost,
      });

      if (flags.html) {
        const htmlOut = path.resolve(flags.html);
        const html = generateHtmlReport(res.scan, res.cost, res.mcp, res.lock);
        fs.mkdirSync(path.dirname(htmlOut), { recursive: true });
        fs.writeFileSync(htmlOut, html, "utf8");
      }

      if (!flags.quiet) {
        if (format === "json") {
          console.log(JSON.stringify(res, null, 2));
        } else if (format === "sarif") {
          console.log(JSON.stringify(toSarif(res), null, 2));
        } else {
          printDoctorTable(res);
          if (flags.html) {
            console.log(`\nHTML report written to ${path.resolve(flags.html)}`);
          }
        }
      }

      checkFailOn(res.findings, flags["fail-on"]);
      return;
    }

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
        } else if (format === "sarif") {
          console.log(JSON.stringify(toSarif(result), null, 2));
        } else {
          printMcpTable(result);
        }
      }

      if (flags["suggest-fixes"] && fs.statSync(path.resolve(target)).isFile()) {
        const parsed = JSON.parse(fs.readFileSync(path.resolve(target), "utf8"));
        const { fixed, changes } = suggestMcpFixes(parsed);
        console.log("\nSuggested Safe Fixes:");
        for (const c of changes) console.log(`  - ${c}`);
        console.log(JSON.stringify(fixed, null, 2));
      }

      checkFailOn(result.findings, flags["fail-on"]);
      return;
    }

    if (cmd === "mcp-lock") {
      const dir = positional[1] || ".";
      const format = (flags.format || "table").toLowerCase();
      if (flags.verify) {
        const res = verifyMcpLockfile(dir, flags.lock);
        if (format === "json") {
          console.log(JSON.stringify(res, null, 2));
        } else if (res.ok) {
          console.log(
            `PASS: MCP lockfile verified (${res.serverCount} server(s), ${res.currentIntegrity}).`,
          );
        } else {
          console.log(`FAIL: MCP lockfile integrity drift detected (${res.lockPath}):`);
          for (const f of res.findings) {
            console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId} ${f.ruleName}: ${f.snippet}`);
          }
        }
        if (!res.ok) process.exit(2);
        return;
      }

      const { lockPath, lock } = writeMcpLockfile(dir, flags.lock);
      if (format === "json") {
        console.log(JSON.stringify({ lockPath, ...lock }, null, 2));
      } else {
        console.log(
          `MCP lockfile written to ${lockPath} (${lock.serverCount} server(s), ${lock.integrity}).`,
        );
      }
      return;
    }

    if (cmd === "guard-stdin") {
      const raw = fs.readFileSync(0, "utf8").trim();
      if (!raw) {
        console.log(JSON.stringify({ decision: "allow", reason: "Empty stdin." }));
        return;
      }
      const event = JSON.parse(raw);
      const res = evaluateGuardEvent(event, { blockOn: flags["block-on"] || "high" });
      if (res.decision === "block") {
        console.error(res.reason);
        console.log(JSON.stringify(res));
        process.exit(2);
      }
      console.log(JSON.stringify(res));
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
        dryRun:
          Boolean(flags["dry-run"]) || (!flags.out && !flags["in-place"]),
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
          throw new Error(
            `Invalid --fail-above amount: ${flags["fail-above"]}`,
          );
        }
        if (res.totalCostUsd > cap) process.exit(2);
      }
      return;
    }

    if (cmd === "report") {
      const target = positional[1] || ".";
      const outPath = path.resolve(flags.out || "agentguard-report.html");
      const doc = runDoctor(target, {
        costPath: flags.cost,
        noMcp: Boolean(flags["no-mcp"]),
      });
      const html = generateHtmlReport(doc.scan, doc.cost, doc.mcp, doc.lock);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, html, "utf8");
      console.log(
        `Report written to ${outPath} (Grade ${doc.grade}, ${doc.findings.length} total findings).`,
      );
      return;
    }

    if (cmd === "init-hook") {
      const dir = positional[1] || ".";
      const res = installPreCommitHook(dir);
      console.log(`AgentGuard pre-commit hook ${res.status}: ${res.hookPath}`);
      return;
    }

    if (cmd === "init-claude-hook") {
      const dir = positional[1] || ".";
      const res = installClaudeFirewallHook(dir, { command: flags.command });
      console.log(
        `AgentGuard Claude Code PreToolUse firewall ${res.status}: ${res.settingsPath}`,
      );
      return;
    }

    throw new Error(`Unknown command: ${cmd}. Run 'agentguard --help'.`);
  } catch (err) {
    console.error(
      `Error: ${err instanceof Error ? err.message : String(err)}`,
    );
    process.exit(1);
  }
}

main();
