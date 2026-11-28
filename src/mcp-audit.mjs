import fs from "node:fs";
import path from "node:path";
import { SEVERITY_RANK } from "./rules.mjs";
import { maskMatch, scanText } from "./scanner.mjs";

const MCP_CONFIG_FILENAMES = new Set([
  ".mcp.json",
  "mcp.json",
  "mcp_config.json",
  "claude_desktop_config.json",
]);

const MCP_CONFIG_REL_SUFFIXES = [
  ".cursor/mcp.json",
  ".vscode/mcp.json",
  ".claude/settings.json",
  ".claude/settings.local.json",
  ".codeium/windsurf/mcp_config.json",
];

const UNPINNED_RUNNERS = new Set(["npx", "bunx", "pnpx", "uvx"]);
const SHELL_BINARIES = new Set(["sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"]);
const DANGEROUS_FLAGS = [
  "--dangerously-skip-permissions",
  "--allow-all",
  "--no-sandbox",
  "--yolo",
  "--trust-all",
  "--disable-auth",
];
const OVERBROAD_PATHS = new Set(["/", "/*", "C:\\", "C:/", "~", "$HOME", "%USERPROFILE%"]);
const SENSITIVE_PATH_RE = /(?:~\/\.ssh|~\/\.aws|~\/\.gnupg|~\/\.kube|id_rsa|keypair\.json|\.makefun|secrets?\/|\.env\b)/i;
const EPHEMERAL_TUNNEL_RE = /\b(?:ngrok(?:-free)?\.(?:app|io)|trycloudflare\.com|loca\.lt|localtunnel\.me|serveo\.net)\b/i;

function hasVersionPin(pkgArg) {
  if (!pkgArg || pkgArg.startsWith("-") || pkgArg.startsWith(".") || pkgArg.startsWith("/")) {
    return true;
  }
  // Scoped package: @scope/pkg@1.2.3
  if (pkgArg.startsWith("@")) {
    const slash = pkgArg.indexOf("/");
    if (slash === -1) return true;
    const afterScope = pkgArg.slice(slash + 1);
    return /@[^@\s]+$/.test(afterScope) && !/@latest$/i.test(afterScope);
  }
  // Unscoped package: pkg@1.2.3 or pkg==1.2.3
  return (/@[^@\s]+$/.test(pkgArg) && !/@latest$/i.test(pkgArg)) || /==[^\s]+$/.test(pkgArg);
}

function extractMcpServers(parsed) {
  if (!parsed || typeof parsed !== "object") return null;
  if (parsed.mcpServers && typeof parsed.mcpServers === "object" && !Array.isArray(parsed.mcpServers)) {
    return parsed.mcpServers;
  }
  if (parsed.servers && typeof parsed.servers === "object" && !Array.isArray(parsed.servers)) {
    return parsed.servers;
  }
  return null;
}

function isLocalhostUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return (
      u.hostname === "localhost" ||
      u.hostname === "127.0.0.1" ||
      u.hostname === "::1" ||
      u.hostname === "[::1]"
    );
  } catch {
    return false;
  }
}

/**
 * Audit a single parsed MCP configuration object for security misconfigurations.
 * @param {object} configObj Parsed JSON object containing `mcpServers` or `servers`.
 * @param {string} [filePath="<mcp.json>"]
 */
export function auditMcpConfigObject(configObj, filePath = "<mcp.json>") {
  const servers = extractMcpServers(configObj);
  if (!servers) {
    return {
      file: filePath,
      serversAudited: 0,
      findings: [],
    };
  }

  const findings = [];
  const serverEntries = Object.entries(servers);

  function addFinding(ruleId, ruleName, severity, serverName, snippet, remediation) {
    findings.push({
      ruleId,
      ruleName,
      category: "mcp",
      severity,
      file: filePath,
      server: serverName,
      line: 1,
      column: 1,
      snippet,
      remediation,
    });
  }

  for (const [serverName, cfg] of serverEntries) {
    if (!cfg || typeof cfg !== "object") continue;

    const command = typeof cfg.command === "string" ? cfg.command.trim() : "";
    const baseCmd = path.basename(command).toLowerCase();
    const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
    const env = cfg.env && typeof cfg.env === "object" ? cfg.env : {};
    const headers = cfg.headers && typeof cfg.headers === "object" ? cfg.headers : {};
    const url = typeof cfg.url === "string" ? cfg.url.trim() : typeof cfg.serverUrl === "string" ? cfg.serverUrl.trim() : "";

    // MCP-001: Hardcoded live secrets inside env / headers / args / url
    const envPairs = [
      ...Object.entries(env).map(([k, v]) => `${k}=${String(v)}`),
      ...Object.entries(headers).map(([k, v]) => `${k}: ${String(v)}`),
      ...args,
      url,
    ].join("\n");

    const secretHits = scanText(envPairs, { filePath, secrets: true, injections: false });
    for (const hit of secretHits) {
      addFinding(
        "MCP-001",
        `Hardcoded Secret in MCP Server (${hit.ruleName})`,
        "critical",
        serverName,
        `${serverName}: ${hit.snippet}`,
        `Remove plaintext credentials from MCP config for "${serverName}"; reference environment variables or OS keychain instead.`,
      );
    }

    // MCP-002: Unpinned npx / uvx / bunx package execution
    if (UNPINNED_RUNNERS.has(baseCmd)) {
      const pkgArg = args.find((a) => !a.startsWith("-"));
      if (pkgArg && !hasVersionPin(pkgArg)) {
        addFinding(
          "MCP-002",
          "Unpinned Dynamic Package Runner in MCP Server",
          "critical",
          serverName,
          `${baseCmd} ${args.join(" ")}`,
          `Pin "${pkgArg}" to an exact immutable version (e.g. ${pkgArg}@1.2.3) so a compromised registry release cannot execute arbitrary code on startup.`,
        );
      }
    }

    // MCP-003: Insecure remote HTTP or ephemeral tunnel MCP endpoint
    if (url) {
      if (url.startsWith("http://") && !isLocalhostUrl(url)) {
        addFinding(
          "MCP-003",
          "Unencrypted Remote HTTP MCP Endpoint",
          "high",
          serverName,
          maskMatch(url),
          `Use HTTPS for remote MCP server "${serverName}" to protect tool payloads and auth headers in transit.`,
        );
      }
      if (EPHEMERAL_TUNNEL_RE.test(url)) {
        addFinding(
          "MCP-003",
          "Ephemeral Tunnel Host in MCP Endpoint",
          "high",
          serverName,
          maskMatch(url),
          `Avoid ephemeral tunnel URLs for "${serverName}"; host MCP servers on a verified domain with TLS and authentication.`,
        );
      }
    }

    // MCP-004: Overly broad filesystem scope or dangerous bypass flags
    for (const arg of args) {
      const trimmed = arg.trim();
      if (OVERBROAD_PATHS.has(trimmed)) {
        addFinding(
          "MCP-004",
          "Overly Broad Filesystem Root Granted to MCP Server",
          "high",
          serverName,
          `${serverName} arg="${trimmed}"`,
          `Scope "${serverName}" to a dedicated project subdirectory instead of root or full home directory.`,
        );
      }
      if (DANGEROUS_FLAGS.includes(trimmed.toLowerCase())) {
        addFinding(
          "MCP-004",
          "Dangerous Permission-Bypass Flag in MCP Server",
          "high",
          serverName,
          `${serverName} flag="${trimmed}"`,
          `Remove "${trimmed}" from MCP server "${serverName}" and enforce explicit tool approvals.`,
        );
      }
      if (SENSITIVE_PATH_RE.test(trimmed)) {
        addFinding(
          "MCP-008",
          "Sensitive Credential Path Exposed to MCP Server",
          "high",
          serverName,
          `${serverName} arg="${maskMatch(trimmed)}"`,
          `Do not mount or pass sensitive credential paths (~/.ssh, ~/.aws, .env, keypairs) into MCP server "${serverName}".`,
        );
      }
    }

    // MCP-005: Inline shell command execution
    if (SHELL_BINARIES.has(baseCmd)) {
      const joined = `${baseCmd} ${args.join(" ")}`;
      addFinding(
        "MCP-005",
        "Direct Shell Wrapper Used as MCP Server Command",
        "high",
        serverName,
        maskMatch(joined),
        `Invoke a pinned executable directly instead of wrapping "${serverName}" through ${baseCmd}.`,
      );
    }

    // MCP-006: Unrestricted network binding or write-all flags
    const fullArgsStr = args.join(" ");
    if (/\b0\.0\.0\.0\b/.test(fullArgsStr) || /\b--host(?:=|\s+)0\.0\.0\.0\b/.test(fullArgsStr)) {
      addFinding(
        "MCP-006",
        "MCP Server Bound to All Network Interfaces (0.0.0.0)",
        "medium",
        serverName,
        `${serverName}: ${maskMatch(fullArgsStr)}`,
        `Bind local MCP server "${serverName}" strictly to 127.0.0.1 instead of 0.0.0.0.`,
      );
    }

    // MCP-007: Prompt injection or exfiltration directives embedded in config text
    const serializedCfg = JSON.stringify(cfg);
    const injHits = scanText(serializedCfg, { filePath, secrets: false, injections: true });
    for (const hit of injHits) {
      addFinding(
        "MCP-007",
        `Prompt-Injection / Malicious Command in MCP Config (${hit.ruleName})`,
        hit.severity === "critical" ? "critical" : "high",
        serverName,
        `${serverName}: ${hit.snippet}`,
        `Inspect and sanitize MCP server "${serverName}" configuration before enabling it.`,
      );
    }
  }

  findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);

  return {
    file: filePath,
    serversAudited: serverEntries.length,
    findings,
  };
}

function isLikelyMcpConfig(absFile, rootDir) {
  const base = path.basename(absFile).toLowerCase();
  if (MCP_CONFIG_FILENAMES.has(base)) return true;
  const rel = path.relative(rootDir, absFile).replace(/\\/g, "/").toLowerCase();
  return MCP_CONFIG_REL_SUFFIXES.some((s) => rel === s || rel.endsWith(`/${s}`));
}

/**
 * Audit a single MCP JSON file or recursively discover & audit all MCP configs under a directory.
 * @param {string} targetPath
 */
export function auditMcpConfigs(targetPath) {
  const absTarget = path.resolve(targetPath);
  const stat = fs.statSync(absTarget);
  const rootDir = stat.isDirectory() ? absTarget : path.dirname(absTarget);
  const configFiles = [];

  if (stat.isFile()) {
    configFiles.push(absTarget);
  } else {
    const ignored = new Set([".git", "node_modules", "dist", "build", ".next", "target", ".venv"]);
    function walk(dir) {
      let entries;
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const ent of entries) {
        const full = path.join(dir, ent.name);
        if (ent.isDirectory()) {
          if (!ignored.has(ent.name)) walk(full);
        } else if (ent.isFile() && isLikelyMcpConfig(full, rootDir)) {
          configFiles.push(full);
        }
      }
    }
    walk(absTarget);
  }

  const findings = [];
  const auditedFiles = [];
  let totalServers = 0;

  for (const file of configFiles) {
    let parsed;
    try {
      parsed = JSON.parse(fs.readFileSync(file, "utf8"));
    } catch {
      continue;
    }
    const rel = path.relative(rootDir, file).replace(/\\/g, "/") || path.basename(file);
    const res = auditMcpConfigObject(parsed, rel);
    if (res.serversAudited > 0 || stat.isFile()) {
      auditedFiles.push({ file: rel, serversAudited: res.serversAudited, findings: res.findings.length });
      totalServers += res.serversAudited;
      findings.push(...res.findings);
    }
  }

  const summary = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    summary[f.severity] = (summary[f.severity] || 0) + 1;
  }
  const riskScore = Math.min(
    100,
    summary.critical * 30 + summary.high * 15 + summary.medium * 6 + summary.low * 2,
  );

  return {
    target: absTarget,
    auditedAt: new Date().toISOString(),
    configsAudited: auditedFiles.length,
    serversAudited: totalServers,
    riskScore,
    summary,
    files: auditedFiles,
    findings,
  };
}
