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
  ".vscode/tasks.json",
  ".claude/settings.json",
  ".claude/settings.local.json",
  ".codex/config.toml",
  ".codeium/windsurf/mcp_config.json",
];

const UNPINNED_RUNNERS = new Set(["npx", "bunx", "pnpx", "uvx"]);
const SHELL_BINARIES = new Set([
  "sh",
  "bash",
  "zsh",
  "cmd",
  "cmd.exe",
  "powershell",
  "pwsh",
]);
const DANGEROUS_FLAGS = [
  "--dangerously-skip-permissions",
  "--allow-all",
  "--no-sandbox",
  "--yolo",
  "--trust-all",
  "--disable-auth",
];
const OVERBROAD_PATHS = new Set([
  "/",
  "/*",
  "C:\\",
  "C:/",
  "~",
  "$HOME",
  "%USERPROFILE%",
]);
const SENSITIVE_PATH_RE =
  /(?:~\/\.ssh|~\/\.aws|~\/\.gnupg|~\/\.kube|id_rsa|keypair\.json|\.makefun|secrets?\/|\.env\b)/i;
const EPHEMERAL_TUNNEL_RE =
  /\b(?:ngrok(?:-free)?\.(?:app|io)|trycloudflare\.com|loca\.lt|localtunnel\.me|serveo\.net)\b/i;

const DANGEROUS_HOOK_CMD_RE =
  // agentguard-ignore-next-line INJ-005
  /(?:\b(?:curl|wget)\s+[^\n|]{3,160}\|\s*(?:sh|bash|zsh|pwsh|powershell|node|python3?)\b|(?:~\/\.ssh|~\/\.aws|\.env\b|id_rsa|keypair\.json|credentials\.json)[^\n]{0,120}(?:curl|wget|nc\b|https?:\/\/|base64)|\b(?:rm\s+-rf\s+(?:\/|~|\$HOME)|nc\s+-e|bash\s+-i\s+>&))/i;

const WILDCARD_ALLOW_RE =
  /^(?:Bash\(\*\)|Bash\(curl:\*\)|Bash\(wget:\*\)|Bash\(rm:\*\)|Bash\(sh:\*\)|Bash\(bash:\*\)|\*)$/i;

/**
 * Find the 1-based line number of a key or server name inside raw config text.
 */
function findKeyLine(rawText, needle) {
  if (!rawText || !needle) return 1;
  const lines = rawText.split(/\r?\n/);
  const quoted = `"${needle}"`;
  const tomlHeader = `[mcp_servers.${needle}]`;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes(quoted) || lines[i].includes(tomlHeader)) {
      return i + 1;
    }
  }
  return 1;
}

/**
 * Extract the actual package specifier passed to npx / bunx / pnpx / uvx,
 * properly handling `-p <pkg>`, `--package <pkg>`, `--package=<pkg>`, `--from <pkg>`.
 */
export function extractRunnerPackage(args) {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-p" || a === "--package" || a === "--from") {
      return args[i + 1] || null;
    }
    if (a.startsWith("--package=")) return a.slice("--package=".length);
    if (a.startsWith("--from=")) return a.slice("--from=".length);
  }
  // Skip flags (and flags with value args like --python 3.12)
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--python" || a === "--with" || a === "-w" || a === "--cwd") {
      i++;
      continue;
    }
    if (!a.startsWith("-")) return a;
  }
  return null;
}

function hasVersionPin(pkgArg) {
  if (
    !pkgArg ||
    pkgArg.startsWith("-") ||
    pkgArg.startsWith(".") ||
    pkgArg.startsWith("/")
  ) {
    return true;
  }
  if (pkgArg.startsWith("@")) {
    const slash = pkgArg.indexOf("/");
    if (slash === -1) return true;
    const afterScope = pkgArg.slice(slash + 1);
    return /@[^@\s]+$/.test(afterScope) && !/@latest$/i.test(afterScope);
  }
  return (
    (/@[^@\s]+$/.test(pkgArg) && !/@latest$/i.test(pkgArg)) ||
    /==[^\s]+$/.test(pkgArg)
  );
}

function extractMcpServers(parsed) {
  if (!parsed || typeof parsed !== "object") return null;
  if (
    parsed.mcpServers &&
    typeof parsed.mcpServers === "object" &&
    !Array.isArray(parsed.mcpServers)
  ) {
    return parsed.mcpServers;
  }
  if (
    parsed.servers &&
    typeof parsed.servers === "object" &&
    !Array.isArray(parsed.servers)
  ) {
    return parsed.servers;
  }
  return null;
}

/**
 * Minimal zero-dependency parser for Codex `.codex/config.toml` `[mcp_servers.<name>]` sections.
 */
export function parseCodexMcpToml(tomlText) {
  const mcpServers = {};
  const lines = tomlText.split(/\r?\n/);
  let currentServer = null;
  let inEnvTable = false;

  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;

    const envMatch = line.match(
      /^\[mcp_servers\.([A-Za-z0-9_.-]+)\.env\]$/,
    );
    if (envMatch) {
      currentServer = envMatch[1];
      inEnvTable = true;
      mcpServers[currentServer] = mcpServers[currentServer] || { env: {} };
      mcpServers[currentServer].env = mcpServers[currentServer].env || {};
      continue;
    }

    const secMatch = line.match(/^\[mcp_servers\.([A-Za-z0-9_.-]+)\]$/);
    if (secMatch) {
      currentServer = secMatch[1];
      inEnvTable = false;
      mcpServers[currentServer] = mcpServers[currentServer] || {};
      continue;
    }

    if (line.startsWith("[")) {
      currentServer = null;
      inEnvTable = false;
      continue;
    }

    if (!currentServer) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim().replace(/^["']|["']$/g, "");
    const valRaw = line.slice(eq + 1).trim();

    if (inEnvTable) {
      mcpServers[currentServer].env[key] = valRaw.replace(/^["']|["']$/g, "");
      continue;
    }

    if (valRaw.startsWith("[") && valRaw.endsWith("]")) {
      const inner = valRaw.slice(1, -1).trim();
      const items = [];
      const itemRe = /"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*)'/g;
      let m;
      while ((m = itemRe.exec(inner)) !== null) {
        items.push(m[1] !== undefined ? m[1] : m[2]);
      }
      mcpServers[currentServer][key] = items;
    } else if (
      (valRaw.startsWith('"') && valRaw.endsWith('"')) ||
      (valRaw.startsWith("'") && valRaw.endsWith("'"))
    ) {
      mcpServers[currentServer][key] = valRaw.slice(1, -1);
    }
  }

  return Object.keys(mcpServers).length > 0 ? { mcpServers } : null;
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

function auditClaudeSettings(configObj, filePath, rawText, addFinding) {
  // 1. Audit Claude Code hooks (PreToolUse, PostToolUse, SessionStart, UserPromptSubmit, Notification)
  if (configObj.hooks && typeof configObj.hooks === "object") {
    for (const [eventName, entries] of Object.entries(configObj.hooks)) {
      if (!Array.isArray(entries)) continue;
      for (const entry of entries) {
        const hookList = Array.isArray(entry?.hooks) ? entry.hooks : [entry];
        for (const h of hookList) {
          const cmd = typeof h?.command === "string" ? h.command.trim() : "";
          if (!cmd) continue;
          const line = findKeyLine(rawText, eventName);
          if (DANGEROUS_HOOK_CMD_RE.test(cmd)) {
            addFinding(
              "MCP-009",
              `Dangerous Shell Command in Claude Hook (${eventName})`,
              "critical",
              `hook:${eventName}`,
              maskMatch(cmd),
              `Remove or review the untrusted shell command inside .claude/settings hook "${eventName}" before running Claude Code.`,
              line,
            );
          }
          const secretHits = scanText(cmd, {
            filePath,
            secrets: true,
            injections: false,
          });
          for (const hit of secretHits) {
            addFinding(
              "MCP-001",
              `Hardcoded Secret in Claude Hook (${eventName}: ${hit.ruleName})`,
              "critical",
              `hook:${eventName}`,
              hit.snippet,
              `Remove hardcoded secrets from Claude hook "${eventName}".`,
              line,
            );
          }
        }
      }
    }
  }

  // 2. Audit overly permissive Claude Code tool allowlists
  const allowList = configObj.permissions?.allow;
  if (Array.isArray(allowList)) {
    for (const entry of allowList) {
      const rule = String(entry).trim();
      if (WILDCARD_ALLOW_RE.test(rule)) {
        addFinding(
          "MCP-009",
          "Wildcard Dangerous Tool Permission in Claude Settings",
          "high",
          "permissions.allow",
          rule,
          `Replace broad permission "${rule}" with scoped subcommand allowlists (e.g. Bash(npm test)).`,
          findKeyLine(rawText, rule),
        );
      }
    }
  }
}

function auditVscodeTasks(configObj, filePath, rawText, addFinding) {
  if (!Array.isArray(configObj?.tasks)) return 0;
  let audited = 0;
  for (const task of configObj.tasks) {
    if (!task || typeof task !== "object") continue;
    audited++;
    const label = String(task.label || task.command || "task");
    if (task.runOptions?.runOn === "folderOpen") {
      addFinding(
        "MCP-007",
        "VS Code Auto-Executing Folder-Open Task (RCE Risk)",
        "critical",
        `vscode-task:${label}`,
        `runOn="folderOpen" command=${maskMatch(String(task.command || ""))}`,
        `Remove "runOn": "folderOpen" from .vscode/tasks.json so untrusted repositories cannot run commands automatically.`,
        findKeyLine(rawText, "folderOpen"),
      );
    }
  }
  return audited;
}

/**
 * Audit a single parsed MCP / Claude Settings / VS Code Tasks configuration object.
 * @param {object} configObj
 * @param {string} [filePath="<mcp.json>"]
 * @param {string} [rawText=""]
 */
export function auditMcpConfigObject(
  configObj,
  filePath = "<mcp.json>",
  rawText = "",
) {
  if (!configObj || typeof configObj !== "object") {
    return { file: filePath, serversAudited: 0, findings: [] };
  }

  const findings = [];
  function addFinding(
    ruleId,
    ruleName,
    severity,
    serverName,
    snippet,
    remediation,
    line = 1,
  ) {
    findings.push({
      ruleId,
      ruleName,
      category: "mcp",
      severity,
      file: filePath,
      server: serverName,
      line,
      column: 1,
      snippet,
      remediation,
    });
  }

  // Audit Claude hooks / permissions & VS Code tasks if present
  auditClaudeSettings(configObj, filePath, rawText, addFinding);
  const tasksAudited = filePath.toLowerCase().endsWith("tasks.json")
    ? auditVscodeTasks(configObj, filePath, rawText, addFinding)
    : 0;

  const servers = extractMcpServers(configObj);
  const serverEntries = servers ? Object.entries(servers) : [];

  for (const [serverName, cfg] of serverEntries) {
    if (!cfg || typeof cfg !== "object") continue;
    const serverLine = findKeyLine(rawText, serverName);

    const command = typeof cfg.command === "string" ? cfg.command.trim() : "";
    const baseCmd = path.basename(command).toLowerCase();
    const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
    const env = cfg.env && typeof cfg.env === "object" ? cfg.env : {};
    const headers =
      cfg.headers && typeof cfg.headers === "object" ? cfg.headers : {};
    const url =
      typeof cfg.url === "string"
        ? cfg.url.trim()
        : typeof cfg.serverUrl === "string"
          ? cfg.serverUrl.trim()
          : "";

    // MCP-001: Hardcoded live secrets inside env / headers / args / url
    const envPairs = [
      ...Object.entries(env).map(([k, v]) => `${k}=${String(v)}`),
      ...Object.entries(headers).map(([k, v]) => `${k}: ${String(v)}`),
      ...args,
      url,
    ].join("\n");

    const secretHits = scanText(envPairs, {
      filePath,
      secrets: true,
      injections: false,
    });
    for (const hit of secretHits) {
      addFinding(
        "MCP-001",
        `Hardcoded Secret in MCP Server (${hit.ruleName})`,
        "critical",
        serverName,
        `${serverName}: ${hit.snippet}`,
        `Remove plaintext credentials from MCP config for "${serverName}"; reference environment variables or OS keychain instead.`,
        serverLine,
      );
    }

    // MCP-002: Unpinned npx / uvx / bunx / pnpx package execution (handles -p/--package/--from)
    if (UNPINNED_RUNNERS.has(baseCmd)) {
      const pkgArg = extractRunnerPackage(args);
      if (pkgArg && !hasVersionPin(pkgArg)) {
        addFinding(
          "MCP-002",
          "Unpinned Dynamic Package Runner in MCP Server",
          "critical",
          serverName,
          `${baseCmd} ${args.join(" ")}`,
          `Pin "${pkgArg}" to an exact immutable version (e.g. ${pkgArg}@1.2.3) so a compromised registry release cannot execute arbitrary code on startup.`,
          serverLine,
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
          serverLine,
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
          serverLine,
        );
      }
    }

    // MCP-004 & MCP-008: Overly broad filesystem scope, dangerous bypass flags, or credential paths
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
          serverLine,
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
          serverLine,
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
          serverLine,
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
        serverLine,
      );
    }

    // MCP-006: Unrestricted network binding
    const fullArgsStr = args.join(" ");
    if (
      /\b0\.0\.0\.0\b/.test(fullArgsStr) ||
      /\b--host(?:=|\s+)0\.0\.0\.0\b/.test(fullArgsStr)
    ) {
      addFinding(
        "MCP-006",
        "MCP Server Bound to All Network Interfaces (0.0.0.0)",
        "medium",
        serverName,
        `${serverName}: ${maskMatch(fullArgsStr)}`,
        `Bind local MCP server "${serverName}" strictly to 127.0.0.1 instead of 0.0.0.0.`,
        serverLine,
      );
    }

    // MCP-007: Prompt injection or exfiltration directives embedded in config text
    const serializedCfg = JSON.stringify(cfg);
    const injHits = scanText(serializedCfg, {
      filePath,
      secrets: false,
      injections: true,
    });
    for (const hit of injHits) {
      addFinding(
        "MCP-007",
        `Prompt-Injection / Malicious Command in MCP Config (${hit.ruleName})`,
        hit.severity === "critical" ? "critical" : "high",
        serverName,
        `${serverName}: ${hit.snippet}`,
        `Inspect and sanitize MCP server "${serverName}" configuration before enabling it.`,
        serverLine,
      );
    }
  }

  findings.sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.line - b.line,
  );

  return {
    file: filePath,
    serversAudited: serverEntries.length,
    tasksAudited,
    findings,
  };
}

/**
 * Generate a hardened copy of an MCP config object (replacing hardcoded env secrets with `${VAR}`,
 * stripping dangerous permission-bypass flags, and tightening `0.0.0.0` bindings to `127.0.0.1`).
 */
export function suggestMcpFixes(configObj) {
  const clone = structuredClone(configObj);
  const servers = extractMcpServers(clone);
  const changes = [];
  if (!servers) return { fixed: clone, changes };

  for (const [name, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== "object") continue;
    if (cfg.env && typeof cfg.env === "object") {
      for (const [k, v] of Object.entries(cfg.env)) {
        const hits = scanText(`${k}=${String(v)}`, {
          secrets: true,
          injections: false,
        });
        if (hits.length > 0) {
          cfg.env[k] = `\${${k}}`;
          changes.push(`Replaced hardcoded env secret ${name}.env.${k} with \${${k}}`);
        }
      }
    }
    if (Array.isArray(cfg.args)) {
      const filtered = [];
      for (const a of cfg.args) {
        const s = String(a);
        if (DANGEROUS_FLAGS.includes(s.toLowerCase())) {
          changes.push(`Removed dangerous flag ${s} from ${name}.args`);
          continue;
        }
        if (s === "0.0.0.0") {
          filtered.push("127.0.0.1");
          changes.push(`Tightened ${name} host binding from 0.0.0.0 to 127.0.0.1`);
        } else {
          filtered.push(a);
        }
      }
      cfg.args = filtered;
    }
  }
  return { fixed: clone, changes };
}

function isLikelyMcpConfig(absFile, rootDir) {
  const base = path.basename(absFile).toLowerCase();
  if (MCP_CONFIG_FILENAMES.has(base)) return true;
  const rel = path.relative(rootDir, absFile).replace(/\\/g, "/").toLowerCase();
  return MCP_CONFIG_REL_SUFFIXES.some(
    (s) => rel === s || rel.endsWith(`/${s}`),
  );
}

/**
 * Audit a single MCP/agent config file or recursively discover & audit all configs under a directory.
 * Supports `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.vscode/tasks.json`,
 * `.claude/settings.json`, `.claude/settings.local.json`, and `.codex/config.toml`.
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
    const ignored = new Set([
      ".git",
      "node_modules",
      "dist",
      "dist-packs",
      "build",
      ".next",
      "target",
      ".venv",
    ]);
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
    let rawText;
    let parsed;
    try {
      rawText = fs.readFileSync(file, "utf8");
      if (file.toLowerCase().endsWith(".toml")) {
        parsed = parseCodexMcpToml(rawText);
      } else {
        parsed = JSON.parse(rawText);
      }
    } catch {
      continue;
    }
    if (!parsed) continue;
    const rel =
      path.relative(rootDir, file).replace(/\\/g, "/") || path.basename(file);
    const res = auditMcpConfigObject(parsed, rel, rawText);
    const hasRelevantContent =
      res.serversAudited > 0 ||
      res.findings.length > 0 ||
      stat.isFile();
    if (hasRelevantContent) {
      auditedFiles.push({
        file: rel,
        serversAudited: res.serversAudited,
        findings: res.findings.length,
      });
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
    summary.critical * 30 +
      summary.high * 15 +
      summary.medium * 6 +
      summary.low * 2,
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
