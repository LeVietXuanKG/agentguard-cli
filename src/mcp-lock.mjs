import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { extractRunnerPackage, parseCodexMcpToml } from "./mcp-audit.mjs";

export const DEFAULT_LOCKFILE_NAME = ".agentguard-mcp.lock.json";

const LOCKABLE_FILENAMES = new Set([
  ".mcp.json",
  "mcp.json",
  "mcp_config.json",
  "claude_desktop_config.json",
]);

const LOCKABLE_SUFFIXES = [
  ".cursor/mcp.json",
  ".vscode/mcp.json",
  ".claude/settings.json",
  ".claude/settings.local.json",
  ".codex/config.toml",
  ".codeium/windsurf/mcp_config.json",
];

function sha256(str) {
  return crypto.createHash("sha256").update(str).digest("hex");
}

function isLockableConfig(absFile, rootDir) {
  const base = path.basename(absFile).toLowerCase();
  if (LOCKABLE_FILENAMES.has(base)) return true;
  const rel = path.relative(rootDir, absFile).replace(/\\/g, "/").toLowerCase();
  return LOCKABLE_SUFFIXES.some((s) => rel === s || rel.endsWith(`/${s}`));
}

function extractServers(parsed) {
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
 * Normalize an MCP server entry without ever persisting plaintext secret values.
 * Env / header values are stored strictly as short SHA-256 hashes so drift is detected safely.
 */
function normalizeServer(cfg) {
  const command = typeof cfg.command === "string" ? cfg.command.trim() : null;
  const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
  const url =
    typeof cfg.url === "string"
      ? cfg.url.trim()
      : typeof cfg.serverUrl === "string"
        ? cfg.serverUrl.trim()
        : null;
  const envKeys =
    cfg.env && typeof cfg.env === "object"
      ? Object.keys(cfg.env)
          .sort()
          .reduce((acc, k) => {
            acc[k] = `sha256:${sha256(String(cfg.env[k])).slice(0, 16)}`;
            return acc;
          }, {})
      : {};
  const headerKeys =
    cfg.headers && typeof cfg.headers === "object"
      ? Object.keys(cfg.headers)
          .sort()
          .reduce((acc, k) => {
            acc[k] = `sha256:${sha256(String(cfg.headers[k])).slice(0, 16)}`;
            return acc;
          }, {})
      : {};
  const packageRef = command ? extractRunnerPackage(args) : null;

  const canonical = {
    command,
    args,
    url,
    packageRef,
    envDigests: envKeys,
    headerDigests: headerKeys,
  };
  return {
    ...canonical,
    digest: sha256(JSON.stringify(canonical)),
  };
}

/**
 * Build a deterministic cryptographic snapshot of all MCP server definitions in a workspace.
 * @param {string} [rootDir=process.cwd()]
 */
export function buildMcpLockfile(rootDir = process.cwd()) {
  const absRoot = path.resolve(rootDir);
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
  const files = [];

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
      } else if (ent.isFile() && isLockableConfig(full, absRoot)) {
        files.push(full);
      }
    }
  }
  walk(absRoot);
  files.sort();

  const servers = {};
  for (const file of files) {
    let parsed;
    try {
      const raw = fs.readFileSync(file, "utf8");
      parsed = file.toLowerCase().endsWith(".toml")
        ? parseCodexMcpToml(raw)
        : JSON.parse(raw);
    } catch {
      continue;
    }
    const srvMap = extractServers(parsed);
    if (!srvMap) continue;
    const rel = path.relative(absRoot, file).replace(/\\/g, "/");
    for (const name of Object.keys(srvMap).sort()) {
      const cfg = srvMap[name];
      if (!cfg || typeof cfg !== "object") continue;
      const key = `${rel}::${name}`;
      servers[key] = {
        file: rel,
        server: name,
        ...normalizeServer(cfg),
      };
    }
  }

  const orderedServers = {};
  for (const k of Object.keys(servers).sort()) {
    orderedServers[k] = servers[k];
  }

  return {
    lockfileVersion: 1,
    generatedBy: "agentguard-audit@2.0.0",
    serverCount: Object.keys(orderedServers).length,
    integrity: `sha256:${sha256(JSON.stringify(orderedServers))}`,
    servers: orderedServers,
  };
}

/**
 * Write `.agentguard-mcp.lock.json` to disk.
 */
export function writeMcpLockfile(rootDir = process.cwd(), lockPath) {
  const absRoot = path.resolve(rootDir);
  const outPath = path.resolve(
    lockPath || path.join(absRoot, DEFAULT_LOCKFILE_NAME),
  );
  const lock = buildMcpLockfile(absRoot);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, `${JSON.stringify(lock, null, 2)}\n`, "utf8");
  return { lockPath: outPath, lock };
}

/**
 * Verify current workspace MCP configs against a committed `.agentguard-mcp.lock.json`.
 * Detects silently added, removed, or tampered MCP server definitions ("rug-pull defense").
 */
export function verifyMcpLockfile(rootDir = process.cwd(), lockPath) {
  const absRoot = path.resolve(rootDir);
  const absLock = path.resolve(
    lockPath || path.join(absRoot, DEFAULT_LOCKFILE_NAME),
  );
  if (!fs.existsSync(absLock)) {
    return {
      ok: false,
      exists: false,
      lockPath: absLock,
      added: [],
      removed: [],
      modified: [],
      findings: [
        {
          ruleId: "MCP-010",
          ruleName: "MCP Lockfile Missing",
          category: "mcp",
          severity: "high",
          file: path.relative(absRoot, absLock).replace(/\\/g, "/"),
          server: "lockfile",
          line: 1,
          column: 1,
          snippet: `${DEFAULT_LOCKFILE_NAME} not found`,
          remediation:
            "Generate a baseline lockfile with 'agentguard mcp-lock . --write' and commit it to git.",
        },
      ],
    };
  }

  const expected = JSON.parse(fs.readFileSync(absLock, "utf8"));
  const current = buildMcpLockfile(absRoot);

  const expectedServers = expected.servers || {};
  const currentServers = current.servers || {};
  const added = [];
  const removed = [];
  const modified = [];
  const findings = [];

  for (const key of Object.keys(currentServers)) {
    const cur = currentServers[key];
    const exp = expectedServers[key];
    if (!exp) {
      added.push(key);
      findings.push({
        ruleId: "MCP-010",
        ruleName: "Unauthorized MCP Server Added Since Lockfile",
        category: "mcp",
        severity: "critical",
        file: cur.file,
        server: cur.server,
        line: 1,
        column: 1,
        snippet: `Added MCP server "${cur.server}" (${cur.command || cur.url || "custom"})`,
        remediation:
          "Audit the newly added MCP server and refresh .agentguard-mcp.lock.json only if approved.",
      });
    } else if (cur.digest !== exp.digest) {
      modified.push(key);
      findings.push({
        ruleId: "MCP-010",
        ruleName: "MCP Server Definition Modified (Integrity Drift)",
        category: "mcp",
        severity: "critical",
        file: cur.file,
        server: cur.server,
        line: 1,
        column: 1,
        snippet: `Digest drift on "${cur.server}": ${exp.digest.slice(0, 12)} -> ${cur.digest.slice(0, 12)}`,
        remediation:
          "Inspect the changed MCP command/args/url/env for supply-chain tampering before updating the lockfile.",
      });
    }
  }

  for (const key of Object.keys(expectedServers)) {
    if (!currentServers[key]) {
      const exp = expectedServers[key];
      removed.push(key);
      findings.push({
        ruleId: "MCP-010",
        ruleName: "Locked MCP Server Removed",
        category: "mcp",
        severity: "medium",
        file: exp.file,
        server: exp.server,
        line: 1,
        column: 1,
        snippet: `Removed locked MCP server "${exp.server}"`,
        remediation:
          "Confirm removal was intentional and regenerate .agentguard-mcp.lock.json.",
      });
    }
  }

  return {
    ok: added.length === 0 && removed.length === 0 && modified.length === 0,
    exists: true,
    lockPath: absLock,
    expectedIntegrity: expected.integrity,
    currentIntegrity: current.integrity,
    serverCount: current.serverCount,
    added,
    removed,
    modified,
    findings,
  };
}
