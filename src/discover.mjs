import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const WORKSPACE_AGENT_FILES = [
  "AGENTS.md",
  "CLAUDE.md",
  ".cursorrules",
  ".windsurfrules",
  ".clinerules",
  ".mcp.json",
  ".cursor/mcp.json",
  ".vscode/mcp.json",
  ".claude/settings.json",
  ".claude/settings.local.json",
  ".github/copilot-instructions.md",
];

function safeStat(p) {
  try {
    return fs.statSync(p);
  } catch {
    return null;
  }
}

function countMatchingFiles(dir, extRe, maxDepth = 4) {
  let count = 0;
  let bytes = 0;
  function walk(cur, depth) {
    if (depth > maxDepth) return;
    let entries;
    try {
      entries = fs.readdirSync(cur, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (ent.name === ".git" || ent.name === "node_modules") continue;
      const full = path.join(cur, ent.name);
      if (ent.isDirectory()) {
        walk(full, depth + 1);
      } else if (ent.isFile() && extRe.test(ent.name)) {
        const st = safeStat(full);
        if (st) {
          count++;
          bytes += st.size;
        }
      }
    }
  }
  walk(dir, 0);
  return { count, bytes };
}

/**
 * Discover installed AI coding agent transcript directories, MCP configs, and workspace instruction files.
 * Read-only metadata inspection — never reads or prints secret values.
 * @param {object} [options]
 * @param {string} [options.homeDir=os.homedir()]
 * @param {string} [options.workspaceDir=process.cwd()]
 */
export function discoverAgentArtifacts(options = {}) {
  const homeDir = path.resolve(options.homeDir || os.homedir());
  const workspaceDir = path.resolve(options.workspaceDir || process.cwd());

  const homeCandidates = [
    { agent: "Claude Code", kind: "transcripts", rel: ".claude/projects", ext: /\.jsonl$/i },
    { agent: "Claude Code", kind: "mcp-config", rel: ".claude/settings.json", ext: null },
    { agent: "Claude Desktop", kind: "mcp-config", rel: "AppData/Roaming/Claude/claude_desktop_config.json", ext: null },
    { agent: "Claude Desktop", kind: "mcp-config", rel: "Library/Application Support/Claude/claude_desktop_config.json", ext: null },
    { agent: "Claude Desktop", kind: "mcp-config", rel: ".config/Claude/claude_desktop_config.json", ext: null },
    { agent: "OpenAI Codex", kind: "transcripts", rel: ".codex/sessions", ext: /\.jsonl$/i },
    { agent: "OpenAI Codex", kind: "config", rel: ".codex/config.toml", ext: null },
    { agent: "Cursor", kind: "mcp-config", rel: ".cursor/mcp.json", ext: null },
    { agent: "Windsurf", kind: "mcp-config", rel: ".codeium/windsurf/mcp_config.json", ext: null },
    { agent: "Antigravity", kind: "transcripts", rel: ".gemini/antigravity/brain", ext: /transcript.*\.jsonl$/i },
    { agent: "OpenCode", kind: "config", rel: ".config/opencode/opencode.json", ext: null },
  ];

  const discovered = [];

  for (const cand of homeCandidates) {
    const abs = path.join(homeDir, cand.rel);
    const st = safeStat(abs);
    if (!st) continue;
    if (st.isDirectory() && cand.ext) {
      const stats = countMatchingFiles(abs, cand.ext, 4);
      discovered.push({
        scope: "user",
        agent: cand.agent,
        kind: cand.kind,
        path: abs,
        files: stats.count,
        bytes: stats.bytes,
      });
    } else if (st.isFile()) {
      discovered.push({
        scope: "user",
        agent: cand.agent,
        kind: cand.kind,
        path: abs,
        files: 1,
        bytes: st.size,
      });
    }
  }

  for (const rel of WORKSPACE_AGENT_FILES) {
    const abs = path.join(workspaceDir, rel);
    const st = safeStat(abs);
    if (!st || !st.isFile()) continue;
    const kind = rel.toLowerCase().includes("mcp") || rel.endsWith(".json") ? "mcp-config" : "instructions";
    discovered.push({
      scope: "workspace",
      agent: "Workspace",
      kind,
      path: abs,
      files: 1,
      bytes: st.size,
    });
  }

  return {
    homeDir,
    workspaceDir,
    discoveredAt: new Date().toISOString(),
    totalLocations: discovered.length,
    locations: discovered,
  };
}
