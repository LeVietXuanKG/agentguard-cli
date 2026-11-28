import fs from "node:fs";
import path from "node:path";

const HOOK_MARKER = "# agentguard-pre-commit";

const HOOK_SCRIPT = `#!/usr/bin/env sh
${HOOK_MARKER}
echo "[AgentGuard] Scanning git-staged blobs for leaked secrets and prompt-injection traps..."
if command -v agentguard >/dev/null 2>&1; then
  AG_CMD="agentguard"
elif command -v agentguard-audit >/dev/null 2>&1; then
  AG_CMD="agentguard-audit"
elif [ -f "./bin/agentguard.mjs" ]; then
  AG_CMD="node ./bin/agentguard.mjs"
else
  AG_CMD="npx --no-install agentguard-audit"
fi

$AG_CMD scan --staged --fail-on high --quiet || {
  echo "[AgentGuard] Commit blocked: security issue detected in staged changes."
  echo "[AgentGuard] Run '$AG_CMD scan --staged' for full details."
  exit 1
}
`;

/**
 * Install a local .git/hooks/pre-commit hook powered by AgentGuard (`scan --staged`).
 * Resolves global `agentguard` / `agentguard-audit`, local repo bin, or `npx --no-install` safely.
 * @param {string} [repoDir=process.cwd()]
 */
export function installPreCommitHook(repoDir = process.cwd()) {
  const gitDir = path.join(path.resolve(repoDir), ".git");
  if (!fs.existsSync(gitDir)) {
    throw new Error(`Not a git repository: ${repoDir}`);
  }
  const hooksDir = path.join(gitDir, "hooks");
  fs.mkdirSync(hooksDir, { recursive: true });
  const hookPath = path.join(hooksDir, "pre-commit");

  if (fs.existsSync(hookPath)) {
    const existing = fs.readFileSync(hookPath, "utf8");
    if (existing.includes(HOOK_MARKER)) {
      return { hookPath, status: "already-installed" };
    }
    const backupPath = `${hookPath}.pre-agentguard.bak`;
    fs.copyFileSync(hookPath, backupPath);
  }

  fs.writeFileSync(hookPath, HOOK_SCRIPT, { encoding: "utf8", mode: 0o755 });
  return { hookPath, status: "installed" };
}

/**
 * Install or merge a real-time Claude Code `PreToolUse` security firewall hook into
 * `.claude/settings.local.json` (backing up any existing file cleanly).
 * @param {string} [repoDir=process.cwd()]
 * @param {object} [options]
 * @param {string} [options.command="agentguard guard-stdin"]
 */
export function installClaudeFirewallHook(repoDir = process.cwd(), options = {}) {
  const absDir = path.resolve(repoDir);
  const claudeDir = path.join(absDir, ".claude");
  fs.mkdirSync(claudeDir, { recursive: true });
  const settingsPath = path.join(claudeDir, "settings.local.json");
  const hookCmd = options.command || "npx --no-install agentguard-audit guard-stdin";

  let settings = {};
  if (fs.existsSync(settingsPath)) {
    const raw = fs.readFileSync(settingsPath, "utf8");
    try {
      settings = JSON.parse(raw);
    } catch {
      throw new Error(`Existing ${settingsPath} is not valid JSON.`);
    }
    const existingStr = JSON.stringify(settings.hooks || {});
    if (existingStr.includes("guard-stdin")) {
      return { settingsPath, status: "already-installed" };
    }
    fs.copyFileSync(settingsPath, `${settingsPath}.pre-agentguard.bak`);
  }

  settings.hooks = settings.hooks && typeof settings.hooks === "object" ? settings.hooks : {};
  const preTool = Array.isArray(settings.hooks.PreToolUse) ? settings.hooks.PreToolUse : [];
  preTool.push({
    matcher: "Bash|Write|Edit|MultiEdit|WebFetch",
    hooks: [
      {
        type: "command",
        command: hookCmd,
      },
    ],
  });
  settings.hooks.PreToolUse = preTool;

  fs.writeFileSync(settingsPath, `${JSON.stringify(settings, null, 2)}\n`, "utf8");
  return { settingsPath, status: "installed" };
}
