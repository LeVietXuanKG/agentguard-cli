import fs from "node:fs";
import path from "node:path";

const HOOK_MARKER = "# agentguard-pre-commit";

const HOOK_SCRIPT = `#!/usr/bin/env sh
${HOOK_MARKER}
echo "[AgentGuard] Scanning git-staged blobs for leaked secrets and prompt-injection traps..."
npx --no-install agentguard scan --staged --fail-on high --quiet || {
  echo "[AgentGuard] Commit blocked: security issue detected in staged changes."
  echo "[AgentGuard] Run 'agentguard scan --staged' for full details."
  exit 1
}
`;

/**
 * Install a local .git/hooks/pre-commit hook powered by AgentGuard (`scan --staged`).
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
