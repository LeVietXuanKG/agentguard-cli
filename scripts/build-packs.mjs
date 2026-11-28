#!/usr/bin/env node
/**
 * Validates every Pro & Team policy/CI/script template and builds clean release bundles
 * in `dist-packs/` ready for 1-click Gumroad / LemonSqueezy / GitHub Releases upload.
 * Zero external dependencies.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const PKG = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
const VERSION = PKG.version;
const DIST = path.join(ROOT, "dist-packs");

function validatePolicyJson(filePath) {
  const raw = fs.readFileSync(filePath, "utf8");
  const obj = JSON.parse(raw);
  if (Array.isArray(obj.customRules)) {
    for (const r of obj.customRules) {
      if (!r.id || !r.name || !r.pattern) {
        throw new Error(`Invalid customRule in ${filePath}: ${JSON.stringify(r)}`);
      }
      // Compile every regex to guarantee zero invalid patterns
      new RegExp(r.pattern, r.flags || "g");
    }
  }
  return obj;
}

function copyTree(files, destDir) {
  fs.rmSync(destDir, { recursive: true, force: true });
  fs.mkdirSync(destDir, { recursive: true });
  for (const [srcRel, dstRel] of files) {
    const src = path.join(ROOT, srcRel);
    const dst = path.join(destDir, dstRel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
  }
}

// 1. Validate all JSON policy & firewall templates
const jsonTemplates = [
  "pro-templates/policies/saas-startup.agentguard.json",
  "pro-templates/policies/web3-defi-solana-evm.agentguard.json",
  "pro-templates/policies/enterprise-soc2-hipaa.agentguard.json",
  "pro-templates/policies/ai-agent-harness.agentguard.json",
  "pro-templates/policies/open-source-bounty.agentguard.json",
  "pro-templates/policies/mcp-allowlist.policy.json",
  "pro-templates/ci/claude-settings-firewall.json",
];
for (const rel of jsonTemplates) {
  validatePolicyJson(path.join(ROOT, rel));
}

// 2. Build Pro Pack ($19) staging directory
const proFiles = [
  ["README.md", "README.md"],
  ["LICENSE", "LICENSE"],
  ["pro-templates/README.md", "PRO-PACK-GUIDE.md"],
  ["pro-templates/policies/saas-startup.agentguard.json", "policies/saas-startup.agentguard.json"],
  ["pro-templates/policies/web3-defi-solana-evm.agentguard.json", "policies/web3-defi-solana-evm.agentguard.json"],
  ["pro-templates/policies/ai-agent-harness.agentguard.json", "policies/ai-agent-harness.agentguard.json"],
  ["pro-templates/policies/open-source-bounty.agentguard.json", "policies/open-source-bounty.agentguard.json"],
  ["pro-templates/ci/github-action-agentguard.yml", "ci/github-action-agentguard.yml"],
  ["pro-templates/ci/claude-settings-firewall.json", "ci/claude-settings-firewall.json"],
];

const teamFiles = [
  ...proFiles,
  ["pro-templates/policies/enterprise-soc2-hipaa.agentguard.json", "policies/enterprise-soc2-hipaa.agentguard.json"],
  ["pro-templates/policies/mcp-allowlist.policy.json", "policies/mcp-allowlist.policy.json"],
  ["pro-templates/ci/github-pr-comment-gate.yml", "ci/github-pr-comment-gate.yml"],
  ["pro-templates/ci/gitlab-ci-agentguard.yml", "ci/gitlab-ci-agentguard.yml"],
  ["pro-templates/scripts/org-audit.mjs", "scripts/org-audit.mjs"],
];

const proDir = path.join(DIST, `agentguard-pro-pack-v${VERSION}`);
const teamDir = path.join(DIST, `agentguard-team-pack-v${VERSION}`);
copyTree(proFiles, proDir);
copyTree(teamFiles, teamDir);

// 3. Create .zip (or .tar.gz) archives when system tar is available
const archives = [];
for (const [name, dir] of [
  [`agentguard-pro-pack-v${VERSION}.tar.gz`, proDir],
  [`agentguard-team-pack-v${VERSION}.tar.gz`, teamDir],
]) {
  const outArchive = path.join(DIST, name);
  try {
    execFileSync("tar", ["-czf", outArchive, "-C", DIST, path.basename(dir)], {
      stdio: "ignore",
    });
    archives.push({ name, bytes: fs.statSync(outArchive).size });
  } catch {
    // Fallback cleanly if tar is unavailable
  }
}

console.log(
  JSON.stringify(
    {
      status: "ok",
      version: VERSION,
      validatedJsonTemplates: jsonTemplates.length,
      proPackFiles: proFiles.length,
      teamPackFiles: teamFiles.length,
      archives,
    },
    null,
    2,
  ),
);
