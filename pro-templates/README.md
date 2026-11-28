# AgentGuard Pro & Team Policy Pack (`v2.0.0`)

Turnkey security policy bundles, CI/CD gates, real-time Claude Code `PreToolUse` firewall configs, and org-wide multi-repo compliance automation for teams running AI coding agents.

## Included Industry Policy Presets (`policies/`)
Copy any preset to your repository root as `.agentguard.json`:

1. **`saas-startup.agentguard.json`** — Clerk, PostHog, Supabase Service Role JWT, and unapproved webhook exfil sinks.
2. **`web3-defi-solana-evm.agentguard.json`** — Paid RPC URL keys (Alchemy/Helius/QuickNode), Foundry/Hardhat `--private-key`, Anchor authority keypair exfil, and unverified mainnet broadcast guards.
3. **`ai-agent-harness.agentguard.json`** — Autonomy bypass flags (`--dangerously-skip-permissions`, `--yolo`), unpinned `npx`/`uvx` commands, and instruction-file persistence traps (`>> AGENTS.md`).
4. **`open-source-bounty.agentguard.json`** — Local secret path references and workstation drive-path leaks for clean contest/bounty submissions.
5. **`enterprise-soc2-hipaa.agentguard.json`** *(Team Pack)* — SSN patterns, internal `PROD_SVC_` tokens, VPN/bastion passwords, and public paste-site upload blocks.
6. **`mcp-allowlist.policy.json`** *(Team Pack)* — Curated pinned MCP server baseline and prohibited flags/mount paths.

## Included CI/CD & Firewall Templates (`ci/`)
- **`github-action-agentguard.yml`** — Runs `agentguard doctor . --format sarif --fail-on high`, uploads to GitHub Code Scanning, and publishes an Executive HTML audit artifact.
- **`claude-settings-firewall.json`** — Drop-in `.claude/settings.local.json` enforcing real-time `PreToolUse` blocking via `agentguard guard-stdin`.
- **`github-pr-comment-gate.yml`** *(Team Pack)* — Posts an executive Grade (`A+`–`F`) security scorecard table directly onto every Pull Request.
- **`gitlab-ci-agentguard.yml`** *(Team Pack)* — GitLab CI security gate with 30-day HTML & JSON compliance artifacts.

## Multi-Repo Compliance Automation (`scripts/`)
- **`org-audit.mjs`** *(Team Pack)* — Walks a directory of Git repositories, runs `runDoctor()` on every repo, and generates `org-compliance-matrix.csv` + `org-scorecard.md`.

## Building Release Archives
```bash
npm run build:packs
```
Validates every JSON template & regex pattern and outputs ready-to-upload Pro & Team bundles inside `dist-packs/`.
