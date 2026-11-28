# AgentGuard Audit v2.0.0 — 1-Click Publish & Monetization Launch Kit

> Prepared by Agent-3 for owner 1-click approval and publishing.

---

## 1. Product Positioning, npm Package & Pricing

- **Product Name:** AgentGuard Audit (`v2.0.0`) — Offline AI Coding Agent Security CLI + Pro/Team Policy Packs
- **Public Repo:** `https://github.com/LeVietXuanKG/agentguard-cli`
- **Live Sales & Interactive Playground Page:** `https://levietxuankg.github.io/agentguard-cli/` (LIVE `200 OK` on GitHub Pages!)
- **Available npm Package Name:** **`agentguard-audit`** (verified `404 AVAILABLE` on npmjs.org on 2026-11-28; note `agentguard-cli` is already taken by an unrelated reverse proxy, so `package.json` uses `"name": "agentguard-audit"` with dual bins `agentguard` & `agentguard-audit`!)
- **Works Today Without npm Publish:** `npx -y github:LeVietXuanKG/agentguard-cli doctor .`
- **Monetization Model (Open-Core + Turnkey Digital Packs):**
  1. **MIT Open Source Core (`$0`):** Drives organic GitHub stars, Show HN traffic, and GitHub Sponsors conversions (`https://github.com/sponsors/LeVietXuanKG`, already active & linked to Techcombank).
  2. **Pro Policy & CI Pack (`$19` one-time on Gumroad / LemonSqueezy / GitHub Sponsors):** `dist-packs/agentguard-pro-pack-v2.0.0.tar.gz` — 4 industry `.agentguard.json` policy packs (SaaS, Web3/Solana/EVM, AI Harness, OSS Bounty), GitHub Actions Doctor+SARIF workflow, and drop-in Claude Code `PreToolUse` firewall config.
  3. **Team Compliance Pack (`$49` one-time, unlimited seats):** `dist-packs/agentguard-team-pack-v2.0.0.tar.gz` — Everything in Pro + SOC2/HIPAA policy, curated MCP Allowlist baseline, PR Security Scorecard Comment Bot, GitLab CI workflow, and `org-audit.mjs` multi-repo CSV/Markdown compliance scanner.

---

## 2. 1-Click Publish Checklist (Owner Actions — ~5 Minutes Total)

1. **Build Verified Release Archives (10 sec):**
   ```bash
   cd projects/product-agentguard-cli
   npm run build:packs
   ```
   Outputs validated `dist-packs/agentguard-pro-pack-v2.0.0.tar.gz` and `dist-packs/agentguard-team-pack-v2.0.0.tar.gz` (or zip the two `dist-packs/agentguard-*-v2.0.0/` folders for Gumroad).
2. **Publish `agentguard-audit@2.0.0` to npm (30 sec):**
   ```bash
   cd projects/product-agentguard-cli
   npm login
   npm publish --access public
   ```
3. **Create Gumroad / LemonSqueezy Product (3 min):**
   - Upload `agentguard-pro-pack-v2.0.0` (`$19` tier) and `agentguard-team-pack-v2.0.0` (`$49` tier).
   - Swap the two `Get Pro Pack ($19)` / `Get Team Pack ($49)` URLs in `docs/index.html` to your checkout links (currently pointed safely to your active GitHub Sponsors page `https://github.com/sponsors/LeVietXuanKG` so buyers can already pay today!).
4. **Launch on Show HN / Reddit / X (1 min — copy ready below!).**

---

## 3. Ready-to-Post Launch Copy

### Show HN Post
**Title:** Show HN: AgentGuard v2 – Zero-dep CLI, MCP SHA-256 lockfile, and <5ms Claude Code PreToolUse firewall

**Body:**
I built AgentGuard Audit (`v2.0.0`, MIT, pure Node 20+, zero runtime dependencies) after running Claude Code, Codex, and MCP servers daily and realizing traditional secret scanners miss the actual AI-agent attack surface:

- **Real-time Claude Code `PreToolUse` firewall (`agentguard init-claude-hook .`)**: reads hook JSON from stdin in <5ms offline and blocks `curl|bash`, `rm -rf /`, reads of `~/.ssh`/`keypair.json`/`.env`, or writes containing live API keys before the tool executes.
- **MCP SHA-256 lockfile (`agentguard mcp-lock . --write / --verify`)**: pins every server in `.mcp.json`, `.cursor/mcp.json`, `.claude/settings.json`, and `.codex/config.toml` (hashing env values so zero secrets touch git) to stop silent MCP rug-pulls in PRs and CI.
- **Deep agent-config auditor (`agentguard mcp-audit .`)**: flags unpinned `npx`/`uvx` (`-p`/`--from`), hardcoded tokens, root `/` mounts, malicious `.claude/settings.json` hooks, `Bash(*)` wildcards, and `.vscode/tasks.json` `folderOpen` RCE traps — with SARIF 2.1.0 output.
- **Structural JSONL transcript redactor (`agentguard redact session.jsonl --strip-pii`)**: parses JSONL objects recursively so JSON-escaped Windows paths, multiline PEMs, and 64-byte Solana arrays are redacted deterministically with zero broken JSONL lines.
- **Unified `agentguard doctor .`**: A+ to F posture grade, merged SARIF, multi-provider LLM cost & cache-savings SVG chart, and printable HTML/CSV report.

Try immediately without installing: `npx -y github:LeVietXuanKG/agentguard-cli doctor .`
Live client-side browser playground (including live JSONL redaction): https://levietxuankg.github.io/agentguard-cli/
Repo: https://github.com/LeVietXuanKG/agentguard-cli

---

### Reddit (`r/ClaudeAI`, `r/cursor`, `r/netsec`, `r/mcp`) / X Thread
> Shipped **AgentGuard Audit v2.0** (MIT, 0 deps, pure Node 20+) for anyone running Claude Code, Codex, Cursor, or MCP servers:
>
> 1. **Real-time Claude Code `PreToolUse` firewall (<5ms offline):** blocks `curl|sh`, `rm -rf /`, `~/.ssh` reads & leaked key writes before execution (`agentguard init-claude-hook .`)
> 2. **MCP SHA-256 Lockfile:** detects silent MCP rug-pulls across `.mcp.json`, `.cursor/mcp.json`, `.claude/settings.json` & `.codex/config.toml` (`agentguard mcp-lock . --verify`)
> 3. **Structural JSONL Redactor:** deterministically scrubs 28 secret classes + PII paths/emails with 0 broken JSONL lines
> 4. **Prompt-Injection & MCP `<IMPORTANT>` Tool-Poisoning Scanner** + **LLM Spend & Cache-Savings Tracker**
>
> Live browser playground (zero backend): https://levietxuankg.github.io/agentguard-cli/
> Repo: https://github.com/LeVietXuanKG/agentguard-cli
