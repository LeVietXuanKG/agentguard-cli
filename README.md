# AgentGuard Audit (`v2.0.0`)

**Zero-dependency security scanner, MCP lockfile & config auditor, real-time Claude Code `PreToolUse` firewall, structural JSONL transcript redactor, and LLM token-spend auditor.**

Built for developers and teams running **Claude Code**, **OpenAI Codex**, **Cursor**, **Windsurf**, **Antigravity**, and **MCP servers** — pure Node.js 20+ ESM, **0 runtime dependencies**, runs in milliseconds completely offline.

[![Node >=20](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-blue)](./package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](./LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple)](https://sarifweb.azurewebsites.net/)

> **Live Interactive Browser Playground:** [https://levietxuankg.github.io/agentguard-cli/](https://levietxuankg.github.io/agentguard-cli/) — test secret scanning, live JSONL redaction, MCP auditing, tool-poisoning detection, and Claude Code firewall rules directly in your browser with zero backend.

---

## What's New in `v2.0.0`

1. **`agentguard doctor .`** — Unified one-command audit combining repo secret & prompt-injection scanning, deep MCP/Claude-hook/Codex-TOML/VS-Code task auditing, MCP lockfile drift checks, and optional LLM spend tracking into an **`A+`–`F` security posture grade** + merged **SARIF 2.1.0** + printable HTML report.
2. **`agentguard guard-stdin` + `init-claude-hook`** — Real-time **`<5ms` Claude Code `PreToolUse` firewall** that blocks `curl|bash`, `rm -rf /`, direct reads of `~/.ssh`/`keypair.json`/`.env`, and writing unredacted live API keys before the tool runs.
3. **`agentguard mcp-lock`** — Cryptographic **SHA-256 MCP lockfile** (`.agentguard-mcp.lock.json`) that pins every server's command, args, package version, URL, and hashed env keys (never storing plaintext secrets) to catch silent MCP rug-pulls in PRs and CI.
4. **Structural JSONL Redactor** — Parses JSONL lines structurally to redact secrets, JSON-escaped Windows paths (`C:\\Users\\...`), multiline PEM blocks, and raw 64-byte Solana numeric arrays with **0 broken JSONL lines** guaranteed.
5. **52+ Built-in Rules** — Expanded coverage for AWS Secret Access Keys, GitLab tokens, Stripe `whsec_`, SendGrid/Resend, Cloudflare/RPC/DeepSeek keys, Azure Storage keys, MCP `<IMPORTANT>` tool-poisoning tags, `.claude/settings.json` hooks & `Bash(*)` wildcards, `.codex/config.toml`, and VS Code `"runOn": "folderOpen"` RCE traps.

---

## Quickstart (Zero Install Required)

```bash
# Run immediately via GitHub (works today, zero runtime deps):
npx -y github:LeVietXuanKG/agentguard-cli doctor .

# Or install locally / from npm (once published as agentguard-audit):
git clone https://github.com/LeVietXuanKG/agentguard-cli.git
cd agentguard-cli && npm link

# 1. Unified security posture check (secrets + injections + MCP + hooks + lockfile)
agentguard doctor . --fail-on high --html agentguard-report.html

# 2. Pin all MCP servers against supply-chain tampering & verify in CI
agentguard mcp-lock . --write
agentguard mcp-lock . --verify

# 3. Install real-time Claude Code PreToolUse security firewall
agentguard init-claude-hook .

# 4. Install git pre-commit hook scanning exact staged blobs
agentguard init-hook .

# 5. Structurally redact secrets + personal paths/emails in a JSONL transcript
agentguard redact session.jsonl --strip-pii --out session.clean.jsonl

# 6. Audit multi-provider token spend & prompt-cache savings (Claude / OpenAI / Gemini)
agentguard cost ~/.claude/projects --threshold 5 --fail-above 25
```

---

## Commands Reference

| Command | Description | Key Flags |
|---|---|---|
| `agentguard doctor [path]` | Full security posture check (Grade `A+`–`F`, Repo + MCP/Hooks + Lockfile + Cost) | `--format table\|json\|sarif`, `--fail-on`, `--html <file>`, `--cost <path>`, `--verify-lock`, `--pii` |
| `agentguard scan [path]` | Scan files/dirs or exact git-staged blobs for 28 secret, 12 injection & 2 PII rules | `--staged`, `--format table\|json\|sarif`, `--fail-on`, `--pii`, `--no-secrets`, `--no-injections` |
| `agentguard mcp-audit [path]` | Audit `.mcp.json`, Cursor, Claude hooks, Codex TOML & VS Code tasks | `--format table\|json\|sarif`, `--fail-on`, `--suggest-fixes` |
| `agentguard mcp-lock [dir]` | Generate or verify `.agentguard-mcp.lock.json` SHA-256 supply-chain digest | `--write`, `--verify`, `--lock <file>`, `--format table\|json` |
| `agentguard guard-stdin` | Real-time Claude Code `PreToolUse` firewall reading hook JSON on stdin | `--block-on critical\|high\|medium\|low` |
| `agentguard discover [dir]` | Read-only inventory of Claude, Codex, Cursor, Windsurf & Antigravity artifacts | `--home <dir>`, `--format table\|json` |
| `agentguard redact <file>` | Structural JSON/JSONL & text deterministic SHA-256 redactor | `--out <file>`, `--in-place`, `--dry-run`, `--strip-pii`, `--redact <literal>` |
| `agentguard cost [path]` | Token spend, prompt-cache savings & daily breakdown across agent logs | `--threshold <usd>`, `--fail-above <usd>`, `--format table\|json` |
| `agentguard report [path]` | Self-contained printable HTML Executive Report with SVG chart & CSV export | `--out <file>`, `--cost <log-path>`, `--no-mcp` |
| `agentguard init-hook [dir]` | Install resilient `.git/hooks/pre-commit` guard using `scan --staged` | — |
| `agentguard init-claude-hook [dir]` | Merge real-time `PreToolUse` firewall into `.claude/settings.local.json` | `--command <cmd>` |

Exit codes: `0` clean, `1` runtime/argument error, `2` security policy or budget threshold violated.

---

## Pro & Team Policy Packs (`pro-templates/`)

AgentGuard core is MIT open source forever. For teams adopting AgentGuard across CI/CD and multiple repositories, [`pro-templates/`](./pro-templates/README.md) bundles:
- **6 Industry Policy Presets** (`saas-startup`, `web3-defi-solana-evm`, `enterprise-soc2-hipaa`, `ai-agent-harness`, `open-source-bounty`, `mcp-allowlist`)
- **4 Production CI & Firewall Templates** (GitHub Actions SARIF gate, PR Security Scorecard Comment Bot, GitLab CI, drop-in Claude Code `PreToolUse` settings)
- **Multi-Repo Compliance Auditor** (`pro-templates/scripts/org-audit.mjs` exporting `org-compliance-matrix.csv` + `org-scorecard.md`)

Build validated release bundles locally via `npm run build:packs`.
Instant self-serve ZIP packs: [Pro Policy & CI Pack ($19)](https://xuanbetter.gumroad.com/l/yslcd) · [Team Compliance Pack ($49)](https://xuanbetter.gumroad.com/l/invllg) · Voluntary donations via [GitHub Sponsors](https://github.com/sponsors/LeVietXuanKG).
