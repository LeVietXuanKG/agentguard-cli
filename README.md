# AgentGuard CLI

**Zero-dependency security scanner, MCP config auditor, deterministic JSONL transcript redactor, and token-spend auditor built for AI coding agents.**

Built for developers running **Claude Code**, **OpenAI Codex**, **Cursor**, **Windsurf**, **Antigravity**, and **MCP servers** — pure Node.js 20+ ESM, **0 runtime dependencies**, runs in milliseconds completely offline.

[![Node >=20](https://img.shields.io/badge/node-%3E%3D20.0.0-brightgreen)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-blue)](./package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](./LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple)](https://sarifweb.azurewebsites.net/)

> **Live Interactive Browser Demo:** Open [`docs/index.html`](./docs/index.html) (or GitHub Pages once enabled) to test secret scanning, prompt-injection detection, and MCP config auditing directly in your browser with zero backend.

---

## Why AgentGuard?

Traditional secret scanners were built for static source files — not AI coding workflows:

1. **AI session transcripts leak everything.** JSONL logs from Claude Code, Codex, and Antigravity capture tool outputs, `.env` snippets, API keys, Solana/EVM private keys, BIP-39 mnemonics, and personal paths. Sharing a transcript for debugging, evals, or bounty submissions can leak live keys in seconds.
2. **Untrusted repos and docs contain prompt-injection traps.** Trojan Source bidi overrides (`\u{202E}`), zero-width steganography, hidden HTML comments, visually hidden CSS instructions, and markdown image exfiltration beacons hijack autonomous agents.
3. **MCP configs are the new supply-chain blind spot.** Unpinned `npx -y` / `uvx` MCP servers, hardcoded tokens inside `.mcp.json`, root `/` mounts, `--dangerously-skip-permissions`, and unencrypted remote HTTP endpoints quietly expose developer machines.
4. **Autonomous loops burn silent token bills.** AgentGuard parses Claude, OpenAI, and Gemini/Antigravity JSONL logs to calculate exact estimated spend, prompt-cache savings, and enforce `--fail-above` budget ceilings.

---

## Quickstart

```bash
# Run directly with Node 20+ (no build step, zero dependencies)
git clone https://github.com/LeVietXuanKG/agentguard-cli.git
cd agentguard-cli
npm link   # or run via: node bin/agentguard.mjs <command>

# 1. Scan your repo for leaked secrets & prompt-injection traps
agentguard scan . --fail-on high

# 2. Audit all MCP configs (.mcp.json, .cursor/mcp.json, .vscode/mcp.json, .claude/settings.json)
agentguard mcp-audit . --fail-on high

# 3. Discover local AI agent transcript & config locations (read-only metadata)
agentguard discover

# 4. Deterministically redact secrets + personal paths in a JSONL transcript
agentguard redact session.jsonl --strip-pii --out session.clean.jsonl

# 5. Audit token usage, prompt-cache savings, and enforce spend limits
agentguard cost ~/.claude/projects --threshold 5 --fail-above 25

# 6. Generate a self-contained interactive dark-mode HTML audit report (Scan + MCP + Cost)
agentguard report . --cost ~/.claude/projects --out agentguard-report.html

# 7. Install a git pre-commit hook that scans exact staged git blobs safely
agentguard init-hook .
```

---

## Commands Reference

| Command | Description | Key Flags |
|---|---|---|
| `agentguard scan [path]` | Scan files/dirs or staged git blobs for 21 secret rules, 10 prompt-injection rules, and optional PII paths | `--staged`, `--format table\|json\|sarif`, `--fail-on critical\|high\|medium\|low`, `--pii`, `--no-secrets`, `--no-injections`, `--quiet` |
| `agentguard mcp-audit [path]` | Discover and audit MCP JSON configs for 8 security misconfiguration classes | `--format table\|json`, `--fail-on critical\|high\|medium\|low`, `--quiet` |
| `agentguard discover [dir]` | List detected Claude Code, Codex, Cursor, Windsurf, Antigravity, and workspace agent files | `--home <dir>`, `--format table\|json` |
| `agentguard redact <file>` | Deterministically replace secrets (`[REDACTED:SEC-XXX:sha256_8]`) while keeping valid JSONL | `--out <file>`, `--in-place`, `--dry-run`, `--strip-pii`, `--redact <literal>` (repeatable) |
| `agentguard cost [path]` | Parse Claude, OpenAI, and Gemini/Antigravity JSONL/JSON logs for USD spend & cache savings | `--threshold <usd>`, `--fail-above <usd>`, `--format table\|json` |
| `agentguard report [path]` | Generate a standalone interactive HTML audit dashboard (Scan + MCP + Cost) | `--out <file>`, `--cost <log-path>`, `--no-mcp` |
| `agentguard init-hook [dir]` | Install an idempotent `.git/hooks/pre-commit` guard using `scan --staged` | — |

Exit codes: `0` clean, `1` runtime/argument error, `2` policy threshold violated (`--fail-on` or `--fail-above`).

---

## Detection Coverage (39+ Built-in Rules)

### Secret & Credential Leak Rules (`SEC-001` – `SEC-021`)
- **AI Providers:** Anthropic (`sk-ant-...`), OpenAI (`sk-proj-...`), OpenRouter (`sk-or-v1-...`), xAI (`xai-...`), Groq (`gsk_...`), Perplexity (`pplx-...`), Replicate (`r8_...`), Google/Gemini (`AIza...`)
- **Crypto & Wallets:** Solana 64-byte JSON keypair arrays, Solana Base58 private keys, EVM 64-hex private key assignments, BIP-39 12/24-word mnemonic phrase assignments
- **Cloud, VCS & SaaS:** GitHub PATs (`ghp_`, `github_pat_`), AWS Access Key IDs, Stripe Live keys, PEM Private Key blocks, Discord & Slack webhooks/bot tokens, Telegram bot tokens, Database URIs with passwords, npm/PyPI/HuggingFace tokens, Notion/Linear/Supabase/Vercel tokens, JWTs, Live Bearer headers, high-entropy generic secret assignments
- **Anti-False-Positive Engine:** Shannon entropy filtering, placeholder/template detection (`${VAR}`, `example...`, `[REDACTED:...]`), and inline suppression (`// agentguard-ignore SEC-014` or `// agentguard-ignore-next-line INJ-004`)

### Prompt-Injection & Smuggling Rules (`INJ-001` – `INJ-010`)
- Trojan Source bidirectional Unicode overrides (`\u{202A}`–`\u{202E}`, `\u{2066}`–`\u{2069}`) with visible codepoint rendering
- Zero-width & Unicode Tag (`U+E0000`–`U+E007F`) hidden prompt steganography
- System prompt override directives & covert stealth/sandbox-bypass instructions
- Hidden HTML comment agent directives & visually hidden CSS (`display:none`, `font-size:0`, `opacity:0`) prompt smuggling
- Sensitive credential file exfiltration (`~/.ssh`, `~/.aws`, `.env`, `keypair.json` + network tools)
- Remote script pipe-to-shell (`curl` / `wget` piped directly into a shell interpreter) & base64 decode-to-exec chains
- Markdown image data-exfiltration beacons (external markdown image URLs embedding dynamic template variables)

### MCP Config Security Audit Rules (`MCP-001` – `MCP-008`)
- `MCP-001` Hardcoded live secrets inside `env`, `headers`, `args`, or `url`
- `MCP-002` Unpinned dynamic runners (`npx`, `uvx`, `bunx`, `pnpx` without `@version` pin)
- `MCP-003` Unencrypted remote `http://` (non-localhost) or ephemeral tunnel (`ngrok`, `trycloudflare`) MCP endpoints
- `MCP-004` Root/home filesystem mounts (`/`, `C:\`, `~`, `$HOME`) & dangerous bypass flags (`--dangerously-skip-permissions`, `--allow-all`, `--yolo`)
- `MCP-005` Direct shell wrapper invocation (`sh`, `bash`, `cmd`, `powershell`) as MCP command
- `MCP-006` Unrestricted `0.0.0.0` network interface binding
- `MCP-007` Prompt-injection / exfiltration payloads embedded inside MCP server metadata
- `MCP-008` Sensitive credential paths (`~/.ssh`, `~/.aws`, `.env`, `keypair.json`) exposed in MCP arguments

---

## Project Configuration (`.agentguard.json` & `.agentguardignore`)

```json
{
  "ignore": ["fixtures/", "*.snap"],
  "disableRules": ["SEC-014"],
  "customRules": [
    {
      "id": "ORG-001",
      "name": "Internal API Token",
      "severity": "high",
      "pattern": "ACME_LIVE_[A-Za-z0-9]{24}",
      "remediation": "Rotate internal token in Vault."
    }
  ]
}
```

---

## GitHub Actions & SARIF Integration

Upload findings directly to GitHub Code Scanning (Security tab):

```yaml
name: AgentGuard Security
on: [push, pull_request]
jobs:
  agentguard:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - run: npx agentguard-cli scan . --format sarif > agentguard.sarif
      - run: npx agentguard-cli mcp-audit . --fail-on high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: agentguard.sarif
```

---

## Programmatic Library API

```js
import {
  scanDirectory,
  scanGitStaged,
  auditMcpConfigs,
  redactFile,
  analyzeCosts,
  discoverAgentArtifacts,
  generateHtmlReport,
  toSarif,
} from "agentguard-cli";

const scan = scanDirectory(".", { pii: true });
const mcp = auditMcpConfigs(".");
const costs = analyzeCosts("./logs", { alertThresholdUsd: 5 });
const html = generateHtmlReport(scan, costs, mcp);
```

---

## Support & Pro Policy Pack

AgentGuard CLI core is 100% open source under the **MIT License**.
If AgentGuard protects your repos, wallets, or agent workflows, consider sponsoring development via [GitHub Sponsors](https://github.com/sponsors/LeVietXuanKG) or grabbing the **AgentGuard Pro Policy & Compliance Pack** (enterprise `.agentguard.json` rule packs, reusable GitHub Actions workflows, and team compliance templates in `pro-templates/`).
