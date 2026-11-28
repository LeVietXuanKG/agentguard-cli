# AgentGuard CLI — 1-Click Publish & Monetization Launch Kit

> Prepared by Agent-3 for owner 1-click approval and publishing.

---

## 1. Product Positioning & Pricing

- **Product Name:** AgentGuard CLI (`v1.1.0`) + AgentGuard Pro Policy & CI Pack
- **Public Demo Repo:** `https://github.com/LeVietXuanKG/agentguard-cli`
- **Landing Page (GitHub Pages):** `https://levietxuankg.github.io/agentguard-cli/` (served directly from `docs/index.html`)
- **Monetization Model (Open-Core + Instant Digital Pack):**
  1. **MIT Open Source Core (`$0`):** Full zero-dependency CLI on GitHub/npm — drives organic installs, stars, and GitHub Sponsors conversions (`https://github.com/sponsors/LeVietXuanKG`).
  2. **Pro Policy & CI Pack (`$19` one-time on Gumroad / LemonSqueezy / GitHub Sponsors):** Prebuilt enterprise `.agentguard.json` policy packs (Web3/Solana/EVM + SaaS), turnkey GitHub Actions SARIF + MCP gate workflows (`pro-templates/`), and HTML compliance audit templates.
  3. **Team Compliance Pack (`$49` one-time):** Unlimited team seats + commercial invoice + custom MCP allowlist rules.

---

## 2. 1-Click Publish Checklist (Owner Actions — ~5 Minutes Total)

1. **Enable GitHub Pages (30 sec):**
   - Go to `https://github.com/LeVietXuanKG/agentguard-cli/settings/pages`
   - Source: `Deploy from a branch` -> Branch: `main` -> Folder: `/docs` -> Save.
   - Live interactive demo page goes live at `https://levietxuankg.github.io/agentguard-cli/`.
2. **Publish to npm (optional, 30 sec):**
   ```bash
   cd projects/product-agentguard-cli
   npm login
   npm publish --access public
   ```
3. **Create Gumroad / LemonSqueezy Listing (3 min):**
   - Zip `pro-templates/` + `README.md` + `LICENSE` as `agentguard-pro-policy-pack-v1.1.0.zip`.
   - Price: `$19` (Pro) / `$49` (Team).
   - Replace the two `Get Pro Pack ($19)` / `Get Team Pack ($49)` links in `docs/index.html` with your live Gumroad/LemonSqueezy checkout URLs (currently pointed safely to your active GitHub Sponsors page `https://github.com/sponsors/LeVietXuanKG` so buyers can already pay immediately!).

---

## 3. Ready-to-Post Launch Copy

### Gumroad / LemonSqueezy Product Description
**Title:** AgentGuard Pro — AI Coding Agent Security, MCP Audit & Transcript Redaction Pack

**Body:**
Running Claude Code, Codex, Cursor, or Antigravity on real production repos? One leaked `.env` inside a JSONL session transcript, one unpinned `npx -y` MCP server, or one Trojan Source bidi comment in a third-party README can compromise your keys or cloud accounts.

**AgentGuard CLI** is a zero-dependency Node.js security tool built specifically for AI coding workflows:
- **21 Secret & Wallet Detectors** (Anthropic, OpenAI, OpenRouter, Groq, AWS, GitHub, Stripe, Solana keypairs, EVM private keys, BIP-39 mnemonics, live Bearer tokens)
- **8 MCP Server Config Security Audits** (`.mcp.json`, `.cursor/mcp.json`, `.claude/settings.json` — flags hardcoded secrets, unpinned `npx`/`uvx`, root `/` mounts, `--dangerously-skip-permissions`, unencrypted HTTP)
- **10 Prompt-Injection & Smuggling Rules** (Trojan Source bidi overrides, zero-width tags, hidden HTML/CSS directives, markdown image exfiltration beacons)
- **Deterministic JSONL Transcript Redactor** (`[REDACTED:RULE:hash]`, optional `--strip-pii`, verified zero broken JSONL lines)
- **Multi-Agent Token Spend & Prompt-Cache Savings Auditor** (Claude Code, Codex, Gemini/Antigravity + `--fail-above` CI budget gates)
- **SARIF 2.1.0 + Staged Git Pre-Commit Hook + Interactive HTML Audit Dashboard**

Includes lifetime access to the **Pro Policy & CI Pack** (enterprise `.agentguard.json` configs, Web3/SaaS custom rule templates, and ready-to-drop GitHub Actions SARIF + MCP workflows).

---

### Show HN Post
**Title:** Show HN: AgentGuard – Zero-dependency CLI to audit MCP configs, redact agent JSONL logs, and catch prompt-injection traps

**Body:**
I built AgentGuard (MIT, zero runtime deps, Node 20+) after seeing how easily AI coding agents (Claude Code, Codex, Cursor, Antigravity) accumulate live API keys, wallet keypairs, and personal paths inside local `.jsonl` transcripts and `.mcp.json` configs.

What it does offline in ~50ms:
- `agentguard scan --staged`: scans exact git-staged blobs for 21 secret patterns + 10 prompt-injection / Trojan Source bidi / zero-width / markdown beacon patterns, with SARIF 2.1.0 output
- `agentguard mcp-audit .`: audits `.mcp.json` / `.cursor/mcp.json` / `.claude/settings.json` for hardcoded tokens, unpinned `npx`/`uvx` packages, root `/` mounts, and `--dangerously-skip-permissions`
- `agentguard redact session.jsonl --strip-pii`: deterministically scrubs secrets & personal paths while guaranteeing valid JSONL output
- `agentguard cost ~/.claude/projects`: computes USD spend + prompt-cache savings across Claude, OpenAI, and Gemini logs

Repo + live client-side browser demo: https://github.com/LeVietXuanKG/agentguard-cli

Would love feedback on additional MCP misconfigurations or agent transcript formats to support!

---

### Reddit (`r/ClaudeAI`, `r/cursor`, `r/netsec`) / X Thread
> Built a zero-dependency Node CLI (`agentguard`) for everyone running Claude Code / Cursor / Codex / MCP servers:
>
> 1. Audits `.mcp.json` / `.cursor/mcp.json` for unpinned `npx -y` supply-chain risks, hardcoded tokens & root mounts
> 2. Deterministically redacts secrets + local paths in `.jsonl` transcripts before sharing (keeps valid JSONL)
> 3. Catches Trojan Source bidi overrides, zero-width prompt smuggling & markdown image exfil beacons
> 4. Tracks token spend + prompt-cache savings across Claude / OpenAI / Gemini logs
>
> 100% local, MIT open source, 0 deps, includes a live client-side browser demo:
> https://github.com/LeVietXuanKG/agentguard-cli
