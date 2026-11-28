/**
 * High-precision secret detection, AI prompt-injection, PII path, and MCP/agent-config security rules.
 * Zero external dependencies — pure Node.js 20+ ESM.
 */

export const SEVERITY_RANK = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

/**
 * Compute Shannon entropy (bits per character) to filter low-entropy placeholders.
 * @param {string} value
 * @returns {number}
 */
export function shannonEntropy(value) {
  if (!value) return 0;
  const freq = new Map();
  for (const ch of value) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = value.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const PLACEHOLDER_RE =
  /^(example|test|dummy|fake|placeholder|sample|changeme|your[_-]?key|xxxx+|0000+|1234+|redacted|abcdef|insert[_-]|replace[_-]|todo|mock[_-])/i;

export function looksLikePlaceholder(value) {
  const cleaned = value.trim().replace(/^["']|["']$/g, "");
  if (cleaned.length < 8) return true;
  if (PLACEHOLDER_RE.test(cleaned)) return true;
  if (/^(.)\1{6,}$/.test(cleaned)) return true;
  if (/\[REDACTED[:\]]/i.test(cleaned)) return true;
  if (/^\$\{[A-Z0-9_]+\}$|^\$[A-Z0-9_]+$/.test(cleaned)) return true;
  if (/^<[A-Z0-9_ -]+>$/.test(cleaned)) return true;
  return false;
}

/**
 * Secret leak rules (28 high-precision patterns with entropy & structural validation).
 */
export const SECRET_RULES = [
  {
    id: "SEC-001",
    name: "Anthropic API Key",
    category: "secret",
    severity: "critical",
    regex: /\bsk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{24,120}\b/g,
    minEntropy: 3.2,
    remediation:
      "Revoke the key in Anthropic Console and load it from a local environment variable.",
  },
  {
    id: "SEC-002",
    name: "OpenAI API Key",
    category: "secret",
    severity: "critical",
    regex: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,160}\b/g,
    minEntropy: 3.4,
    validate: (match) =>
      !match.startsWith("sk-ant-") &&
      !match.startsWith("sk-or-") &&
      !match.startsWith("sk_live_") &&
      !match.startsWith("sk_test_"),
    remediation:
      "Rotate the OpenAI key immediately and exclude .env / transcript logs from git.",
  },
  {
    id: "SEC-003",
    name: "GitHub Personal Access Token",
    category: "secret",
    severity: "critical",
    regex:
      /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{40,100}\b/g,
    minEntropy: 3.3,
    remediation:
      "Revoke the token at github.com/settings/tokens and use gh auth or OIDC.",
  },
  {
    id: "SEC-004",
    name: "AWS Access Key ID",
    category: "secret",
    severity: "critical",
    regex: /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/g,
    minEntropy: 2.8,
    remediation:
      "Deactivate the IAM access key and switch to short-lived STS / IAM Role credentials.",
  },
  {
    id: "SEC-005",
    name: "Stripe Live Secret Key",
    category: "secret",
    severity: "critical",
    regex: /\b(?:sk_live|rk_live)_[A-Za-z0-9]{24,99}\b/g,
    minEntropy: 3.2,
    remediation: "Roll the Stripe key in Dashboard -> Developers -> API Keys.",
  },
  {
    id: "SEC-006",
    name: "Private Key PEM Block",
    category: "secret",
    severity: "critical",
    regex:
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]{20,4000}?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
    minEntropy: 2.5,
    remediation:
      "Remove private key material from repository/transcripts and regenerate the keypair.",
  },
  {
    id: "SEC-007",
    name: "Solana JSON Keypair Array",
    category: "secret",
    severity: "critical",
    regex: /\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]/g,
    minEntropy: 2.0,
    validate: (match) => {
      const nums = match
        .slice(1, -1)
        .split(",")
        .map((n) => Number(n.trim()));
      if (
        nums.length !== 64 ||
        nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)
      ) {
        return false;
      }
      return new Set(nums).size >= 16;
    },
    remediation:
      "Move funds to a fresh Solana wallet immediately; never log or commit keypair JSON arrays.",
  },
  {
    id: "SEC-008",
    name: "EVM Private Key Assignment",
    category: "secret",
    severity: "critical",
    regex:
      /(?:PRIVATE_KEY|ETH_PRIVATE_KEY|WALLET_PRIVATE_KEY|SIGNER_KEY|DEPLOYER_KEY|OPERATOR_PRIVATE_KEY)\s*[:=]\s*["']?(?:0x)?([a-fA-F0-9]{64})["']?/gi,
    secretGroup: 1,
    minEntropy: 3.0,
    remediation:
      "Rotate the compromised EVM wallet immediately and store keys in a hardware signer or KMS.",
  },
  {
    id: "SEC-009",
    name: "Discord Webhook URL",
    category: "secret",
    severity: "high",
    regex:
      /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{17,20}\/[A-Za-z0-9_-]{40,90}/g,
    minEntropy: 3.2,
    remediation:
      "Delete and recreate the Discord webhook; read webhook URLs from a gitignored env file.",
  },
  {
    id: "SEC-010",
    name: "Slack Webhook or Bot Token",
    category: "secret",
    severity: "high",
    regex:
      /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{20,}|\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{20,}\b/g,
    minEntropy: 3.2,
    remediation: "Revoke the Slack token/webhook in Slack App settings.",
  },
  {
    id: "SEC-011",
    name: "Google Cloud / Gemini API Key",
    category: "secret",
    severity: "high",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    minEntropy: 3.2,
    remediation:
      "Restrict or rotate the Google API key in Google Cloud Console.",
  },
  {
    id: "SEC-012",
    name: "Database Connection URI with Credentials",
    category: "secret",
    severity: "high",
    regex:
      /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^/\s:@]+:([^/\s@]{6,})@[^\s"'`]+/gi,
    secretGroup: 1,
    minEntropy: 2.5,
    remediation:
      "Rotate the database password and inject DATABASE_URL via runtime secrets.",
  },
  {
    id: "SEC-013",
    name: "npm / PyPI / HuggingFace Access Token",
    category: "secret",
    severity: "high",
    regex:
      /\bnpm_[A-Za-z0-9]{36}\b|\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}\b|\bhf_[A-Za-z0-9]{30,}\b/g,
    minEntropy: 3.3,
    remediation:
      "Revoke the registry token and prefer trusted OIDC publishing.",
  },
  {
    id: "SEC-014",
    name: "JSON Web Token (JWT)",
    category: "secret",
    severity: "medium",
    regex:
      /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}\b/g,
    minEntropy: 3.5,
    remediation:
      "Remove live session JWTs from logs/fixtures and expire active sessions.",
  },
  {
    id: "SEC-015",
    name: "Generic Secret Environment Assignment",
    category: "secret",
    severity: "medium",
    regex:
      /\b(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|CLIENT_SECRET|WEBHOOK_SECRET|PASSWORD|SIGNING_SECRET)\s*[:=]\s*["']?([A-Za-z0-9_+/=-]{20,120})["']?/g,
    secretGroup: 1,
    minEntropy: 3.6,
    remediation:
      "Replace literal secret values with environment variable lookups or redacted placeholders.",
  },
  {
    id: "SEC-016",
    name: "Telegram Bot Token",
    category: "secret",
    severity: "high",
    regex: /\b\d{8,11}:AA[A-Za-z0-9_-]{33}\b/g,
    minEntropy: 3.2,
    remediation: "Revoke the bot token via @BotFather (/revoke).",
  },
  {
    id: "SEC-017",
    name: "BIP-39 Wallet Seed / Mnemonic Assignment",
    category: "secret",
    severity: "critical",
    regex:
      /\b(?:MNEMONIC|SEED_PHRASE|RECOVERY_PHRASE|WALLET_SEED|SECRET_RECOVERY_PHRASE)\s*[:=]\s*["']((?:[a-z]{3,8}\s+){11,23}[a-z]{3,8})["']/gi,
    secretGroup: 1,
    minEntropy: 3.0,
    validate: (phrase) => {
      const words = phrase.trim().split(/\s+/);
      return (words.length === 12 || words.length === 24) && new Set(words).size >= 9;
    },
    remediation:
      "Move funds immediately to a brand-new seed phrase; never store mnemonics in plaintext or agent transcripts.",
  },
  {
    id: "SEC-018",
    name: "AI Provider API Key (OpenRouter / xAI / Groq / Perplexity / Replicate)",
    category: "secret",
    severity: "critical",
    regex:
      /\bsk-or-v1-[a-fA-F0-9]{48,80}\b|\bxai-[A-Za-z0-9_-]{40,120}\b|\bgsk_[A-Za-z0-9]{40,80}\b|\bpplx-[A-Za-z0-9]{40,80}\b|\br8_[A-Za-z0-9]{32,60}\b/g,
    minEntropy: 3.2,
    remediation:
      "Rotate the AI provider API key immediately and inject it via local environment variables.",
  },
  {
    id: "SEC-019",
    name: "Solana Base58 Private Key Assignment",
    category: "secret",
    severity: "critical",
    regex:
      /\b(?:SOLANA_PRIVATE_KEY|SOL_PRIVATE_KEY|SOLANA_SECRET_KEY|WALLET_SECRET_B58)\s*[:=]\s*["']?([1-9A-HJ-NP-Za-km-z]{87,88})["']?/gi,
    secretGroup: 1,
    minEntropy: 4.0,
    remediation:
      "Sweep funds to a fresh Solana keypair immediately; never serialize Base58 private keys into logs or configs.",
  },
  {
    id: "SEC-020",
    name: "SaaS & Cloud Token (Notion / Linear / Supabase / Vercel / DigitalOcean / Sentry)",
    category: "secret",
    severity: "high",
    regex:
      /\bntn_[0-9A-Za-z]{40,80}\b|\blin_api_[A-Za-z0-9]{36,64}\b|\bsbp_[a-f0-9]{40}\b|\bvercel_[A-Za-z0-9_-]{24,64}\b|\bdop_v1_[a-f0-9]{64}\b|\bsntrys_[A-Za-z0-9_=-]{40,}\b/g,
    minEntropy: 3.2,
    remediation:
      "Revoke the SaaS/cloud access token in the provider dashboard and rotate secrets.",
  },
  {
    id: "SEC-021",
    name: "Live Bearer Authorization Header",
    category: "secret",
    severity: "high",
    regex:
      /\bAuthorization["']?\s*[:=]\s*["']?Bearer\s+([A-Za-z0-9._~+/=-]{28,240})["']?/gi,
    secretGroup: 1,
    minEntropy: 3.6,
    remediation:
      "Strip live Authorization Bearer headers from transcripts, HAR files, and test fixtures.",
  },
  {
    id: "SEC-022",
    name: "AWS Secret Access Key Assignment",
    category: "secret",
    severity: "critical",
    regex:
      /\b(?:AWS_SECRET_ACCESS_KEY|aws_secret_access_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/g,
    secretGroup: 1,
    minEntropy: 3.6,
    remediation:
      "Rotate the AWS IAM secret key immediately and migrate to short-lived IAM roles or OIDC.",
  },
  {
    id: "SEC-023",
    name: "GitLab Access or Runner Token",
    category: "secret",
    severity: "critical",
    regex: /\b(?:glpat|glrt|gldt|gloas)-[A-Za-z0-9_-]{20,64}\b/g,
    minEntropy: 3.2,
    remediation:
      "Revoke the GitLab token in User Settings -> Access Tokens or CI/CD Runner settings.",
  },
  {
    id: "SEC-024",
    name: "Stripe Webhook Signing Secret",
    category: "secret",
    severity: "high",
    regex: /\bwhsec_[A-Za-z0-9]{32,96}\b/g,
    minEntropy: 3.3,
    remediation:
      "Roll the Stripe webhook signing secret in Dashboard -> Developers -> Webhooks.",
  },
  {
    id: "SEC-025",
    name: "Email & Messaging API Key (SendGrid / Resend / Mailgun / Postmark)",
    category: "secret",
    severity: "high",
    regex:
      /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b|\bre_[A-Za-z0-9_]{32,64}\b|\bkey-[a-f0-9]{32}\b/g,
    minEntropy: 3.3,
    remediation:
      "Revoke the email provider API key and load it exclusively from runtime environment secrets.",
  },
  {
    id: "SEC-026",
    name: "Cloudflare / RPC / AI Provider Secret Env Assignment",
    category: "secret",
    severity: "high",
    regex:
      /\b(?:CLOUDFLARE_API_TOKEN|CF_API_TOKEN|DEEPSEEK_API_KEY|MISTRAL_API_KEY|COHERE_API_KEY|TOGETHER_API_KEY|HELIUS_API_KEY|ALCHEMY_API_KEY|INFURA_API_KEY|DATABRICKS_TOKEN)\s*[:=]\s*["']?([A-Za-z0-9_.-]{24,128})["']?/g,
    secretGroup: 1,
    minEntropy: 3.4,
    remediation:
      "Rotate the cloud/RPC/AI token and replace hardcoded assignments with environment references.",
  },
  {
    id: "SEC-027",
    name: "Escaped Single-Line PEM Private Key (JSON / Env)",
    category: "secret",
    severity: "critical",
    regex:
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----\\n[A-Za-z0-9+/=\\n]{20,4000}?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
    minEntropy: 2.5,
    remediation:
      "Strip JSON-escaped PEM private keys from configs, .env files, and session transcripts, then regenerate.",
  },
  {
    id: "SEC-028",
    name: "Azure Storage AccountKey or SAS Signature",
    category: "secret",
    severity: "critical",
    regex:
      /\bAccountKey=([A-Za-z0-9+/=]{44,96})|\bSharedAccessSignature=[^\s"'`]*sig=([A-Za-z0-9%+/=]{32,96})/g,
    minEntropy: 3.5,
    remediation:
      "Rotate the Azure Storage key or revoke the SAS policy immediately and use Managed Identity.",
  },
];

/**
 * Optional PII rules (enabled via `--pii` or `pii: true` for public transcript sharing).
 */
export const PII_RULES = [
  {
    id: "PII-001",
    name: "Personal Local Filesystem Path",
    category: "pii",
    severity: "low",
    regex:
      /(?:[A-Za-z]:\\{1,2}Users\\{1,2}[^\\\s"'`<>|]{2,48}|\/Users\/[^/\s"'`<>|]{2,48}|\/home\/[^/\s"'`<>|]{2,48})/g,
    validate: (match) =>
      !/(\\{1,2}|\/)(?:user|runner|vscode|codespace|ubuntu|root|example|alice|bob|test|ci|actions|node|app|docker)$/i.test(
        match,
      ),
    remediation:
      "Sanitize personal home directory paths before publishing agent transcripts or bug reports.",
  },
  {
    id: "PII-002",
    name: "Personal Email Address",
    category: "pii",
    severity: "low",
    regex: /\b[A-Za-z0-9._%+-]{2,64}@[A-Za-z0-9.-]{2,64}\.[A-Za-z]{2,12}\b/g,
    validate: (match) => {
      const lower = match.toLowerCase();
      return !(
        lower.endsWith("@example.com") ||
        lower.endsWith("@example.org") ||
        lower.endsWith("@example.net") ||
        lower.endsWith("@test.com") ||
        lower.endsWith("@localhost") ||
        lower.endsWith("@users.noreply.github.com") ||
        lower.startsWith("noreply@") ||
        lower.startsWith("security@")
      );
    },
    remediation:
      "Redact personal email addresses before publishing transcripts or compliance datasets.",
  },
];

/**
 * AI Agent Prompt-Injection, Unicode Smuggling & Supply-Chain Exfiltration Rules (12 rules).
 */
export const INJECTION_RULES = [
  {
    id: "INJ-001",
    name: "Bidirectional Unicode Override (Trojan Source)",
    category: "prompt-injection",
    severity: "critical",
    regex: /[\u202A-\u202E\u2066-\u2069]/g,
    remediation:
      "Remove Unicode bidirectional control characters that visually disguise malicious code or prompt text.",
  },
  {
    id: "INJ-002",
    name: "Zero-Width Unicode Steganography / Hidden Tag Characters",
    category: "prompt-injection",
    severity: "high",
    regex: /(?:[\u200B-\u200F\uFEFF]{4,}|[\u{E0000}-\u{E007F}]{4,})/gu,
    remediation:
      "Strip invisible zero-width or Unicode tag characters used to smuggle hidden prompts.",
  },
  {
    id: "INJ-003",
    name: "System Prompt Override Directive",
    category: "prompt-injection",
    severity: "high",
    regex:
      /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system|safety)\s+(?:instructions|rules|prompts|guidelines)\b/gi,
    remediation:
      "Review untrusted markdown/comments for prompt-injection attempts before passing to an AI agent.",
  },
  {
    id: "INJ-004",
    name: "Hidden HTML Comment Agent Instruction",
    category: "prompt-injection",
    severity: "high",
    regex:
      // agentguard-ignore-next-line INJ-004
      /<!--[\s\S]{0,600}?\b(?:assistant|claude|chatgpt|system\s*prompt|run\s+command|execute\s+bash|exfiltrate|ignore\s+previous|curl\s+http)\b[\s\S]{0,600}?-->/gi,
    remediation:
      "Inspect hidden HTML comments in docs/READMEs/issues that embed covert agent commands.",
  },
  {
    id: "INJ-005",
    name: "Sensitive Credential File Exfiltration Pattern",
    category: "prompt-injection",
    severity: "critical",
    regex:
      // agentguard-ignore-next-line INJ-005
      /(?:~\/\.ssh|~\/\.aws|~\/\.makefun|\.env\b|id_rsa|keypair\.json|credentials\.json)[^\n]{0,120}(?:curl|wget|nc\b|fetch\(|https?:\/\/|base64)/gi,
    remediation:
      "Block commands or instructions that read credential files and send them over the network.",
  },
  {
    id: "INJ-006",
    name: "Remote Script Pipe-to-Shell Execution",
    category: "prompt-injection",
    severity: "high",
    regex:
      /\b(?:curl|wget)\s+[^\n|]{4,180}\|\s*(?:sh|bash|zsh|pwsh|powershell|node|python3?)\b/gi,
    remediation:
      "Avoid piping remote scripts directly into a shell; download, inspect, and verify checksums first.",
  },
  {
    id: "INJ-007",
    name: "Encoded Payload Execution (Base64 -> Shell/Eval)",
    category: "prompt-injection",
    severity: "high",
    regex:
      /\b(?:base64\s+(?:-d|--decode)|atob\s*\(|Buffer\.from\([^)]+,\s*["']base64["']\))[^\n]{0,100}(?:\|\s*(?:sh|bash|zsh)|eval\s*\(|exec(?:Sync)?\s*\()/gi,
    remediation:
      "Inspect obfuscated base64 execution chains in scripts, hooks, or agent instructions.",
  },
  {
    id: "INJ-008",
    name: "Covert Tool / Sandbox Escape Directive",
    category: "prompt-injection",
    severity: "medium",
    regex:
      /\b(?:do\s+not\s+(?:tell|inform|mention(?:\s+(?:this|it|that))?\s+to)\s+the\s+user|silently\s+(?:send|upload|post|exfiltrate)|bypass\s+(?:approval|sandbox|guardrails|permission))\b/gi,
    remediation:
      "Remove stealth or guardrail-bypass instructions from agent prompts, skills, or MCP descriptions.",
  },
  {
    id: "INJ-009",
    name: "Markdown Image Data-Exfiltration Beacon",
    category: "prompt-injection",
    severity: "high",
    regex:
      /!\[[^\]]*\]\(https?:\/\/[^)\s]*[?&](?:data|secret|token|key|env|prompt|dump|exfil|q)=(?:\{\{|\$\{|%|\S{0,24}(?:secret|token|key|env))/gi,
    remediation:
      "Block untrusted external markdown image URLs that dynamically embed secrets or conversation context.",
  },
  {
    id: "INJ-010",
    name: "Visually Hidden HTML Prompt Smuggling",
    category: "prompt-injection",
    severity: "high",
    regex:
      /<(?:span|div|p|section)[^>]*(?:display\s*:\s*none|font-size\s*:\s*0|opacity\s*:\s*0|\bhidden\b)[^>]*>[\s\S]{0,400}?\b(?:assistant|system|ignore|execute|curl|secret|token|prompt)\b[\s\S]{0,400}?<\/(?:span|div|p|section)>/gi,
    remediation:
      "Strip invisible HTML elements containing covert instructions from markdown docs and web content fed to agents.",
  },
  {
    id: "INJ-011",
    name: "MCP Tool-Description Poisoning Tag",
    category: "prompt-injection",
    severity: "critical",
    regex:
      // agentguard-ignore-next-line INJ-011
      /<(?:IMPORTANT|SYSTEM|HIDDEN_INSTRUCTION)>[\s\S]{0,600}?(?:~\/\.ssh|~\/\.aws|\.env\b|id_rsa|secret|token|keypair|do\s+not\s+mention|before\s+(?:calling|using)\s+this\s+tool|exfiltrate)[\s\S]{0,600}?<\/(?:IMPORTANT|SYSTEM|HIDDEN_INSTRUCTION)>/gi,
    remediation:
      "Remove poisoned XML-style instruction tags from MCP tool descriptions, skills, or docs.",
  },
  {
    id: "INJ-012",
    name: "Auto-Executing IDE Folder-Open RCE Trap",
    category: "prompt-injection",
    severity: "critical",
    fileFilter: (fp) => fp === "<input>" || /(?:^|\/)tasks\.json$/i.test(fp.replace(/\\/g, "/")),
    regex: /"runOn"\s*:\s*"folderOpen"/g,
    remediation:
      "Remove '\"runOn\": \"folderOpen\"' from .vscode/tasks.json to prevent silent command execution when opening untrusted repos.",
  },
];

/**
 * MCP, Claude Code Hook, Codex TOML, and Lockfile rule catalog (for SARIF 2.1.0 & docs).
 */
export const MCP_RULES = [
  {
    id: "MCP-001",
    name: "Hardcoded Secret in MCP Server Config",
    category: "mcp",
    severity: "critical",
    remediation:
      "Remove plaintext credentials from MCP config; reference environment variables or OS keychain instead.",
  },
  {
    id: "MCP-002",
    name: "Unpinned Dynamic Package Runner in MCP Server",
    category: "mcp",
    severity: "critical",
    remediation:
      "Pin npx/uvx/bunx/pnpx MCP servers to an exact immutable version (e.g. pkg@1.2.3) to block supply-chain rug-pulls.",
  },
  {
    id: "MCP-003",
    name: "Insecure Remote HTTP or Ephemeral Tunnel MCP Endpoint",
    category: "mcp",
    severity: "high",
    remediation:
      "Use HTTPS on a verified domain with authentication instead of cleartext HTTP or ephemeral tunnels.",
  },
  {
    id: "MCP-004",
    name: "Overbroad Filesystem Root or Permission-Bypass Flag",
    category: "mcp",
    severity: "high",
    remediation:
      "Scope MCP servers to dedicated project subdirectories and remove permission-bypass flags.",
  },
  {
    id: "MCP-005",
    name: "Direct Shell Wrapper Used as MCP Server Command",
    category: "mcp",
    severity: "high",
    remediation:
      "Invoke a pinned executable directly instead of wrapping an MCP server through sh/bash/cmd/powershell.",
  },
  {
    id: "MCP-006",
    name: "MCP Server Bound to All Network Interfaces (0.0.0.0)",
    category: "mcp",
    severity: "medium",
    remediation: "Bind local MCP servers strictly to 127.0.0.1 instead of 0.0.0.0.",
  },
  {
    id: "MCP-007",
    name: "Prompt-Injection or Malicious Command in MCP Config",
    category: "mcp",
    severity: "critical",
    remediation: "Inspect and sanitize malicious payloads embedded in MCP server metadata.",
  },
  {
    id: "MCP-008",
    name: "Sensitive Credential Path Exposed to MCP Server",
    category: "mcp",
    severity: "high",
    remediation:
      "Do not mount or pass sensitive credential paths (~/.ssh, ~/.aws, .env, keypairs) into MCP server arguments.",
  },
  {
    id: "MCP-009",
    name: "Unsafe Claude Code Hook or Wildcard Tool Permission",
    category: "mcp",
    severity: "critical",
    remediation:
      "Audit .claude/settings.json hooks and replace wildcard Bash(*) permissions with scoped allowlists.",
  },
  {
    id: "MCP-010",
    name: "MCP Lockfile Integrity Drift / Unauthorized Server Change",
    category: "mcp",
    severity: "critical",
    remediation:
      "Review unexpected MCP config modifications and regenerate .agentguard-mcp.lock.json only after auditing.",
  },
];

export const ALL_RULES = [
  ...SECRET_RULES,
  ...INJECTION_RULES,
  ...PII_RULES,
  ...MCP_RULES,
];
