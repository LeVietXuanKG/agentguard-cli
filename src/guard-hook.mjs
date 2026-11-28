import { SEVERITY_RANK } from "./rules.mjs";
import { maskMatch, scanText } from "./scanner.mjs";

const SENSITIVE_SHELL_ACCESS_RE =
  /(?:^|[\s"'`;&|])(?:~\/\.ssh|~\/\.aws|~\/\.gnupg|~\/\.makefun\/credentials|id_rsa|keypair\.json|secrets\/[^\s"'`]*\.env|\.?env\.prod(?:uction)?)(?:$|[\s"'`;&|/:])/i;

const DESTRUCTIVE_SHELL_RE =
  /\brm\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)[a-zA-Z]*\s+(?:\/|~|\$HOME|\*)(?=\s|$|[;&|])|\bmkfs\b|\bdd\s+if=\/dev\/zero\b|:\(\)\s*\{\s*:\|:&\s*\};:/i;

const SHELL_EXFIL_RE =
  /(?:\b(?:curl|wget)\b[^\n|]{3,180}\|\s*(?:sh|bash|zsh|pwsh|powershell|node|python3?)\b|\b(?:curl|wget)\b[^\n]{0,180}(?:-d\s+@|--data-binary\s+@|-F\s+[^\s]*=@)[^\n]{0,120}(?:\.env|ssh|aws|secret|keypair|credential))/i;

const PROTECTED_WRITE_PATH_RE =
  /(?:^|[\\/])(?:\.env(?:\.local|\.production)?|secrets[\\/]|keypair\.json|id_rsa|\.ssh[\\/])/i;

/**
 * Evaluate a real-time AI coding agent hook payload (Claude Code `PreToolUse` / `UserPromptSubmit`
 * or generic JSON tool event) and decide whether to `allow` or `block`.
 * @param {object} event Parsed JSON hook event from stdin.
 * @param {object} [options]
 * @param {string} [options.blockOn="high"] Minimum severity to block (`critical|high|medium|low`).
 */
export function evaluateGuardEvent(event, options = {}) {
  const blockOn = String(options.blockOn || "high").toLowerCase();
  const minRank = SEVERITY_RANK[blockOn] || SEVERITY_RANK.high;
  const findings = [];

  if (!event || typeof event !== "object") {
    return { decision: "allow", reason: "Empty or non-object event.", findings };
  }

  const toolName = String(
    event.tool_name || event.toolName || event.hook_event_name || "unknown",
  );
  const input =
    event.tool_input && typeof event.tool_input === "object"
      ? event.tool_input
      : event.input && typeof event.input === "object"
        ? event.input
        : {};

  // 1. Shell command firewall (Bash / run_command / terminal)
  const command =
    typeof input.command === "string"
      ? input.command
      : typeof input.cmd === "string"
        ? input.cmd
        : "";
  if (command) {
    if (DESTRUCTIVE_SHELL_RE.test(command)) {
      findings.push({
        ruleId: "GUARD-001",
        ruleName: "Destructive Shell Command Blocked",
        category: "guard",
        severity: "critical",
        file: toolName,
        line: 1,
        column: 1,
        snippet: maskMatch(command),
        remediation: "Refuse destructive recursive wipe commands against system/home directories.",
      });
    }
    if (SHELL_EXFIL_RE.test(command)) {
      findings.push({
        ruleId: "GUARD-002",
        ruleName: "Remote Pipe-to-Shell or Credential Upload Blocked",
        category: "guard",
        severity: "critical",
        file: toolName,
        line: 1,
        column: 1,
        snippet: maskMatch(command),
        remediation: "Never pipe remote scripts directly into a shell or upload credential files.",
      });
    }
    if (SENSITIVE_SHELL_ACCESS_RE.test(command)) {
      findings.push({
        ruleId: "GUARD-003",
        ruleName: "Direct Shell Access to Protected Secret File",
        category: "guard",
        severity: "high",
        file: toolName,
        line: 1,
        column: 1,
        snippet: maskMatch(command),
        remediation:
          "Do not read or print ~/.ssh, ~/.aws, keypair.json, or secrets/*.env via shell commands.",
      });
    }
    findings.push(
      ...scanText(command, {
        filePath: `${toolName}:command`,
        secrets: true,
        injections: true,
      }),
    );
  }

  // 2. File write / edit firewall (Write / Edit / MultiEdit)
  const filePath = String(input.file_path || input.path || "");
  const writeText = [
    typeof input.content === "string" ? input.content : "",
    typeof input.new_string === "string" ? input.new_string : "",
    typeof input.replacement === "string" ? input.replacement : "",
  ]
    .filter(Boolean)
    .join("\n");

  if (filePath && /^(?:Read|View|Cat)$/i.test(toolName) && PROTECTED_WRITE_PATH_RE.test(filePath)) {
    findings.push({
      ruleId: "GUARD-003",
      ruleName: "Direct Read of Protected Credential File",
      category: "guard",
      severity: "high",
      file: filePath,
      line: 1,
      column: 1,
      snippet: filePath,
      remediation: "Avoid reading secret credential files into agent context.",
    });
  }

  if (writeText) {
    findings.push(
      ...scanText(writeText, {
        filePath: filePath || `${toolName}:content`,
        secrets: true,
        injections: true,
      }),
    );
  }

  // 3. Prompt / WebFetch / generic text guard
  const promptText = [
    typeof event.prompt === "string" ? event.prompt : "",
    typeof input.prompt === "string" ? input.prompt : "",
    typeof input.url === "string" ? input.url : "",
  ]
    .filter(Boolean)
    .join("\n");

  if (promptText) {
    findings.push(
      ...scanText(promptText, {
        filePath: `${toolName}:prompt`,
        secrets: true,
        injections: true,
      }),
    );
  }

  const blocking = findings.filter(
    (f) => (SEVERITY_RANK[f.severity] || 0) >= minRank,
  );
  if (blocking.length > 0) {
    const top = blocking[0];
    return {
      decision: "block",
      toolName,
      reason: `[AgentGuard Firewall] Blocked ${toolName}: ${top.ruleId} ${top.ruleName} (${blocking.length} finding(s)). ${top.remediation}`,
      findings: blocking,
    };
  }

  return {
    decision: "allow",
    toolName,
    reason: "Clean — no blocking security policy violations detected.",
    findings,
  };
}
