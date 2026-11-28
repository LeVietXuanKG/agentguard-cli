import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import {
  ALL_RULES,
  INJECTION_RULES,
  PII_RULES,
  SECRET_RULES,
  SEVERITY_RANK,
  looksLikePlaceholder,
  shannonEntropy,
} from "./rules.mjs";

const DEFAULT_IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "dist-packs",
  "build",
  ".next",
  ".turbo",
  "coverage",
  "__pycache__",
  ".venv",
  "venv",
  "target",
]);

const BINARY_EXTS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".pdf",
  ".zip",
  ".tar",
  ".gz",
  ".wasm",
  ".so",
  ".dll",
  ".exe",
  ".dylib",
  ".mp3",
  ".mp4",
  ".mov",
  ".woff",
  ".woff2",
  ".ttf",
  ".eot",
  ".sqlite",
  ".db",
]);

const MAX_FILE_BYTES = 4 * 1024 * 1024; // 4 MB

function escapeInvisible(str) {
  return str.replace(
    /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]|[\u{E0000}-\u{E007F}]/gu,
    (ch) => {
      const cp = ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0");
      return `\\u{${cp}}`;
    },
  );
}

/**
 * Mask a matched secret so reports never echo live credentials back to stdout/HTML.
 * Invisible Unicode characters are rendered as explicit codepoints so Trojan Source attacks are visible.
 * @param {string} raw
 * @returns {string}
 */
export function maskMatch(raw) {
  const s = escapeInvisible(raw.replace(/\r?\n/g, " ").trim());
  if (s.length <= 12) return `${s.slice(0, 3)}***`;
  if (s.length <= 32) return `${s.slice(0, 6)}...${s.slice(-4)}`;
  return `${s.slice(0, 10)}...${s.slice(-4)} (${s.length} chars)`;
}

function formatDiagnosticSnippet(raw) {
  const s = escapeInvisible(raw.replace(/\r?\n/g, " ").trim());
  if (s.length <= 96) return s;
  return `${s.slice(0, 93)}...`;
}

function indexToLineCol(content, index) {
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) {
      line++;
      lastNl = i;
    }
  }
  return { line, column: index - lastNl };
}

function isLikelyBinary(buffer) {
  const len = Math.min(buffer.length, 4096);
  for (let i = 0; i < len; i++) {
    if (buffer[i] === 0) return true;
  }
  return false;
}

/**
 * Load optional `.agentguard.json` project configuration (ignore patterns, disabled rules, custom regex rules).
 * @param {string} rootDir
 */
export function loadProjectConfig(rootDir) {
  const cfgPath = path.join(rootDir, ".agentguard.json");
  if (!fs.existsSync(cfgPath)) {
    return { ignore: [], disableRules: [], customRules: [] };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
    const ignore = Array.isArray(parsed.ignore) ? parsed.ignore.map(String) : [];
    const disableRules = Array.isArray(parsed.disableRules)
      ? parsed.disableRules.map(String)
      : [];
    const customRules = Array.isArray(parsed.customRules)
      ? parsed.customRules
          .filter((r) => r && r.id && r.name && r.pattern)
          .map((r) => ({
            id: String(r.id),
            name: String(r.name),
            category:
              r.category === "prompt-injection" ? "prompt-injection" : "secret",
            severity: SEVERITY_RANK[r.severity] ? r.severity : "medium",
            regex: new RegExp(r.pattern, r.flags || "g"),
            minEntropy: typeof r.minEntropy === "number" ? r.minEntropy : 0,
            remediation: String(
              r.remediation || "Review and remove matched pattern.",
            ),
          }))
      : [];
    return { ignore, disableRules, customRules };
  } catch {
    return { ignore: [], disableRules: [], customRules: [] };
  }
}

function isLineSuppressed(lines, lineNum, ruleId) {
  const line = lines[lineNum - 1] || "";
  const prevLine = lineNum >= 2 ? lines[lineNum - 2] || "" : "";
  for (const candidate of [line, prevLine]) {
    const m = candidate.match(
      /agentguard-ignore(?:-next-line)?(?:\s+([A-Z0-9_,-]+))?/i,
    );
    if (!m) continue;
    const isNextLineDirective = /agentguard-ignore-next-line/i.test(m[0]);
    if (candidate === prevLine && !isNextLineDirective) continue;
    if (candidate === line && isNextLineDirective) continue;
    if (!m[1]) return true;
    const allowed = m[1].split(",").map((s) => s.trim().toUpperCase());
    if (allowed.includes(ruleId.toUpperCase())) return true;
  }
  return false;
}

/**
 * Scan a string for secrets, prompt-injection traps, and optional PII paths/emails.
 * @param {string} content
 * @param {object} [options]
 */
export function scanText(content, options = {}) {
  const {
    filePath = "<input>",
    secrets = true,
    injections = true,
    pii = false,
    disableRules = [],
    customRules = [],
  } = options;

  const lines = content.split(/\r?\n/);
  const disabled = new Set(disableRules);
  const activeRules = [
    ...(secrets ? SECRET_RULES : []),
    ...(injections ? INJECTION_RULES : []),
    ...(pii ? PII_RULES : []),
    ...customRules,
  ].filter((r) => !disabled.has(r.id));

  const findings = [];
  for (const rule of activeRules) {
    if (rule.fileFilter && !rule.fileFilter(filePath)) continue;
    const flags = rule.regex.flags.includes("g")
      ? rule.regex.flags
      : `${rule.regex.flags}g`;
    const re = new RegExp(rule.regex.source, flags);
    let m;
    while ((m = re.exec(content)) !== null) {
      const fullMatch = m[0];
      const secretValue =
        rule.secretGroup !== undefined ? m[rule.secretGroup] : fullMatch;
      if (!secretValue) continue;

      if (rule.category === "secret") {
        if (looksLikePlaceholder(secretValue)) continue;
        if (rule.minEntropy && shannonEntropy(secretValue) < rule.minEntropy) {
          continue;
        }
        if (rule.validate && !rule.validate(secretValue)) {
          continue;
        }
      } else if (rule.validate && !rule.validate(secretValue)) {
        continue;
      }

      const { line, column } = indexToLineCol(content, m.index);
      if (isLineSuppressed(lines, line, rule.id)) {
        if (m.index === re.lastIndex) re.lastIndex++;
        continue;
      }
      findings.push({
        ruleId: rule.id,
        ruleName: rule.name,
        category: rule.category,
        severity: rule.severity,
        file: filePath,
        line,
        column,
        snippet:
          rule.category === "secret"
            ? maskMatch(secretValue)
            : formatDiagnosticSnippet(fullMatch),
        remediation: rule.remediation,
      });

      if (m.index === re.lastIndex) re.lastIndex++;
    }
  }

  findings.sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      a.line - b.line ||
      a.column - b.column,
  );
  return findings;
}

function loadIgnorePatterns(rootDir) {
  const ignoreFile = path.join(rootDir, ".agentguardignore");
  if (!fs.existsSync(ignoreFile)) return [];
  return fs
    .readFileSync(ignoreFile, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));
}

function globToRegExp(pattern) {
  let out = "^";
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === "*") {
      if (pattern[i + 1] === "*") {
        if (pattern[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 2;
        } else {
          out += ".*";
          i += 1;
        }
      } else {
        out += "[^/]*";
      }
    } else if (ch === "?") {
      out += "[^/]";
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  return new RegExp(`${out}$`);
}

export function matchesIgnore(relPath, patterns) {
  const norm = relPath.replace(/\\/g, "/");
  for (const pat of patterns) {
    const clean = pat.replace(/\\/g, "/").replace(/\/+$/, "");
    if (!clean) continue;
    if (
      norm === clean ||
      norm.startsWith(`${clean}/`) ||
      norm.endsWith(`/${clean}`)
    ) {
      return true;
    }
    if (clean.includes("*") || clean.includes("?")) {
      const re = globToRegExp(clean);
      if (re.test(norm) || re.test(path.posix.basename(norm))) {
        return true;
      }
    }
  }
  return false;
}

function summarizeScan(absTarget, filesScanned, filesSkipped, findings, customRules = []) {
  const summary = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    secrets: 0,
    injections: 0,
    pii: 0,
  };
  for (const f of findings) {
    summary[f.severity] = (summary[f.severity] || 0) + 1;
    if (f.category === "secret") summary.secrets++;
    else if (f.category === "pii") summary.pii++;
    else summary.injections++;
  }

  const rawScore =
    summary.critical * 30 +
    summary.high * 15 +
    summary.medium * 6 +
    summary.low * 2;
  const riskScore = Math.min(100, rawScore);

  return {
    target: absTarget,
    scannedAt: new Date().toISOString(),
    filesScanned,
    filesSkipped,
    riskScore,
    summary,
    customRules: customRules.map((r) => ({
      id: r.id,
      name: r.name,
      severity: r.severity,
      remediation: r.remediation,
    })),
    findings,
  };
}

/**
 * Recursively scan a file or directory.
 * @param {string} targetPath
 * @param {object} [options]
 */
export function scanDirectory(targetPath, options = {}) {
  const absTarget = path.resolve(targetPath);
  const stat = fs.statSync(absTarget);
  const rootDir = stat.isDirectory() ? absTarget : path.dirname(absTarget);
  const projectConfig = loadProjectConfig(rootDir);
  const ignorePatterns = [...loadIgnorePatterns(rootDir), ...projectConfig.ignore];
  const mergedOptions = {
    ...options,
    disableRules: [
      ...(options.disableRules || []),
      ...projectConfig.disableRules,
    ],
    customRules: [
      ...(options.customRules || []),
      ...projectConfig.customRules,
    ],
  };

  const findings = [];
  let filesScanned = 0;
  let filesSkipped = 0;

  function scanFile(absFile) {
    const rel =
      path.relative(rootDir, absFile).replace(/\\/g, "/") ||
      path.basename(absFile);
    if (matchesIgnore(rel, ignorePatterns)) {
      filesSkipped++;
      return;
    }
    const ext = path.extname(absFile).toLowerCase();
    if (BINARY_EXTS.has(ext)) {
      filesSkipped++;
      return;
    }
    let st;
    try {
      st = fs.statSync(absFile);
    } catch {
      filesSkipped++;
      return;
    }
    if (st.size === 0 || st.size > MAX_FILE_BYTES) {
      filesSkipped++;
      return;
    }
    const buf = fs.readFileSync(absFile);
    if (isLikelyBinary(buf)) {
      filesSkipped++;
      return;
    }
    filesScanned++;
    const text = buf.toString("utf8");
    const fileFindings = scanText(text, { ...mergedOptions, filePath: rel });
    findings.push(...fileFindings);
  }

  function walk(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      const rel = path.relative(rootDir, full).replace(/\\/g, "/");
      if (ent.isDirectory()) {
        if (
          DEFAULT_IGNORED_DIRS.has(ent.name) ||
          matchesIgnore(rel, ignorePatterns)
        ) {
          continue;
        }
        walk(full);
      } else if (ent.isFile()) {
        scanFile(full);
      }
    }
  }

  if (stat.isFile()) {
    scanFile(absTarget);
  } else {
    walk(absTarget);
  }

  return summarizeScan(
    absTarget,
    filesScanned,
    filesSkipped,
    findings,
    mergedOptions.customRules,
  );
}

/**
 * Scan only git-staged files (added, copied, modified) in a repository — ideal for pre-commit hooks.
 * Handles filenames with spaces safely via NUL-delimited `git diff --cached -z`.
 * @param {string} [repoDir=process.cwd()]
 * @param {object} [options]
 */
export function scanGitStaged(repoDir = process.cwd(), options = {}) {
  const absRepo = path.resolve(repoDir);
  const raw = execFileSync(
    "git",
    [
      "-C",
      absRepo,
      "diff",
      "--cached",
      "--name-only",
      "--diff-filter=ACM",
      "-z",
    ],
    { encoding: "utf8" },
  );
  const stagedFiles = raw.split("\0").filter(Boolean);
  const projectConfig = loadProjectConfig(absRepo);
  const ignorePatterns = [...loadIgnorePatterns(absRepo), ...projectConfig.ignore];
  const mergedOptions = {
    ...options,
    disableRules: [
      ...(options.disableRules || []),
      ...projectConfig.disableRules,
    ],
    customRules: [
      ...(options.customRules || []),
      ...projectConfig.customRules,
    ],
  };

  const findings = [];
  let filesScanned = 0;
  let filesSkipped = 0;

  for (const rel of stagedFiles) {
    const normRel = rel.replace(/\\/g, "/");
    if (matchesIgnore(normRel, ignorePatterns)) {
      filesSkipped++;
      continue;
    }
    const ext = path.extname(rel).toLowerCase();
    if (BINARY_EXTS.has(ext)) {
      filesSkipped++;
      continue;
    }
    let buf;
    try {
      buf = execFileSync("git", ["-C", absRepo, "show", `:${rel}`], {
        maxBuffer: MAX_FILE_BYTES + 1024,
      });
    } catch {
      filesSkipped++;
      continue;
    }
    if (buf.length === 0 || buf.length > MAX_FILE_BYTES || isLikelyBinary(buf)) {
      filesSkipped++;
      continue;
    }
    filesScanned++;
    findings.push(
      ...scanText(buf.toString("utf8"), { ...mergedOptions, filePath: normRel }),
    );
  }

  return summarizeScan(
    absRepo,
    filesScanned,
    filesSkipped,
    findings,
    mergedOptions.customRules,
  );
}

/**
 * Convert scan, mcp-audit, or doctor results into SARIF 2.1.0 JSON for GitHub Code Scanning.
 * Automatically includes built-in, MCP, lockfile, and custom `.agentguard.json` rules.
 * @param {object} result Output of `scanDirectory()`, `auditMcpConfigs()`, or `runDoctor()`.
 * @param {Array} [extraRules=[]]
 */
export function toSarif(result, extraRules = []) {
  const severityToSarif = {
    critical: "error",
    high: "error",
    medium: "warning",
    low: "note",
  };

  const findings = result.findings || [];
  const ruleMap = new Map();
  for (const r of [...ALL_RULES, ...(result.customRules || []), ...extraRules]) {
    if (!ruleMap.has(r.id)) {
      ruleMap.set(r.id, {
        id: r.id,
        name: r.name,
        shortDescription: { text: r.name },
        help: { text: r.remediation || "Review and remediate security finding." },
        defaultConfiguration: {
          level: severityToSarif[r.severity] || "warning",
        },
      });
    }
  }
  for (const f of findings) {
    if (!ruleMap.has(f.ruleId)) {
      ruleMap.set(f.ruleId, {
        id: f.ruleId,
        name: f.ruleName || f.ruleId,
        shortDescription: { text: f.ruleName || f.ruleId },
        help: { text: f.remediation || "Review and remediate security finding." },
        defaultConfiguration: {
          level: severityToSarif[f.severity] || "warning",
        },
      });
    }
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "AgentGuard Audit",
            version: "2.0.0",
            informationUri: "https://github.com/LeVietXuanKG/agentguard-cli",
            rules: Array.from(ruleMap.values()),
          },
        },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: severityToSarif[f.severity] || "warning",
          message: {
            text: `${f.ruleName} detected${f.server ? ` [server: ${f.server}]` : ""} (${f.snippet}). ${f.remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file || "<input>" },
                region: {
                  startLine: Math.max(1, Number(f.line) || 1),
                  startColumn: Math.max(1, Number(f.column) || 1),
                },
              },
            },
          ],
        })),
      },
    ],
  };
}
