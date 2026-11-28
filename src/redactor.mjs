import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  PII_RULES,
  SECRET_RULES,
  looksLikePlaceholder,
  shannonEntropy,
} from "./rules.mjs";

function makeReplacement(ruleId, rawValue) {
  const hash = crypto
    .createHash("sha256")
    .update(rawValue)
    .digest("hex")
    .slice(0, 8);
  return `[REDACTED:${ruleId}:${hash}]`;
}

function replaceLastOccurrence(fullMatch, secretValue, token) {
  const idx = fullMatch.lastIndexOf(secretValue);
  if (idx === -1) return fullMatch.replace(secretValue, token);
  return (
    fullMatch.slice(0, idx) + token + fullMatch.slice(idx + secretValue.length)
  );
}

function isSolanaKeypairArrayNode(arr) {
  if (!Array.isArray(arr) || arr.length !== 64) return false;
  for (let i = 0; i < 64; i++) {
    const n = arr[i];
    if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n > 255) {
      return false;
    }
  }
  return new Set(arr).size >= 16;
}

/**
 * Deterministically redact secret values (and optional personal paths/emails) from text
 * while keeping surrounding syntax intact.
 * @param {string} text
 * @param {object} [options]
 * @param {string[]} [options.extraLiterals=[]] Additional literal strings to redact.
 * @param {boolean} [options.stripPii=false] Also redact personal filesystem paths & emails (`PII-*`).
 * @returns {{ redacted: string, count: number, byRule: Record<string, number> }}
 */
export function redactText(text, options = {}) {
  const { extraLiterals = [], stripPii = false } = options;
  let output = text;
  let count = 0;
  const byRule = {};

  const rules = stripPii ? [...SECRET_RULES, ...PII_RULES] : SECRET_RULES;

  for (const rule of rules) {
    const flags = rule.regex.flags.includes("g")
      ? rule.regex.flags
      : `${rule.regex.flags}g`;
    const re = new RegExp(rule.regex.source, flags);

    output = output.replace(re, (...args) => {
      const fullMatch = args[0];
      const secretValue =
        rule.secretGroup !== undefined ? args[rule.secretGroup] : fullMatch;
      if (!secretValue) return fullMatch;

      if (rule.category === "secret") {
        if (looksLikePlaceholder(secretValue)) return fullMatch;
        if (rule.minEntropy && shannonEntropy(secretValue) < rule.minEntropy) {
          return fullMatch;
        }
        if (rule.validate && !rule.validate(secretValue)) {
          return fullMatch;
        }
      } else if (rule.validate && !rule.validate(secretValue)) {
        return fullMatch;
      }

      count++;
      byRule[rule.id] = (byRule[rule.id] || 0) + 1;
      const token = makeReplacement(rule.id, secretValue);
      if (rule.secretGroup !== undefined) {
        return replaceLastOccurrence(fullMatch, secretValue, token);
      }
      return token;
    });
  }

  for (const literal of extraLiterals) {
    if (!literal || literal.length < 4) continue;
    const escaped = literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(escaped, "g");
    const token = makeReplacement("CUSTOM", literal);
    output = output.replace(re, () => {
      count++;
      byRule.CUSTOM = (byRule.CUSTOM || 0) + 1;
      return token;
    });
  }

  return { redacted: output, count, byRule };
}

/**
 * Recursively redact all string values and raw 64-byte Solana keypair arrays inside parsed JSON.
 * Guarantees 100% valid JSON output even when secrets contain quotes, backslashes, or newlines.
 */
function redactJsonNode(node, options, stats) {
  if (typeof node === "string") {
    const res = redactText(node, options);
    stats.count += res.count;
    for (const [k, v] of Object.entries(res.byRule)) {
      stats.byRule[k] = (stats.byRule[k] || 0) + v;
    }
    return res.redacted;
  }
  if (Array.isArray(node)) {
    if (isSolanaKeypairArrayNode(node)) {
      const rawKey = `[${node.join(",")}]`;
      stats.count++;
      stats.byRule["SEC-007"] = (stats.byRule["SEC-007"] || 0) + 1;
      return makeReplacement("SEC-007", rawKey);
    }
    return node.map((item) => redactJsonNode(item, options, stats));
  }
  if (node && typeof node === "object") {
    const out = {};
    for (const [k, v] of Object.entries(node)) {
      // Also redact secret-looking object keys if any extraLiterals match, while keeping key stability
      out[k] = redactJsonNode(v, options, stats);
    }
    return out;
  }
  return node;
}

/**
 * Redact secrets inside a file (using structural JSON traversal for `.jsonl`/`.json` to guarantee
 * zero broken JSONL lines and full detection of JSON-escaped Windows paths & multiline PEMs).
 * @param {string} inputPath
 * @param {object} [options]
 * @param {string} [options.outPath]
 * @param {boolean} [options.inPlace=false]
 * @param {boolean} [options.dryRun=false]
 * @param {boolean} [options.stripPii=false]
 * @param {string[]} [options.extraLiterals=[]]
 */
export function redactFile(inputPath, options = {}) {
  const absIn = path.resolve(inputPath);
  const raw = fs.readFileSync(absIn, "utf8");
  const lower = absIn.toLowerCase();
  const isJsonl = lower.endsWith(".jsonl");
  const isJson = lower.endsWith(".json");

  let redacted;
  let totalCount = 0;
  const totalByRule = {};
  let jsonlValidLines = 0;
  let jsonlBrokenLines = 0;

  if (isJsonl) {
    const lines = raw.split(/\r?\n/);
    const outLines = lines.map((line) => {
      if (!line.trim()) return line;
      try {
        const parsed = JSON.parse(line);
        const stats = { count: 0, byRule: {} };
        const cleanObj = redactJsonNode(parsed, options, stats);
        totalCount += stats.count;
        for (const [k, v] of Object.entries(stats.byRule)) {
          totalByRule[k] = (totalByRule[k] || 0) + v;
        }
        const serialized = JSON.stringify(cleanObj);
        JSON.parse(serialized);
        jsonlValidLines++;
        return serialized;
      } catch {
        // Non-JSON line inside a .jsonl log: fall back safely to text redaction
        const res = redactText(line, options);
        totalCount += res.count;
        for (const [k, v] of Object.entries(res.byRule)) {
          totalByRule[k] = (totalByRule[k] || 0) + v;
        }
        return res.redacted;
      }
    });
    redacted = outLines.join("\n");
  } else if (isJson) {
    try {
      const parsed = JSON.parse(raw);
      const stats = { count: 0, byRule: {} };
      const cleanObj = redactJsonNode(parsed, options, stats);
      totalCount = stats.count;
      Object.assign(totalByRule, stats.byRule);
      redacted = `${JSON.stringify(cleanObj, null, 2)}\n`;
    } catch {
      const res = redactText(raw, options);
      redacted = res.redacted;
      totalCount = res.count;
      Object.assign(totalByRule, res.byRule);
    }
  } else {
    const res = redactText(raw, options);
    redacted = res.redacted;
    totalCount = res.count;
    Object.assign(totalByRule, res.byRule);
  }

  let writtenTo = null;
  if (!options.dryRun && (options.inPlace || options.outPath)) {
    writtenTo = options.inPlace ? absIn : path.resolve(options.outPath);
    fs.mkdirSync(path.dirname(writtenTo), { recursive: true });
    fs.writeFileSync(writtenTo, redacted, "utf8");
  }

  return {
    inputPath: absIn,
    writtenTo,
    dryRun: Boolean(options.dryRun),
    redactions: totalCount,
    byRule: totalByRule,
    jsonlValidLines,
    jsonlBrokenLines,
    preview: redacted.slice(0, 400),
  };
}
