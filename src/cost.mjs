import fs from "node:fs";
import path from "node:path";

/**
 * Reference USD per 1M tokens pricing table (input / output / cacheRead / cacheWrite).
 */
export const MODEL_PRICING = [
  { match: /claude.*opus/i, label: "claude-opus", input: 15.0, output: 75.0, cacheRead: 1.5, cacheWrite: 18.75 },
  { match: /claude.*sonnet/i, label: "claude-sonnet", input: 3.0, output: 15.0, cacheRead: 0.3, cacheWrite: 3.75 },
  { match: /claude.*haiku/i, label: "claude-haiku", input: 0.8, output: 4.0, cacheRead: 0.08, cacheWrite: 1.0 },
  { match: /gpt-5|o3(?!-mini)/i, label: "gpt-5/o3", input: 10.0, output: 40.0, cacheRead: 2.5, cacheWrite: 10.0 },
  { match: /gpt-4o-mini|o4-mini|o3-mini/i, label: "gpt-mini", input: 0.6, output: 2.4, cacheRead: 0.15, cacheWrite: 0.6 },
  { match: /gpt-4o|gpt-4\.1|codex/i, label: "gpt-4o/4.1", input: 2.5, output: 10.0, cacheRead: 1.25, cacheWrite: 2.5 },
  { match: /gemini.*flash-lite/i, label: "gemini-flash-lite", input: 0.1, output: 0.4, cacheRead: 0.025, cacheWrite: 0.1 },
  { match: /gemini.*flash/i, label: "gemini-flash", input: 0.3, output: 2.5, cacheRead: 0.075, cacheWrite: 0.3 },
  { match: /gemini.*pro/i, label: "gemini-pro", input: 1.25, output: 10.0, cacheRead: 0.31, cacheWrite: 1.25 },
  { match: /deepseek/i, label: "deepseek", input: 0.27, output: 1.1, cacheRead: 0.07, cacheWrite: 0.27 },
];

const DEFAULT_PRICING = {
  label: "default",
  input: 3.0,
  output: 15.0,
  cacheRead: 0.3,
  cacheWrite: 3.75,
};

export function resolvePricing(modelName = "") {
  for (const entry of MODEL_PRICING) {
    if (entry.match.test(modelName)) return entry;
  }
  return DEFAULT_PRICING;
}

function extractDay(obj) {
  const raw = obj.timestamp || obj.created_at || obj.createdAt || obj.time || obj.date;
  if (typeof raw === "string" && /^\d{4}-\d{2}-\d{2}/.test(raw)) {
    return raw.slice(0, 10);
  }
  if (typeof raw === "number" && raw > 1_000_000_000) {
    const ms = raw < 10_000_000_000 ? raw * 1000 : raw;
    return new Date(ms).toISOString().slice(0, 10);
  }
  return null;
}

function extractUsageRecord(obj) {
  if (!obj || typeof obj !== "object") return null;
  const usage =
    obj.usage ||
    obj.usageMetadata ||
    obj.message?.usage ||
    obj.response?.usage ||
    obj.response?.usageMetadata ||
    obj.metadata?.usage;
  if (!usage || typeof usage !== "object") return null;

  const input =
    Number(
      usage.input_tokens ??
        usage.prompt_tokens ??
        usage.promptTokenCount ??
        0,
    ) || 0;
  const output =
    Number(
      usage.output_tokens ??
        usage.completion_tokens ??
        usage.candidatesTokenCount ??
        0,
    ) || 0;
  const cacheRead =
    Number(
      usage.cache_read_input_tokens ??
        usage.cached_tokens ??
        usage.cachedContentTokenCount ??
        usage.prompt_tokens_details?.cached_tokens ??
        0,
    ) || 0;
  const cacheWrite = Number(usage.cache_creation_input_tokens ?? 0) || 0;

  if (input === 0 && output === 0 && cacheRead === 0 && cacheWrite === 0) {
    return null;
  }
  const model = String(
    obj.model ||
      obj.modelVersion ||
      obj.message?.model ||
      obj.response?.model ||
      obj.response?.modelVersion ||
      "unknown",
  );
  return { model, input, output, cacheRead, cacheWrite, day: extractDay(obj) };
}

/**
 * Analyze AI coding session JSONL/JSON logs for token usage, prompt-cache savings, and estimated USD cost.
 * Supports Claude Code, OpenAI Codex, Gemini/Antigravity, and generic OpenAI-compatible logs.
 * @param {string} targetPath File or directory containing .jsonl / .json / .log files.
 * @param {object} [options]
 * @param {number} [options.alertThresholdUsd=5] Flag sessions above this estimated cost.
 */
export function analyzeCosts(targetPath, options = {}) {
  const { alertThresholdUsd = 5 } = options;
  const absTarget = path.resolve(targetPath);
  const files = [];

  function collect(p) {
    const st = fs.statSync(p);
    if (st.isFile()) {
      if (/\.(jsonl|json|log)$/i.test(p)) files.push(p);
      return;
    }
    for (const ent of fs.readdirSync(p, { withFileTypes: true })) {
      if (ent.name === ".git" || ent.name === "node_modules") continue;
      collect(path.join(p, ent.name));
    }
  }
  collect(absTarget);

  const byModel = {};
  const byDay = {};
  const sessions = [];
  let totalCostUsd = 0;
  let totalCacheSavingsUsd = 0;
  let totalInput = 0;
  let totalOutput = 0;
  let totalCacheRead = 0;
  let totalCacheWrite = 0;
  let eventsParsed = 0;

  for (const file of files) {
    const raw = fs.readFileSync(file, "utf8");
    const lines = file.endsWith(".json") ? [raw] : raw.split(/\r?\n/);
    let sessCost = 0;
    let sessEvents = 0;
    let sessTokens = 0;

    for (const line of lines) {
      if (!line.trim()) continue;
      let parsed;
      try {
        parsed = JSON.parse(line);
      } catch {
        continue;
      }
      const items = Array.isArray(parsed) ? parsed : [parsed];
      for (const item of items) {
        const rec = extractUsageRecord(item);
        if (!rec) continue;
        const p = resolvePricing(rec.model);
        const cost =
          (rec.input * p.input +
            rec.output * p.output +
            rec.cacheRead * p.cacheRead +
            rec.cacheWrite * p.cacheWrite) /
          1_000_000;
        const cacheSavings =
          (rec.cacheRead * Math.max(0, p.input - p.cacheRead)) / 1_000_000;

        eventsParsed++;
        sessEvents++;
        sessCost += cost;
        sessTokens += rec.input + rec.output + rec.cacheRead + rec.cacheWrite;
        totalCostUsd += cost;
        totalCacheSavingsUsd += cacheSavings;
        totalInput += rec.input;
        totalOutput += rec.output;
        totalCacheRead += rec.cacheRead;
        totalCacheWrite += rec.cacheWrite;

        if (!byModel[rec.model]) {
          byModel[rec.model] = {
            events: 0,
            input: 0,
            output: 0,
            cacheRead: 0,
            cacheWrite: 0,
            costUsd: 0,
          };
        }
        const m = byModel[rec.model];
        m.events++;
        m.input += rec.input;
        m.output += rec.output;
        m.cacheRead += rec.cacheRead;
        m.cacheWrite += rec.cacheWrite;
        m.costUsd += cost;

        if (rec.day) {
          byDay[rec.day] = (byDay[rec.day] || 0) + cost;
        }
      }
    }

    if (sessEvents > 0) {
      sessions.push({
        file: path.relative(absTarget, file) || path.basename(file),
        events: sessEvents,
        tokens: sessTokens,
        costUsd: Number(sessCost.toFixed(6)),
        alert: sessCost >= alertThresholdUsd,
      });
    }
  }

  sessions.sort((a, b) => b.costUsd - a.costUsd);
  for (const m of Object.values(byModel)) {
    m.costUsd = Number(m.costUsd.toFixed(6));
  }
  for (const d of Object.keys(byDay)) {
    byDay[d] = Number(byDay[d].toFixed(6));
  }

  return {
    target: absTarget,
    filesAnalyzed: files.length,
    eventsParsed,
    totalTokens: totalInput + totalOutput + totalCacheRead + totalCacheWrite,
    tokens: {
      input: totalInput,
      output: totalOutput,
      cacheRead: totalCacheRead,
      cacheWrite: totalCacheWrite,
    },
    totalCostUsd: Number(totalCostUsd.toFixed(6)),
    cacheSavingsUsd: Number(totalCacheSavingsUsd.toFixed(6)),
    alertThresholdUsd,
    alerts: sessions.filter((s) => s.alert),
    byModel,
    byDay,
    sessions,
  };
}
