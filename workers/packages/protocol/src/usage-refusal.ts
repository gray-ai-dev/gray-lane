/**
 * Closed-vocabulary classification of `billing_usage_invalid` refusals for supplier-facing visibility.
 *
 * Privacy invariant: zero customer content, zero prompt/response text, zero token counts, and zero
 * free-form strings ever enter `UsageRefusal`. Every `kind` and every element of `counters` belongs
 * strictly to the static closed lists below.
 *
 * Import-free so OpenAPI contract generators (`scripts/gen-openapi.mjs`), console routes, jobs,
 * lane-wire, gateway, and frontend share a single canonical source of truth.
 */

export const USAGE_REFUSAL_KINDS = [
  "counters_disagree",
  "cache_split_mismatch",
  "cached_exceeds_input",
  "cache_write_split_invalid",
  "counter_invalid",
  "unpriced_hosted_tool",
  "exceeds_bound",
  "peer_usage_mismatch",
  "other",
] as const;

export type UsageRefusalKind = (typeof USAGE_REFUSAL_KINDS)[number];

/** Closed allowlist of API usage counter/field names that may be surfaced to a supplier. */
export const USAGE_COUNTER_NAMES = [
  "usage",
  "usageMetadata",
  "prompt_tokens",
  "completion_tokens",
  "total_tokens",
  "input_tokens",
  "output_tokens",
  "cached_tokens",
  "prompt_tokens_details.cached_tokens",
  "prompt_tokens_details.cache_write_tokens",
  "prompt_cache_hit_tokens",
  "prompt_cache_miss_tokens",
  "input_tokens_details.cached_tokens",
  "input_tokens_details.cache_write_tokens",
  "cache_read_input_tokens",
  "cache_creation_input_tokens",
  "cache_creation.ephemeral_5m_input_tokens",
  "cache_creation.ephemeral_1h_input_tokens",
  "usage.iterations",
  "promptTokenCount",
  "candidatesTokenCount",
  "totalTokenCount",
  "cachedContentTokenCount",
  "toolUsePromptTokenCount",
  "thoughtsTokenCount",
  "thinkingTokenCount",
  "candidatesTokensDetails",
  "promptTokensDetails",
  "completion_tokens_details.reasoning_tokens",
  "output_tokens_details.reasoning_tokens",
  "output_tokens_details.thinking_tokens",
  "web_search_requests",
  "web_fetch_requests",
  "code_execution_requests",
  "image_tokens",
  "audio_tokens",
  "text_tokens",
] as const;

export type UsageCounterName = (typeof USAGE_COUNTER_NAMES)[number];

/** Maximum unique counter names attached to a single refusal summary. */
export const USAGE_REFUSAL_COUNTERS_MAX = 4;

/** Structured, closed-vocabulary reason why Gray refused an attempt's reported usage (`billing_usage_invalid`). */
export interface UsageRefusal {
  readonly kind: UsageRefusalKind;
  readonly counters: readonly UsageCounterName[];
}

const KIND_SET: ReadonlySet<unknown> = new Set(USAGE_REFUSAL_KINDS);
const COUNTER_SET: ReadonlySet<unknown> = new Set(USAGE_COUNTER_NAMES);

export function isUsageRefusalKind(v: unknown): v is UsageRefusalKind {
  return KIND_SET.has(v);
}

export function isUsageCounterName(v: unknown): v is UsageCounterName {
  return COUNTER_SET.has(v);
}

/** Deterministic order-independent key for grouping identical counter sets in Postgres and in-memory rollups. */
export function usageRefusalCountersKey(counters: readonly UsageCounterName[]): string {
  return [...new Set(counters)].sort().join(",");
}

/**
 * Normalizes an unknown `UsageRefusal` value to closed vocabulary:
 * - requires a valid `kind` in `USAGE_REFUSAL_KINDS`;
 * - filters `counters` strictly to `USAGE_COUNTER_NAMES`, deduplicates preserving order, caps at `USAGE_REFUSAL_COUNTERS_MAX`.
 * Returns `undefined` when `kind` is absent or invalid (never throws, never retains unknown strings).
 */
export function normalizeUsageRefusal(v: unknown): UsageRefusal | undefined {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return undefined;
  const o = v as { readonly kind?: unknown; readonly counters?: unknown };
  if (!isUsageRefusalKind(o.kind)) return undefined;
  const seen = new Set<UsageCounterName>();
  const counters: UsageCounterName[] = [];
  if (Array.isArray(o.counters)) {
    for (const item of o.counters) {
      if (isUsageCounterName(item) && !seen.has(item)) {
        seen.add(item);
        counters.push(item);
        if (counters.length >= USAGE_REFUSAL_COUNTERS_MAX) break;
      }
    }
  }
  return { kind: o.kind, counters };
}

/** `{ usageRefusal }` when `v` normalizes to a closed `UsageRefusal`, else `{}`. */
export function withUsageRefusal(v: unknown): { readonly usageRefusal?: UsageRefusal } {
  const held = normalizeUsageRefusal(v);
  return held === undefined ? {} : { usageRefusal: held };
}

/**
 * Counter names ordered longest-first so dotted field names (e.g. `prompt_tokens_details.cached_tokens`)
 * match before shorter suffixes (`cached_tokens`) and never cause double-matching on the same span.
 */
const MATCH_ORDER: readonly UsageCounterName[] = [...USAGE_COUNTER_NAMES]
  .filter((name) => name !== "usage" && name !== "usageMetadata")
  .sort((a, b) => b.length - a.length);

function extractKnownCounters(detail: string): UsageCounterName[] {
  // Strip any matched dotted spans from a shadow copy so `prompt_tokens_details.cached_tokens`
  // does not falsely also trigger bare `cached_tokens` unless bare `cached_tokens` appears separately.
  let remaining = detail;
  const hits: { readonly index: number; readonly name: UsageCounterName }[] = [];
  for (const name of MATCH_ORDER) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(`(?<![A-Za-z0-9_.])(?:usage\\.)?${escaped}(?![A-Za-z0-9_])`, "g");
    const match = re.exec(remaining);
    if (match !== null) {
      hits.push({ index: match.index, name });
      remaining = remaining.replace(re, (m) => " ".repeat(m.length));
    }
  }
  // Preserve left-to-right order in Gray's diagnostic message, dedupe, and cap at USAGE_REFUSAL_COUNTERS_MAX.
  hits.sort((a, b) => a.index - b.index);
  const out: UsageCounterName[] = [];
  const seen = new Set<UsageCounterName>();
  for (const h of hits) {
    if (!seen.has(h.name)) {
      seen.add(h.name);
      out.push(h.name);
      if (out.length >= USAGE_REFUSAL_COUNTERS_MAX) break;
    }
  }
  if (out.length === 0) {
    if (/\busageMetadata\b/.test(detail)) out.push("usageMetadata");
    else if (/\busage\s+must\s+be\s+an\s+object\b/i.test(detail)) out.push("usage");
  }
  return out;
}

function defaultCachedExceedsCounters(protocol: string | null): readonly UsageCounterName[] {
  switch (protocol) {
    case "open_ai_chat":
      return ["prompt_tokens", "prompt_tokens_details.cached_tokens"];
    case "open_ai_responses":
      return ["input_tokens", "input_tokens_details.cached_tokens"];
    case "anthropic_messages":
      return ["input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"];
    case "gemini":
      return ["promptTokenCount", "cachedContentTokenCount"];
    default:
      return [];
  }
}

/**
 * Classifies a `billing_usage_invalid` refusal produced by `@gray/protocol` or gateway settlement into
 * a closed-vocabulary `UsageRefusal` (`kind` + allowlisted `counters`, zero numbers/free text).
 */
export function classifyUsageRefusal(protocol: string | null, reasonCode: string, detail: string): UsageRefusal {
  if (reasonCode === "peer_usage_mismatch") {
    return { kind: "peer_usage_mismatch", counters: [] };
  }
  if (reasonCode === "usage_exceeds_bound") {
    return { kind: "exceeds_bound", counters: [] };
  }
  if (reasonCode === "usage_evidence_invalid") {
    return { kind: "other", counters: [] };
  }

  const lower = detail.toLowerCase();
  const matched = extractKnownCounters(detail);

  if (
    lower.includes("hosted tool") ||
    reasonCode.includes("hosted_tool") ||
    reasonCode === "unpriced_hosted_tool"
  ) {
    const toolCounters: UsageCounterName[] = [...matched];
    if (toolCounters.length === 0) {
      if (lower.includes("web_search")) toolCounters.push("web_search_requests");
      if (lower.includes("web_fetch")) toolCounters.push("web_fetch_requests");
      if (lower.includes("code_execution")) toolCounters.push("code_execution_requests");
    }
    return { kind: "unpriced_hosted_tool", counters: toolCounters.slice(0, USAGE_REFUSAL_COUNTERS_MAX) };
  }

  if (lower.includes("counters disagree")) {
    return { kind: "counters_disagree", counters: matched };
  }

  if (
    lower.includes("prompt cache hit and miss counters do not sum") ||
    lower.includes("prompt cache miss counter exceeds")
  ) {
    return {
      kind: "cache_split_mismatch",
      counters: matched.length > 0 ? matched : ["prompt_cache_hit_tokens", "prompt_cache_miss_tokens", "prompt_tokens"],
    };
  }

  if (lower.includes("cache creation ttl counters do not sum")) {
    const ttlCounters: UsageCounterName[] = [];
    if (detail.includes("ephemeral_5m_input_tokens")) ttlCounters.push("cache_creation.ephemeral_5m_input_tokens");
    if (detail.includes("ephemeral_1h_input_tokens")) ttlCounters.push("cache_creation.ephemeral_1h_input_tokens");
    if (detail.includes("cache_creation_input_tokens")) ttlCounters.push("cache_creation_input_tokens");
    if (detail.includes("input_tokens")) ttlCounters.push("input_tokens");
    return {
      kind: "cache_write_split_invalid",
      counters: ttlCounters.length > 0 ? ttlCounters.slice(0, USAGE_REFUSAL_COUNTERS_MAX) : ["cache_creation.ephemeral_5m_input_tokens", "cache_creation.ephemeral_1h_input_tokens", "cache_creation_input_tokens", "input_tokens"],
    };
  }

  if (lower.includes("cached input exceeds billable input")) {
    return {
      kind: "cached_exceeds_input",
      counters: matched.length > 0 ? matched : defaultCachedExceedsCounters(protocol),
    };
  }

  if (
    lower.includes("must be a non-negative integer") ||
    lower.includes("must be an object") ||
    lower.includes("usage.iterations") ||
    lower.includes("not a safe integer") ||
    lower.includes("safe integer range") ||
    lower.includes("overflow") ||
    lower.includes("must be an array")
  ) {
    return { kind: "counter_invalid", counters: matched };
  }

  return { kind: "other", counters: matched };
}
