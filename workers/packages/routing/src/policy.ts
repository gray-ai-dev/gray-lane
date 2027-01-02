/**
 * The operator's routing policy (docs/utility-routing.md "Configuration"): the stored document read over the code's
 * defaults within their bounds, the whole document a policy is written back as, the parts the endpoint roots take, and
 * the routed models' reference prices (the catalog's, or the policy's override). The server's
 * crates/gray-gateway/src/routing_policy.rs is the reference (area `routing-policy`): every refusal is its text.
 *
 * The document is the policy without `version`, in snake_case, every member optional: a member left out takes the code's
 * default (`DEFAULT_ROUTING_POLICY`). A member that is not the policy's, a value of the wrong kind and a value out of its
 * bounds are refused, the first one in the policy's own order of members (unknown members of an object before its
 * members, those in UTF-8 byte order). Documents are values as @gray/json reads them (`parseStrict`; the fixtures'
 * values alike): an integer is a `bigint`, any other number a `number`. A whole number is any number with no fraction
 * (`5` and `5.0` alike, as both sides read a number's value); a number is any JSON number.
 */
import { compareUtf8, isObject, parseStrict, setMember, utf8Length, type Json, type JsonObject } from "@gray/json";
import {
  ADAPTIVE_LOAD_EXPONENT_MAX,
  ADAPTIVE_LOAD_EXPONENT_MIN,
  ADAPTIVE_LOAD_KNEE_MAX,
  ADAPTIVE_LOAD_PENALTY_MAX,
  ADAPTIVE_SOFT_TAIL_MAX_PRICE_MULTIPLE,
  ADAPTIVE_SOFT_TAIL_MAX_RATIO,
  ADAPTIVE_SOFT_TAIL_MAX_TAU_FACTOR,
  ADAPTIVE_SOFT_TAIL_MIN_TAU_FACTOR,
  ADAPTIVE_TTFT_BUCKET_MIN_SAMPLES_MAX,
  ADAPTIVE_TTFT_BUCKET_MIN_SAMPLES_MIN,
  ADAPTIVE_WORKLOAD_MIN_REQUESTS_MAX,
  ADAPTIVE_WORKLOAD_MIN_REQUESTS_MIN,
  ADAPTIVE_WORKLOAD_PRIOR_REQUESTS_MAX,
  DEFAULT_ADAPTIVE_ROUTING,
  isDefaultAdaptiveRouting,
  type AdaptiveRoutingPolicy,
} from "./adaptive.ts";
import {
  tauOf,
  validateRoutePreferencePublish,
  type RoutePreferencePublishOptions,
} from "./utility-core.ts";
export { tauOf, validateRoutePreferencePublish, type RoutePreferencePublishOptions };
import {
  DEFAULT_ROUTING_POLICY,
  MAX_ROUTE_PREFERENCE_TTL_MS,
  ROUTE_PREFERENCE_BOUNDS,
  type OfficialReferencePrice,
  type OfficialReferencePriceLongContext,
  type OfficialReferencePriceValues,
  type PresetValues,
  type RecordParams,
  type ReferencePrice,
  type RelaxedFloorRule,
  type RoutePreference,
  type ReferencePriceValues,
  type RoutingPolicy,
  type StartRules,
  type TtftPercentile,
  type Workload,
} from "./utility-types.ts";

/** Δ's upper bound, ln 10: the constant, the double nearest it (Rust's `f64::consts::LN_10`), never a platform's `ln`. */
const LN_10 = Math.LN10;
/** The most a whole number of the document may be where its member sets no bound of its own: 2^53 − 1, held exactly here. */
const MAX_WHOLE = Number.MAX_SAFE_INTEGER;
const MILLION = 1_000_000;
/** The longest model id a reference price names, in UTF-8 bytes. */
const MODEL_MAX_BYTES = 256;
/** The longest endpoint or supplier id a route preference names, in UTF-8 bytes. */
const ROUTE_ID_MAX_BYTES = 256;
/** The most routes and suppliers `route_preference` names. */
const ROUTE_PREFERENCE_MAX = 256;
/** The relaxed floor's band: none to half the availability scale. */
const RELAXED_BAND: Bounds = [0, 0.5];

/** The least and the most a member may be, both included. */
type Bounds = readonly [least: number, most: number];

/** κ, a failure's cost in workload costs: none to ten. */
const FAILURE_COST_KAPPA: Bounds = [0, 10];

// The bounds of the record parameters (docs/utility-routing.md "Configuration", routing_policy.rs's), their one
// definition: the document's `record` members and `start.threshold` are read within them, and `recordParamsWithinBounds`
// holds a whole `RecordParams` to them.
/** A half-life: a minute to 30 days. */
const HALF_LIFE_MS: Bounds = [60_000, 2_592_000_000];
/** A group's floor: the weight its decay stops at. */
const FLOOR: Bounds = [0, MILLION];
/** The most tokens a second a throughput sample reads as. */
const MAX_RATE_TPS: Bounds = [100, MILLION];
/** The requests a route may have in flight while it has fewer TTFT samples than the threshold. */
const UNMEASURED_INFLIGHT: Bounds = [1, MILLION];
/** The samples a route needs before its own TTFT p50 and p90 and its own throughput count; its in-flight cap lifts at as many TTFT samples. */
const THRESHOLD: Bounds = [1, MILLION];

export type PolicyRead = { readonly ok: true; readonly policy: RoutingPolicy } | { readonly ok: false; readonly message: string };

/** A refusal: the message, as the server's `Err`. */
class Refused extends Error {}

const refused = (text: string): Refused => new Refused(`routing policy: ${text}`);

/** The policy of an operator's `document` (JSON text's parsed value; null: no row) at `version`, or why it is refused. */
export function routingPolicyOf(document: unknown, version: number): PolicyRead {
  if (document === null || document === undefined) return { ok: true, policy: { ...DEFAULT_ROUTING_POLICY, version } };
  try {
    return { ok: true, policy: read(document as Json, version) };
  } catch (error) {
    if (error instanceof Refused) return { ok: false, message: error.message };
    throw error;
  }
}

/**
 * The policy of a stored document's text (null: no row) at `version`: the text is read strictly (@gray/json
 * `parseStrict`), so a duplicate key or a JSON `null` refuses it as the server's store does.
 */
export function routingPolicyOfText(text: string | null, version: number): PolicyRead {
  if (text === null) return routingPolicyOf(null, version);
  let document: Json;
  try {
    document = parseStrict(text);
  } catch (error) {
    return { ok: false, message: `routing policy: the document does not parse: ${error instanceof Error ? error.message : String(error)}` };
  }
  if (document === null) return { ok: false, message: "routing policy: the document must be a JSON object" };
  return routingPolicyOf(document, version);
}

/** The record parameters `policy` gives the endpoint roots. */
export function recordParamsOf(policy: RoutingPolicy): RecordParams {
  return { version: policy.version, ...policy.record, threshold: policy.start.threshold };
}

/**
 * Whether `params` is record parameters within the routing policy's bounds, the ones the document's members are read
 * within (`record_params_within_bounds`): a version that is a whole number from 0 to MAX_WHOLE, the half-lives, the
 * unmeasured in-flight cap and the threshold whole numbers, each member within its bounds: the parameters a root, and a
 * ranker, take (docs/utility-routing.md "Parameters at the root").
 */
export function recordParamsWithinBounds(params: RecordParams): boolean {
  const within = (v: number, [least, most]: Bounds) => v >= least && v <= most;
  const whole = (v: number, bounds: Bounds) => Number.isSafeInteger(v) && within(v, bounds);
  return (
    whole(params.version, [0, MAX_WHOLE]) &&
    whole(params.halfLifeTtftMs, HALF_LIFE_MS) &&
    whole(params.halfLifeTpsMs, HALF_LIFE_MS) &&
    whole(params.halfLifeAvailMs, HALF_LIFE_MS) &&
    within(params.floorTtft, FLOOR) &&
    within(params.floorTps, FLOOR) &&
    within(params.floorAvail, FLOOR) &&
    within(params.maxRateTps, MAX_RATE_TPS) &&
    whole(params.unmeasuredInflight, UNMEASURED_INFLIGHT) &&
    whole(params.threshold, THRESHOLD)
  );
}

/**
 * `policy` as the whole document, every member stated but a `failure_cost_kappa` of 0, as the server writes it (`policy_document`): whole numbers as
 * `bigint` and the rest as `number`, so @gray/json `toJsonString` writes what serde_json writes. `routingPolicyOf` reads
 * it back as `policy`; the ops API shows it as the policy that runs.
 */
export function routingPolicyDocument(policy: RoutingPolicy): JsonObject {
  const s = policy.start;
  const r = policy.record;
  const p = policy.presets;
  const prices: JsonObject = {};
  for (const model of Object.keys(policy.referencePrices).sort(compareUtf8)) {
    const v = policy.referencePrices[model]!;
    setMember(prices, model, { input: BigInt(v.input), output: BigInt(v.output), cache_read: v.cacheRead === null ? null : BigInt(v.cacheRead) });
  }
  const preference: JsonObject = {};
  for (const id of Object.keys(policy.routePreference).sort(compareUtf8)) setMember(preference, id, preferenceDocument(policy.routePreference[id]!));
  return {
    delta: policy.delta,
    tau: policy.tau,
    unselected_share: policy.unselectedShare,
    // Stated only when set: an entry of a release before it (2026-12-22) refuses the whole document over a member it
    // does not know, so the policy the ops API shows can be written back while such an entry still runs.
    ...(policy.failureCostKappa === 0 ? {} : { failure_cost_kappa: policy.failureCostKappa }),
    session_idle_ms: BigInt(policy.sessionIdleMs),
    start: {
      discount: s.discount,
      quantile: s.quantile,
      threshold: BigInt(s.threshold),
      threshold_p99: BigInt(s.thresholdP99),
      prior_records: BigInt(s.priorRecords),
      prior_failures: BigInt(s.priorFailures),
      fixed: { ttft_p50_ms: s.fixed.ttftP50Ms, ttft_p90_ms: s.fixed.ttftP90Ms, ttft_p99_ms: s.fixed.ttftP99Ms, tps: s.fixed.tps },
    },
    record: {
      half_life_ttft_ms: BigInt(r.halfLifeTtftMs),
      half_life_tps_ms: BigInt(r.halfLifeTpsMs),
      half_life_avail_ms: BigInt(r.halfLifeAvailMs),
      floor_ttft: r.floorTtft,
      floor_tps: r.floorTps,
      floor_avail: r.floorAvail,
      max_rate_tps: r.maxRateTps,
      unmeasured_inflight: BigInt(r.unmeasuredInflight),
    },
    presets: { interactive: presetDocument(p.interactive), autonomous: presetDocument(p.autonomous), standard: presetDocument(p.standard), flex: presetDocument(p.flex) },
    reference_prices: prices,
    route_preference: preference,
    relaxed_floor: { band: policy.relaxedFloor.band, min: policy.relaxedFloor.min },
    // Stated only when non-default so existing policy documents and older TEE entries stay unaffected until enabled.
    ...(isDefaultAdaptiveRouting(policy.adaptive) ? {} : { adaptive: adaptiveDocument(policy.adaptive!) }),
  };
}

function adaptiveDocument(a: AdaptiveRoutingPolicy): JsonObject {
  return {
    soft_tail_ratio: a.softTailRatio,
    soft_tail_tau_factor: a.softTailTauFactor,
    soft_tail_max_price_multiple: a.softTailMaxPriceMultiple,
    load_penalty_scale: a.loadPenaltyScale,
    load_knee: a.loadKnee,
    load_exponent: a.loadExponent,
    ttft_size_buckets: a.ttftSizeBuckets,
    ttft_bucket_min_samples: BigInt(a.ttftBucketMinSamples),
    observed_workload: a.observedWorkload,
    workload_min_requests: BigInt(a.workloadMinRequests),
    workload_prior_requests: BigInt(a.workloadPriorRequests),
  };
}

/** A preference as the document states it: the weight alone, or an object with weight, models, and/or expires_at. */
function preferenceDocument(p: RoutePreference): Json {
  const named = Object.keys(p.models).sort(compareUtf8);
  const expires = p.expiresAtMs ?? null;
  if (expires === null && named.length === 0 && p.weight !== null) return p.weight;
  const models: JsonObject = {};
  for (const model of named) setMember(models, model, p.models[model]!);
  return {
    ...(expires === null ? {} : { expires_at: new Date(expires).toISOString() }),
    ...(named.length === 0 && p.weight !== null ? {} : { models }),
    ...(p.weight === null ? {} : { weight: p.weight }),
  };
}

function presetDocument(p: PresetValues): JsonObject {
  return {
    pay_for_2x: p.payFor2x,
    max_useful_tps: p.maxUsefulTps,
    pay_for_half: p.payForHalf,
    ttft_percentile: p.ttftPercentile,
    min_availability: p.minAvailability,
    workload: { avg_input_tokens: BigInt(p.workload.avgInputTokens), avg_output_tokens: BigInt(p.workload.avgOutputTokens), cache_hit_ratio: p.workload.cacheHitRatio },
    failure_cost_usd: p.failureCostUsd,
  };
}

/** A catalog entry's `pricing_raw`, as the reference catalog (frontend/src/catalog/openrouter-models.json) writes it. */
export interface CatalogPricing {
  readonly prompt?: unknown;
  readonly completion?: unknown;
  readonly input_cache_read?: unknown;
}

/**
 * The reference price the catalog states for a model (its `pricing_raw`: `prompt`, `completion` and `input_cache_read`,
 * USD per token as decimal text), in micro-USD per million tokens (`catalog_reference_price`): null when the input or
 * the output price is missing or does not convert, or a cache-read price is stated and does not convert. A price
 * converts when it is ASCII digits with at most twelve decimals that are not trailing zeros and comes to at most
 * MAX_WHOLE: a dynamic price (`-1`, OpenRouter's routers) does not, nor does one finer than a micro-USD per million
 * tokens. A price that is not text is none. Conditional prices (`overrides`) are not read.
 */
export function catalogReferencePrice(pricing: CatalogPricing | null | undefined): ReferencePriceValues | null {
  if (pricing === null || pricing === undefined) return null;
  const text = (v: unknown): string | null => (typeof v === "string" ? v : null);
  const prompt = text(pricing.prompt);
  const completion = text(pricing.completion);
  if (prompt === null || completion === null) return null;
  const input = catalogRate(prompt);
  const output = catalogRate(completion);
  if (input === null || output === null) return null;
  const stated = text(pricing.input_cache_read);
  if (stated === null) return { input, output, cacheRead: null };
  const cacheRead = catalogRate(stated);
  return cacheRead === null ? null : { input, output, cacheRead };
}

/** A catalog entry's `official_pricing`, including cache-write and length-tier overrides. */
export interface CatalogOfficialPricing extends CatalogPricing {
  readonly input_cache_write?: unknown;
  readonly input_cache_write_1h?: unknown;
  readonly overrides?: readonly CatalogOfficialPricingOverride[] | null;
}

/** One entry in first-party `official_pricing.overrides` (long-context length tier or UTC time-of-day window). */
export interface CatalogOfficialPricingOverride {
  readonly min_prompt_tokens?: unknown;
  readonly utc_days?: unknown;
  readonly utc_start?: unknown;
  readonly utc_end?: unknown;
  readonly prompt?: unknown;
  readonly completion?: unknown;
  readonly input_cache_read?: unknown;
  readonly input_cache_write?: unknown;
  readonly input_cache_write_1h?: unknown;
}

/** USD per token as the catalog writes it, in micro-USD per million tokens (10^12 of them a dollar per token). */
function catalogRate(text: string): number | null {
  const point = text.indexOf(".");
  const whole = point < 0 ? text : text.slice(0, point);
  const fraction = point < 0 ? "" : text.slice(point + 1);
  const digits = (s: string) => /^[0-9]+$/.test(s);
  if (!digits(whole) || (point >= 0 && !digits(fraction))) return null;
  const significant = fraction.replace(/0+$/, "");
  if (significant.length > 12) return null;
  const units = BigInt(whole) * 1_000_000_000_000n + BigInt(significant.padEnd(12, "0"));
  return units <= BigInt(MAX_WHOLE) ? Number(units) : null;
}

/**
 * Conservative floor conversion of a decimal USD/token string into whole micro-USD per million tokens.
 * Exact when `<= 12` fractional digits (identical to `catalogRate`); floors recurring decimals (such as
 * Gemini's `0.0000000416666666666667`) so official caps never overstate the true 1P rate.
 */
function catalogRateFloor(text: string): number | null {
  const point = text.indexOf(".");
  const whole = point < 0 ? text : text.slice(0, point);
  const fraction = point < 0 ? "" : text.slice(point + 1);
  const digits = (s: string) => /^[0-9]+$/.test(s);
  if (!digits(whole) || (point >= 0 && !digits(fraction))) return null;
  const frac12 = fraction.slice(0, 12).padEnd(12, "0");
  const units = BigInt(whole) * 1_000_000_000_000n + BigInt(frac12);
  return units <= BigInt(MAX_WHOLE) ? Number(units) : null;
}

function optionalCatalogRateFloor(value: unknown): { readonly ok: true; readonly rate: number | null } | { readonly ok: false } {
  if (value === undefined || value === null) return { ok: true, rate: null };
  if (typeof value !== "string") return { ok: false };
  const rate = catalogRateFloor(value);
  return rate === null ? { ok: false } : { ok: true, rate };
}

const UTC_MINUTES_PER_DAY = 1440;
const UTC_DAYS_PER_WEEK = 7;
const UTC_MINUTES_PER_WEEK = UTC_MINUTES_PER_DAY * UTC_DAYS_PER_WEEK; // 10_080
const UTC_MS_PER_MINUTE = 60_000;
/** Unix epoch (1970-01-01T00:00:00Z) was Thursday (UTC day 4). */
const UTC_EPOCH_DAY_OFFSET = 4 * UTC_MINUTES_PER_DAY;
const ALL_UTC_DAYS: readonly number[] = [0, 1, 2, 3, 4, 5, 6];
const UTC_WEEKDAY_INDEX: Readonly<Record<string, number>> = {
  sunday: 0,
  monday: 1,
  tuesday: 2,
  wednesday: 3,
  thursday: 4,
  friday: 5,
  saturday: 6,
};

interface OfficialRateTuple {
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number | null;
  readonly cacheWrite: number | null;
  readonly cacheWrite1h: number | null;
}

interface ParsedOfficialTimeOfDayOverride extends OfficialRateTuple {
  readonly days: readonly number[];
  readonly startMinute: number;
  readonly endMinute: number;
}

function parseUtcHhmm(raw: unknown, allow2400: boolean): number | null {
  if (typeof raw !== "number" || !Number.isSafeInteger(raw)) return null;
  if (raw === 2400) return allow2400 ? UTC_MINUTES_PER_DAY : null;
  if (raw < 0 || raw > 2359) return null;
  const hour = Math.floor(raw / 100);
  const minute = raw % 100;
  if (hour < 0 || hour > 23 || minute < 0 || minute > 59) return null;
  return hour * 60 + minute;
}

function parseUtcDays(raw: unknown): readonly number[] | null {
  if (raw === undefined || raw === null) return ALL_UTC_DAYS;
  if (!Array.isArray(raw) || raw.length === 0) return null;
  const seen = new Set<number>();
  for (const item of raw) {
    if (typeof item !== "string" || !Object.hasOwn(UTC_WEEKDAY_INDEX, item)) return null;
    seen.add(UTC_WEEKDAY_INDEX[item]!);
  }
  return [...seen].sort((a, b) => a - b);
}

function hasScheduleField(o: CatalogOfficialPricingOverride): boolean {
  return (
    (o.utc_days !== undefined && o.utc_days !== null) ||
    (o.utc_start !== undefined && o.utc_start !== null) ||
    (o.utc_end !== undefined && o.utc_end !== null)
  );
}

function utcWeekMinuteOfMs(atMs: number): number {
  const epochMinute = Math.floor(atMs / UTC_MS_PER_MINUTE);
  return (((epochMinute + UTC_EPOCH_DAY_OFFSET) % UTC_MINUTES_PER_WEEK) + UTC_MINUTES_PER_WEEK) % UTC_MINUTES_PER_WEEK;
}

function matchesOfficialTimeWindow(w: ParsedOfficialTimeOfDayOverride, weekMinute: number): boolean {
  const day = Math.floor(weekMinute / UTC_MINUTES_PER_DAY);
  const minuteOfDay = weekMinute % UTC_MINUTES_PER_DAY;
  if (w.startMinute < w.endMinute) {
    return minuteOfDay >= w.startMinute && minuteOfDay < w.endMinute && w.days.includes(day);
  }
  // Midnight wrap (`startMinute > endMinute`, `endMinute` in 1..1439): [startMinute, 1440) on d and [0, endMinute) on (d + 1) % 7.
  return (
    (minuteOfDay >= w.startMinute && w.days.includes(day)) ||
    (minuteOfDay < w.endMinute && w.days.includes((day + 6) % UTC_DAYS_PER_WEEK))
  );
}

function officialRatesEqual(a: OfficialRateTuple, b: OfficialRateTuple): boolean {
  return (
    a.input === b.input &&
    a.output === b.output &&
    a.cacheRead === b.cacheRead &&
    a.cacheWrite === b.cacheWrite &&
    a.cacheWrite1h === b.cacheWrite1h
  );
}

function parseOfficialTimeOfDayOverrides(
  overrides: readonly CatalogOfficialPricingOverride[] | null | undefined,
  base: OfficialRateTuple,
):
  | { readonly ok: true; readonly windows: readonly ParsedOfficialTimeOfDayOverride[] }
  | { readonly ok: false; readonly reason: string } {
  if (overrides === undefined || overrides === null) return { ok: true, windows: [] };
  if (!Array.isArray(overrides)) return { ok: false, reason: "invalid_overrides_container" };
  if (overrides.length === 0) return { ok: true, windows: [] };
  const windows: ParsedOfficialTimeOfDayOverride[] = [];
  for (const o of overrides) {
    if (o === null || typeof o !== "object") continue;
    const hasMinPrompt = o.min_prompt_tokens !== undefined && o.min_prompt_tokens !== null;
    const hasSchedule = hasScheduleField(o);
    if (hasMinPrompt && hasSchedule) return { ok: false, reason: "mixed_length_and_schedule_override" };
    if (!hasSchedule) continue;

    const days = parseUtcDays(o.utc_days);
    if (days === null) return { ok: false, reason: "invalid_utc_days" };
    const hasStart = o.utc_start !== undefined && o.utc_start !== null;
    const hasEnd = o.utc_end !== undefined && o.utc_end !== null;
    if (hasStart !== hasEnd) return { ok: false, reason: "incomplete_utc_window" };

    let startMinute = 0;
    let endMinute = UTC_MINUTES_PER_DAY;
    if (hasStart && hasEnd) {
      const parsedStart = parseUtcHhmm(o.utc_start, false);
      const parsedEnd = parseUtcHhmm(o.utc_end, true);
      if (parsedStart === null || parsedEnd === null) return { ok: false, reason: "invalid_utc_hhmm" };
      startMinute = parsedStart;
      // Provider schedules write `utc_end: 0` with `utc_start > 0` for midnight end-of-day (24:00 UTC).
      endMinute = parsedEnd === 0 && startMinute > 0 ? UTC_MINUTES_PER_DAY : parsedEnd;
      if (startMinute === endMinute) return { ok: false, reason: "empty_utc_window" };
    }

    if (typeof o.prompt !== "string" || typeof o.completion !== "string") return { ok: false, reason: "invalid_override_rates" };
    const input = catalogRateFloor(o.prompt);
    const output = catalogRateFloor(o.completion);
    if (input === null || output === null || (input === 0 && output === 0)) return { ok: false, reason: "invalid_override_rates" };

    let cacheRead = base.cacheRead;
    if (o.input_cache_read !== undefined) {
      const cr = optionalCatalogRateFloor(o.input_cache_read);
      if (!cr.ok) return { ok: false, reason: "invalid_override_cache_rate" };
      cacheRead = cr.rate;
    }
    let cacheWrite = base.cacheWrite;
    if (o.input_cache_write !== undefined) {
      const cw = optionalCatalogRateFloor(o.input_cache_write);
      if (!cw.ok) return { ok: false, reason: "invalid_override_cache_rate" };
      cacheWrite = cw.rate;
    }
    let cacheWrite1h = base.cacheWrite1h;
    if (o.input_cache_write_1h !== undefined) {
      const cw1h = optionalCatalogRateFloor(o.input_cache_write_1h);
      if (!cw1h.ok) return { ok: false, reason: "invalid_override_cache_rate" };
      cacheWrite1h = cw1h.rate;
    }

    windows.push({ days, startMinute, endMinute, input, output, cacheRead, cacheWrite, cacheWrite1h });
  }
  return { ok: true, windows };
}

function parseOfficialBaseAndWindows(
  pricing: CatalogOfficialPricing | null | undefined,
): {
  readonly base: OfficialRateTuple;
  readonly windows: readonly ParsedOfficialTimeOfDayOverride[];
  readonly invalidScheduleReason: string | null;
} | null {
  if (pricing === null || pricing === undefined) return null;
  const baseRef = catalogReferencePrice(pricing);
  if (baseRef === null) return null;
  const cw = optionalCatalogRateFloor(pricing.input_cache_write);
  if (!cw.ok) return null;
  const cw1h = optionalCatalogRateFloor(pricing.input_cache_write_1h);
  if (!cw1h.ok) return null;
  const base: OfficialRateTuple = {
    input: baseRef.input,
    output: baseRef.output,
    cacheRead: baseRef.cacheRead,
    cacheWrite: cw.rate,
    cacheWrite1h: cw1h.rate,
  };
  const parsed = parseOfficialTimeOfDayOverrides(pricing.overrides, base);
  if (!parsed.ok) return { base, windows: [], invalidScheduleReason: parsed.reason };
  return { base, windows: parsed.windows, invalidScheduleReason: null };
}

/**
 * Whether `pricing` declares at least one valid UTC time-of-day override (`utc_days`, `utc_start`, or `utc_end`
 * without `min_prompt_tokens`). Single canonical check shared with `workers/jobs` model-reference caching.
 */
export function hasOfficialPriceTimeOfDayOverrides(pricing: CatalogOfficialPricing | null | undefined): boolean {
  if (pricing === null || pricing === undefined || !Array.isArray(pricing.overrides)) return false;
  return pricing.overrides.some(
    (o) =>
      o !== null &&
      typeof o === "object" &&
      (o.min_prompt_tokens === undefined || o.min_prompt_tokens === null) &&
      hasScheduleField(o),
  );
}

/**
 * Exact next UTC millisecond strictly after `nowMs` (on a whole UTC minute boundary) when the active official-price
 * tuple resolved by `catalogOfficialPrice(pricing, t)` changes, or `Infinity` when `pricing` has no time-of-day
 * schedule, `nowMs` is non-finite, or no future boundary alters the effective rate tuple.
 *
 * Provider UTC schedules currently carried in `frontend/src/catalog/openrouter-models.json` (`official_pricing.overrides`):
 * - `minimax/minimax-m3.1-flash` (UTC, every day):
 *   peak `01:00–15:00 UTC` `$0.15/$0.60/$0.015` per 1M tokens; off-peak `15:00–01:00 UTC` (midnight wrap) `$0.075/$0.30/$0.0075`.
 * - `deepseek/deepseek-v4.1-flash-1214` (UTC):
 *   peak Mon–Fri `01:00–04:00 UTC` and `06:00–10:00 UTC` `$0.30/$1.20/$0.006`;
 *   off-peak Mon–Fri `00:00–01:00`, `04:00–06:00`, `10:00–24:00 UTC` and Sat–Sun all day `$0.15/$0.60/$0.003`.
 * - `deepseek/deepseek-v4-pro-0813` (UTC):
 *   peak Mon–Fri `01:00–04:00 UTC` and `06:00–10:00 UTC` `$1.32/$3.96/$0.044`;
 *   off-peak Mon–Fri `00:00–01:00`, `04:00–06:00`, `10:00–24:00 UTC` and Sat–Sun all day `$0.66/$1.98/$0.022`.
 */
export function nextOfficialPriceWindowTransitionMs(
  pricing: CatalogOfficialPricing | null | undefined,
  nowMs: number,
): number {
  if (!Number.isFinite(nowMs)) return Number.POSITIVE_INFINITY;
  const parsed = parseOfficialBaseAndWindows(pricing);
  if (parsed === null || parsed.windows.length === 0) return Number.POSITIVE_INFINITY;
  const { base, windows } = parsed;
  const rateAt = (weekMinute: number): OfficialRateTuple => {
    for (const w of windows) {
      if (matchesOfficialTimeWindow(w, weekMinute)) return w;
    }
    return base;
  };
  const currentEpochMinute = Math.floor(nowMs / UTC_MS_PER_MINUTE);
  const currentWeekMinute =
    (((currentEpochMinute + UTC_EPOCH_DAY_OFFSET) % UTC_MINUTES_PER_WEEK) + UTC_MINUTES_PER_WEEK) % UTC_MINUTES_PER_WEEK;
  const currentRates = rateAt(currentWeekMinute);

  let bestDelta = Number.POSITIVE_INFINITY;
  for (const w of windows) {
    for (const d of w.days) {
      const startWm = (d * UTC_MINUTES_PER_DAY + w.startMinute) % UTC_MINUTES_PER_WEEK;
      const endWm =
        w.startMinute < w.endMinute
          ? (d * UTC_MINUTES_PER_DAY + w.endMinute) % UTC_MINUTES_PER_WEEK
          : (((d + 1) % UTC_DAYS_PER_WEEK) * UTC_MINUTES_PER_DAY + w.endMinute) % UTC_MINUTES_PER_WEEK;
      for (const boundary of [startWm, endWm]) {
        const delta = (((boundary - currentWeekMinute) % UTC_MINUTES_PER_WEEK) + UTC_MINUTES_PER_WEEK) % UTC_MINUTES_PER_WEEK;
        if (delta === 0 || delta >= bestDelta) continue;
        if (!officialRatesEqual(rateAt(boundary), currentRates)) {
          bestDelta = delta;
        }
      }
    }
  }
  return Number.isFinite(bestDelta) ? (currentEpochMinute + bestDelta) * UTC_MS_PER_MINUTE : Number.POSITIVE_INFINITY;
}

export interface CatalogOfficialPriceOptions {
  /** Invoked when a stated UTC time-of-day override fails schedule validation and falls back to the base price. */
  readonly onInvalidSchedule?: (reason: string) => void;
}

/**
 * Single canonical parser for first-party `official_pricing` into all token components (`input`, `output`, `cacheRead`,
 * `cacheWrite`, `cacheWrite1h`, and optional `longContext` tier from `min_prompt_tokens` overrides) in micro-USD
 * per million tokens without Gray's platform fee.
 *
 * When `nowMs` is provided, resolves active UTC time-of-day overrides (`utc_days`, `utc_start`, `utc_end`, without
 * `min_prompt_tokens`) at `nowMs` while preserving the canonicalized off-peak base when `nowMs` is omitted or no
 * window matches. If a stated time-of-day schedule fails validation, notifies `options.onInvalidSchedule` and falls
 * back to the valid base price so a malformed schedule never silently drops the model's Option C anchor. Fails
 * closed (`null`) if `nowMs` is non-finite, if base `prompt`/`completion` are missing or invalid, or if any stated
 * optional cache or long-context override is malformed.
 */
export function catalogOfficialPrice(
  pricing: CatalogOfficialPricing | null | undefined,
  nowMs?: number,
  options?: CatalogOfficialPriceOptions,
): Omit<OfficialReferencePriceValues, "source" | "asOfMs"> | null {
  if (nowMs !== undefined && !Number.isFinite(nowMs)) return null;
  const parsed = parseOfficialBaseAndWindows(pricing);
  if (parsed === null) return null;

  let active: OfficialRateTuple = parsed.base;
  if (parsed.invalidScheduleReason !== null) {
    options?.onInvalidSchedule?.(parsed.invalidScheduleReason);
  } else if (nowMs !== undefined && parsed.windows.length > 0) {
    const weekMinute = utcWeekMinuteOfMs(nowMs);
    for (const w of parsed.windows) {
      if (matchesOfficialTimeWindow(w, weekMinute)) {
        active = w;
        break;
      }
    }
  }

  let longContext: OfficialReferencePriceLongContext | null = null;
  if (Array.isArray(pricing?.overrides)) {
    const lengthOverrides = pricing.overrides.filter(
      (o) =>
        o !== null &&
        typeof o === "object" &&
        !hasScheduleField(o) &&
        typeof o.min_prompt_tokens === "number" &&
        Number.isSafeInteger(o.min_prompt_tokens) &&
        o.min_prompt_tokens > 0,
    );
    if (lengthOverrides.length > 0) {
      let chosen = lengthOverrides[0]!;
      for (const candidate of lengthOverrides) {
        if ((candidate.min_prompt_tokens as number) < (chosen.min_prompt_tokens as number)) chosen = candidate;
      }
      if (typeof chosen.prompt !== "string" || typeof chosen.completion !== "string") return null;
      const lcInput = catalogRateFloor(chosen.prompt);
      const lcOutput = catalogRateFloor(chosen.completion);
      if (lcInput === null || lcOutput === null || (lcInput === 0 && lcOutput === 0)) return null;
      const lcCr = optionalCatalogRateFloor(chosen.input_cache_read);
      if (!lcCr.ok) return null;
      const lcCw = optionalCatalogRateFloor(chosen.input_cache_write);
      if (!lcCw.ok) return null;
      const lcCw1h = optionalCatalogRateFloor(chosen.input_cache_write_1h);
      if (!lcCw1h.ok) return null;
      longContext = {
        thresholdInputTokens: chosen.min_prompt_tokens as number,
        input: lcInput,
        output: lcOutput,
        cacheRead: lcCr.rate,
        cacheWrite: lcCw.rate,
        ...(lcCw1h.rate === null ? {} : { cacheWrite1h: lcCw1h.rate }),
      };
    }
  }

  return {
    input: active.input,
    output: active.output,
    cacheRead: active.cacheRead,
    ...(active.cacheWrite === null ? {} : { cacheWrite: active.cacheWrite }),
    ...(active.cacheWrite1h === null ? {} : { cacheWrite1h: active.cacheWrite1h }),
    ...(longContext === null ? {} : { longContext }),
  };
}

/**
 * The reference prices of `models` (each once, in UTF-8 byte order): the policy's override (`source: override`), else
 * what `catalog` states (`source: catalog`); a model with neither has none (`reference_prices`).
 */
export function referencePricesOf(policy: RoutingPolicy, models: Iterable<string>, catalog: (model: string) => ReferencePriceValues | null): ReferencePrice[] {
  const out: ReferencePrice[] = [];
  for (const model of [...new Set(models)].sort(compareUtf8)) {
    const override = Object.hasOwn(policy.referencePrices, model) ? policy.referencePrices[model]! : null;
    const values = override ?? catalog(model);
    if (values === null) continue;
    out.push({ model, input: values.input, output: values.output, cacheRead: values.cacheRead, source: override === null ? "catalog" : "override" });
  }
  return out;
}

/** Audit proof required before Tier 0 `routing_policy.reference_prices` overrides may overlay `officialPrices`. */
export interface OfficialPriceOverrideAudit {
  /** True only when `routing_policy` matches a completed `credit_operator_actions` audit row (`who`, `when`, `value`, `reason`). */
  readonly audited: boolean;
  /**
   * Per-model verified check/set timestamp (Unix ms) derived from each override's own `credit_operator_actions` row.
   * Unrelated policy republishes preserve an unchanged override's original timestamp (never bumped to policy `updated_at`).
   * Any override absent from `asOfMsByModel` (or with a non-positive timestamp) fails closed and does not overlay `officialPrices`.
   */
  readonly asOfMsByModel?: Readonly<Record<string, number>>;
}

/**
 * First-party official reference prices of `models` (each once, in UTF-8 byte order) for OD-270 Option C:
 * - Tier 0 `policy.referencePrices[model]` (`source: "override"`, `asOfMs: overrideAudit.asOfMsByModel[model]`) ONLY
 *   when backed by an audited operator write (`overrideAudit.audited === true`) with a positive per-model `asOfMs`
 *   and positive rates;
 * - Otherwise the strictly 1P catalog entry returned by `catalogOfficial(model)` (`openrouter_1p_top` or
 *   `openrouter_1p_endpoint`) with valid positive `asOfMs` and positive rates — NEVER market `pricing_raw`;
 * - Models with neither are omitted (fail closed).
 */
export function officialReferencePricesOf(
  policy: RoutingPolicy,
  models: Iterable<string>,
  catalogOfficial: (model: string) => OfficialReferencePriceValues | null,
  overrideAudit: OfficialPriceOverrideAudit = { audited: false },
): OfficialReferencePrice[] {
  const canOverlay = overrideAudit.audited === true && overrideAudit.asOfMsByModel !== undefined;
  const out: OfficialReferencePrice[] = [];
  for (const model of [...new Set(models)].sort(compareUtf8)) {
    const override = canOverlay && Object.hasOwn(policy.referencePrices, model) ? policy.referencePrices[model]! : null;
    const overrideAsOfMs =
      override !== null && Object.hasOwn(overrideAudit.asOfMsByModel!, model) ? overrideAudit.asOfMsByModel![model] : undefined;
    if (
      override !== null &&
      typeof overrideAsOfMs === "number" &&
      Number.isSafeInteger(overrideAsOfMs) &&
      overrideAsOfMs > 0 &&
      (override.input > 0 || override.output > 0)
    ) {
      out.push({
        model,
        input: override.input,
        output: override.output,
        cacheRead: override.cacheRead,
        source: "override",
        asOfMs: overrideAsOfMs,
      });
      continue;
    }
    const values = catalogOfficial(model);
    if (values === null) continue;
    if (!Number.isSafeInteger(values.asOfMs) || values.asOfMs <= 0) continue;
    if (values.input <= 0 && values.output <= 0) continue;
    out.push({
      model,
      input: values.input,
      output: values.output,
      cacheRead: values.cacheRead,
      ...(values.cacheWrite === undefined ? {} : { cacheWrite: values.cacheWrite }),
      ...(values.cacheWrite1h === undefined ? {} : { cacheWrite1h: values.cacheWrite1h }),
      ...(values.longContext === undefined ? {} : { longContext: values.longContext }),
      source: values.source,
      asOfMs: values.asOfMs,
    });
  }
  return out;
}

// ------------------------------------------------------------------ reading

const UNIT = "a number from 0 to 1";
const POSITIVE = "a number above 0";
const unit = (x: number) => x >= 0 && x <= 1;
const positive = (x: number) => x > 0;

/** A number's value with no fraction, within `lo..=hi` (every bound below 2^53). */
function wholeValue(value: Json, lo: number, hi: number): number | null {
  if (typeof value === "bigint") return value >= BigInt(lo) && value <= BigInt(hi) ? Number(value) : null;
  // -0 reads as 0.
  if (typeof value === "number") return Number.isInteger(value) && value >= lo && value <= hi ? value + 0 : null;
  return null;
}

/** `Value::as_f64`: any number, an integer as the nearest double. */
function numberValue(value: Json): number | null {
  if (typeof value === "number") return value;
  return typeof value === "bigint" ? Number(value) : null;
}

/** One object of the document and where it is. */
class Doc {
  private readonly map: JsonObject;
  private readonly path: string;

  private constructor(map: JsonObject, path: string) {
    this.map = map;
    this.path = path;
  }

  /** The object at `path` with no member but `members`. */
  static of(value: Json, path: string, members: readonly string[]): Doc {
    if (!isObject(value)) throw refused(`${path} must be an object`);
    const doc = new Doc(value, path);
    const unknown = Object.keys(value)
      .sort(compareUtf8)
      .find((key) => !members.includes(key));
    if (unknown !== undefined) throw refused(`unknown member ${doc.at(unknown)}`);
    return doc;
  }

  at(key: string): string {
    return this.path === "" ? key : `${this.path}.${key}`;
  }

  get(key: string): Json | undefined {
    return Object.hasOwn(this.map, key) ? this.map[key] : undefined;
  }

  /** A member and where it is, or null when it is left out. */
  member(key: string): { readonly value: Json; readonly path: string } | null {
    const value = this.get(key);
    return value === undefined ? null : { value, path: this.at(key) };
  }

  number(key: string, fallback: number, ok: (x: number) => boolean, rule: string): number {
    const value = this.get(key);
    if (value === undefined) return fallback;
    const x = numberValue(value);
    if (x === null || !ok(x)) throw refused(`${this.at(key)} must be ${rule}`);
    return x;
  }

  /** A number within `bounds`. */
  numberWithin(key: string, fallback: number, [least, most]: Bounds): number {
    return this.number(key, fallback, (x) => x >= least && x <= most, `a number from ${least} to ${most}`);
  }

  optionalNumber(key: string, fallback: number | null, ok: (x: number) => boolean, rule: string): number | null {
    const value = this.get(key);
    if (value === undefined) return fallback;
    if (value === null) return null;
    const x = numberValue(value);
    if (x === null || !ok(x)) throw refused(`${this.at(key)} must be ${rule}`);
    return x;
  }

  whole(key: string, fallback: number, lo: number, hi: number, rule = `a whole number from ${lo} to ${hi}`): number {
    const value = this.get(key);
    // A bound set by another member holds the default too (a threshold above the default p99 threshold refuses the policy).
    const x = value === undefined ? (fallback >= lo && fallback <= hi ? fallback : null) : wholeValue(value, lo, hi);
    if (x === null) throw refused(`${this.at(key)} must be ${rule}`);
    return x;
  }

  /** A whole number within `bounds`. */
  wholeWithin(key: string, fallback: number, [least, most]: Bounds): number {
    return this.whole(key, fallback, least, most);
  }

  boolean(key: string, fallback: boolean): boolean {
    const value = this.get(key);
    if (value === undefined) return fallback;
    if (typeof value !== "boolean") throw refused(`${this.at(key)} must be a boolean`);
    return value;
  }
}

function read(document: Json, version: number): RoutingPolicy {
  const defaults = DEFAULT_ROUTING_POLICY;
  if (!isObject(document)) throw refused("the document must be a JSON object");
  const root = Doc.of(document, "", ["delta", "tau", "unselected_share", "failure_cost_kappa", "session_idle_ms", "start", "record", "presets", "reference_prices", "route_preference", "relaxed_floor", "capacity_aimd", "adaptive"]);
  const delta = root.number("delta", defaults.delta, (x) => x >= 0 && x <= LN_10, "a number from 0 to ln 10");
  const tau = root.optionalNumber("tau", defaults.tau, (x) => x > 0 && x <= 10, "null or a number above 0 and at most 10");
  // Null is Δ / 2, which a Δ of 0 makes 0: the draw's weights divide by τ.
  if (tau === null && delta === 0) throw refused("tau must be a number above 0 and at most 10 when delta is 0");
  const unselectedShare = root.number("unselected_share", defaults.unselectedShare, unit, UNIT);
  const failureCostKappa = root.numberWithin("failure_cost_kappa", defaults.failureCostKappa, FAILURE_COST_KAPPA);
  const sessionIdleMs = root.whole("session_idle_ms", defaults.sessionIdleMs, 10_000, 86_400_000);
  const start = startRules(root.member("start"), defaults.start);
  const record = recordRules(root.member("record"), defaults.record);
  const presets = presetsOf(root.member("presets"), defaults.presets, start);
  const referencePrices = referencePricesIn(root.get("reference_prices"));
  const routePreference = routePreferenceIn(root.get("route_preference"));
  const relaxedFloor = relaxedFloorOf(root.member("relaxed_floor"), defaults.relaxedFloor);
  // Forward-compatible R17 parser slot (2026-12-17): accept-and-ignore optional `capacity_aimd`
  // (`null` or object) so Stage 2 AIMD activation needs no extra entry release; routing behavior
  // is unchanged here.
  const capacityAimd = root.get("capacity_aimd");
  if (capacityAimd !== undefined && capacityAimd !== null && !isObject(capacityAimd)) {
    throw refused("capacity_aimd must be null or an object");
  }
  const adaptive = adaptiveRules(root.member("adaptive"), DEFAULT_ADAPTIVE_ROUTING);
  return {
    version,
    delta,
    tau,
    unselectedShare,
    failureCostKappa,
    sessionIdleMs,
    start,
    record,
    presets,
    referencePrices,
    routePreference,
    relaxedFloor,
    ...(isDefaultAdaptiveRouting(adaptive) ? {} : { adaptive }),
  };
}

function adaptiveRules(member: Member, defaults: AdaptiveRoutingPolicy): AdaptiveRoutingPolicy {
  if (member === null) return defaults;
  const d = Doc.of(member.value, member.path, [
    "soft_tail_ratio",
    "soft_tail_tau_factor",
    "soft_tail_max_price_multiple",
    "load_penalty_scale",
    "load_knee",
    "load_exponent",
    "ttft_size_buckets",
    "ttft_bucket_min_samples",
    "observed_workload",
    "workload_min_requests",
    "workload_prior_requests",
  ]);
  const softTailRatio = d.number("soft_tail_ratio", defaults.softTailRatio, (x) => x >= 0 && x <= ADAPTIVE_SOFT_TAIL_MAX_RATIO, `a number from 0 to ${ADAPTIVE_SOFT_TAIL_MAX_RATIO}`);
  const softTailTauFactor = d.number(
    "soft_tail_tau_factor",
    defaults.softTailTauFactor,
    (x) => x >= ADAPTIVE_SOFT_TAIL_MIN_TAU_FACTOR && x <= ADAPTIVE_SOFT_TAIL_MAX_TAU_FACTOR,
    `a number from ${ADAPTIVE_SOFT_TAIL_MIN_TAU_FACTOR} to ${ADAPTIVE_SOFT_TAIL_MAX_TAU_FACTOR}`,
  );
  const softTailMaxPriceMultiple = d.number(
    "soft_tail_max_price_multiple",
    defaults.softTailMaxPriceMultiple,
    (x) => x >= 1 && x <= ADAPTIVE_SOFT_TAIL_MAX_PRICE_MULTIPLE,
    `a number from 1 to ${ADAPTIVE_SOFT_TAIL_MAX_PRICE_MULTIPLE}`,
  );
  const loadPenaltyScale = d.number(
    "load_penalty_scale",
    defaults.loadPenaltyScale,
    (x) => x >= 0 && x <= ADAPTIVE_LOAD_PENALTY_MAX,
    "a number from 0 to ln 1.25",
  );
  const loadKnee = d.number("load_knee", defaults.loadKnee, (x) => x >= 0 && x <= ADAPTIVE_LOAD_KNEE_MAX, `a number from 0 to ${ADAPTIVE_LOAD_KNEE_MAX}`);
  const loadExponent = d.number(
    "load_exponent",
    defaults.loadExponent,
    (x) => x >= ADAPTIVE_LOAD_EXPONENT_MIN && x <= ADAPTIVE_LOAD_EXPONENT_MAX,
    `a number from ${ADAPTIVE_LOAD_EXPONENT_MIN} to ${ADAPTIVE_LOAD_EXPONENT_MAX}`,
  );
  const ttftSizeBuckets = d.boolean("ttft_size_buckets", defaults.ttftSizeBuckets);
  const ttftBucketMinSamples = d.whole(
    "ttft_bucket_min_samples",
    defaults.ttftBucketMinSamples,
    ADAPTIVE_TTFT_BUCKET_MIN_SAMPLES_MIN,
    ADAPTIVE_TTFT_BUCKET_MIN_SAMPLES_MAX,
  );
  const observedWorkload = d.boolean("observed_workload", defaults.observedWorkload);
  const workloadMinRequests = d.whole(
    "workload_min_requests",
    defaults.workloadMinRequests,
    ADAPTIVE_WORKLOAD_MIN_REQUESTS_MIN,
    ADAPTIVE_WORKLOAD_MIN_REQUESTS_MAX,
  );
  const workloadPriorRequests = d.whole(
    "workload_prior_requests",
    defaults.workloadPriorRequests,
    0,
    ADAPTIVE_WORKLOAD_PRIOR_REQUESTS_MAX,
  );
  return {
    softTailRatio,
    softTailTauFactor,
    softTailMaxPriceMultiple,
    loadPenaltyScale,
    loadKnee,
    loadExponent,
    ttftSizeBuckets,
    ttftBucketMinSamples,
    observedWorkload,
    workloadMinRequests,
    workloadPriorRequests,
  };
}

type Member = { readonly value: Json; readonly path: string } | null;

function startRules(member: Member, defaults: StartRules): StartRules {
  if (member === null) return defaults;
  const d = Doc.of(member.value, member.path, ["discount", "quantile", "threshold", "threshold_p99", "prior_records", "prior_failures", "fixed"]);
  const discount = d.number("discount", defaults.discount, (x) => x > 0 && x <= 1, "a number above 0 and at most 1");
  const quantile = d.number("quantile", defaults.quantile, unit, UNIT);
  const threshold = d.wholeWithin("threshold", defaults.threshold, THRESHOLD);
  const thresholdP99 = d.whole("threshold_p99", defaults.thresholdP99, threshold, MILLION, `a whole number from ${d.at("threshold")} to ${MILLION}`);
  const priorRecords = d.whole("prior_records", defaults.priorRecords, 1, MILLION);
  const priorFailures = d.whole("prior_failures", defaults.priorFailures, 0, priorRecords - 1, `a whole number at least 0 and below ${d.at("prior_records")}`);
  const fixed = fixedMetrics(d.member("fixed"), defaults.fixed);
  return { discount, quantile, threshold, thresholdP99, priorRecords, priorFailures, fixed };
}

function fixedMetrics(member: Member, defaults: StartRules["fixed"]): StartRules["fixed"] {
  if (member === null) return defaults;
  const d = Doc.of(member.value, member.path, ["ttft_p50_ms", "ttft_p90_ms", "ttft_p99_ms", "tps"]);
  const ttftP50Ms = d.number("ttft_p50_ms", defaults.ttftP50Ms, positive, POSITIVE);
  const ttftP90Ms = d.number("ttft_p90_ms", defaults.ttftP90Ms, positive, POSITIVE);
  if (ttftP90Ms < ttftP50Ms) throw refused(`${d.at("ttft_p90_ms")} must be at least ${d.at("ttft_p50_ms")}`);
  const ttftP99Ms = d.number("ttft_p99_ms", defaults.ttftP99Ms, positive, POSITIVE);
  if (ttftP99Ms < ttftP90Ms) throw refused(`${d.at("ttft_p99_ms")} must be at least ${d.at("ttft_p90_ms")}`);
  const tps = d.number("tps", defaults.tps, positive, POSITIVE);
  return { ttftP50Ms, ttftP90Ms, ttftP99Ms, tps };
}

function recordRules(member: Member, defaults: RoutingPolicy["record"]): RoutingPolicy["record"] {
  if (member === null) return defaults;
  const d = Doc.of(member.value, member.path, ["half_life_ttft_ms", "half_life_tps_ms", "half_life_avail_ms", "floor_ttft", "floor_tps", "floor_avail", "max_rate_tps", "unmeasured_inflight"]);
  const halfLife = (key: string, fallback: number) => d.wholeWithin(key, fallback, HALF_LIFE_MS);
  const halfLifeTtftMs = halfLife("half_life_ttft_ms", defaults.halfLifeTtftMs);
  const halfLifeTpsMs = halfLife("half_life_tps_ms", defaults.halfLifeTpsMs);
  const halfLifeAvailMs = halfLife("half_life_avail_ms", defaults.halfLifeAvailMs);
  const floorTtft = d.numberWithin("floor_ttft", defaults.floorTtft, FLOOR);
  const floorTps = d.numberWithin("floor_tps", defaults.floorTps, FLOOR);
  const floorAvail = d.numberWithin("floor_avail", defaults.floorAvail, FLOOR);
  const maxRateTps = d.numberWithin("max_rate_tps", defaults.maxRateTps, MAX_RATE_TPS);
  const unmeasuredInflight = d.wholeWithin("unmeasured_inflight", defaults.unmeasuredInflight, UNMEASURED_INFLIGHT);
  return { halfLifeTtftMs, halfLifeTpsMs, halfLifeAvailMs, floorTtft, floorTps, floorAvail, maxRateTps, unmeasuredInflight };
}

/**
 * The four presets, each read and then held to the floor a new route allows (`presets`): its `min_availability`, stated
 * or the default, at most a new route's availability, `(priorRecords - priorFailures) / priorRecords`.
 */
function presetsOf(member: Member, defaults: RoutingPolicy["presets"], start: StartRules): RoutingPolicy["presets"] {
  const d = member === null ? null : Doc.of(member.value, member.path, ["interactive", "autonomous", "standard", "flex"]);
  // Whole numbers below 2^53: the division is IEEE's, as the server's.
  const newRoute = (start.priorRecords - start.priorFailures) / start.priorRecords;
  const read = (name: "interactive" | "autonomous" | "standard" | "flex"): PresetValues => {
    const p = d === null ? defaults[name] : preset(d.member(name), defaults[name]);
    if (p.minAvailability !== null && p.minAvailability > newRoute) {
      throw refused(`presets.${name}.min_availability must be null or at most a new route's availability, (start.prior_records - start.prior_failures) / start.prior_records`);
    }
    return p;
  };
  return { interactive: read("interactive"), autonomous: read("autonomous"), standard: read("standard"), flex: read("flex") };
}

const PERCENTILES: readonly TtftPercentile[] = ["p50", "p90", "p99"];

function preset(member: Member, defaults: PresetValues): PresetValues {
  if (member === null) return defaults;
  const d = Doc.of(member.value, member.path, ["pay_for_2x", "max_useful_tps", "pay_for_half", "ttft_percentile", "min_availability", "workload", "failure_cost_usd"]);
  const payFor2x = d.number("pay_for_2x", defaults.payFor2x, positive, POSITIVE);
  const maxUsefulTps = d.optionalNumber("max_useful_tps", defaults.maxUsefulTps, positive, "null or a number above 0");
  const payForHalf = d.number("pay_for_half", defaults.payForHalf, positive, POSITIVE);
  const named = d.get("ttft_percentile");
  let ttftPercentile = defaults.ttftPercentile;
  if (named !== undefined) {
    if (typeof named !== "string" || !(PERCENTILES as readonly string[]).includes(named)) throw refused(`${d.at("ttft_percentile")} must be "p50", "p90" or "p99"`);
    ttftPercentile = named as TtftPercentile;
  }
  const minAvailability = d.optionalNumber("min_availability", defaults.minAvailability, unit, "null or a number from 0 to 1");
  const workload = workloadOf(d.member("workload"), defaults.workload);
  const failureCostUsd = d.number("failure_cost_usd", defaults.failureCostUsd, (x) => x >= 0, "a number of at least 0");
  return { payFor2x, maxUsefulTps, payForHalf, ttftPercentile, minAvailability, workload, failureCostUsd };
}

function workloadOf(member: Member, defaults: Workload): Workload {
  if (member === null) return defaults;
  const d = Doc.of(member.value, member.path, ["avg_input_tokens", "avg_output_tokens", "cache_hit_ratio"]);
  return {
    avgInputTokens: d.whole("avg_input_tokens", defaults.avgInputTokens, 0, MAX_WHOLE),
    avgOutputTokens: d.whole("avg_output_tokens", defaults.avgOutputTokens, 0, MAX_WHOLE),
    cacheHitRatio: d.number("cache_hit_ratio", defaults.cacheHitRatio, unit, UNIT),
  };
}

/** Unicode general category Cc (`char::is_control`). */
function isControl(code: number): boolean {
  return code <= 0x1f || (code >= 0x7f && code <= 0x9f);
}

/** `name` is 1 to `most` UTF-8 bytes without control characters. */
function nameWithin(name: string, most: number): boolean {
  return name !== "" && utf8Length(name) <= most && ![...name].some((c) => isControl(c.codePointAt(0)!));
}

/** The overrides by model: each `{input, output, cache_read?}` in whole micro-USD per million tokens, `cache_read` left out or null for none. */
function referencePricesIn(value: Json | undefined): Readonly<Record<string, ReferencePriceValues>> {
  if (value === undefined) return {};
  if (!isObject(value)) throw refused("reference_prices must be an object");
  const out: [string, ReferencePriceValues][] = [];
  for (const model of Object.keys(value).sort(compareUtf8)) {
    const path = `reference_prices[${JSON.stringify(model)}]`;
    if (!nameWithin(model, MODEL_MAX_BYTES)) {
      throw refused(`${path} must name a model in 1 to ${MODEL_MAX_BYTES} bytes without control characters`);
    }
    const d = Doc.of(value[model]!, path, ["input", "output", "cache_read"]);
    const price = (key: string): number => {
      const stated = d.get(key);
      if (stated === undefined) throw refused(`${d.at(key)} is missing`);
      const x = wholeValue(stated, 0, MAX_WHOLE);
      if (x === null) throw refused(`${d.at(key)} must be a whole number from 0 to ${MAX_WHOLE}`);
      return x;
    };
    const input = price("input");
    const output = price("output");
    const stated = d.get("cache_read");
    let cacheRead: number | null = null;
    if (stated !== undefined && stated !== null) {
      cacheRead = wholeValue(stated, 0, MAX_WHOLE);
      if (cacheRead === null) throw refused(`${d.at("cache_read")} must be null or a whole number from 0 to ${MAX_WHOLE}`);
    }
    out.push([model, { input, output, cacheRead }]);
  }
  // Object.fromEntries defines own properties: a model named `__proto__` is a model, not the prototype.
  return Object.fromEntries(out);
}

/** Strict RFC 3339 timestamp with UTC `Z` or explicit offset, validated against calendar bounds. */
const RFC3339_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|([+-])(\d{2}):(\d{2}))$/;

function parseExpiresAtMs(value: Json, path: string): number | null {
  if (value === null) return null;
  if (typeof value === "string") {
    const m = RFC3339_RE.exec(value);
    if (m === null) throw refused(`${path} must be an RFC 3339 timestamp or epoch milliseconds`);
    const year = Number(m[1]);
    const month = Number(m[2]);
    const day = Number(m[3]);
    const hour = Number(m[4]);
    const minute = Number(m[5]);
    const second = Number(m[6]);
    if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
      throw refused(`${path} must be an RFC 3339 timestamp or epoch milliseconds`);
    }
    const cal = new Date(Date.UTC(year, month - 1, day));
    if (cal.getUTCFullYear() !== year || cal.getUTCMonth() !== month - 1 || cal.getUTCDate() !== day) {
      throw refused(`${path} must be an RFC 3339 timestamp or epoch milliseconds`);
    }
    if (m[7] !== undefined && (Number(m[8]) > 23 || Number(m[9]) > 59)) {
      throw refused(`${path} must be an RFC 3339 timestamp or epoch milliseconds`);
    }
    const ms = Date.parse(value);
    if (!Number.isSafeInteger(ms) || ms < 1) throw refused(`${path} must be an RFC 3339 timestamp or epoch milliseconds`);
    return ms;
  }
  const whole = wholeValue(value, 1, MAX_WHOLE);
  if (whole === null) throw refused(`${path} must be an RFC 3339 timestamp or epoch milliseconds`);
  return whole;
}

/**
 * The operator's preference weights (`route_preference`, docs/utility-routing.md "Score"): by endpoint id or supplier
 * id (1 to ROUTE_ID_MAX_BYTES bytes without control characters, at most ROUTE_PREFERENCE_MAX of them), each a weight
 * for every model, or an object with a `weight`, weights by model (`models`), or both, plus an optional `expires_at`
 * (RFC 3339 timestamp or positive epoch ms; mandatory at publish time via `validateRoutePreferencePublish`). A weight is
 * a number within ROUTE_PREFERENCE_BOUNDS.
 */
function routePreferenceIn(value: Json | undefined): Readonly<Record<string, RoutePreference>> {
  if (value === undefined) return {};
  if (!isObject(value)) throw refused("route_preference must be an object");
  const ids = Object.keys(value).sort(compareUtf8);
  if (ids.length > ROUTE_PREFERENCE_MAX) throw refused(`route_preference must name at most ${ROUTE_PREFERENCE_MAX} routes or suppliers`);
  const [least, most] = ROUTE_PREFERENCE_BOUNDS;
  const weightOf = (v: Json, path: string): number => {
    const w = numberValue(v);
    if (w === null || !(w >= least && w <= most)) throw refused(`${path} must be a number from ${least} to ${most}`);
    return w;
  };
  return Object.fromEntries(
    ids.map((id): [string, RoutePreference] => {
      const path = `route_preference[${JSON.stringify(id)}]`;
      if (!nameWithin(id, ROUTE_ID_MAX_BYTES)) throw refused(`${path} must name an endpoint or a supplier in 1 to ${ROUTE_ID_MAX_BYTES} bytes without control characters`);
      const stated = value[id]!;
      if (!isObject(stated)) return [id, { weight: weightOf(stated, path), models: {}, expiresAtMs: null }];
      const d = Doc.of(stated, path, ["weight", "models", "expires_at"]);
      const weight = d.get("weight");
      const models = d.get("models");
      const expiresRaw = d.get("expires_at");
      if (weight === undefined && models === undefined) throw refused(`${path} must state weight or models`);
      if (models !== undefined && !isObject(models)) throw refused(`${d.at("models")} must be an object`);
      const named = models === undefined ? [] : Object.keys(models).sort(compareUtf8);
      if (named.length > ROUTE_PREFERENCE_MAX) throw refused(`${d.at("models")} must name at most ${ROUTE_PREFERENCE_MAX} models`);
      const expiresAtMs = expiresRaw === undefined ? null : parseExpiresAtMs(expiresRaw, d.at("expires_at"));
      return [
        id,
        {
          weight: weight === undefined ? null : weightOf(weight, d.at("weight")),
          models: Object.fromEntries(
            named.map((model): [string, number] => {
              const at = `${d.at("models")}[${JSON.stringify(model)}]`;
              if (!nameWithin(model, MODEL_MAX_BYTES)) throw refused(`${at} must name a model in 1 to ${MODEL_MAX_BYTES} bytes without control characters`);
              return [model, weightOf((models as JsonObject)[model]!, at)];
            }),
          ),
          expiresAtMs,
        },
      ];
    }),
  );
}

/** The relaxed floor's band (`relaxed_floor`, docs/utility-routing.md "Constraints and the price cap"). */
function relaxedFloorOf(member: Member, defaults: RelaxedFloorRule): RelaxedFloorRule {
  if (member === null) return defaults;
  const d = Doc.of(member.value, member.path, ["band", "min"]);
  const band = d.numberWithin("band", defaults.band, RELAXED_BAND);
  const min = d.number("min", defaults.min, unit, UNIT);
  return { band, min };
}
