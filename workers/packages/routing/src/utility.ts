/**
 * The utility formula (docs/utility-routing.md "Score" to "Effective metrics"): each route's effective metrics, its
 * score, the constraints and the price cap, the draw within Δ and the order. Pure: the caller passes every input. The
 * server's crates/gray-gateway/src/utility.rs is the reference (area `utility`); this file follows it operation by
 * operation, so that every decision comes out the same (docs "Numeric conventions").
 */
import { compareUtf8, formatF64, serdeNumber } from "@gray/json";
import { recordedEstimate, type RecordedEstimate } from "@gray/perf-metrics/estimates";
import type { DecodeTokensPerSecond } from "@gray/perf-metrics/facts";
import { sha256 } from "@noble/hashes/sha2.js";
import { tauOf } from "./policy.ts";
import { PRICE_OVERFLOW_BOUNDARY_SLACK } from "./price-band.ts";
import {
  CONGESTION_MAX_PENALTY,
  DECLINE_SPILLOVER_REASON,
  SOFT_CAPACITY_ZERO_EPSILON,
  congestionPriceCapFor,
  congestionSpilloverAllowed,
  isCongestionModeActive,
  operatorTrickleFloorBps,
  withinCongestionPriceCap,
  type CongestionMode,
} from "./soft-capacity.ts";
import {
  CONGESTION_MIN_AVAILABILITY,
  CONSTRAINTS,
  EXPLORE_MAX_PRICE_MULTIPLE,
  NITRO_LEAD_AVAIL_BAND,
  NITRO_LEAD_MIN_AVAILABILITY,
  NITRO_LEAD_TPS_MIN_RATIO,
  NITRO_MIN_FAILURE_KAPPA,
  TRANSLATION_PENALTY_LN_U,
  TTFT_PERCENTILES,
  isNitroRouteTier,
} from "./utility-types.ts";
import type {
  Constraint,
  EffectiveMetrics,
  MetricSource,
  ReferencePrice,
  ReferencePriceValues,
  RelaxedFloorRule,
  RoutePrice,
  RoutingParams,
  RoutingPolicy,
  ScoringSummary,
  StartRules,
  TtftPercentile,
  UtilityExploreEvidence,
  UtilityInput,
  UtilityResult,
  UtilityRoute,
  UtilitySpilloverEvidence,
  Workload,
} from "./utility-types.ts";

/** The lowest `c_eff` (USD a call). */
export const COST_FLOOR_USD = 1e-6;
/** The lowest throughput (tok/s) and TTFT (ms) the logarithms take. */
export const TPS_FLOOR = 1e-6;
export const TTFT_FLOOR_MS = 1;

/** 2^53, a draw number's denominator. */
const DRAW_SCALE = 2 ** 53;

const utf8 = new TextEncoder();

/** SHA-256 of `a`'s UTF-8 length as a little-endian u64, `a`, then `b` (ranking's `digest`), without a wait. */
function digest(a: string, b: string): Uint8Array {
  const left = utf8.encode(a);
  const right = utf8.encode(b);
  const data = new Uint8Array(8 + left.length + right.length);
  new DataView(data.buffer).setBigUint64(0, BigInt(left.length), true);
  data.set(left, 8);
  data.set(right, 8 + left.length);
  return sha256(data);
}

/** `u(seed, label)`: the first 8 bytes of `digest(seed, label)` as a little-endian u64, shifted right by 11, over 2^53. */
export function drawNumber(seed: string, label: string): number {
  const bytes = digest(seed, label);
  const number = new DataView(bytes.buffer, bytes.byteOffset, 8).getBigUint64(0, true);
  return Number(number >> 11n) / DRAW_SCALE;
}

/** The start values of one protocol's routes: each metric's quantile over the votes, one per operator (null: no vote). */
interface StartValues {
  /** TTFT p50 and p90. */
  readonly ttft: readonly [number, number] | null;
  readonly ttftP99: number | null;
  readonly tps: number | null;
}

const NO_START: StartValues = { ttft: null, ttftP99: null, tps: null };

/** A record's own TTFT p50 and p90, when it has `threshold` samples. */
function ownTtft(summary: ScoringSummary, rules: StartRules): readonly [number, number] | null {
  if (summary.ttftCount < rules.threshold) return null;
  return summary.ttftP50 === null || summary.ttftP90 === null ? null : [summary.ttftP50, summary.ttftP90];
}

/** A record's own TTFT p99, when it has `thresholdP99` samples. */
function ownTtftP99(summary: ScoringSummary, rules: StartRules): number | null {
  if (summary.ttftCount < rules.thresholdP99) return null;
  return summary.ttftP99;
}

/**
 * A record's own measured decode speed (tok/s), when it has `threshold` samples: the speed its summary was read with
 * (`ScoringSummary.measuredTps`, null without decode time), never worked out here.
 */
function ownTps(summary: ScoringSummary, rules: StartRules): DecodeTokensPerSecond | null {
  return summary.tpsCount >= rules.threshold ? summary.measuredTps : null;
}

/**
 * A record's buffered estimate (r26, docs "The buffered estimate"): each figure the record publishes, null where it
 * withholds it (too few points, the phases not separable, a tail without support) or has none. The head is a pair:
 * the p50 and the p90 together or neither.
 */
function estimated(summary: ScoringSummary | null): { readonly head: readonly [number, number] | null; readonly p99: number | null; readonly tps: number | null } {
  const est = summary?.est;
  if (est === undefined) return { head: null, p99: null, tps: null };
  return { head: est.ttftP50Ms === null || est.ttftP90Ms === null ? null : [est.ttftP50Ms, est.ttftP90Ms], p99: est.ttftP99Ms, tps: est.tps };
}

/**
 * The estimate a buffered attempt records of the ranking that chose its route (r29, docs/live-speed.md "The estimate on
 * the record"): the record's published figures as `estimated` reads them, the head's p50 where routing could read the
 * pair and the rate on its own, each read as the lane's wire reads it (`wireRead`), then quantized as a call records them
 * (@gray/perf-metrics `recordedEstimate`). Read whatever the route's own figures, which ranking reads first; none while
 * ranking reads no feed.
 */
export function rankedEstimate(route: UtilityRoute, feedAvailable: boolean): RecordedEstimate {
  if (!feedAvailable) return {};
  const est = estimated(route.summary);
  return recordedEstimate(wireRead(est.head?.[0] ?? null), wireRead(est.tps));
}

/**
 * `value` as a TEE entry reads it from the bridge (review r1 finding 4): written as serde_json writes an f64 and read
 * back as serde_json reads one, without `float_roundtrip` (@gray/json `formatF64`, `serdeNumber`), which can land a hair
 * from the value: 90.49999999999999 reads 90.5. The main gateway's feed holds the value itself, so both entries read it
 * this way before it is rounded and record the same figure; on the entry, where the wire already read it, reading it
 * again gives the same number. Ranking reads the figures as they are.
 */
function wireRead(value: number | null): number | null {
  return value === null || !Number.isFinite(value) ? value : Number(serdeNumber(formatF64(value)));
}

/** An operator's vote: its best value so far (lowest or highest). */
function vote(votes: Map<string, number>, operator: string, value: number, lowest: boolean): void {
  const best = votes.get(operator);
  if (best === undefined || (lowest && value < best) || (!lowest && value > best)) votes.set(operator, value);
}

/** The quantile `q` of `votes` sorted best first (ascending when the lowest is best): index `min(floor(q × n), n − 1)`. */
function quantile(votes: Map<string, number>, q: number, lowest: boolean): number | null {
  const values = [...votes.values()];
  if (values.length === 0) return null;
  values.sort((a, b) => (lowest ? a - b : b - a));
  const n = values.length;
  return values[Math.min(Math.floor(q * n), n - 1)]!;
}

/** The start values over `population`'s routes of `protocol` whose own data qualifies and whose circuit is closed. */
function startValues(protocol: string, population: readonly UtilityRoute[], rules: StartRules): StartValues {
  const p50 = new Map<string, number>();
  const p90 = new Map<string, number>();
  const p99 = new Map<string, number>();
  const tps = new Map<string, number>();
  for (const route of population) {
    if (route.protocol !== protocol || route.open || route.summary === null) continue;
    const ttft = ownTtft(route.summary, rules);
    if (ttft !== null) {
      vote(p50, route.operator, ttft[0], true);
      vote(p90, route.operator, ttft[1], true);
    }
    const ttftP99 = ownTtftP99(route.summary, rules);
    if (ttftP99 !== null) vote(p99, route.operator, ttftP99, true);
    const throughput = ownTps(route.summary, rules);
    if (throughput !== null) vote(tps, route.operator, throughput, false);
  }
  const q = rules.quantile;
  const a = quantile(p50, q, true);
  const b = quantile(p90, q, true);
  return { ttft: a === null || b === null ? null : [a, b], ttftP99: quantile(p99, q, true), tps: quantile(tps, q, false) };
}

/** `(S + prior records − prior failures) / (S + F + prior records)`, S and F from `summary` (none: 0). */
function availability(summary: ScoringSummary | null, rules: StartRules): number {
  const s = summary === null ? 0 : summary.s;
  const f = summary === null ? 0 : summary.f;
  const prior = rules.priorRecords;
  return (s + prior - rules.priorFailures) / (s + f + prior);
}

/** A route's metrics given its protocol's start values. */
function metricsOf(route: UtilityRoute, start: StartValues, rules: StartRules, feedAvailable: boolean): EffectiveMetrics {
  const fixed = rules.fixed;
  if (!feedAvailable) {
    return {
      ttftMs: { p50: fixed.ttftP50Ms, p90: fixed.ttftP90Ms, p99: fixed.ttftP99Ms },
      tps: fixed.tps,
      availability: availability(null, rules),
      source: { ttft: "fixed", ttftP99: "fixed", tps: "fixed" },
    };
  }
  const summary = route.summary;
  // Own measured figures first, then the buffered estimate, then start values, then the fixed ones (docs "Effective
  // metrics"), each of the head (p50 and p90 as a pair), the tail and the rate on its own. A buffered, start or fixed
  // tail reads no lower than the p90 chosen, whatever the head's source, so a tail that is not the route's own never
  // passes a p99 limit that the p90 already fails.
  const est = estimated(summary);
  let p50 = fixed.ttftP50Ms;
  let p90 = fixed.ttftP90Ms;
  let ttft: MetricSource = "fixed";
  const ownHead = summary === null ? null : ownTtft(summary, rules);
  if (ownHead !== null) {
    p50 = ownHead[0];
    p90 = ownHead[1];
    ttft = "own";
  } else if (est.head !== null) {
    p50 = est.head[0];
    p90 = est.head[1];
    ttft = "estimated";
  } else if (start.ttft !== null) {
    p50 = start.ttft[0] / rules.discount;
    p90 = start.ttft[1] / rules.discount;
    ttft = "start";
  }
  let p99 = fixed.ttftP99Ms;
  let ttftP99: MetricSource = "fixed";
  const ownTail = summary === null ? null : ownTtftP99(summary, rules);
  if (ownTail !== null) {
    p99 = ownTail;
    ttftP99 = "own";
  } else if (est.p99 !== null) {
    p99 = Math.max(est.p99, p90);
    ttftP99 = "estimated";
  } else if (start.ttftP99 !== null) {
    p99 = start.ttftP99 / rules.discount;
    ttftP99 = "start";
  }
  if (ttftP99 === "start" || ttftP99 === "fixed") p99 = Math.max(p99, p90);
  const ttftMs = { p50, p90, p99 };
  const avail = availability(summary, rules);
  // The rate and its source as one pair (`RouteSpeed`), each branch whole: only the route's own measured decode speed
  // is labelled own, and an estimated, start or fixed rate stays a plain number.
  const own = summary === null ? null : ownTps(summary, rules);
  if (own !== null) return { ttftMs, tps: own, availability: avail, source: { ttft, ttftP99, tps: "own" } };
  if (est.tps !== null) return { ttftMs, tps: est.tps, availability: avail, source: { ttft, ttftP99, tps: "estimated" } };
  if (start.tps !== null) return { ttftMs, tps: start.tps * rules.discount, availability: avail, source: { ttft, ttftP99, tps: "start" } };
  return { ttftMs, tps: fixed.tps, availability: avail, source: { ttft, ttftP99, tps: "fixed" } };
}

/** `route`'s metrics among `population` (the same model's routes in the snapshot), docs "Effective metrics". */
export function effectiveMetrics(route: UtilityRoute, population: readonly UtilityRoute[], policy: RoutingPolicy, feedAvailable: boolean): EffectiveMetrics {
  const start = feedAvailable ? startValues(route.protocol, population, policy.start) : NO_START;
  return metricsOf(route, start, policy.start, feedAvailable);
}

/** Micro-USD per million tokens as USD per token. */
function usdPerToken(microUsdPerMillion: number): number {
  return microUsdPerMillion / 1e12;
}

/** `in × (1 − hit) × p_in + in × hit × p_cache + out × p_out`, left to right, in USD; no cache-read price: the input's. */
function tokenCost(input: number, output: number, cacheRead: number | null, workload: Workload): number {
  const tokensIn = workload.avgInputTokens;
  const hit = workload.cacheHitRatio;
  return tokensIn * (1 - hit) * usdPerToken(input) + tokensIn * hit * usdPerToken(cacheRead ?? input) + workload.avgOutputTokens * usdPerToken(output);
}

/** `c_workload` in USD of a token-priced `price` (micro-USD per million tokens) for `workload`; a unit price: the price of one unit. */
export function workloadCost(price: RoutePrice | ReferencePrice | ReferencePriceValues, workload: Workload): number {
  if (!("meter" in price)) return tokenCost(price.input, price.output, price.cacheRead, workload);
  if (price.meter === "units") return Number(price.unit) / 1e6;
  return tokenCost(Number(price.input), Number(price.output), price.cacheRead === null ? null : Number(price.cacheRead), workload);
}

function ttftAt(metrics: EffectiveMetrics, percentile: TtftPercentile): number {
  return metrics.ttftMs[percentile];
}

/**
 * Whether translating a request onto `routeProtocol` from a different `clientProtocol` forfeits automatic prompt
 * caching: `anthropic_messages` requires explicit `cache_control` breakpoints that cross-protocol translation does
 * not emit, whereas OpenAI Chat/Responses and Gemini cache automatically.
 */
export function translatedForfeitsCache(routeProtocol: string, clientProtocol: string | undefined): boolean {
  return clientProtocol !== undefined && routeProtocol !== clientProtocol && routeProtocol === "anthropic_messages";
}

/**
 * Effective workload for scoring and cost checks of a candidate route: translated `anthropic_messages` candidates
 * use `cacheHitRatio = 0` because the translated body carries no `cache_control` directive; native routes and targets
 * that cache automatically keep `workload` unchanged.
 */
export function effectiveWorkloadForRoute(workload: Workload, routeProtocol: string, clientProtocol: string | undefined): Workload {
  return translatedForfeitsCache(routeProtocol, clientProtocol) && workload.cacheHitRatio !== 0
    ? { ...workload, cacheHitRatio: 0 }
    : workload;
}

/**
 * What failures make a route's workload cost count as, `1 + κ × (1 − A) / A` (docs "Score", 2026-12-22): `(1 − A) / A` is
 * the failed attempts per answered one, each costing κ workloads. 1 at κ = 0 or without failures. `availability` is
 * above 0, as the prior always holds a success (`prior_failures` below `prior_records`).
 */
export function failureMultiplier(availability: number, kappa: number): number {
  return kappa === 0 ? 1 : 1 + (kappa * (1 - availability)) / availability;
}

/**
 * Throughput-first score for `:nitro` requests on token-priced generation APIs: prioritizes measured/effective TPS
 * and availability (applying at least `NITRO_MIN_FAILURE_KAPPA` so degraded routes cannot outrank healthy standard
 * supply on raw TPS alone), applies TTFT sensitivity when configured, and uses a light cost tie-breaker
 * (`0.01 * ln(c_eff)`) so faster routes win decisively while equal-speed routes still prefer lower cost.
 */
function lnNitroUtility(price: RoutePrice, metrics: EffectiveMetrics, params: RoutingParams, generative: boolean, kappa: number, workload: Workload): number {
  if (!generative || price.meter === "units") return lnUtility(price, metrics, params, generative, kappa, workload);
  const cost = workloadCost(price, workload);
  const availMult = failureMultiplier(metrics.availability, Math.max(kappa, NITRO_MIN_FAILURE_KAPPA));
  const cEff = Math.max(cost * failureMultiplier(metrics.availability, kappa) + (1 - metrics.availability) * params.failureCostUsd, COST_FLOOR_USD);
  let lnU = Math.log(Math.max(metrics.tps, TPS_FLOOR)) - Math.log(availMult) - 0.01 * Math.log(cEff);
  if (params.beta !== 0) {
    lnU -= params.beta * Math.log(Math.max(ttftAt(metrics, params.ttftPercentile), TTFT_FLOOR_MS));
  }
  return lnU;
}

/**
 * Whether an accelerated route's effective metrics qualify it to lead the `:nitro` draw window ahead of standard
 * routes: availability must meet `NITRO_LEAD_MIN_AVAILABILITY` and stay within `NITRO_LEAD_AVAIL_BAND` of the best
 * standard route, and measured/estimated throughput (`own` / `estimated`) must stay at least `NITRO_LEAD_TPS_MIN_RATIO`
 * of the best standard route's throughput. Cold-start routes (`start` / `fixed` TPS) still lead while availability is
 * healthy so new accelerated supply gathers samples.
 */
function nitroAcceleratedQualifiesToLead(metrics: EffectiveMetrics, bestStdAvail: number, bestStdTps: number): boolean {
  if (metrics.availability < NITRO_LEAD_MIN_AVAILABILITY) return false;
  if (metrics.availability < bestStdAvail - NITRO_LEAD_AVAIL_BAND) return false;
  if ((metrics.source.tps === "own" || metrics.source.tps === "estimated") && metrics.tps < bestStdTps * NITRO_LEAD_TPS_MIN_RATIO) {
    return false;
  }
  return true;
}

/**
 * Selects the `:nitro` accelerated lead subset of `group` (indices into `scored`): returns the qualifying accelerated
 * indices when at least one accelerated route passes the closeness bounds relative to standard routes in `group`
 * (or when no standard route is in `group`), else `null` (rank all routes in `group` together by `lnNitroUtility`).
 * Shared by `band()` and `nitroHasQualifyingLead()`.
 */
function nitroLeadIndices(group: readonly number[], scored: readonly Scored[]): number[] | null {
  const accIndices = group.filter((i) => isNitroRouteTier(scored[i]!.route.tier));
  if (accIndices.length === 0) return null;
  const stdIndices = group.filter((i) => !isNitroRouteTier(scored[i]!.route.tier));
  if (stdIndices.length === 0) return accIndices;
  let bestStdAvail = -Infinity;
  let bestStdTps = -Infinity;
  for (const i of stdIndices) {
    const m = scored[i]!.facts.metrics;
    if (m.availability > bestStdAvail) bestStdAvail = m.availability;
    if (m.tps > bestStdTps) bestStdTps = m.tps;
  }
  const qualifyingAcc = accIndices.filter((i) => nitroAcceleratedQualifiesToLead(scored[i]!.facts.metrics, bestStdAvail, bestStdTps));
  return qualifyingAcc.length > 0 ? qualifyingAcc : null;
}

/**
 * Whether `input`'s constraint-filtered candidates contain an accelerated (`fast` / `priority` / `turbo`) route that
 * qualifies to lead `:nitro` traffic ahead of the surviving standard routes (uses the exact same `prepare()` constraint
 * filter and `nitroLeadIndices()` selection as `rankByUtility()` / `band()` so a pinned standard session does not churn
 * redraws when accelerated supply fails a preset or request constraint such as `interactive` `min_availability`).
 */
export function nitroHasQualifyingLead(input: UtilityInput): boolean {
  const prepared = prepare(input);
  if (prepared.outcome.kind !== "passed") return false;
  const [tokens, units] = meterGroups(prepared.outcome.alive, prepared.scored);
  const leadingGroup = tokens.length > 0 ? tokens : units;
  if (leadingGroup.length === 0) return false;
  return nitroLeadIndices(leadingGroup, prepared.scored) !== null;
}

/** `ln U` of a route (docs "Score"), failures priced at `kappa` (the policy's κ); a non-generative API or a unit price: price only. */
export function lnUtility(price: RoutePrice, metrics: EffectiveMetrics, params: RoutingParams, generative: boolean, kappa: number, workload: Workload = params.workload): number {
  const cost = workloadCost(price, workload);
  if (price.meter === "units") return -Math.log(Math.max(cost, COST_FLOOR_USD));
  const cEff = Math.max(cost * failureMultiplier(metrics.availability, kappa) + (1 - metrics.availability) * params.failureCostUsd, COST_FLOOR_USD);
  let lnU = -Math.log(cEff);
  if (generative && params.alpha !== 0) {
    const tps = params.maxUsefulTps === null ? metrics.tps : Math.min(metrics.tps, params.maxUsefulTps);
    lnU += params.alpha * Math.log(Math.max(tps, TPS_FLOOR));
  }
  if (generative && params.beta !== 0) {
    lnU -= params.beta * Math.log(Math.max(ttftAt(metrics, params.ttftPercentile), TTFT_FLOOR_MS));
  }
  return lnU;
}

/** One check a constraint makes; `max_ttft_ms` makes one per percentile listed (p50, p90, p99). */
export type Check =
  | { readonly kind: "min_availability"; readonly floor: number }
  | { readonly kind: "max_ttft_ms"; readonly percentile: TtftPercentile; readonly limit: number }
  | { readonly kind: "min_tps"; readonly floor: number }
  | { readonly kind: "min_context_tokens"; readonly floor: number }
  | { readonly kind: "max_price_multiple"; readonly multiple: number };

/** The best value is the highest (a floor) rather than the lowest. */
function isFloor(check: Check): boolean {
  return check.kind === "min_availability" || check.kind === "min_tps" || check.kind === "min_context_tokens";
}

/** The floor, the limit or the multiple `check` holds a route to. */
export function checkLimit(check: Check): number {
  switch (check.kind) {
    case "min_availability":
    case "min_tps":
    case "min_context_tokens":
      return check.floor;
    case "max_ttft_ms":
      return check.limit;
    case "max_price_multiple":
      return check.multiple;
  }
}

/**
 * The checks a request makes, in the order they filter. A non-generative API makes only the first and the last. While
 * the feed is unavailable every route stands on the fixed values, so the checks that read the record
 * (`min_availability`, `max_ttft_ms`, `min_tps`) are not made and the request is served (docs "Effective metrics").
 */
function checks(params: RoutingParams, generative: boolean, feedAvailable: boolean): Check[] {
  const out: Check[] = [];
  if (feedAvailable && params.minAvailability !== null) out.push({ kind: "min_availability", floor: params.minAvailability });
  if (generative) {
    if (feedAvailable) {
      for (const percentile of TTFT_PERCENTILES) {
        const limit = params.maxTtftMs[percentile];
        if (limit !== undefined) out.push({ kind: "max_ttft_ms", percentile, limit });
      }
      if (params.minTps !== null) out.push({ kind: "min_tps", floor: params.minTps });
    }
    if (params.minContextTokens !== null) out.push({ kind: "min_context_tokens", floor: params.minContextTokens });
  }
  if (params.maxPriceMultiple !== null) out.push({ kind: "max_price_multiple", multiple: params.maxPriceMultiple });
  return out;
}

/**
 * The operator's preference weight of `route` (docs "Score", `RoutingPolicy.routePreference`), the most specific active
 * entry stated: its endpoint's for its model, its endpoint's, its supplier's for its model, its supplier's, else 1.
 * An entry carrying a non-null `expiresAtMs` is ignored once `nowMs >= expiresAtMs` (or when `nowMs` is omitted,
 * failing closed), falling through to a less-specific active entry or `1`.
 */
export function routePreferenceOf(
  policy: Pick<RoutingPolicy, "routePreference">,
  route: Pick<UtilityRoute, "endpointId" | "operator" | "model">,
  nowMs?: number,
): number {
  for (const id of [route.endpointId, route.operator]) {
    if (!Object.hasOwn(policy.routePreference, id)) continue;
    const { weight, models, expiresAtMs } = policy.routePreference[id]!;
    if (expiresAtMs !== null && expiresAtMs !== undefined && (nowMs === undefined || nowMs >= expiresAtMs)) continue;
    if (Object.hasOwn(models, route.model)) return models[route.model]!;
    if (weight !== null) return weight;
  }
  return 1;
}

/** What the checks read of one route and of its request. */
export interface Facts {
  readonly metrics: EffectiveMetrics;
  /** The widened preset availability floor applied to all candidates (`UtilityInput.presetBandFloor`); null: the request's. */
  readonly presetBandFloor: number | null;
  /** `c_workload` at the customer price. */
  readonly cost: number;
  readonly unit: boolean;
  /** `c_workload` at the reference price, null without one. */
  readonly reference: number | null;
  readonly contextTokens: number | null;
}

function passes(facts: Facts, check: Check): boolean {
  switch (check.kind) {
    case "min_availability":
      return facts.metrics.availability >= (facts.presetBandFloor === null ? check.floor : Math.min(check.floor, facts.presetBandFloor));
    case "max_ttft_ms":
      return ttftAt(facts.metrics, check.percentile) <= check.limit;
    case "min_tps":
      return facts.metrics.tps >= check.floor;
    case "min_context_tokens":
      return facts.contextTokens !== null && facts.contextTokens >= check.floor;
    case "max_price_multiple":
      if (facts.unit) return true;
      return facts.reference !== null && facts.cost <= check.multiple * facts.reference;
  }
}

/** `c_workload` over the reference's: null for a unit price, without a reference, or for a reference that costs nothing. */
function multipleOf(facts: Facts): number | null {
  return !facts.unit && facts.reference !== null && facts.reference > 0 ? facts.cost / facts.reference : null;
}

/** The value `check` judges, for the best value when it excludes all. */
export function judged(facts: Facts, check: Check): number | null {
  switch (check.kind) {
    case "min_availability":
      return facts.metrics.availability;
    case "max_ttft_ms":
      return ttftAt(facts.metrics, check.percentile);
    case "min_tps":
      return facts.metrics.tps;
    case "min_context_tokens":
      return facts.contextTokens;
    case "max_price_multiple":
      return multipleOf(facts);
  }
}

/** The first constraint `route` fails, or null (the recovery probe's check, docs "Draw and order"). */
export function failedConstraint(route: UtilityRoute, metrics: EffectiveMetrics, input: Pick<UtilityInput, "params" | "policy" | "reference" | "contextTokens" | "generative" | "feedAvailable" | "presetBandFloor" | "clientProtocol">): Constraint | null {
  const params = input.params;
  const routeWorkload = effectiveWorkloadForRoute(params.workload, route.protocol, input.clientProtocol);
  const facts: Facts = {
    metrics,
    presetBandFloor: input.presetBandFloor ?? null,
    cost: workloadCost(route.price, routeWorkload),
    unit: route.price.meter === "units",
    reference: input.reference === null ? null : workloadCost(input.reference, params.workload),
    contextTokens: input.contextTokens,
  };
  for (const check of checks(params, input.generative, input.feedAvailable)) if (!passes(facts, check)) return check.kind;
  return null;
}

/** A candidate as the order reads it. */
export interface Scored {
  readonly route: UtilityRoute;
  readonly facts: Facts;
  /** Its score, the operator's preference weight's `ln w` included (`routePreferenceOf`). */
  readonly lnU: number;
  /** Its draw factor for its relay's recent pre-dial declines (`UtilityInput.drawFactors`): 1 for none. */
  readonly drawFactor: number;
  /** Its posterior pre-dial decline rate in `[0, 1]` (`UtilityInput.declineRates`): 0 for none. */
  readonly declineRate: number;
}

/** `lnU` with `route`'s active preference weight added: `ln U + ln w`, the score itself for a weight of 1. */
function preferred(lnU: number, policy: RoutingPolicy, route: UtilityRoute, nowMs?: number): number {
  const w = routePreferenceOf(policy, route, nowMs);
  return w === 1 ? lnU : lnU + Math.log(w);
}

/**
 * A route's draw factor in `input` (`drawFactors`), held to (0, 1]: 1 for none, for invalid values, and whenever
 * congestion-priced utility is active for this draw (`isCongestionModeActive`). Each draw reads exactly one decline
 * signal: `"off"` (always) and `"redraw_only"` fresh draws (`sessionDeclined !== true`) apply `DeclineMemory`'s
 * `drawFactors` byte-identically to main, while `"all"` and `"redraw_only"` declined-session redraws use
 * `SoftCapacity` exclusively across base band, congested band, redraw, and guarded exploration so declines are never
 * double-counted or discontinuous at `p = 0+`.
 */
function drawFactorOf(input: UtilityInput, route: UtilityRoute): number {
  if (isCongestionModeActive(input.congestionMode ?? "off", input.sessionDeclined === true)) return 1;
  const f = input.drawFactors?.get(route.endpointId);
  return f === undefined || !(f > 0 && f <= 1) ? 1 : f;
}

/**
 * A route's posterior decline rate in `input` (`declineRates`), held to `[0, 1]`: exact 0 for none, invalid values,
 * or values below `SOFT_CAPACITY_ZERO_EPSILON` (`1e-9`) so healed routes cleanly fall through to the base band.
 */
function declineRateOf(input: UtilityInput, route: UtilityRoute): number {
  const p = input.declineRates?.get(route.endpointId);
  if (p === undefined || !Number.isFinite(p) || p < SOFT_CAPACITY_ZERO_EPSILON) return 0;
  return p >= 1 ? 1 : p;
}

/** Floating-point tolerance when comparing native vs translated `lnU` at the exact 3% tie-breaker boundary. */
const NATIVE_TIE_EPSILON = 1e-12;

/** Whether `candidates` mixes native (`route.protocol === clientProtocol`) and translated routes. */
function hasMixedProtocols(candidates: readonly UtilityRoute[], clientProtocol: string | undefined): boolean {
  if (clientProtocol === undefined) return false;
  let hasNative = false;
  let hasTranslated = false;
  for (let i = 0; i < candidates.length; i += 1) {
    if (candidates[i]!.protocol === clientProtocol) hasNative = true;
    else hasTranslated = true;
    if (hasNative && hasTranslated) return true;
  }
  return false;
}

/** The candidates in canonical order, each with its effective metrics, what the checks read of it and its score. */
function score(input: UtilityInput): Scored[] {
  const params = input.params;
  const rules = input.policy.start;
  const candidates = [...input.candidates].sort((a, b) => compareUtf8(a.key, b.key));
  const reference = input.reference === null ? null : workloadCost(input.reference, params.workload);
  const starts = new Map<string, StartValues>();
  const clientProtocol = input.clientProtocol;
  const penalizeTranslated = hasMixedProtocols(candidates, clientProtocol);
  return candidates.map((route) => {
    let start = NO_START;
    if (input.feedAvailable) {
      start = starts.get(route.protocol) ?? startValues(route.protocol, input.population, rules);
      starts.set(route.protocol, start);
    }
    const metrics = metricsOf(route, start, rules, input.feedAvailable);
    const routeWorkload = effectiveWorkloadForRoute(params.workload, route.protocol, clientProtocol);
    const facts: Facts = { metrics, presetBandFloor: input.presetBandFloor ?? null, cost: workloadCost(route.price, routeWorkload), unit: route.price.meter === "units", reference, contextTokens: input.contextTokens };
    const rawLnU =
      input.nitro === true
        ? lnNitroUtility(route.price, metrics, params, input.generative, input.policy.failureCostKappa, routeWorkload)
        : lnUtility(route.price, metrics, params, input.generative, input.policy.failureCostKappa, routeWorkload);
    const baseLnU = preferred(rawLnU, input.policy, route, input.nowMs);
    return {
      route,
      facts,
      lnU: penalizeTranslated && route.protocol !== clientProtocol ? baseLnU - TRANSLATION_PENALTY_LN_U : baseLnU,
      drawFactor: drawFactorOf(input, route),
      declineRate: declineRateOf(input, route),
    };
  });
}

/** What the checks leave of a request's candidates. */
export type Outcome =
  /** The request sets `max_price_multiple` on a model without a reference price: nothing is checked, and the model is refused. */
  | { readonly kind: "no_reference" }
  /** `check` left nothing; `best` is the best value among the routes it saw. */
  | { readonly kind: "emptied"; readonly check: Check; readonly best: number | null }
  /** The routes that passed every check, in canonical order. */
  | { readonly kind: "passed"; readonly alive: readonly number[] };

/**
 * A request's candidates scored and checked (docs "Score", "Constraints and the price cap"): what `rankByUtility` draws
 * from, and what the standing (standing.ts) reads.
 */
export interface Prepared {
  /** The candidates in canonical order. */
  readonly scored: readonly Scored[];
  /** The check that left each of them out, if one did. */
  readonly excluded: readonly (Check | null)[];
  readonly outcome: Outcome;
  /**
   * The routes the preset's own availability floor alone left out (`UtilityInput.floorIsPreset`; they pass every other
   * check), in canonical order: none of the request's candidates, but exploration may draw them, or a route that failed
   * would wait for time alone to win its traffic back. Empty unless some route passed.
   */
  readonly pastFloor: readonly number[];
}

/** The candidates scored, then the checks in their order, each over what the previous left. */
export function prepare(input: UtilityInput): Prepared {
  const params = input.params;
  const scored = score(input);
  const excluded: (Check | null)[] = scored.map(() => null);
  if (params.maxPriceMultiple !== null && input.reference === null) return { scored, excluded, outcome: { kind: "no_reference" }, pastFloor: [] };
  let alive = scored.map((_, i) => i);
  for (const check of checks(params, input.generative, input.feedAvailable)) {
    const kept: number[] = [];
    for (const i of alive) {
      if (passes(scored[i]!.facts, check)) {
        kept.push(i);
      } else {
        excluded[i] = check;
      }
    }
    if (kept.length === 0 && alive.length > 0) {
      let best: number | null = null;
      for (const i of alive) {
        const value = judged(scored[i]!.facts, check);
        if (value !== null) best = best === null ? value : isFloor(check) ? Math.max(best, value) : Math.min(best, value);
      }
      return { scored, excluded, outcome: { kind: "emptied", check, best }, pastFloor: [] };
    }
    alive = kept;
  }
  const others = checks(params, input.generative, input.feedAvailable).filter((check) => check.kind !== "min_availability");
  const pastFloor = input.floorIsPreset === true ? scored.flatMap((s, i) => (excluded[i]?.kind === "min_availability" && others.every((check) => passes(s.facts, check)) ? [i] : [])) : [];
  return { scored, excluded, outcome: { kind: "passed", alive }, pastFloor };
}

/**
 * The routes exploration may draw from beside a group's band (docs "Draw and order" 5), in canonical order: those outside
 * W, and those of the group's meter that only the preset's floor left out (`Prepared.pastFloor`); no translated route
 * while a native one leads. `exploreCandidates` then holds them to the price cap.
 */
export function explorePool(groupBand: Band, pastFloor: readonly number[], scored: readonly Scored[], clientProtocol: string | undefined): readonly number[] {
  const unit = scored[groupBand.window[0]![0]]!.facts.unit;
  let pool = [...groupBand.outside, ...pastFloor.filter((i) => scored[i]!.facts.unit === unit)].sort((a, b) => a - b);
  if (groupBand.nativeLed === true) pool = pool.filter((i) => scored[i]!.route.protocol === clientProtocol);
  if (groupBand.acceleratedLed === true) pool = pool.filter((i) => isNitroRouteTier(scored[i]!.route.tier));
  return pool;
}

/** Whether a request ranked with `input`'s policy and seeds draws exploration at all, session and candidates aside: known before it is ranked, so its hold can be sized for the route. */
export function drawsExploration(input: Pick<UtilityInput, "policy" | "seed" | "exploreSeed">): boolean {
  const share = input.policy.unselectedShare;
  return share > 0 && drawNumber(input.exploreSeed ?? input.seed, "unselected") < share;
}

/**
 * The routes that passed, by meter: the token-priced ones, then the unit-priced ones, each in canonical order. Each group
 * is scored and drawn on its own, and the first that has routes leads the order.
 */
export function meterGroups(alive: readonly number[], scored: readonly Scored[]): readonly [tokens: number[], units: number[]] {
  return [alive.filter((i) => !scored[i]!.facts.unit), alive.filter((i) => scored[i]!.facts.unit)];
}

/**
 * One meter group's band (docs "Draw and order" 1 and 2): its best score, the routes within Δ of it (W) with their draw
 * weights (each its score's weight times its draw factor, `Scored.drawFactor`, or congestion-priced weights when
 * congestion mode is active), and the routes outside, both in canonical order.
 */
export interface Band {
  readonly lnMax: number;
  /** One share per operator: the highest weight of its routes in W split between them. */
  readonly window: readonly (readonly [index: number, weight: number])[];
  readonly outside: readonly number[];
  /** Each operator with routes in W: its highest weight there and how many of its routes are there. */
  readonly operators: ReadonlyMap<string, readonly [max: number, routes: number]>;
  /** Indices admitted from outside `W_base` via congestion spillover (canonical order); absent when none. */
  readonly spillover?: readonly number[];
  /** Cheapest `c_workload` (USD) in `W_base` anchoring the spillover cap; present iff `spillover` is. */
  readonly spilloverAnchorCost?: number;
  /** True when a native route led or tied a mixed-protocol group, keeping translated routes out of W and exploration. */
  readonly nativeLed?: true;
  /** True when `:nitro` has at least one accelerated (`fast` / `priority`) candidate, keeping standard routes in `outside` for failover. */
  readonly acceleratedLed?: true;
}

/** Explicit congestion inputs passed from `UtilityInput` into `band()`. */
export interface BandCongestionOptions {
  readonly mode: CongestionMode;
  readonly sessionDeclined: boolean;
  readonly feedAvailable: boolean;
}

/** Builds `BandCongestionOptions` from `UtilityInput`, or `undefined` when congestion mode is inactive. */
export function bandCongestionOf(input: Pick<UtilityInput, "congestionMode" | "sessionDeclined" | "feedAvailable">): BandCongestionOptions | undefined {
  const mode: CongestionMode = input.congestionMode ?? "off";
  const sessionDeclined = input.sessionDeclined === true;
  if (!isCongestionModeActive(mode, sessionDeclined)) return undefined;
  return { mode, sessionDeclined, feedAvailable: input.feedAvailable };
}

/**
 * The most an outside-`W_base` route may cost to enter the congestion spillover pool against a base-window anchor
 * costing `anchorCost` (USD, customer workload cost): `max(anchorCost, COST_FLOOR_USD) * CONGESTION_MAX_PRICE_MULTIPLE * (1 + PRICE_OVERFLOW_BOUNDARY_SLACK)`.
 */
export function congestionPriceCap(anchorCost: number): number {
  return congestionPriceCapFor(anchorCost, COST_FLOOR_USD, PRICE_OVERFLOW_BOUNDARY_SLACK);
}

/** The weights of W summed in canonical order, as its first draw sums them. */
export function bandTotal(band: Band): number {
  let total = 0;
  for (const [, weight] of band.window) total += weight;
  return total;
}

/** The draw weight of a score `below` the best: `exp(below / τ)`, and 1 at the best. */
export function weightBelow(below: number, tau: number): number {
  return below === 0 ? 1 : Math.exp(below / tau);
}

/** The band of `group` (indices into `scored`, in canonical order). */
export function band(group: readonly number[], scored: readonly Scored[], policy: RoutingPolicy, congestion?: BandCongestionOptions, clientProtocol?: string, nitro = false): Band {
  let acceleratedLed = false;
  let leadGroup: readonly number[] = group;
  if (nitro) {
    const nitroLead = nitroLeadIndices(group, scored);
    if (nitroLead !== null) {
      acceleratedLed = true;
      leadGroup = nitroLead;
    }
  }
  const leadSet = acceleratedLed ? new Set(leadGroup) : null;
  let lnMax = -Infinity;
  let nativeBestLnU = -Infinity;
  let hasTranslated = false;
  if (clientProtocol === undefined) {
    for (const i of leadGroup) lnMax = Math.max(lnMax, scored[i]!.lnU);
  } else {
    for (const i of leadGroup) {
      const s = scored[i]!;
      if (s.lnU > lnMax) lnMax = s.lnU;
      if (s.route.protocol === clientProtocol) {
        if (s.lnU > nativeBestLnU) nativeBestLnU = s.lnU;
      } else {
        hasTranslated = true;
      }
    }
  }
  const nativeLed = clientProtocol !== undefined && hasTranslated && nativeBestLnU !== -Infinity && nativeBestLnU >= lnMax - NATIVE_TIE_EPSILON;
  const boundary = lnMax - policy.delta;
  const inside: number[] = [];
  const outside: number[] = [];
  for (const i of group) {
    if ((leadSet === null || leadSet.has(i)) && scored[i]!.lnU >= boundary && (!nativeLed || scored[i]!.route.protocol === clientProtocol)) {
      inside.push(i);
    } else {
      outside.push(i);
    }
  }

  // Congestion-priced utility (soft-capacity.ts): only activates when explicitly enabled and at least one route in the
  // group has `declineRate > 0`. Healthy traffic (`p_decline = 0` for all routes) and mode `"off"` fall straight through
  // to the unchanged base path below, preserving bit-for-bit identity with main.
  if (congestion !== undefined && inside.length > 0 && group.some((i) => scored[i]!.declineRate > 0)) {
    const congested = congestedBand(group, inside, lnMax, scored, policy, congestion);
    return { ...congested, ...(nativeLed ? { nativeLed: true as const } : {}), ...(acceleratedLed ? { acceleratedLed: true as const } : {}) };
  }

  // One share per operator: the highest weight of its routes in W, split between them.
  const tau = tauOf(policy);
  const operators = new Map<string, readonly [max: number, routes: number]>();
  for (const i of inside) {
    const operator = scored[i]!.route.operator;
    const [max, routes] = operators.get(operator) ?? ([0, 0] as const);
    const weight = weightBelow(scored[i]!.lnU - lnMax, tau);
    const factor = scored[i]!.drawFactor;
    operators.set(operator, [Math.max(max, factor === 1 ? weight : weight * factor), routes + 1]);
  }
  const window = inside.map((i) => {
    const [max, routes] = operators.get(scored[i]!.route.operator)!;
    return [i, max / routes] as const;
  });
  return {
    lnMax,
    window,
    outside,
    operators,
    ...(nativeLed ? { nativeLed: true as const } : {}),
    ...(acceleratedLed ? { acceleratedLed: true as const } : {}),
  };
}

/**
 * Congestion-priced band for `group`: applies `-CONGESTION_MAX_PENALTY * p_decline` to each eligible route's `lnU`
 * before windowing, enforces the 1.25x spillover price cap and `CONGESTION_MIN_AVAILABILITY` floor for outside-`W_base`
 * routes, preserves Sybil 1-share-per-operator weighting, and reserves a per-operator water-filling trickle floor
 * (`operatorTrickleFloor`) for every operator in `W_base` so no base route ever starves.
 */
function congestedBand(
  group: readonly number[],
  baseInside: readonly number[],
  lnMaxBase: number,
  scored: readonly Scored[],
  policy: RoutingPolicy,
  congestion: BandCongestionOptions,
): Band {
  const baseSet = new Set(baseInside);
  let baseAnchorCost = Infinity;
  for (const i of baseInside) {
    const c = scored[i]!.facts.cost;
    if (Number.isFinite(c) && c < baseAnchorCost) baseAnchorCost = c;
  }
  if (!Number.isFinite(baseAnchorCost)) baseAnchorCost = 0;

  // Only routes in W_base or passing the spillover price and availability guards may enter W_eff or set lnMaxEff.
  // Admission's 1.5x price-overflow filter (`applyPriceOverflowGuard`) and preference `max_price` / `only` / `order`
  // filters run before `rankByUtility` (and `max_price_multiple` runs in `prepare()` before `band()`).
  const eligibleForEff: number[] = [];
  for (const i of group) {
    if (baseSet.has(i)) {
      eligibleForEff.push(i);
      continue;
    }
    const s = scored[i]!;
    const allowed = congestionSpilloverAllowed({
      mode: congestion.mode,
      sessionDeclined: congestion.sessionDeclined,
      inBaseWindow: false,
      withinCongestionPriceCap: withinCongestionPriceCap(s.facts.cost, baseAnchorCost, COST_FLOOR_USD, PRICE_OVERFLOW_BOUNDARY_SLACK),
      meetsAvailabilityFloor: !congestion.feedAvailable || s.facts.metrics.availability >= CONGESTION_MIN_AVAILABILITY,
    });
    if (allowed) eligibleForEff.push(i);
  }

  const lnEff = new Map<number, number>();
  let lnMaxEff = -Infinity;
  for (const i of eligibleForEff) {
    const s = scored[i]!;
    const eff = s.declineRate === 0 ? s.lnU : s.lnU - CONGESTION_MAX_PENALTY * s.declineRate;
    lnEff.set(i, eff);
    if (eff > lnMaxEff) lnMaxEff = eff;
  }
  const effBoundary = lnMaxEff - policy.delta;

  const activeSet = new Set<number>();
  const spillover: number[] = [];
  for (const i of eligibleForEff) {
    if (lnEff.get(i)! >= effBoundary) {
      activeSet.add(i);
      if (!baseSet.has(i)) spillover.push(i);
    }
  }

  // Keep W_base routes in the draw pool (preserving canonical order) so a penalized base route always keeps trickle
  // traffic to detect recovery and never shifts into `outside` for guarded exploration.
  const finalInside: number[] = [];
  const finalOutside: number[] = [];
  for (const i of group) {
    if (baseSet.has(i) || activeSet.has(i)) finalInside.push(i);
    else finalOutside.push(i);
  }

  const tau = tauOf(policy);
  const baseRawByOp = new Map<string, number>();
  for (const i of baseInside) {
    const op = scored[i]!.route.operator;
    const w = weightBelow(scored[i]!.lnU - lnMaxBase, tau);
    if (w > (baseRawByOp.get(op) ?? 0)) baseRawByOp.set(op, w);
  }
  let baseRawTotal = 0;
  for (const w of baseRawByOp.values()) baseRawTotal += w;

  // One share per operator: highest effective weight among the operator's active routes in the draw pool.
  const rawByOp = new Map<string, number>();
  const routesByOp = new Map<string, number>();
  for (const i of finalInside) {
    const op = scored[i]!.route.operator;
    routesByOp.set(op, (routesByOp.get(op) ?? 0) + 1);
    const prev = rawByOp.get(op) ?? 0;
    if (activeSet.has(i)) {
      const w = weightBelow(lnEff.get(i)! - lnMaxEff, tau);
      if (w > prev) rawByOp.set(op, w);
    } else if (!rawByOp.has(op)) {
      rawByOp.set(op, 0);
    }
  }

  // Cap each base operator's trickle floor by its healthy share `baseShare(op)` so a route near the
  // bottom of a large base window never jumps upward when declines begin (monotone everywhere).
  // Uses `operatorTrickleFloorBps(n) / 10_000` directly so runtime matches the proved Lean integer function.
  const maxFloor = operatorTrickleFloorBps(baseRawByOp.size) / 10_000;
  const floorByOp = new Map<string, number>();
  for (const [op, baseW] of baseRawByOp) {
    const baseShare = baseRawTotal > 0 ? baseW / baseRawTotal : 0;
    floorByOp.set(op, Math.min(maxFloor, baseShare));
  }

  let rawTotal = 0;
  for (const w of rawByOp.values()) rawTotal += w;

  let needsFloor = false;
  if (maxFloor > 0 && rawTotal > 0) {
    for (const [op, opFloor] of floorByOp) {
      if ((rawByOp.get(op) ?? 0) / rawTotal < opFloor) {
        needsFloor = true;
        break;
      }
    }
  }

  let opWeights: Map<string, number>;
  if (!needsFloor) {
    opWeights = rawByOp;
  } else {
    // Water-filling simplex projection: lift any base operator whose raw share falls below `floorByOp`
    // to its floor, and scale remaining unclamped operators proportionally across `1 - sum(clamped floors)`.
    // Strictly monotone in `declineRate`, feasible (`sum floorByOp <= 0.5`), and preserves 1-share/operator.
    const clamped = new Set<string>();
    for (;;) {
      let clampedProb = 0;
      for (const op of clamped) clampedProb += floorByOp.get(op) ?? 0;
      const remProb = 1 - clampedProb;
      let remWeight = 0;
      for (const [op, w] of rawByOp) {
        if (!clamped.has(op)) remWeight += w;
      }
      let added = false;
      for (const [op, opFloor] of floorByOp) {
        if (clamped.has(op)) continue;
        const share = remWeight > 0 ? (remProb * (rawByOp.get(op) ?? 0)) / remWeight : 0;
        if (share < opFloor) {
          clamped.add(op);
          added = true;
        }
      }
      if (!added) {
        opWeights = new Map<string, number>();
        for (const [op, w] of rawByOp) {
          opWeights.set(op, clamped.has(op) ? (floorByOp.get(op) ?? 0) : (remProb * w) / remWeight);
        }
        break;
      }
    }
  }

  const operators = new Map<string, readonly [max: number, routes: number]>();
  for (const [op, routes] of routesByOp) {
    operators.set(op, [opWeights.get(op) ?? 0, routes]);
  }
  const window = finalInside.map((i) => {
    const [opWeight, routes] = operators.get(scored[i]!.route.operator)!;
    return [i, opWeight / routes] as const;
  });

  return {
    lnMax: lnMaxBase,
    window,
    outside: finalOutside,
    operators,
    ...(spillover.length === 0 ? {} : { spillover, spilloverAnchorCost: baseAnchorCost }),
  };
}

/**
 * The unselected share's chance of moving a route from outside W to the head (docs "Draw and order" 5): the policy's
 * share while it is above 0, for a request without a session hit, with `outside` routes outside W; else 0.
 */
export function unselectedChance(policy: RoutingPolicy, sessionHit: boolean, outside: number): number {
  const share = policy.unselectedShare;
  return share > 0 && !sessionHit && outside > 0 ? share : 0;
}

/** The evidence while it is written. */
interface Evidence {
  candidates: number;
  excluded: Record<Constraint, number>;
  window: number;
  lnUMax: number | null;
  priceMultiple: number | null;
  unselected: boolean;
  explore?: UtilityExploreEvidence;
  spillover?: UtilitySpilloverEvidence;
  routes: { key: string; lnU: number; cWorkload: number; metrics: EffectiveMetrics; inWindow: boolean; excludedBy: Constraint | null }[];
}

/**
 * W drawn without replacement: for each draw k, the first remaining route (in canonical order) whose running weight
 * passes `u(seed, "draw:k") × total`; the last one remaining, or none passing, is taken as it is.
 */
function draw(window: readonly (readonly [index: number, weight: number])[], seed: string): number[] {
  const remaining = [...window];
  const drawn: number[] = [];
  let k = 0;
  while (remaining.length > 1) {
    let total = 0;
    for (const [, weight] of remaining) total += weight;
    const target = drawNumber(seed, `draw:${k}`) * total;
    let pick = remaining.length - 1;
    let running = 0;
    for (let j = 0; j < remaining.length; j += 1) {
      running += remaining[j]![1];
      if (running > target) {
        pick = j;
        break;
      }
    }
    drawn.push(remaining.splice(pick, 1)[0]![0]);
    k += 1;
  }
  for (const [index] of remaining) drawn.push(index);
  return drawn;
}

/** One meter group's order, and what the evidence says of the group. */
interface GroupOrder {
  readonly order: number[];
  /** Routes inside Δ. */
  readonly window: number;
  readonly lnMax: number;
  /** The unselected share moved a route to its head. */
  readonly unselected: boolean;
  /** When `unselected`: the base window's pick (no congestion spillover route), and the price cap exploration applied against it. */
  readonly explore: UtilityExploreEvidence | null;
  /** When congestion spillover admitted outside-`W_base` routes: explicit spillover attribution. */
  readonly spillover: UtilitySpilloverEvidence | null;
}

/**
 * The most an outside-window route may cost to be explored against an in-window pick costing `anchorCost` (USD,
 * customer workload cost): `max(anchorCost, COST_FLOOR_USD) * EXPLORE_MAX_PRICE_MULTIPLE * (1 + PRICE_OVERFLOW_BOUNDARY_SLACK)`.
 * The one place the cap is computed; `exploreCandidates` filters by it and the evidence records it.
 */
export function explorePriceCap(anchorCost: number): number {
  return Math.max(anchorCost, COST_FLOOR_USD) * EXPLORE_MAX_PRICE_MULTIPLE * (1 + PRICE_OVERFLOW_BOUNDARY_SLACK);
}

/**
 * Outside-window routes eligible for exploration against the workload cost `anchorCost` of the request's normal pick (docs
 * "Draw and order" 5, 2026-12-22; the first drawn of the base window, never a congestion spillover route): every route whose circuit is closed and whose customer workload cost is within
 * `explorePriceCap(anchorCost)`. A new, a recovering and a backup route count alike: neither a route's record nor its
 * relay's recent declines weigh here, so a route is won back without anyone acting. One equal share per operator, split
 * equally across its eligible routes, so an operator gains nothing by listing more endpoints.
 */
export function exploreCandidates(outside: readonly number[], anchorCost: number, scored: readonly Scored[]): readonly (readonly [index: number, weight: number])[] {
  const priceCap = explorePriceCap(anchorCost);
  const eligible: number[] = [];
  for (const i of outside) {
    const s = scored[i]!;
    if (s.route.open || !Number.isFinite(s.facts.cost) || s.facts.cost > priceCap) continue;
    eligible.push(i);
  }
  const routesByOperator = new Map<string, number>();
  for (const i of eligible) routesByOperator.set(scored[i]!.route.operator, (routesByOperator.get(scored[i]!.route.operator) ?? 0) + 1);
  return eligible.map((i) => [i, 1 / routesByOperator.get(scored[i]!.route.operator)!] as const);
}

/**
 * One meter group's order (its routes in canonical order): W drawn by weight, the routes outside by score, then
 * exploration, which may put a route of `pastFloor` at the head; that route is then a candidate, no longer excluded.
 */
function orderGroup(group: readonly number[], pastFloor: readonly number[], scored: readonly Scored[], input: UtilityInput, routes: Evidence["routes"]): GroupOrder {
  const groupBand = band(group, scored, input.policy, bandCongestionOf(input), input.clientProtocol, input.nitro === true);
  for (const [i] of groupBand.window) routes[i]!.inWindow = true;
  const order = draw(groupBand.window, input.seed);

  const byScore = [...groupBand.outside].sort((a, b) => scored[b]!.lnU - scored[a]!.lnU || compareUtf8(scored[a]!.route.key, scored[b]!.route.key));
  order.push(...byScore);

  let unselected = false;
  let explore: UtilityExploreEvidence | null = null;
  if (!input.sessionHit && order.length > 0 && drawsExploration(input)) {
    // The cap is against the pick the request has without congestion spillover: the first of the draw from the base window.
    // A spillover route may itself cost 1.25x of that window, and a cap against it would compound to 1.56x.
    const spilled = new Set(groupBand.spillover ?? []);
    const anchor = scored[order.find((i) => !spilled.has(i))!]!;
    const pool = exploreCandidates(explorePool(groupBand, pastFloor, scored, input.clientProtocol), anchor.facts.cost, scored);
    const exploreSeed = input.exploreSeed ?? input.seed;
    if (pool.length > 0) {
      let total = 0;
      for (const [, weight] of pool) total += weight;
      const target = drawNumber(exploreSeed, "unselected:pick") * total;
      let pick = pool[pool.length - 1]![0];
      let running = 0;
      for (const [index, weight] of pool) {
        running += weight;
        if (running > target) {
          pick = index;
          break;
        }
      }
      const held = order.indexOf(pick);
      if (held >= 0) order.splice(held, 1);
      else routes[pick]!.excludedBy = null;
      order.unshift(pick);
      unselected = true;
      explore = { pickKey: anchor.route.key, pickCost: anchor.facts.cost, cap: explorePriceCap(anchor.facts.cost) };
    }
  }
  const spillover: UtilitySpilloverEvidence | null =
    groupBand.spillover === undefined || groupBand.spillover.length === 0
      ? null
      : {
          reason: DECLINE_SPILLOVER_REASON,
          keys: groupBand.spillover.map((i) => scored[i]!.route.key),
          head: !unselected && order.length > 0 && groupBand.spillover.includes(order[0]!),
          anchorCost: groupBand.spilloverAnchorCost!,
          cap: congestionPriceCap(groupBand.spilloverAnchorCost!),
        };
  return { order, window: groupBand.window.length, lnMax: groupBand.lnMax, unselected, explore, spillover };
}

/** The request's order, or the constraint that left nothing (docs "Constraints and the price cap", "Draw and order"). */
/**
 * Whether the request's constraints and price cap exclude every candidate its ranking judges: those of `input.candidates`
 * that do not rest (`resting`, by key), whose formula then refuses the model (the gateway's `rankUtility`); or, when every
 * one rests, all of them, of which ranking keeps those that pass to wait for the soonest rest to end, and has nothing to
 * keep when none passes. A translation target the selection passes over first (docs/utility-routing.md "Constraints and
 * the price cap"; the server's `excludes_every_ranked_candidate`).
 */
export function excludesEveryRankedCandidate(input: UtilityInput, resting: (key: string) => boolean): boolean {
  const free = input.candidates.filter((route) => !resting(route.key));
  const judged = free.length > 0 ? free : input.candidates;
  return judged.length > 0 && judged.every((route) => failedConstraint(route, effectiveMetrics(route, input.population, input.policy, input.feedAvailable), input) !== null);
}

/**
 * The floor a preset's `min_availability` relaxes to when it alone leaves the request no route (docs/utility-routing.md
 * "Constraints and the price cap", the preset's floor): the highest effective availability among the routes its ranking
 * judges (those of `input.candidates` that do not rest, or all of them when every one rests, as
 * `excludesEveryRankedCandidate` judges them) that pass every other check, lowered by the policy's band
 * (`bandedFloor`). Routing with this floor in place of the preset's keeps the best of those routes, ties included, and
 * every other one within the band, and leaves out the rest. Null when there is nothing to relax: no floor, the
 * feed unavailable (no check reads the record then), a judged route that passes every check as it is, or none that passes
 * the others (that constraint refuses the model, as before). The caller decides whether the floor is the preset's own
 * and whether the request may relax it: a floor the request states is never relaxed.
 */
export function relaxedFloor(input: UtilityInput, resting: (key: string) => boolean): number | null {
  const params = input.params;
  if (params.minAvailability === null || !input.feedAvailable) return null;
  if (params.maxPriceMultiple !== null && input.reference === null) return null;
  const free = input.candidates.filter((route) => !resting(route.key));
  const judged = free.length > 0 ? free : input.candidates;
  const others = { ...input, params: { ...params, minAvailability: null } };
  let best: number | null = null;
  for (const route of judged) {
    const metrics = effectiveMetrics(route, input.population, input.policy, input.feedAvailable);
    if (failedConstraint(route, metrics, input) === null) return null;
    if (failedConstraint(route, metrics, others) === null) best = best === null ? metrics.availability : Math.max(best, metrics.availability);
  }
  return best === null ? null : bandedFloor(best, input.policy.relaxedFloor);
}

/**
 * The relaxed floor for `best`, the highest availability among the routes that pass every other check (`relaxedFloor`):
 * `rule.band` below it, never below `rule.min`, and never above `best`, so the best route is always kept. On
 * 2026-12-13 both relays of a model sat under the interactive preset's 0.995; the floor relaxed to the best one's
 * availability and kept that relay alone (winner takes all), although the other served at a few points less.
 */
export function bandedFloor(best: number, rule: RelaxedFloorRule): number {
  if (rule.band === 0) return best;
  return Math.min(best, Math.max(best - rule.band, rule.min));
}

/**
 * The widened availability floor applied to all candidates while at least one judged route meets the preset's own
 * `min_availability` and `policy.relaxedFloor.band > 0` (2026-12-17, decoupled from `route_preference > 1`):
 * `max(best - rule.band, rule.min)`, where `best` is the highest availability among candidates that pass every other
 * check and neither rest nor have an open circuit. Returns null when `minAvailability === null`, `!feedAvailable`,
 * `rule.band === 0`, missing reference price under `max_price_multiple`, no non-resting closed candidate passes other
 * checks, or no judged route meets the preset floor (`relaxedFloor` handles that case instead so the two never apply
 * together). The caller passes the preset's own floor only: a floor explicitly stated by the request is never widened.
 */
export function presetBandFloor(input: UtilityInput, resting: (key: string) => boolean): number | null {
  const params = input.params;
  if (params.minAvailability === null || !input.feedAvailable) return null;
  if (input.policy.relaxedFloor.band === 0) return null;
  if (params.maxPriceMultiple !== null && input.reference === null) return null;
  if (relaxedFloor({ ...input, presetBandFloor: null }, resting) !== null) return null;
  const others = { ...input, params: { ...params, minAvailability: null }, presetBandFloor: null };
  let best: number | null = null;
  for (const route of input.candidates) {
    if (route.open || resting(route.key)) continue;
    const metrics = effectiveMetrics(route, input.population, input.policy, input.feedAvailable);
    if (failedConstraint(route, metrics, others) === null) best = best === null ? metrics.availability : Math.max(best, metrics.availability);
  }
  const rule = input.policy.relaxedFloor;
  return best === null ? null : Math.max(best - rule.band, rule.min);
}

export function rankByUtility(input: UtilityInput): UtilityResult {
  const params = input.params;
  const { scored, excluded: exclusions, outcome, pastFloor } = prepare(input);
  const excluded = Object.fromEntries(CONSTRAINTS.map((c) => [c, 0])) as Record<Constraint, number>;
  const evidence: Evidence = {
    candidates: scored.length,
    excluded,
    window: 0,
    lnUMax: null,
    priceMultiple: null,
    unselected: false,
    routes: scored.map((s, i) => ({ key: s.route.key, lnU: s.lnU, cWorkload: s.facts.cost, metrics: s.facts.metrics, inWindow: false, excludedBy: exclusions[i]?.kind ?? null })),
  };
  for (const check of exclusions) if (check !== null) evidence.excluded[check.kind] += 1;
  if (outcome.kind === "no_reference") return { ok: false, constraint: "reference_price_unavailable", best: null, evidence };
  if (outcome.kind === "emptied") {
    const check = outcome.check;
    return { ok: false, constraint: check.kind, best: outcome.best, ...(check.kind === "max_ttft_ms" ? { percentile: check.percentile } : {}), evidence };
  }
  const alive = outcome.alive;
  if (params.maxPriceMultiple !== null) {
    for (const i of alive) {
      const multiple = multipleOf(scored[i]!.facts);
      if (multiple !== null) evidence.priceMultiple = evidence.priceMultiple === null ? multiple : Math.min(evidence.priceMultiple, multiple);
    }
  }

  // Token-priced routes first, then unit-priced ones, each group on its own; the evidence describes the group the head
  // comes from.
  const order: number[] = [];
  for (const group of meterGroups(alive, scored)) {
    if (group.length === 0) continue;
    const ranked = orderGroup(group, pastFloor, scored, input, evidence.routes);
    if (order.length === 0) {
      evidence.window = ranked.window;
      evidence.lnUMax = ranked.lnMax;
      evidence.unselected = ranked.unselected;
      if (ranked.explore !== null) evidence.explore = ranked.explore;
      if (ranked.spillover !== null) evidence.spillover = ranked.spillover;
    }
    order.push(...ranked.order);
  }
  evidence.excluded.min_availability = evidence.routes.filter((r) => r.excludedBy === "min_availability").length;
  return { ok: true, order: order.map((i) => scored[i]!.route.key), evidence };
}
