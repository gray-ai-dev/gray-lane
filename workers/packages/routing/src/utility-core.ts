/**
 * Zero-external-dependency utility routing core (docs/utility-routing.md "Score" to "Effective metrics",
 * "Constraints and the price cap", "Draw and order"): effective metrics, scoring, constraints, relaxed/banded
 * availability floors, draw band (including congestion spillover), exploration eligibility, and publish-time
 * `route_preference` validation.
 *
 * Shared directly by `utility.ts`, `standing.ts`, `policy.ts`, `scoreboard-sim.ts`, `workers/console`, and
 * `frontend/` without duplicating any routing math or pulling Node/WASM/@noble/hashes dependencies into the browser.
 */
import { PRICE_OVERFLOW_BOUNDARY_SLACK } from "./price-band.ts";
import {
  CONGESTION_MAX_PENALTY,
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
  EXPLORE_MAX_PRICE_MULTIPLE,
  MAX_ROUTE_PREFERENCE_TTL_MS,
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
  Preset,
  ReferencePrice,
  ReferencePriceValues,
  RelaxedFloorRule,
  RoutePreference,
  RoutePrice,
  RoutingParams,
  RoutingPolicy,
  ScoringSummary,
  StartRules,
  TtftPercentile,
  UtilityInput,
  UtilityRoute,
  Workload,
} from "./utility-types.ts";
import type { DecodeTokensPerSecond } from "../../perf-metrics/src/facts.ts";

/** Canonical UTF-8 byte-order string comparator matching Rust `str::cmp` and `@gray/json` `compareUtf8`. */
export function compareUtf8(a: string, b: string): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i += 1) {
    const x = a.charCodeAt(i);
    const y = b.charCodeAt(i);
    if (x === y) continue;
    const xs = x >= 0xd800 && x <= 0xdfff;
    const ys = y >= 0xd800 && y <= 0xdfff;
    if (xs !== ys) return xs ? 1 : -1;
    return x - y;
  }
  return a.length - b.length;
}

/** τ of `policy`: its own, else Δ / 2. */
export function tauOf(policy: RoutingPolicy): number {
  return policy.tau ?? policy.delta / 2;
}

/** Options for publish-time validation of `route_preference` entries (`validateRoutePreferencePublish`). */
export interface RoutePreferencePublishOptions {
  /** Currently stored `route_preference` entries; unchanged legacy entries without `expires_at` remain allowed. */
  readonly existing?: Readonly<Record<string, RoutePreference>>;
}

function sameModelWeights(a: Readonly<Record<string, number>>, b: Readonly<Record<string, number>>): boolean {
  const keysA = Object.keys(a);
  const keysB = Object.keys(b);
  if (keysA.length !== keysB.length) return false;
  for (const k of keysA) {
    if (!Object.prototype.hasOwnProperty.call(b, k) || a[k] !== b[k]) return false;
  }
  return true;
}

function sameLegacyPreference(next: RoutePreference, prev: RoutePreference | undefined): boolean {
  if (prev === undefined) return false;
  if ((next.expiresAtMs ?? null) !== null || (prev.expiresAtMs ?? null) !== null) return false;
  return next.weight === prev.weight && sameModelWeights(next.models, prev.models);
}

/**
 * Publish-time validation for manual `route_preference` entries on `PUT /api/v1/ops/routing-policy` (2026-12-17):
 * - Unchanged legacy entries without `expires_at` (matching `options.existing[id]` byte-for-byte) stay allowed so
 *   operators can edit unrelated policy fields.
 * - Any new or modified entry requires `expires_at` strictly in the future (`> nowMs`) and at most
 *   `MAX_ROUTE_PREFERENCE_TTL_MS` (14 days) from `nowMs`, so manual overrides cannot stay stuck indefinitely.
 * Returns null when valid, else a refusal message matching `routingPolicyOf`'s wording.
 */
export function validateRoutePreferencePublish(
  policy: Pick<RoutingPolicy, "routePreference">,
  nowMs: number,
  options: RoutePreferencePublishOptions = {},
): string | null {
  const existing = options.existing ?? {};
  const maxExpiresAtMs = nowMs + MAX_ROUTE_PREFERENCE_TTL_MS;
  for (const id of Object.keys(policy.routePreference).sort(compareUtf8)) {
    const entry = policy.routePreference[id]!;
    const path = `route_preference[${JSON.stringify(id)}].expires_at`;
    const exp = entry.expiresAtMs ?? null;
    if (exp === null) {
      if (sameLegacyPreference(entry, existing[id])) continue;
      return `routing policy: ${path} is required when publishing route_preference`;
    }
    if (exp <= nowMs) return `routing policy: ${path} must be in the future`;
    if (exp > maxExpiresAtMs) return `routing policy: ${path} must be at most 14 days from now`;
  }
  return null;
}

/** Resolves bare preset routing parameters (no per-request overrides) from `policy`, matching `resolveRoutingParams({ preset }, policy)`. */
export function presetRoutingParams(preset: Preset, policy: RoutingPolicy): RoutingParams {
  const base = policy.presets[preset];
  return {
    preset,
    explicit: true,
    alpha: Math.log2(base.payFor2x),
    beta: Math.log2(base.payForHalf),
    maxUsefulTps: base.maxUsefulTps,
    ttftPercentile: base.ttftPercentile,
    minAvailability: base.minAvailability,
    maxTtftMs: {},
    minTps: null,
    minContextTokens: null,
    maxPriceMultiple: null,
    workload: {
      avgInputTokens: base.workload.avgInputTokens,
      avgOutputTokens: base.workload.avgOutputTokens,
      cacheHitRatio: base.workload.cacheHitRatio,
    },
    failureCostUsd: base.failureCostUsd,
  };
}

/** The lowest `c_eff` (USD a call). */
export const COST_FLOOR_USD = 1e-6;
/** The lowest throughput (tok/s) and TTFT (ms) the logarithms take. */
export const TPS_FLOOR = 1e-6;
export const TTFT_FLOOR_MS = 1;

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
export function estimatedFiguresOf(summary: ScoringSummary | null): { readonly head: readonly [number, number] | null; readonly p99: number | null; readonly tps: number | null } {
  const est = summary?.est;
  if (est === undefined) return { head: null, p99: null, tps: null };
  return { head: est.ttftP50Ms === null || est.ttftP90Ms === null ? null : [est.ttftP50Ms, est.ttftP90Ms], p99: est.ttftP99Ms, tps: est.tps };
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
  const est = estimatedFiguresOf(summary);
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

function usdPerToken(microUsdPerMillion: number): number {
  return microUsdPerMillion / 1e12;
}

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

/** Throughput-first score for `:nitro` requests on token-priced generation APIs. */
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

function nitroAcceleratedQualifiesToLead(metrics: EffectiveMetrics, bestStdAvail: number, bestStdTps: number): boolean {
  if (metrics.availability < NITRO_LEAD_MIN_AVAILABILITY) return false;
  if (metrics.availability < bestStdAvail - NITRO_LEAD_AVAIL_BAND) return false;
  if ((metrics.source.tps === "own" || metrics.source.tps === "estimated") && metrics.tps < bestStdTps * NITRO_LEAD_TPS_MIN_RATIO) {
    return false;
  }
  return true;
}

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

/** Whether `input`'s constraint-filtered candidates contain a qualifying accelerated route to lead `:nitro` traffic. */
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
export function multipleOf(facts: Facts): number | null {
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

function preferred(lnU: number, policy: RoutingPolicy, route: UtilityRoute, nowMs?: number): number {
  const w = routePreferenceOf(policy, route, nowMs);
  return w === 1 ? lnU : lnU + Math.log(w);
}

function drawFactorOf(input: UtilityInput, route: UtilityRoute): number {
  if (isCongestionModeActive(input.congestionMode ?? "off", input.sessionDeclined === true)) return 1;
  const f = input.drawFactors?.get(route.endpointId);
  return f === undefined || !(f > 0 && f <= 1) ? 1 : f;
}

function declineRateOf(input: UtilityInput, route: UtilityRoute): number {
  const p = input.declineRates?.get(route.endpointId);
  if (p === undefined || !Number.isFinite(p) || p < SOFT_CAPACITY_ZERO_EPSILON) return 0;
  return p >= 1 ? 1 : p;
}

const NATIVE_TIE_EPSILON = 1e-12;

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
  | { readonly kind: "no_reference" }
  | { readonly kind: "emptied"; readonly check: Check; readonly best: number | null }
  | { readonly kind: "passed"; readonly alive: readonly number[] };

/** A request's candidates scored and checked. */
export interface Prepared {
  readonly scored: readonly Scored[];
  readonly excluded: readonly (Check | null)[];
  readonly outcome: Outcome;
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

/** The routes exploration may draw from beside a group's band, in canonical order. */
export function explorePool(groupBand: Band, pastFloor: readonly number[], scored: readonly Scored[], clientProtocol: string | undefined): readonly number[] {
  const unit = scored[groupBand.window[0]![0]]!.facts.unit;
  let pool = [...groupBand.outside, ...pastFloor.filter((i) => scored[i]!.facts.unit === unit)].sort((a, b) => a - b);
  if (groupBand.nativeLed === true) pool = pool.filter((i) => scored[i]!.route.protocol === clientProtocol);
  if (groupBand.acceleratedLed === true) pool = pool.filter((i) => isNitroRouteTier(scored[i]!.route.tier));
  return pool;
}

/** The routes that passed, by meter: token-priced first, then unit-priced, each in canonical order. */
export function meterGroups(alive: readonly number[], scored: readonly Scored[]): readonly [tokens: number[], units: number[]] {
  return [alive.filter((i) => !scored[i]!.facts.unit), alive.filter((i) => scored[i]!.facts.unit)];
}

/** One meter group's band. */
export interface Band {
  readonly lnMax: number;
  readonly window: readonly (readonly [index: number, weight: number])[];
  readonly outside: readonly number[];
  readonly operators: ReadonlyMap<string, readonly [max: number, routes: number]>;
  readonly spillover?: readonly number[];
  readonly spilloverAnchorCost?: number;
  readonly nativeLed?: true;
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

/** Maximum customer workload cost an outside-`W_base` route may have to enter the congestion spillover pool. */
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

  if (congestion !== undefined && inside.length > 0 && group.some((i) => scored[i]!.declineRate > 0)) {
    const congested = congestedBand(group, inside, lnMax, scored, policy, congestion);
    return { ...congested, ...(nativeLed ? { nativeLed: true as const } : {}), ...(acceleratedLed ? { acceleratedLed: true as const } : {}) };
  }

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

/** The unselected share's chance of moving a route from outside W to the head. */
export function unselectedChance(policy: RoutingPolicy, sessionHit: boolean, outside: number): number {
  const share = policy.unselectedShare;
  return share > 0 && !sessionHit && outside > 0 ? share : 0;
}

/** The most an outside-window route may cost to be explored against an in-window pick costing `anchorCost`. */
export function explorePriceCap(anchorCost: number): number {
  return Math.max(anchorCost, COST_FLOOR_USD) * EXPLORE_MAX_PRICE_MULTIPLE * (1 + PRICE_OVERFLOW_BOUNDARY_SLACK);
}

/** Outside-window routes eligible for exploration against the workload cost `anchorCost` of the normal pick. */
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

/** Whether the request's constraints and price cap exclude every candidate its ranking judges. */
export function excludesEveryRankedCandidate(input: UtilityInput, resting: (key: string) => boolean): boolean {
  const free = input.candidates.filter((route) => !resting(route.key));
  const judgedRoutes = free.length > 0 ? free : input.candidates;
  return judgedRoutes.length > 0 && judgedRoutes.every((route) => failedConstraint(route, effectiveMetrics(route, input.population, input.policy, input.feedAvailable), input) !== null);
}

/** The floor a preset's `min_availability` relaxes to when it alone leaves the request no route. */
export function relaxedFloor(input: UtilityInput, resting: (key: string) => boolean): number | null {
  const params = input.params;
  if (params.minAvailability === null || !input.feedAvailable) return null;
  if (params.maxPriceMultiple !== null && input.reference === null) return null;
  const free = input.candidates.filter((route) => !resting(route.key));
  const judgedRoutes = free.length > 0 ? free : input.candidates;
  const others = { ...input, params: { ...params, minAvailability: null } };
  let best: number | null = null;
  for (const route of judgedRoutes) {
    const metrics = effectiveMetrics(route, input.population, input.policy, input.feedAvailable);
    if (failedConstraint(route, metrics, input) === null) return null;
    if (failedConstraint(route, metrics, others) === null) best = best === null ? metrics.availability : Math.max(best, metrics.availability);
  }
  return best === null ? null : bandedFloor(best, input.policy.relaxedFloor);
}

/** The relaxed floor for `best`, lowered by `rule.band`, bounded by `rule.min` and `best`. */
export function bandedFloor(best: number, rule: RelaxedFloorRule): number {
  if (rule.band === 0) return best;
  return Math.min(best, Math.max(best - rule.band, rule.min));
}

/** The widened availability floor applied to all candidates while at least one judged route meets the preset's own floor. */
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
