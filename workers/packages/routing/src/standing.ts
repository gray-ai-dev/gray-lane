// Where a route stands under a preset, and what routing reads of it (docs/utility-routing-reads.md "Standing", "The
// record view"): pure functions over the inputs `rankByUtility` reads, and over the same scores, checks, band and
// weights its draw uses (utility.ts `prepare`, `band`), shared with the server (standing.rs) through the `utility`
// area's vectors. Wire shapes in snake_case: the console passes them on as the API carries them.

import {
  adaptiveLoadActive,
  adaptivePolicyOf,
  combinedPressurePenalty,
  ttftSizeBucketOf,
  type AdaptiveRankReason,
} from "./adaptive.ts";
import { CONGESTION_MAX_PENALTY } from "./soft-capacity.ts";
import {
  activeTtftSizeBucket,
  band,
  bandCongestionOf,
  bandTotal,
  checkLimit,
  COST_FLOOR_USD,
  effectiveMetrics,
  effectiveWorkloadForRoute,
  exploreCandidates,
  explorePool,
  failureMultiplier,
  judged,
  meterGroups,
  prepare,
  resolvedWorkloadForInput,
  routePreferenceOf,
  tauOf,
  TPS_FLOOR,
  TTFT_FLOOR_MS,
  unselectedChance,
  weightBelow,
} from "./utility-core.ts";
import type { Band, Check, Facts, Scored } from "./utility-core.ts";
import { isNitroRouteTier, NITRO_MIN_FAILURE_KAPPA, TRANSLATION_PENALTY_LN_U } from "./utility-types.ts";
import type { Constraint as RoutingRequirementName, EstimateState, MetricSource, Preset, RouteDiagnostic, RoutePrice, RoutingDiagnosticReport, RoutingPolicy, SummaryEstimate, TtftPercentile, UtilityInput, UtilityRoute, Workload } from "./utility-types.ts";

/** What routing reads of one route, the same for its provider and an operator. */
export interface RoutingRecordView {
  readonly basis: { readonly ttft: MetricSource; readonly ttft_p99: MetricSource; readonly output_tps: MetricSource };
  /** Cumulative TTFT samples, never decayed; null when the reader holds no summary for the route. */
  readonly results: number | null;
  readonly thresholds: { readonly own: number; readonly p99: number };
  /**
   * The policy's `record.unmeasuredInflight` while `results` is below `thresholds.own` and the buffered estimate publishes
   * no p50/p90 pair (a rate alone keeps it), else null.
   */
  readonly in_flight_cap: number | null;
  readonly availability: number;
  /** The record's decayed `s` and `f` (fractions); null with no summary. */
  readonly answered: number | null;
  readonly failed: number | null;
  /** `{ answered: priorRecords − priorFailures, records: priorRecords }`. */
  readonly start_availability: { readonly answered: number; readonly records: number };
  /** Null for an API scored on price only. */
  readonly ttft_ms: { readonly p50: number; readonly p90: number; readonly p99: number } | null;
  readonly output_tps: number | null;
  /** The record's `at`; null with no summary. */
  readonly updated_at_ms: number | null;
  /**
   * The route's buffered estimate (r26): the points it accepted, its TTFT p50 and its decode rate, each while published
   * (else null), and the state of the TTFT as the estimator says it; null with no summary, or a summary without one (no
   * buffered point yet, a root of an earlier release) or without its state (the lane wire carries none).
   */
  readonly estimate: { readonly requests: number; readonly ttft_ms: number | null; readonly output_tps: number | null; readonly state: EstimateState } | null;
}

/** Whether a summary's buffered estimate publishes the p50/p90 pair: what lifts the in-flight cap besides the route's own count. */
function estimateHeadPublished(est: SummaryEstimate | undefined): boolean {
  return est !== undefined && est.ttftP50Ms !== null && est.ttftP90Ms !== null;
}

/** A requirement of the preset that leaves the route out: its value and the limit. */
export interface StandingExclusion {
  readonly requirement: RoutingRequirementName;
  readonly percentile?: TtftPercentile;
  /** Null when the route has no finite value: an unknown context window, a price multiple over a reference that costs nothing or none. */
  readonly value: number | null;
  readonly limit: number;
}

/** Why a route stands `behind` under a preset: unit-priced behind passing token-priced routes, or scored below the draw band. */
export type BehindReason = "meter_group_priority" | "score";

/** A score term with a strictly positive log-utility gap against the band leader, never naming another route or figure. */
export type ScoreDriver = "price" | "cache_price" | "availability" | "ttft" | "tps" | "cold_start" | "preference";

/** Canonical order of `ScoreDriver` values, also used for deterministic tie-breaks when two positive gaps match. */
export const SCORE_DRIVERS: readonly ScoreDriver[] = ["price", "cache_price", "availability", "ttft", "tps", "cold_start", "preference"];

/** Exact per-driver signed log-utility decomposition of `ln U_best − ln U_own` (internal verification only; never sent on the wire). */
export interface ScoreGapBreakdown {
  readonly total: number;
  readonly deltas: Readonly<Record<ScoreDriver, number>>;
}

/** `preset_standing`'s answer (no `probe`: the caller sets it for an operator when the route's circuit is open). */
export interface StandingResult {
  readonly state: "draw" | "behind" | "excluded";
  /** Its probability of being first for a new session (for a request of an API without sessions). */
  readonly share: number;
  /**
   * U_best / U − 1 (0 for the best); null when excluded, and for a unit-priced route while a token-priced one passes (the
   * two groups are not compared).
   */
  readonly behind: number | null;
  readonly price_cut_to_enter: number | null;
  readonly share_on_entry: number | null;
  readonly excluded_by: StandingExclusion | null;
  /** Behind only (else null): whether it waits behind a token-priced group or scored below the draw band. */
  readonly behind_reason: BehindReason | null;
  /** Behind by score only (else null): closed-enum lagging factors ordered from largest to smallest log-utility deficit. */
  readonly score_drivers: readonly ScoreDriver[] | null;
}

/** One preset's standing as the reads answer it. */
export interface PresetStanding extends Omit<StandingResult, "state"> {
  readonly preset: Preset;
  readonly state: StandingResult["state"] | "probe";
}

/** The presets in the order the reads list them. */
export const STANDING_PRESETS: readonly Preset[] = ["standard", "interactive", "autonomous", "flex"];

/** Normal draw vs guarded exploration first-choice probability split per scored candidate index. */
export interface FirstChoiceShareParts {
  readonly draw: number;
  readonly explore: number;
  readonly total: number;
}

/**
 * Exact closed-form first-choice probabilities split into `draw` (base window + congestion spillover) and `explore`
 * (guarded outside-band exploration), matching `orderGroup`.
 */
export function groupFirstChoiceShareParts(
  groupBand: Band,
  scored: readonly Scored[],
  policy: RoutingPolicy,
  pastFloor: readonly number[],
  clientProtocol?: string,
): Map<number, FirstChoiceShareParts> {
  const parts = new Map<number, { draw: number; explore: number }>();
  const addDraw = (idx: number, p: number) => {
    const cur = parts.get(idx) ?? { draw: 0, explore: 0 };
    cur.draw += p;
    parts.set(idx, cur);
  };
  const addExplore = (idx: number, p: number) => {
    const cur = parts.get(idx) ?? { draw: 0, explore: 0 };
    cur.explore += p;
    parts.set(idx, cur);
  };
  const totalW = bandTotal(groupBand);
  if (totalW <= 0) return new Map();
  const share = policy.unselectedShare;
  const exploreOutside = explorePool(groupBand, pastFloor, scored, clientProtocol);
  const nonBaseSet = new Set<number>([
    ...(groupBand.spillover ?? []),
    ...(groupBand.loadSpillover ?? []),
    ...(groupBand.softTail ?? []),
  ]);
  const nonBase = nonBaseSet.size === 0 ? [] : groupBand.window.filter(([i]) => nonBaseSet.has(i));
  const base = nonBaseSet.size === 0 ? groupBand.window : groupBand.window.filter(([i]) => !nonBaseSet.has(i));
  const baseTotal = nonBaseSet.size === 0 ? totalW : base.reduce((sum, [, weight]) => sum + weight, 0);
  if (baseTotal <= 0) {
    const out = new Map<number, FirstChoiceShareParts>();
    for (const [i, weight] of groupBand.window) {
      const p = weight / totalW;
      out.set(i, { draw: p, explore: 0, total: p });
    }
    return out;
  }
  const keep = (wIdx: number, p: number) => {
    addDraw(wIdx, nonBase.length === 0 ? p : p * (baseTotal / totalW));
    for (const [i, weight] of nonBase) addDraw(i, p * (weight / totalW));
  };
  for (const [wIdx, wWeight] of base) {
    const pInW = wWeight / baseTotal;
    const pool = share > 0 && exploreOutside.length > 0 ? exploreCandidates(exploreOutside, scored[wIdx]!.facts.cost, scored) : [];
    const chance = unselectedChance(policy, false, pool.length);
    if (chance > 0) {
      keep(wIdx, pInW * (1 - chance));
      let poolTotal = 0;
      for (const [, weight] of pool) poolTotal += weight;
      for (const [oIdx, oWeight] of pool) {
        addExplore(oIdx, pInW * chance * (oWeight / poolTotal));
      }
    } else {
      keep(wIdx, pInW);
    }
  }
  const out = new Map<number, FirstChoiceShareParts>();
  for (const [idx, v] of parts) out.set(idx, { draw: v.draw, explore: v.explore, total: v.draw + v.explore });
  return out;
}

/**
 * Exact closed-form first-choice probabilities within one meter group's band, matching `orderGroup`:
 * each base-window route `wIdx` is the pick with probability `wWeight / (the base window's total)`. If exploration has
 * eligible routes against `scored[wIdx].facts.cost`, `chance` of that is split across the operator-weighted pool. The rest
 * goes to the head as drawn: `wIdx` itself, or a congestion spillover route, which leads with its own weight's probability
 * whichever base route is the pick (a draw without replacement keeps the two independent).
 */
function groupFirstChoiceShares(groupBand: Band, scored: readonly Scored[], policy: RoutingPolicy, pastFloor: readonly number[], clientProtocol?: string): Map<number, number> {
  const parts = groupFirstChoiceShareParts(groupBand, scored, policy, pastFloor, clientProtocol);
  const shares = new Map<number, number>();
  for (const [idx, v] of parts) shares.set(idx, v.total);
  return shares;
}

/**
 * Each candidate's probability of being the first route of a request without a session hit (docs "Standing", `share`),
 * keyed by the rank key, over the same scores, checks, band, weights, and guarded exploration rules as `rankByUtility`.
 */
export function firstChoiceShares(input: UtilityInput): ReadonlyMap<string, number> {
  const { scored, outcome, pastFloor } = prepare(input);
  const shares = new Map<string, number>(scored.map((candidate) => [candidate.route.key, 0]));
  if (outcome.kind !== "passed") return shares;
  const group = meterGroups(outcome.alive, scored).find((routes) => routes.length > 0);
  if (group === undefined) return shares;
  const groupBand = band(group, scored, input.policy, bandCongestionOf(input), input.clientProtocol, input.nitro === true, input.feedAvailable);
  const computed = groupFirstChoiceShares(groupBand, scored, input.policy, pastFloor, input.clientProtocol);
  for (const [i, share] of computed) shares.set(scored[i]!.route.key, share);
  return shares;
}

/**
 * Where `subject` (a candidate's key) stands for `input`, its circuit taken as closed, for a new session (docs
 * "Standing"): excluded by the first requirement it fails, in the draw within the band of the meter group that leads the
 * order, else behind, with its first-choice share, its distance from the best score and, behind the band, the price cut
 * that brings it to the band's edge and its share there. Throws when `subject` is not a candidate (the reads always make
 * it one).
 */
export function presetStanding(input: UtilityInput, subject: string): StandingResult {
  const modeled: UtilityInput = { ...input, sessionHit: false, candidates: closed(input.candidates, subject), population: closed(input.population, subject) };
  const { scored, excluded: exclusions, outcome, pastFloor } = prepare(modeled);
  const s = scored.findIndex((candidate) => candidate.route.key === subject);
  if (s < 0) throw new Error("presetStanding: the subject is a candidate");
  const own = scored[s]!;
  const check = exclusions[s] ?? null;
  if (check !== null) return excluded(exclusion(check, own.facts), pastFloor.includes(s) ? (firstChoiceShares(modeled).get(subject) ?? 0) : 0);
  // A cap over no reference price refuses the model before any check; the check that left nothing left the subject out.
  if (outcome.kind === "no_reference") return excluded({ requirement: "max_price_multiple", value: null, limit: modeled.params.maxPriceMultiple ?? 0 });
  if (outcome.kind === "emptied") return excluded(exclusion(outcome.check, own.facts));
  const [tokens, units] = meterGroups(outcome.alive, scored);
  // Never first while a token-priced route passes, whatever its price, and not compared with that group.
  if (own.facts.unit && tokens.length > 0) {
    return {
      state: "behind",
      share: 0,
      behind: null,
      price_cut_to_enter: null,
      share_on_entry: null,
      excluded_by: null,
      behind_reason: "meter_group_priority",
      score_drivers: null,
    };
  }
  const groupBand = band(own.facts.unit ? units : tokens, scored, modeled.policy, bandCongestionOf(modeled), modeled.clientProtocol, modeled.nitro === true, modeled.feedAvailable);
  const base: StandingResult = {
    state: "behind",
    share: 0,
    behind: Math.exp(groupBand.lnMax - own.lnU) - 1,
    price_cut_to_enter: null,
    share_on_entry: null,
    excluded_by: null,
    behind_reason: null,
    score_drivers: null,
  };
  const shares = groupFirstChoiceShares(groupBand, scored, modeled.policy, pastFloor, modeled.clientProtocol);
  const ownShare = shares.get(s) ?? 0;
  const drawn = groupBand.window.find(([i]) => i === s);
  if (drawn !== undefined) return { ...base, state: "draw", share: ownShare };
  const cut = priceCut(own, groupBand.lnMax, modeled);
  return {
    ...base,
    share: ownShare,
    price_cut_to_enter: cut,
    share_on_entry: cut === null ? null : entryShare(groupBand, s, own, own.facts.cost * (1 - cut), scored, modeled.policy, pastFloor, modeled.clientProtocol),
    behind_reason: "score",
    score_drivers: scoreDriversOf(groupBand, s, scored, modeled),
  };
}

/** Minimum positive log-utility gap (nat) for a factor to count toward total positive deficit, filtering floating-point noise. */
const DRIVER_EPSILON = 1e-9;

/** Minimum share of total positive log-utility deficit (5%) required for a factor to be emitted in `score_drivers`. */
const DRIVER_MIN_SHARE = 0.05;

function isColdStartBasis(source: MetricSource): boolean {
  return source === "start" || source === "fixed";
}

function hasMixedProtocols(scored: readonly Scored[], clientProtocol: string | undefined): boolean {
  if (clientProtocol === undefined) return false;
  let hasNative = false;
  let hasTranslated = false;
  for (let i = 0; i < scored.length; i += 1) {
    if (scored[i]!.route.protocol === clientProtocol) hasNative = true;
    else hasTranslated = true;
    if (hasNative && hasTranslated) return true;
  }
  return false;
}

/** Non-cache (uncached input + output) and cache (read + write) sticker USD costs matching `utility.ts` `tokenCost`. */
function tokenStickerParts(price: Extract<RoutePrice, { readonly meter: "tokens" }>, workload: Workload): readonly [nonCache: number, cache: number] {
  const tokensIn = workload.avgInputTokens;
  const hit = workload.cacheHitRatio;
  const rawWrite = workload.cacheWriteRatio;
  const inputUsd = Number(price.input) / 1e12;
  const outputUsd = Number(price.output) / 1e12;
  const cacheUsd = Number(price.cacheRead ?? price.input) / 1e12;
  if (rawWrite === undefined || rawWrite <= 0) {
    return [tokensIn * (1 - hit) * inputUsd + workload.avgOutputTokens * outputUsd, tokensIn * hit * cacheUsd];
  }
  const write = Math.min(Math.max(0, 1 - hit), rawWrite);
  const uncached = Math.max(0, 1 - hit - write);
  const writeUsd = Number(price.cacheWrite ?? price.input) / 1e12;
  return [tokensIn * uncached * inputUsd + workload.avgOutputTokens * outputUsd, tokensIn * hit * cacheUsd + tokensIn * write * writeUsd];
}

/** Leader in `groupBand.window` achieving the highest `lnU` (first in canonical order on an exact tie). */
export function bestInWindow(groupBand: Band, scored: readonly Scored[]): number {
  let bestIdx = -1;
  let bestLnU = -Infinity;
  for (const [i] of groupBand.window) {
    const lnU = scored[i]!.lnU;
    if (lnU > bestLnU) {
      bestLnU = lnU;
      bestIdx = i;
    }
  }
  return bestIdx;
}

/**
 * Exact additive decomposition of `best.lnU - own.lnU` into the seven `ScoreDriver` buckets, term-for-term faithful to
 * `utility.ts` `score` (`lnUtility` / `lnNitroUtility`, `routePreferenceOf`, and `TRANSLATION_PENALTY_LN_U`):
 * - `price` + `cache_price` + `availability` equals `ln(c_eff(own)) - ln(c_eff(best))` (symmetric Shapley split of
 *   sticker cost vs failure-cost penalty so a route at or below `best.cost` never gets positive price blame and a route
 *   at or above `best.availability` never gets positive availability blame);
 * - positive token sticker cost deficits split proportionally across non-cache (`price`) and cache-read (`cache_price`)
 *   excess when either route sets `cacheRead`;
 * - positive TPS or TTFT gaps where `own`'s figure comes from a `start` or `fixed` cold-start basis attribute to
 *   `cold_start`, while `own` / `estimated` figures attribute to `tps` / `ttft`;
 * - `preference` captures `route_preference` log-weight differences and mixed-protocol translation penalty.
 * Every bucket sums exactly to `best.lnU - own.lnU`.
 */
export function decomposeScoreGap(own: Scored, best: Scored, input: UtilityInput, penalizeTranslated: boolean): ScoreGapBreakdown {
  const params = input.params;
  const kappa = input.policy.failureCostKappa;
  const nitroTokenGen = input.nitro === true && input.generative && !own.facts.unit;

  let costDelta = 0;
  let availDelta = 0;
  if (own.facts.unit) {
    costDelta = Math.log(Math.max(own.facts.cost, COST_FLOOR_USD)) - Math.log(Math.max(best.facts.cost, COST_FLOOR_USD));
  } else {
    const logEffCost = (cost: number, avail: number): number =>
      Math.log(Math.max(cost * failureMultiplier(avail, kappa) + (1 - avail) * params.failureCostUsd, COST_FLOOR_USD));
    const cOwn = own.facts.cost;
    const aOwn = own.facts.metrics.availability;
    const cBest = best.facts.cost;
    const aBest = best.facts.metrics.availability;
    const shapleyCost = 0.5 * (logEffCost(cOwn, aBest) - logEffCost(cBest, aBest) + (logEffCost(cOwn, aOwn) - logEffCost(cBest, aOwn)));
    const shapleyAvail = 0.5 * (logEffCost(cOwn, aOwn) - logEffCost(cOwn, aBest) + (logEffCost(cBest, aOwn) - logEffCost(cBest, aBest)));
    if (nitroTokenGen) {
      const nitroKappa = Math.max(kappa, NITRO_MIN_FAILURE_KAPPA);
      costDelta = 0.01 * shapleyCost;
      availDelta = Math.log(failureMultiplier(aOwn, nitroKappa)) - Math.log(failureMultiplier(aBest, nitroKappa)) + 0.01 * shapleyAvail;
    } else {
      costDelta = shapleyCost;
      availDelta = shapleyAvail;
    }
  }

  let priceDelta = costDelta;
  let cachePriceDelta = 0;
  if (costDelta > 0 && own.route.price.meter === "tokens" && best.route.price.meter === "tokens" && (own.route.price.cacheRead !== null || best.route.price.cacheRead !== null)) {
    const effWorkload = resolvedWorkloadForInput(input).workload;
    const [ownNonCache, ownCache] = tokenStickerParts(own.route.price, effectiveWorkloadForRoute(effWorkload, own.route.protocol, input.clientProtocol));
    const [bestNonCache, bestCache] = tokenStickerParts(best.route.price, effectiveWorkloadForRoute(effWorkload, best.route.protocol, input.clientProtocol));
    const posNonCache = Math.max(0, ownNonCache - bestNonCache);
    const posCache = Math.max(0, ownCache - bestCache);
    const posTotal = posNonCache + posCache;
    if (posTotal > 0) {
      priceDelta = costDelta * (posNonCache / posTotal);
      cachePriceDelta = costDelta * (posCache / posTotal);
    }
  }

  let rawTps = 0;
  if (nitroTokenGen) {
    rawTps = Math.log(Math.max(best.facts.metrics.tps, TPS_FLOOR)) - Math.log(Math.max(own.facts.metrics.tps, TPS_FLOOR));
  } else if (!own.facts.unit && input.generative && params.alpha !== 0) {
    const ownTps = params.maxUsefulTps === null ? own.facts.metrics.tps : Math.min(own.facts.metrics.tps, params.maxUsefulTps);
    const bestTps = params.maxUsefulTps === null ? best.facts.metrics.tps : Math.min(best.facts.metrics.tps, params.maxUsefulTps);
    rawTps = params.alpha * (Math.log(Math.max(bestTps, TPS_FLOOR)) - Math.log(Math.max(ownTps, TPS_FLOOR)));
  }

  let rawTtft = 0;
  if (!own.facts.unit && input.generative && params.beta !== 0) {
    const ownTtft = own.facts.metrics.ttftMs[params.ttftPercentile];
    const bestTtft = best.facts.metrics.ttftMs[params.ttftPercentile];
    rawTtft = params.beta * (Math.log(Math.max(ownTtft, TTFT_FLOOR_MS)) - Math.log(Math.max(bestTtft, TTFT_FLOOR_MS)));
  }

  let tpsDelta = 0;
  let ttftDelta = 0;
  let coldStartDelta = 0;
  if (rawTps > 0 && isColdStartBasis(own.facts.metrics.source.tps)) coldStartDelta += rawTps;
  else tpsDelta = rawTps;
  const ownTtftSource = params.ttftPercentile === "p99" ? own.facts.metrics.source.ttftP99 : own.facts.metrics.source.ttft;
  if (rawTtft > 0 && isColdStartBasis(ownTtftSource)) coldStartDelta += rawTtft;
  else ttftDelta = rawTtft;

  const wOwn = routePreferenceOf(input.policy, own.route, input.nowMs);
  const wBest = routePreferenceOf(input.policy, best.route, input.nowMs);
  const prefOwn = wOwn === 1 ? 0 : Math.log(wOwn);
  const prefBest = wBest === 1 ? 0 : Math.log(wBest);
  const transOwn = penalizeTranslated && own.route.protocol !== input.clientProtocol ? -TRANSLATION_PENALTY_LN_U : 0;
  const transBest = penalizeTranslated && best.route.protocol !== input.clientProtocol ? -TRANSLATION_PENALTY_LN_U : 0;
  const prefDelta = prefBest - prefOwn + (transBest - transOwn);

  return {
    total: best.lnU - own.lnU,
    deltas: {
      price: priceDelta,
      cache_price: cachePriceDelta,
      availability: availDelta,
      ttft: ttftDelta,
      tps: tpsDelta,
      cold_start: coldStartDelta,
      preference: prefDelta,
    },
  };
}

/** Material positive causal score drivers for a route standing behind the draw band, ordered largest deficit first. */
export function scoreDriversOf(groupBand: Band, subjectIndex: number, scored: readonly Scored[], input: UtilityInput): readonly ScoreDriver[] | null {
  const bestIdx = bestInWindow(groupBand, scored);
  if (bestIdx < 0) return null;
  const own = scored[subjectIndex]!;
  const breakdown = decomposeScoreGap(own, scored[bestIdx]!, input, hasMixedProtocols(scored, input.clientProtocol));
  const positive: [ScoreDriver, number][] = [];
  let totalPositive = 0;
  for (const driver of SCORE_DRIVERS) {
    const delta = breakdown.deltas[driver];
    if (delta > DRIVER_EPSILON) {
      positive.push([driver, delta]);
      totalPositive += delta;
    }
  }
  positive.sort((a, b) => b[1] - a[1] || SCORE_DRIVERS.indexOf(a[0]) - SCORE_DRIVERS.indexOf(b[0]));
  const threshold = totalPositive * DRIVER_MIN_SHARE;
  const drivers = positive.filter(([, delta], idx) => idx === 0 || delta >= threshold).map(([driver]) => driver);
  const policyExcludedFromWindow =
    own.lnU >= groupBand.lnMax - input.policy.delta &&
    ((groupBand.acceleratedLed === true && !isNitroRouteTier(own.route.tier)) || (groupBand.nativeLed === true && own.route.protocol !== input.clientProtocol));
  if (policyExcludedFromWindow && !drivers.includes("preference")) drivers.unshift("preference");
  return drivers.length > 0 ? drivers : null;
}

/**
 * Exact per-driver signed log-utility breakdown of `subject` against its meter group's band leader (same modeled input
 * as `presetStanding`), or null when excluded or unit-priced behind a passing token-priced group. Pure helper for
 * verifying the additive sum invariant (`Σ deltas === total`); never exposed on provider wire responses.
 */
export function scoreGapBreakdown(input: UtilityInput, subject: string): ScoreGapBreakdown | null {
  const modeled: UtilityInput = { ...input, sessionHit: false, candidates: closed(input.candidates, subject), population: closed(input.population, subject) };
  const { scored, excluded: exclusions, outcome } = prepare(modeled);
  const s = scored.findIndex((candidate) => candidate.route.key === subject);
  if (s < 0) throw new Error("scoreGapBreakdown: the subject is a candidate");
  const own = scored[s]!;
  if ((exclusions[s] ?? null) !== null || outcome.kind !== "passed") return null;
  const [tokens, units] = meterGroups(outcome.alive, scored);
  if (own.facts.unit && tokens.length > 0) return null;
  const groupBand = band(own.facts.unit ? units : tokens, scored, modeled.policy, bandCongestionOf(modeled), modeled.clientProtocol, modeled.nitro === true, modeled.feedAvailable);
  const bestIdx = bestInWindow(groupBand, scored);
  if (bestIdx < 0) return null;
  return decomposeScoreGap(own, scored[bestIdx]!, modeled, hasMixedProtocols(scored, modeled.clientProtocol));
}

/** `routes` with the subject's circuit taken as closed. */
function closed(routes: readonly UtilityRoute[], subject: string): readonly UtilityRoute[] {
  if (!routes.some((route) => route.open && route.key === subject)) return routes;
  return routes.map((route) => (route.open && route.key === subject ? { ...route, open: false } : route));
}

/** Excluded, with the exploration share a route has that only the preset's own floor leaves out. */
function excluded(by: StandingExclusion, share = 0): StandingResult {
  return { state: "excluded", share, behind: null, price_cut_to_enter: null, share_on_entry: null, excluded_by: by, behind_reason: null, score_drivers: null };
}

/**
 * The requirement `check` holds the subject to, its value and the limit: no value when the route has none that is finite
 * (an unknown context window, a price multiple over a reference price that costs nothing).
 */
function exclusion(check: Check, facts: Facts): StandingExclusion {
  return { requirement: check.kind, ...(check.kind === "max_ttft_ms" ? { percentile: check.percentile } : {}), value: judged(facts, check), limit: checkLimit(check) };
}

/**
 * The share k by which every price of a subject behind the band must fall, the others' unchanged, for its ln U to reach
 * `lnMax − Δ` (docs "Standing", `price_cut_to_enter`), from `c_workload` in USD: with `R` its score without the price
 * term and `C* = exp(R − (lnMax − Δ))` the effective cost it would need, `k = 1 − (C* − F) / (m × c_workload)`, `F` the
 * failure cost it is charged in USD and `m` its `failureMultiplier` (none and 1 for a unit price); null when `C*` is below the cost floor or at most `F`, or k is not
 * within (0, 1).
 */
function priceCut(subject: Scored, lnMax: number, input: UtilityInput): number | null {
  const facts = subject.facts;
  const failure = facts.unit ? 0 : (1 - facts.metrics.availability) * input.params.failureCostUsd;
  const cost = facts.unit ? facts.cost : facts.cost * failureMultiplier(facts.metrics.availability, input.policy.failureCostKappa);
  const cEff = Math.max(cost + failure, COST_FLOOR_USD);
  const rest = subject.lnU + Math.log(cEff);
  const needed = Math.exp(rest - (lnMax - input.policy.delta));
  if (needed < COST_FLOOR_USD || needed <= failure) return null;
  const cut = 1 - (needed - failure) / cost;
  return cut > 0 && cut < 1 ? cut : null;
}

/**
 * A subject's share once its ln U is exactly `lnMax − Δ` at workload cost `entryCost`, the others unchanged (docs
 * "Standing", `share_on_entry`), in closed form: its weight `exp(−Δ/τ)`, its operator's highest weight in the band
 * with one route more there, minus guarded exploration only when some remaining outside route is eligible relative to
 * `entryCost`.
 */
function entryShare(
  groupBand: Band,
  subjectIndex: number,
  subject: Scored,
  entryCost: number,
  scored: readonly Scored[],
  policy: RoutingPolicy,
  pastFloor: readonly number[],
  clientProtocol: string | undefined,
): number {
  const edge = weightBelow(-policy.delta, tauOf(policy));
  const [best, routes] = groupBand.operators.get(subject.route.operator) ?? [0, 0];
  const entered = Math.max(best, edge);
  const total = bandTotal(groupBand) + (entered - best);
  const remainingOutside = explorePool(groupBand, pastFloor, scored, clientProtocol).filter((i) => i !== subjectIndex);
  const remainingPool = policy.unselectedShare > 0 && remainingOutside.length > 0 ? exploreCandidates(remainingOutside, entryCost, scored) : [];
  const chance = unselectedChance(policy, false, remainingPool.length);
  return (1 - chance) * (entered / (routes + 1) / total);
}

/**
 * What routing reads of `route` (docs "The record view"): its effective figures among the population and where each
 * comes from, the record's counts and time (null without a summary, or while the feed is unavailable), the in-flight
 * cap on a generation API's route with fewer results than the threshold (as the gateways apply it, the root's
 * `limit()`; null while the feed is unavailable: the reader cannot tell), and no speed figures for a price-only API.
 */
export function recordView(
  route: UtilityRoute,
  input: { readonly population: readonly UtilityRoute[]; readonly policy: RoutingPolicy; readonly feedAvailable: boolean; readonly generative: boolean },
): RoutingRecordView {
  const metrics = effectiveMetrics(route, input.population, input.policy, input.feedAvailable);
  const rules = input.policy.start;
  const summary = input.feedAvailable ? route.summary : null;
  const results = summary === null ? null : summary.ttftCount;
  const est = summary?.est;
  // The root lifts the cap while the estimate publishes its p50/p90 pair (its `ceiling`), as it does at the threshold.
  const unmeasured = (results ?? 0) < rules.threshold && !estimateHeadPublished(est);
  return {
    basis: { ttft: metrics.source.ttft, ttft_p99: metrics.source.ttftP99, output_tps: metrics.source.tps },
    results,
    thresholds: { own: rules.threshold, p99: rules.thresholdP99 },
    in_flight_cap: input.generative && input.feedAvailable && unmeasured ? input.policy.record.unmeasuredInflight : null,
    availability: metrics.availability,
    answered: summary === null ? null : summary.s,
    failed: summary === null ? null : summary.f,
    start_availability: { answered: Math.max(0, rules.priorRecords - rules.priorFailures), records: rules.priorRecords },
    ttft_ms: input.generative ? { p50: metrics.ttftMs.p50, p90: metrics.ttftMs.p90, p99: metrics.ttftMs.p99 } : null,
    output_tps: input.generative ? metrics.tps : null,
    updated_at_ms: summary === null ? null : summary.at,
    estimate: est?.ttftState === undefined ? null : { requests: est.n, ttft_ms: est.ttftP50Ms, output_tps: est.tps, state: est.ttftState },
  };
}

/** The console's question to the gateway (`GATEWAY.routingViews`): routes of one provider workspace. */
export interface RoutingViewsAsk {
  readonly workspace: string;
  readonly routes: readonly { readonly endpointId: string; readonly model: string; readonly protocol: string }[];
  /** An operator asks: a route whose circuit is open in the isolate stands `probe`. */
  readonly operator: boolean;
}

/** The gateway's answer; `record` and `presets` null for a route routing does not score (unpublished). */
export interface RoutingViewsAnswer {
  readonly policyVersion: number;
  readonly feed: { readonly state: "current" | "unavailable"; readonly sinceMs: number | null };
  readonly routes: readonly {
    readonly endpointId: string;
    readonly model: string;
    readonly protocol: string;
    readonly record: RoutingRecordView | null;
    readonly presets: readonly PresetStanding[] | null;
  }[];
}

/** Reads the route's overall summary TTFT at `percentile` (ms), or null when unavailable. */
function overallSummaryTtftMs(route: UtilityRoute, percentile: TtftPercentile): number | null {
  const s = route.summary;
  if (s === null) return null;
  if (percentile === "p90") return s.ttftP90;
  if (percentile === "p99") return s.ttftP99;
  return s.ttftP50;
}

/** Reads the route's per-size-bucket TTFT at `percentile` (ms) and its sample count. */
function bucketSummaryTtft(
  route: UtilityRoute,
  bucket: ReturnType<typeof ttftSizeBucketOf> | null,
  percentile: TtftPercentile,
): { readonly ms: number | null; readonly count: number } {
  if (bucket === null || route.summary?.ttftBySize === undefined) return { ms: null, count: 0 };
  const entry = route.summary.ttftBySize[bucket];
  if (entry === undefined) return { ms: null, count: 0 };
  const ms = percentile === "p90" ? entry.p90 : percentile === "p99" ? entry.p99 : entry.p50;
  return { ms, count: entry.count };
}

/**
 * Pure zero-I/O structured diagnostic breakdown of a utility routing decision (`diagnoseUtilityRouting`):
 * evaluates the exact same `prepare()`, `band()`, and `groupFirstChoiceShares()` pipeline as `rankByUtility()` and
 * returns a serializable snake_case report naming every route's effective price, cache mix source, bucket vs overall
 * TTFT, TPS, load ratio/penalty, decline rate/congestion factor, soft-tail weight, exact first-choice share, and
 * rank reason so `/ops` monitoring can explain live traffic allocation without recomputing formulas.
 */
export function diagnoseUtilityRouting(input: UtilityInput): RoutingDiagnosticReport {
  const policy = input.policy;
  const adaptive = adaptivePolicyOf(policy);
  const tau = tauOf(policy);
  const percentile = input.params.ttftPercentile;
  const requestBucket =
    input.requestBytes !== undefined && Number.isFinite(input.requestBytes) && input.requestBytes >= 0
      ? ttftSizeBucketOf(input.requestBytes)
      : null;
  const activeBucket = activeTtftSizeBucket(policy, input.requestBytes);
  const resolved = resolvedWorkloadForInput(input);
  const { scored, excluded: exclusions, outcome, pastFloor } = prepare(input);
  const congestionOpts = bandCongestionOf(input);

  let leadingBand: Band | null = null;
  let shares = new Map<number, number>();
  let refusal: RoutingDiagnosticReport["refusal_constraint"] = null;
  if (outcome.kind === "no_reference") {
    refusal = "reference_price_unavailable";
  } else if (outcome.kind === "emptied") {
    refusal = outcome.check.kind;
  } else {
    const group = meterGroups(outcome.alive, scored).find((routes) => routes.length > 0);
    if (group !== undefined) {
      leadingBand = band(group, scored, policy, congestionOpts, input.clientProtocol, input.nitro === true, input.feedAvailable);
      shares = groupFirstChoiceShares(leadingBand, scored, policy, pastFloor, input.clientProtocol);
    }
  }

  const spilloverSet = new Set<number>(leadingBand?.spillover ?? []);
  const loadSpilloverSet = new Set<number>(leadingBand?.loadSpillover ?? []);
  const softTailSet = new Set<number>(leadingBand?.softTail ?? []);
  const windowSet = new Set<number>((leadingBand?.window ?? []).map(([i]) => i));
  let coreWindowCount = 0;
  let leaderIdx = -1;
  let leaderLnU = -Infinity;
  for (const i of windowSet) {
    if (!spilloverSet.has(i) && !loadSpilloverSet.has(i) && !softTailSet.has(i)) {
      coreWindowCount += 1;
      if (scored[i]!.lnU > leaderLnU) {
        leaderLnU = scored[i]!.lnU;
        leaderIdx = i;
      }
    }
  }

  const maxLoadRatio = scored.reduce((m, s) => (s.loadRatio > m ? s.loadRatio : m), 0);
  const declineActive = congestionOpts !== undefined && scored.some((s) => s.declineRate > 0);

  const routes: RouteDiagnostic[] = scored.map((s, i) => {
    const excludedBy = exclusions[i]?.kind ?? null;
    const declinePenalty = declineActive && s.declineRate > 0 ? CONGESTION_MAX_PENALTY * s.declineRate : 0;
    const congestionPenalty = combinedPressurePenalty(declinePenalty, s.loadPenalty);
    const congestionFactor = congestionPenalty > 0 ? Math.exp(-congestionPenalty) : s.drawFactor;
    const softTailW = leadingBand?.softTailWeights?.get(i) ?? 0;
    const lnUEffective = s.lnU - congestionPenalty;
    const deficit = leadingBand === null ? 0 : Math.max(0, leadingBand.lnMax - s.lnU);
    const finalShare = shares.get(i) ?? 0;
    const bucketInfo = bucketSummaryTtft(s.route, requestBucket, percentile);
    let rankReason: AdaptiveRankReason;
    if (excludedBy !== null) rankReason = "excluded";
    else if (spilloverSet.has(i)) rankReason = "decline_spillover";
    else if (loadSpilloverSet.has(i)) rankReason = "load_spillover";
    else if (softTailSet.has(i)) rankReason = "soft_tail";
    else if (i === leaderIdx) rankReason = "leader";
    else if (windowSet.has(i)) rankReason = "core_window";
    else if (finalShare > 0) rankReason = "explored";
    else rankReason = "behind";

    return {
      route_key: s.route.key,
      endpoint_id: s.route.endpointId,
      operator: s.route.operator,
      model: s.route.model,
      protocol: s.route.protocol,
      tier: s.route.tier ?? null,
      open: s.route.open,
      effective_price: s.facts.cost,
      cache_mix_source: s.cacheMixSource,
      ttft_bucket: requestBucket,
      ttft_bucket_ms: bucketInfo.ms,
      ttft_bucket_count: bucketInfo.count,
      ttft_overall_ms: overallSummaryTtftMs(s.route, percentile),
      ttft_effective_ms: s.facts.metrics.ttftMs[percentile],
      ttft_source: s.ttftBasis,
      tps: s.facts.metrics.tps,
      tps_source: s.facts.metrics.source.tps,
      availability: s.facts.metrics.availability,
      load_ratio: s.loadRatio,
      load_penalty: s.loadPenalty,
      decline_rate: s.declineRate,
      decline_penalty: declinePenalty,
      congestion_penalty: congestionPenalty,
      congestion_factor: congestionFactor,
      soft_tail_weight: softTailW,
      ln_u_base: s.lnU,
      ln_u_effective: lnUEffective,
      deficit_ln_u: deficit,
      final_share: finalShare,
      rank_reason: rankReason,
      excluded_by: excludedBy,
    };
  });

  const anchorCost =
    leadingBand === null
      ? null
      : leadingBand.anchorCost ?? leadingBand.spilloverAnchorCost ?? (() => {
          let best = Infinity;
          for (const i of windowSet) {
            if (spilloverSet.has(i) || loadSpilloverSet.has(i) || softTailSet.has(i)) continue;
            const c = scored[i]!.facts.cost;
            if (Number.isFinite(c) && c < best) best = c;
          }
          return Number.isFinite(best) ? best : null;
        })();

  return {
    policy_version: policy.version,
    preset: input.params.preset,
    feed_available: input.feedAvailable,
    ttft_percentile: percentile,
    ttft_size_bucket: requestBucket,
    cache_mix_source: resolved.source,
    effective_workload: {
      avg_input_tokens: resolved.workload.avgInputTokens,
      avg_output_tokens: resolved.workload.avgOutputTokens,
      cache_hit_ratio: resolved.workload.cacheHitRatio,
      cache_write_ratio: resolved.workload.cacheWriteRatio ?? 0,
    },
    adaptive: {
      soft_tail_active: adaptive.softTailRatio > 0 && policy.delta > 0,
      load_adaptive_active: adaptiveLoadActive(adaptive.loadPenaltyScale, maxLoadRatio, adaptive.loadKnee),
      ttft_size_buckets_active: activeBucket !== null,
      observed_workload_active: resolved.source === "observed" || resolved.source === "blended",
      soft_tail_ratio: adaptive.softTailRatio,
      soft_tail_span: policy.delta * adaptive.softTailRatio,
      load_penalty_scale: adaptive.loadPenaltyScale,
      load_knee: adaptive.loadKnee,
      load_exponent: adaptive.loadExponent,
    },
    delta: policy.delta,
    tau,
    ln_u_max: leadingBand?.lnMax ?? null,
    anchor_cost: anchorCost,
    core_window_count: coreWindowCount,
    soft_tail_count: softTailSet.size,
    spillover_count: spilloverSet.size + loadSpilloverSet.size,
    ok: outcome.kind === "passed",
    refusal_constraint: refusal,
    routes,
  };
}
