// Where a route stands under a preset, and what routing reads of it (docs/utility-routing-reads.md "Standing", "The
// record view"): pure functions over the inputs `rankByUtility` reads, and over the same scores, checks, band and
// weights its draw uses (utility.ts `prepare`, `band`), shared with the server (standing.rs) through the `utility`
// area's vectors. Wire shapes in snake_case: the console passes them on as the API carries them.

import { tauOf } from "./policy.ts";
import { band, bandCongestionOf, bandTotal, checkLimit, COST_FLOOR_USD, effectiveMetrics, exploreCandidates, explorePool, failureMultiplier, judged, meterGroups, prepare, unselectedChance, weightBelow } from "./utility.ts";
import type { Band, Check, Facts, Scored } from "./utility.ts";
import type { Constraint as RoutingRequirementName, EstimateState, MetricSource, Preset, RoutingPolicy, SummaryEstimate, TtftPercentile, UtilityInput, UtilityRoute } from "./utility-types.ts";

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
}

/** One preset's standing as the reads answer it. */
export interface PresetStanding extends Omit<StandingResult, "state"> {
  readonly preset: Preset;
  readonly state: StandingResult["state"] | "probe";
}

/** The presets in the order the reads list them. */
export const STANDING_PRESETS: readonly Preset[] = ["standard", "interactive", "autonomous", "flex"];

/**
 * Exact closed-form first-choice probabilities within one meter group's band, matching `orderGroup`:
 * each base-window route `wIdx` is the pick with probability `wWeight / (the base window's total)`. If exploration has
 * eligible routes against `scored[wIdx].facts.cost`, `chance` of that is split across the operator-weighted pool. The rest
 * goes to the head as drawn: `wIdx` itself, or a congestion spillover route, which leads with its own weight's probability
 * whichever base route is the pick (a draw without replacement keeps the two independent).
 */
function groupFirstChoiceShares(groupBand: Band, scored: readonly Scored[], policy: RoutingPolicy, pastFloor: readonly number[], clientProtocol?: string): Map<number, number> {
  const shares = new Map<number, number>();
  const totalW = bandTotal(groupBand);
  const share = policy.unselectedShare;
  const exploreOutside = explorePool(groupBand, pastFloor, scored, clientProtocol);
  const spilled = groupBand.window.filter(([i]) => groupBand.spillover?.includes(i) === true);
  const base = spilled.length === 0 ? groupBand.window : groupBand.window.filter(([i]) => groupBand.spillover?.includes(i) !== true);
  const baseTotal = spilled.length === 0 ? totalW : base.reduce((sum, [, weight]) => sum + weight, 0);
  const keep = (wIdx: number, p: number) => {
    shares.set(wIdx, (shares.get(wIdx) ?? 0) + (spilled.length === 0 ? p : p * (baseTotal / totalW)));
    for (const [i, weight] of spilled) shares.set(i, (shares.get(i) ?? 0) + p * (weight / totalW));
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
        shares.set(oIdx, (shares.get(oIdx) ?? 0) + pInW * chance * (oWeight / poolTotal));
      }
    } else {
      keep(wIdx, pInW);
    }
  }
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
  const groupBand = band(group, scored, input.policy, bandCongestionOf(input), input.clientProtocol, input.nitro === true);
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
  const unscored: StandingResult = { state: "behind", share: 0, behind: null, price_cut_to_enter: null, share_on_entry: null, excluded_by: null };
  // Never first while a token-priced route passes, whatever its price, and not compared with that group.
  if (own.facts.unit && tokens.length > 0) return unscored;
  const groupBand = band(own.facts.unit ? units : tokens, scored, modeled.policy, bandCongestionOf(modeled), modeled.clientProtocol, modeled.nitro === true);
  const base: StandingResult = { ...unscored, behind: Math.exp(groupBand.lnMax - own.lnU) - 1 };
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
  };
}

/** `routes` with the subject's circuit taken as closed. */
function closed(routes: readonly UtilityRoute[], subject: string): readonly UtilityRoute[] {
  if (!routes.some((route) => route.open && route.key === subject)) return routes;
  return routes.map((route) => (route.open && route.key === subject ? { ...route, open: false } : route));
}

/** Excluded, with the exploration share a route has that only the preset's own floor leaves out. */
function excluded(by: StandingExclusion, share = 0): StandingResult {
  return { state: "excluded", share, behind: null, price_cut_to_enter: null, share_on_entry: null, excluded_by: by };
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
