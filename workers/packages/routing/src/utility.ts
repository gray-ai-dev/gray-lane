/**
 * The utility formula (docs/utility-routing.md "Score" to "Effective metrics"): each route's effective metrics, its
 * score, the constraints and the price cap, the draw within Δ and the order. Pure: the caller passes every input. The
 * server's crates/gray-gateway/src/utility.rs is the reference (area `utility`); this file follows it operation by
 * operation, so that every decision comes out the same (docs "Numeric conventions").
 *
 * Pure scoring, band, constraint, exploration, and floor math live in `./utility-core.ts` so `standing.ts`,
 * `scoreboard-sim.ts`, and browser consumers share the single source of truth without pulling `@noble/hashes` or
 * `@gray/json` into the frontend bundle.
 */
import { compareUtf8, formatF64, serdeNumber } from "@gray/json";
import { recordedEstimate, type RecordedEstimate } from "@gray/perf-metrics/estimates";
import { sha256 } from "@noble/hashes/sha2.js";
import { DECLINE_SPILLOVER_REASON } from "./soft-capacity.ts";
import {
  band,
  bandCongestionOf,
  congestionPriceCap,
  estimatedFiguresOf,
  exploreCandidates,
  explorePool,
  explorePriceCap,
  meterGroups,
  multipleOf,
  prepare,
  type Scored,
} from "./utility-core.ts";
import { CONSTRAINTS } from "./utility-types.ts";
import type {
  Constraint,
  EffectiveMetrics,
  UtilityExploreEvidence,
  UtilityInput,
  UtilityResult,
  UtilityRoute,
  UtilitySpilloverEvidence,
} from "./utility-types.ts";

export {
  COST_FLOOR_USD,
  TPS_FLOOR,
  TTFT_FLOOR_MS,
  activeTtftSizeBucket,
  band,
  bandCongestionOf,
  bandTotal,
  bandedFloor,
  checkLimit,
  congestionPriceCap,
  effectiveMetrics,
  effectiveWorkloadForRoute,
  excludesEveryRankedCandidate,
  exploreCandidates,
  explorePool,
  explorePriceCap,
  failedConstraint,
  failureMultiplier,
  judged,
  lnUtility,
  meterGroups,
  nitroHasQualifyingLead,
  prepare,
  presetBandFloor,
  relaxedFloor,
  resolvedWorkloadForInput,
  routePreferenceOf,
  translatedForfeitsCache,
  unselectedChance,
  weightBelow,
  workloadCost,
  type Band,
  type BandCongestionOptions,
  type Check,
  type Facts,
  type Outcome,
  type Prepared,
  type Scored,
} from "./utility-core.ts";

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

/**
 * The estimate a buffered attempt records of the ranking that chose its route (r29, docs/live-speed.md "The estimate on
 * the record"): the record's published figures as `estimatedFiguresOf` reads them, the head's p50 where routing could read the
 * pair and the rate on its own, each read as the lane's wire reads it (`wireRead`), then quantized as a call records them
 * (@gray/perf-metrics `recordedEstimate`). Read whatever the route's own figures, which ranking reads first; none while
 * ranking reads no feed.
 */
export function rankedEstimate(route: UtilityRoute, feedAvailable: boolean): RecordedEstimate {
  if (!feedAvailable) return {};
  const est = estimatedFiguresOf(route.summary);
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

/** Whether a request ranked with `input`'s policy and seeds draws exploration at all, session and candidates aside: known before it is ranked, so its hold can be sized for the route. */
export function drawsExploration(input: Pick<UtilityInput, "policy" | "seed" | "exploreSeed">): boolean {
  const share = input.policy.unselectedShare;
  return share > 0 && drawNumber(input.exploreSeed ?? input.seed, "unselected") < share;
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
 * One meter group's order (its routes in canonical order): W drawn by weight, the routes outside by score, then
 * exploration, which may put a route of `pastFloor` at the head; that route is then a candidate, no longer excluded.
 */
function orderGroup(group: readonly number[], pastFloor: readonly number[], scored: readonly Scored[], input: UtilityInput, routes: Evidence["routes"]): GroupOrder {
  const groupBand = band(group, scored, input.policy, bandCongestionOf(input), input.clientProtocol, input.nitro === true, input.feedAvailable);
  for (const [i] of groupBand.window) routes[i]!.inWindow = true;
  const order = draw(groupBand.window, input.seed);

  const byScore = [...groupBand.outside].sort((a, b) => scored[b]!.lnU - scored[a]!.lnU || compareUtf8(scored[a]!.route.key, scored[b]!.route.key));
  order.push(...byScore);

  let unselected = false;
  let explore: UtilityExploreEvidence | null = null;
  if (!input.sessionHit && order.length > 0 && drawsExploration(input)) {
    // The cap is against the pick the request has without congestion/load spillover or soft-tail: the first drawn of the
    // base window. A spillover or soft-tail route may itself cost up to 1.25x of that window, and capping against it
    // would compound to 1.5625x.
    const nonBase = new Set<number>([...(groupBand.spillover ?? []), ...(groupBand.loadSpillover ?? []), ...(groupBand.softTail ?? [])]);
    const anchor = scored[order.find((i) => !nonBase.has(i)) ?? order[0]!]!;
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
