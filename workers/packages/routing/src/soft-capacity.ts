/**
 * Isolate-local soft-capacity estimator (`SoftCapacity`) and congestion-routing decision primitives
 * (2026-12-19).
 *
 * A relay's pre-dial decline (`relay_pacing_declined`, `relay_declined`) signals temporary local
 * capacity pressure without being a provider failure: it never opens a circuit breaker, never enters
 * availability `f`, and never starves the route. Instead, each `(endpointId, model)` keeps an
 * exponentially decayed `(accepts, declines)` counter pair evaluated under an explicit Beta prior
 * `Beta(SOFT_CAPACITY_PRIOR_ALPHA, SOFT_CAPACITY_PRIOR_BETA) = Beta(0, 4)`:
 *
 *   p_decline(t) = (D * g + alpha) / (A * g + D * g + alpha + beta)
 *                = (D * g) / (A * g + D * g + 4),   g = 2^(-(t - atMs) / H)
 *
 * The state is O(1) per route, bounded by an LRU cap (`SOFT_CAPACITY_MEMORY_ROUTES`), and mergeable
 * across isolates at a common reference timestamp `t` (commutative and associative under decay-and-add).
 *
 * Closed enums and finite decision tables here are verified by `specs/lean/GraySpecs/CongestionRouting.lean`
 * and parity-checked by `scripts/check-lean.mjs`.
 */

/** Explicit Beta(alpha, beta) prior alpha for `p_decline`: 0 puts the prior mass on the accept side. */
export const SOFT_CAPACITY_PRIOR_ALPHA = 0;

/** Explicit Beta(alpha, beta) prior beta for `p_decline`: 4 damps single sporadic declines cleanly. */
export const SOFT_CAPACITY_PRIOR_BETA = 4;

/** Exponential half-life (ms) for decayed accept/decline counts: 120 seconds. */
export const SOFT_CAPACITY_HALF_LIFE_MS = 120_000;

/**
 * Zero-cutoff threshold for decayed posterior decline rates (`1e-9`). Any decayed `p_decline`
 * strictly below this threshold snaps to exact `0` so a healed route falls straight through to the
 * base band of its mode instead of keeping floating-point dust in the congestion path forever.
 */
export const SOFT_CAPACITY_ZERO_EPSILON = 1e-9;

/** Maximum distinct `(endpointId, model)` entries held by one isolate's `SoftCapacityMemory`. */
export const SOFT_CAPACITY_MEMORY_ROUTES = 4096;

/**
 * Maximum workload-cost multiple over the base window's cheapest route that congestion spillover may
 * admit, in basis points (12,500 bps = 1.25x). Strictly tighter than admission's 1.5x overflow guard.
 */
export const CONGESTION_MAX_PRICE_MULTIPLE_BPS = 12_500;

/** Maximum workload-cost multiple (1.25x) for congestion spillover. */
export const CONGESTION_MAX_PRICE_MULTIPLE = CONGESTION_MAX_PRICE_MULTIPLE_BPS / 10_000;

/** Maximum additive log-utility penalty at `p_decline = 1`: `ln(1.25) ~= 0.22314355`. */
export const CONGESTION_MAX_PENALTY = Math.log(CONGESTION_MAX_PRICE_MULTIPLE);

/**
 * Per-operator minimum draw-share floor for routes in the un-congested base window `W_base`, in basis
 * points (500 bps = 5%). Preserves the 2026-12-08 non-starvation rule so a saturated base route keeps
 * receiving trickle traffic to detect recovery automatically.
 */
export const CONGESTION_TRICKLE_FLOOR_BPS = 500;

/** Per-operator minimum draw-share floor (0.05) for base-window routes under congestion. */
export const CONGESTION_TRICKLE_FLOOR = CONGESTION_TRICKLE_FLOOR_BPS / 10_000;

/** Explicit evidence reason for routes admitted via congestion spillover (never `"unselected"`). */
export const DECLINE_SPILLOVER_REASON = "decline_spillover" as const;

/**
 * Closed set of congestion-routing activation modes. Defaults to `"off"` so Slice 1 ships with zero
 * behavioral change until explicitly enabled.
 */
export const CONGESTION_MODES = ["off", "redraw_only", "all"] as const;
export type CongestionMode = (typeof CONGESTION_MODES)[number];

/**
 * Closed set of attempt outcomes classified by `softCapacitySignalOf`:
 * - Only pre-dial capacity declines may feed `"decline"`. `relay_pacing_declined` is unconditionally
 *   a capacity decline. `relay_declined` maps to `"decline"` only once the wire carries a closed
 *   decline reason separating capacity declines from client-form refusals; if no such closed reason
 *   exists on the wire yet, Slice 2 must either feed only `relay_pacing_declined` or add the closed
 *   reason readers-before-writers before wiring `relay_declined`.
 * - Accepted/dialed attempts (`accepted`) feed `"accept"` (self-healing).
 * - Deterministic client-form refusals (`client_not_accepted`, `request_refused`), non-dispatched
 *   attempts (`unsent`), synthetic checks (`model_check`), and post-dial upstream failures
 *   (`upstream_429`, `upstream_5xx`, `upstream_timeout`) are `"ignore"`.
 */
export const SOFT_CAPACITY_OUTCOMES = [
  "relay_pacing_declined",
  "relay_declined",
  "accepted",
  "client_not_accepted",
  "request_refused",
  "unsent",
  "model_check",
  "upstream_429",
  "upstream_5xx",
  "upstream_timeout",
] as const;
export type SoftCapacityOutcome = (typeof SOFT_CAPACITY_OUTCOMES)[number];

/** Closed set of signals accepted by `SoftCapacity` state updates. */
export const SOFT_CAPACITY_SIGNALS = ["decline", "accept", "ignore"] as const;
export type SoftCapacitySignal = (typeof SOFT_CAPACITY_SIGNALS)[number];

/**
 * Classifies an attempt outcome into the `SoftCapacity` signal it emits. Pure and total over
 * `SOFT_CAPACITY_OUTCOMES`.
 */
export function softCapacitySignalOf(outcome: SoftCapacityOutcome): SoftCapacitySignal {
  switch (outcome) {
    case "relay_pacing_declined":
    case "relay_declined":
      return "decline";
    case "accepted":
      return "accept";
    case "client_not_accepted":
    case "request_refused":
    case "unsent":
    case "model_check":
    case "upstream_429":
    case "upstream_5xx":
    case "upstream_timeout":
      return "ignore";
  }
}

/** Whether congestion-priced utility is active for a request under `mode` and `sessionDeclined`. */
export function isCongestionModeActive(mode: CongestionMode, sessionDeclined: boolean): boolean {
  if (mode === "off") return false;
  if (mode === "redraw_only") return sessionDeclined;
  return true;
}

/** Inputs to the finite congestion spillover eligibility gate (`congestionSpilloverAllowed`). */
export interface CongestionSpilloverGateInput {
  readonly mode: CongestionMode;
  readonly sessionDeclined: boolean;
  readonly inBaseWindow: boolean;
  readonly withinCongestionPriceCap: boolean;
  readonly meetsAvailabilityFloor: boolean;
}

/**
 * Finite eligibility gate deciding whether an outside-`W_base` route may enter the congestion
 * spillover pool. Admission's 1.5x price-overflow filter (`applyPriceOverflowGuard`, pinned by
 * `price-overflow.test.ts`) and preference `max_price` / `only` / `order` filters run before
 * `rankByUtility` (and `max_price_multiple` runs in `prepare()` before `band()`, pinned by
 * `conformance/fixtures/utility/constraints-*.json` and `congestion-routing.test.ts`), so every
 * candidate reaching this gate has already passed them; congestion spillover strictly tightens that
 * envelope with `withinCongestionPriceCap` (1.25x) and `CONGESTION_MIN_AVAILABILITY`.
 */
export function congestionSpilloverAllowed(input: CongestionSpilloverGateInput): boolean {
  if (!isCongestionModeActive(input.mode, input.sessionDeclined)) return false;
  if (input.inBaseWindow) return false;
  if (!input.withinCongestionPriceCap) return false;
  if (!input.meetsAvailabilityFloor) return false;
  return true;
}

/**
 * Maximum workload cost (USD) an outside-`W_base` route may have to enter the congestion spillover pool
 * against a base-window anchor costing `anchorCost`: `max(anchorCost, costFloorUsd) * 1.25 * (1 + boundarySlack)`.
 */
export function congestionPriceCapFor(anchorCost: number, costFloorUsd: number, boundarySlack: number): number {
  return Math.max(anchorCost, costFloorUsd) * CONGESTION_MAX_PRICE_MULTIPLE * (1 + boundarySlack);
}

/**
 * Pure 1.25x congestion spillover price-cap check evaluated by `congestedBand` in `utility.ts`.
 * Parity-checked against Lean's exact integer `withinPriceCapBps` over boundary vectors by `scripts/check-lean.mjs`.
 */
export function withinCongestionPriceCap(
  routeCost: number,
  anchorCost: number,
  costFloorUsd = 0,
  boundarySlack = 0,
): boolean {
  if (!Number.isFinite(routeCost) || !Number.isFinite(anchorCost)) return false;
  return routeCost <= congestionPriceCapFor(anchorCost, costFloorUsd, boundarySlack);
}

/**
 * Per-operator trickle floor in basis points for `baseOperatorCount` distinct operators in `W_base`.
 * Equals `CONGESTION_TRICKLE_FLOOR_BPS` (500 bps = 5%) for up to 10 base operators, and caps at
 * `floor(10_000 / (2 * baseOperatorCount))` beyond that so total reserved trickle share never
 * exceeds 50% of the draw simplex. `utility.ts` divides this exact integer by `10_000` so the live
 * ranking path executes the exact function proved in `CongestionRouting.lean`.
 */
export function operatorTrickleFloorBps(baseOperatorCount: number): number {
  if (!Number.isFinite(baseOperatorCount) || baseOperatorCount <= 0) return 0;
  const n = Math.floor(baseOperatorCount);
  return Math.min(CONGESTION_TRICKLE_FLOOR_BPS, Math.floor(10_000 / (2 * n)));
}

/** Decayed soft-capacity counts for one `(endpointId, model)` at reference timestamp `atMs`. */
export interface SoftCapacityState {
  readonly accepts: number;
  readonly declines: number;
  readonly atMs: number;
}

/** Exponential decay factor `2^(-elapsedMs / halfLifeMs)`, clamped to `[0, 1]` (clock step-back -> 1). */
export function softCapacityDecay(elapsedMs: number, halfLifeMs = SOFT_CAPACITY_HALF_LIFE_MS): number {
  if (!Number.isFinite(elapsedMs) || elapsedMs <= 0) return 1;
  if (!Number.isFinite(halfLifeMs) || halfLifeMs <= 0) return 0;
  return Math.pow(2, -elapsedMs / halfLifeMs);
}

/** Decays `state` forward to `nowMs`. Leaves `state` untouched if `nowMs <= state.atMs`. */
export function decaySoftCapacity(
  state: SoftCapacityState,
  nowMs: number,
  halfLifeMs = SOFT_CAPACITY_HALF_LIFE_MS,
): SoftCapacityState {
  if (!Number.isFinite(nowMs) || nowMs <= state.atMs) return state;
  const g = softCapacityDecay(nowMs - state.atMs, halfLifeMs);
  return {
    accepts: state.accepts * g,
    declines: state.declines * g,
    atMs: nowMs,
  };
}

/**
 * Pure update of a route's soft-capacity state for one classified `signal` at `atMs`.
 * Returns `state` unchanged for `"ignore"` (never allocates state for ignored outcomes).
 */
export function recordSoftCapacity(
  state: SoftCapacityState | null,
  signal: SoftCapacitySignal,
  atMs: number,
  halfLifeMs = SOFT_CAPACITY_HALF_LIFE_MS,
): SoftCapacityState | null {
  if (signal === "ignore") return state;
  const base = state === null ? { accepts: 0, declines: 0, atMs } : decaySoftCapacity(state, atMs, halfLifeMs);
  return {
    accepts: base.accepts + (signal === "accept" ? 1 : 0),
    declines: base.declines + (signal === "decline" ? 1 : 0),
    atMs: Math.max(base.atMs, atMs),
  };
}

/**
 * Merges two soft-capacity states at a common reference time `t = max(atMs, a.atMs, b.atMs)` by
 * decaying both to `t` and summing their counts. Commutative and associative at any common `t`,
 * and matches processing both event streams in chronological order on a single isolate.
 */
export function mergeSoftCapacity(
  a: SoftCapacityState,
  b: SoftCapacityState,
  atMs = Math.max(a.atMs, b.atMs),
  halfLifeMs = SOFT_CAPACITY_HALF_LIFE_MS,
): SoftCapacityState {
  const refMs = Math.max(atMs, a.atMs, b.atMs);
  const da = decaySoftCapacity(a, refMs, halfLifeMs);
  const db = decaySoftCapacity(b, refMs, halfLifeMs);
  return {
    accepts: da.accepts + db.accepts,
    declines: da.declines + db.declines,
    atMs: refMs,
  };
}

/**
 * Posterior decline probability `p_decline(nowMs)` under `Beta(alpha, beta) = Beta(0, 4)`:
 *
 *   p_decline(nowMs) = (D * g + alpha) / (A * g + D * g + alpha + beta)
 *
 * Returns exact `0` for null/empty state, zero declines, or any decayed rate strictly below
 * `SOFT_CAPACITY_ZERO_EPSILON` (`1e-9`) so healed routes cleanly return to the base band; otherwise
 * bounded in `[SOFT_CAPACITY_ZERO_EPSILON, 1)`.
 */
export function softCapacityDeclineRate(
  state: SoftCapacityState | null,
  nowMs: number,
  halfLifeMs = SOFT_CAPACITY_HALF_LIFE_MS,
): number {
  if (state === null) return 0;
  const decayed = decaySoftCapacity(state, nowMs, halfLifeMs);
  const accepts = Number.isFinite(decayed.accepts) && decayed.accepts > 0 ? decayed.accepts : 0;
  const declines = Number.isFinite(decayed.declines) && decayed.declines > 0 ? decayed.declines : 0;
  const num = declines + SOFT_CAPACITY_PRIOR_ALPHA;
  if (num <= 0) return 0;
  const denom = accepts + declines + SOFT_CAPACITY_PRIOR_ALPHA + SOFT_CAPACITY_PRIOR_BETA;
  if (!(denom > 0)) return 0;
  const rate = num / denom;
  if (rate < SOFT_CAPACITY_ZERO_EPSILON) return 0;
  return Math.min(1, rate);
}

/**
 * Closed-form analytical recovery time bound `T_recover` (ms) for `p_decline(t)` to fall from an
 * initial state `(initialDeclines, initialAccepts)` to `<= targetDeclineRate` (`eps in (0, 1)`) once
 * the route recovers (100% accepts) while receiving `acceptRatePerSec >= 0` accepts/s:
 *
 *   With lambda = ln(2) / (H / 1000), steady = q / lambda:
 *   D(t) = D_0 * u,  A(t) = A_0 * u + steady * (1 - u),  u = e^(-lambda * t)
 *   p(t) <= eps  <=>  u <= eps * (beta + steady) / (D_0 * (1 - eps) - eps * A_0 + eps * steady)
 *   T_recover(ms) = (H / ln 2) * ln(den / num)
 *
 * At `q = 0` (low QPS) time decay alone guarantees finite recovery; at high QPS trickle accepts
 * accelerate recovery proportionally. Because `1 / (1 - e^(-x)) > 1 / x`, discrete periodic accepts
 * at rate `q` recover at least as fast as this continuous-time bound (within one inter-arrival interval).
 */
export function softCapacityRecoveryBoundMs(o: {
  readonly initialDeclines: number;
  readonly initialAccepts?: number;
  readonly acceptRatePerSec: number;
  readonly targetDeclineRate: number;
  readonly halfLifeMs?: number;
}): number {
  const halfLifeMs = o.halfLifeMs ?? SOFT_CAPACITY_HALF_LIFE_MS;
  const d0 = Number.isFinite(o.initialDeclines) && o.initialDeclines > 0 ? o.initialDeclines : 0;
  const a0 = o.initialAccepts !== undefined && Number.isFinite(o.initialAccepts) && o.initialAccepts > 0 ? o.initialAccepts : 0;
  const q = Number.isFinite(o.acceptRatePerSec) && o.acceptRatePerSec > 0 ? o.acceptRatePerSec : 0;
  const eps = o.targetDeclineRate;
  if (!(eps > 0 && eps < 1) || !(halfLifeMs > 0)) return 0;
  const p0 = (d0 + SOFT_CAPACITY_PRIOR_ALPHA) / (a0 + d0 + SOFT_CAPACITY_PRIOR_ALPHA + SOFT_CAPACITY_PRIOR_BETA);
  if (p0 <= eps) return 0;
  const lambdaPerSec = Math.LN2 / (halfLifeMs / 1000);
  const steady = q / lambdaPerSec;
  const num = eps * (SOFT_CAPACITY_PRIOR_BETA + steady) - SOFT_CAPACITY_PRIOR_ALPHA;
  const den = d0 * (1 - eps) - eps * a0 + eps * steady;
  if (!(num > 0) || !(den > num)) return 0;
  return (halfLifeMs / Math.LN2) * Math.log(den / num);
}

const routeKey = (endpointId: string, model: string): string => `${endpointId}\u0000${model}`;

/**
 * Bounded isolate-local LRU memory holding per-`(endpointId, model)` `SoftCapacityState`.
 * Evicts the least-recently-updated route when exceeding `maxRoutes` (`SOFT_CAPACITY_MEMORY_ROUTES`).
 */
export class SoftCapacityMemory {
  private readonly held = new Map<string, SoftCapacityState>();
  private readonly maxRoutes: number;
  private readonly halfLifeMs: number;

  constructor(maxRoutes = SOFT_CAPACITY_MEMORY_ROUTES, halfLifeMs = SOFT_CAPACITY_HALF_LIFE_MS) {
    this.maxRoutes = maxRoutes;
    this.halfLifeMs = halfLifeMs;
  }

  /** Records one classified signal (`"decline"`, `"accept"`, or `"ignore"`) for `(endpointId, model)` at `atMs`. */
  record(endpointId: string, model: string, signal: SoftCapacitySignal, atMs: number): void {
    if (signal === "ignore") return;
    const key = routeKey(endpointId, model);
    const next = recordSoftCapacity(this.held.get(key) ?? null, signal, atMs, this.halfLifeMs);
    if (next === null) return;
    this.setLru(key, next);
  }

  /** Classifies `outcome` via `softCapacitySignalOf` and records it for `(endpointId, model)` at `atMs`. */
  recordOutcome(endpointId: string, model: string, outcome: SoftCapacityOutcome, atMs: number): void {
    this.record(endpointId, model, softCapacitySignalOf(outcome), atMs);
  }

  /** Returns the stored state for `(endpointId, model)`, or `null` when absent. */
  state(endpointId: string, model: string): SoftCapacityState | null {
    return this.held.get(routeKey(endpointId, model)) ?? null;
  }

  /** Posterior decline rate `p_decline(nowMs)` for `(endpointId, model)`; exact `0` when absent. */
  declineRate(endpointId: string, model: string, nowMs: number): number {
    return softCapacityDeclineRate(this.state(endpointId, model), nowMs, this.halfLifeMs);
  }

  /**
   * Posterior decline rates above `0` for `routes` at `nowMs`, keyed by `endpointId`
   * (`UtilityInput.declineRates`); `null` when every route has `p_decline === 0`.
   */
  declineRates(routes: Iterable<{ readonly endpointId: string; readonly model: string }>, nowMs: number): ReadonlyMap<string, number> | null {
    let out: Map<string, number> | null = null;
    for (const r of routes) {
      const p = this.declineRate(r.endpointId, r.model, nowMs);
      if (p > 0) (out ??= new Map()).set(r.endpointId, p);
    }
    return out;
  }

  /** Merges all route states from `other` into this memory at common timestamp `atMs`. */
  mergeFrom(other: SoftCapacityMemory, atMs: number): void {
    for (const [key, remote] of other.held) {
      const local = this.held.get(key);
      const merged = local === undefined ? decaySoftCapacity(remote, atMs, this.halfLifeMs) : mergeSoftCapacity(local, remote, atMs, this.halfLifeMs);
      this.setLru(key, merged);
    }
  }

  /** Number of `(endpointId, model)` entries currently held. */
  get size(): number {
    return this.held.size;
  }

  private setLru(key: string, value: SoftCapacityState): void {
    this.held.delete(key);
    this.held.set(key, value);
    while (this.held.size > this.maxRoutes) {
      const oldest = this.held.keys().next().value;
      if (oldest === undefined) break;
      this.held.delete(oldest);
    }
  }
}
