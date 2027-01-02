/**
 * Layer-2 load-adaptive routing calibration (pure, zero-I/O leaf module):
 *   1. Prompt-size-bucketed TTFT classification (`small` < 256 KiB, `medium` 256 KiB..1.5 MiB, `large` > 1.5 MiB).
 *   2. Real workload cache-read/write mix blending (`resolveEffectiveWorkload`, empirical-Bayes shrinkage toward preset).
 *   3. Smooth C⁰-continuous soft-tail beyond `delta` (`softTailWeight`, gated by `adaptiveSoftTailAllowed`, <= 1.25x price cap,
 *      `>= 0.80` availability floor, protocol/tier eligibility, and Sybil 1-share-per-operator).
 *   4. Continuous C¹-smooth knee-threshold load-ratio attenuation (`loadAdaptivePenalty`, jointly capped with pre-dial
 *      decline penalty at `ln(1.25)` so load and decline signals never stack past the 1.25x envelope).
 *
 * Keeps zero runtime imports so `scripts/check-lean.mjs` can import this module directly in Node to verify executable
 * finite-table parity against `specs/lean/GraySpecs/AdaptiveRouting.lean`.
 */

/** Closed prompt-size TTFT bucket vocabulary (ordered ascending by payload size). */
export const TTFT_SIZE_BUCKETS = ["small", "medium", "large"] as const;
export type TtftSizeBucket = (typeof TTFT_SIZE_BUCKETS)[number];

/** Upper exclusive byte bound for `"small"` prompts: 256 KiB (`requestBytes < 262_144`). */
export const TTFT_SIZE_SMALL_MAX_BYTES = 262_144;

/** Upper inclusive byte bound for `"medium"` prompts: 1.5 MiB (`262_144 <= requestBytes <= 1_572_864`); strictly greater is `"large"`. */
export const TTFT_SIZE_MEDIUM_MAX_BYTES = 1_572_864;

/** Maximum allowed `soft_tail_ratio` (soft-tail extends at most `2 * delta` past `delta`). */
export const ADAPTIVE_SOFT_TAIL_MAX_RATIO = 2;

/** Bounds on `soft_tail_tau_factor` (`tau_tail = tau * softTailTauFactor`). */
export const ADAPTIVE_SOFT_TAIL_MIN_TAU_FACTOR = 0.1;
export const ADAPTIVE_SOFT_TAIL_MAX_TAU_FACTOR = 2;

/** Maximum customer workload cost multiple allowed for soft-tail entry (matches `CONGESTION_MAX_PRICE_MULTIPLE = 1.25`, strictly below 1.5x overflow guard). */
export const ADAPTIVE_SOFT_TAIL_MAX_PRICE_MULTIPLE = 1.25;
export const ADAPTIVE_SOFT_TAIL_MAX_PRICE_MULTIPLE_BPS = 12_500;

/**
 * Maximum additive log-utility pressure penalty (`ln(1.25) ≈ 0.22314355`), matching `CONGESTION_MAX_PENALTY`.
 * Integer bps floor (`2231`) is verified in `specs/lean/GraySpecs/AdaptiveRouting.lean`.
 */
export const ADAPTIVE_LOAD_PENALTY_MAX = Math.log(1.25);
export const ADAPTIVE_LOAD_PENALTY_MAX_BPS = 2_231;

/** Maximum knee utilization ratio (`0.95`, 9500 bps) so `(1 - knee) >= 0.05` stays well-conditioned. */
export const ADAPTIVE_LOAD_KNEE_MAX = 0.95;
export const ADAPTIVE_LOAD_KNEE_MAX_BPS = 9_500;

/** Bounds on the smooth load-knee curvature exponent (`1` linear .. `4` quartic; default `2` = C¹-smooth quadratic knee). */
export const ADAPTIVE_LOAD_EXPONENT_MIN = 1;
export const ADAPTIVE_LOAD_EXPONENT_MAX = 4;

/** Bounds on minimum samples required in a prompt-size TTFT bucket before using bucket TTFT over overall TTFT. */
export const ADAPTIVE_TTFT_BUCKET_MIN_SAMPLES_MIN = 1;
export const ADAPTIVE_TTFT_BUCKET_MIN_SAMPLES_MAX = 1_000;

/** Bounds on observed-workload request thresholds and empirical-Bayes prior weight. */
export const ADAPTIVE_WORKLOAD_MIN_REQUESTS_MIN = 1;
export const ADAPTIVE_WORKLOAD_MIN_REQUESTS_MAX = 100_000;
export const ADAPTIVE_WORKLOAD_PRIOR_REQUESTS_MAX = 100_000;

/** Closed enum naming where the effective workload token mix came from. */
export const ADAPTIVE_WORKLOAD_SOURCES = ["request", "observed", "blended", "preset"] as const;
export type WorkloadSource = (typeof ADAPTIVE_WORKLOAD_SOURCES)[number];

/** Closed enum naming the basis of the effective TTFT value used by the utility formula. */
export const ADAPTIVE_TTFT_BASIS_SOURCES = ["bucket", "overall", "estimated", "start", "fixed"] as const;
export type TtftBasisSource = (typeof ADAPTIVE_TTFT_BASIS_SOURCES)[number];

/** Closed enum classifying why a route received its draw standing in `diagnoseUtilityRouting`. */
export const ADAPTIVE_RANK_REASONS = [
  "leader",
  "core_window",
  "soft_tail",
  "decline_spillover",
  "load_spillover",
  "explored",
  "behind",
  "excluded",
] as const;
export type AdaptiveRankReason = (typeof ADAPTIVE_RANK_REASONS)[number];

/** Live-tunable Layer-2 adaptive routing parameters stored under optional `routing_policy.adaptive`. */
export interface AdaptiveRoutingPolicy {
  /** Soft-tail span as a multiple of `delta` (`[0, 2]`; `0` disables soft-tail). */
  readonly softTailRatio: number;
  /** Decay temperature multiplier inside soft-tail (`tau_tail = tau * softTailTauFactor`, `[0.1, 2]`). */
  readonly softTailTauFactor: number;
  /** Max customer workload cost multiple of base-window cheapest anchor for soft-tail entry (`[1, 1.25]`). */
  readonly softTailMaxPriceMultiple: number;
  /** Max additive log-utility penalty at `loadRatio = 1` (`[0, ln(1.25)]`; `0` disables load attenuation). */
  readonly loadPenaltyScale: number;
  /** Utilization ratio at or below which load penalty is 0 (`[0, 0.95]`). */
  readonly loadKnee: number;
  /** Smooth knee curvature exponent (`[1, 4]`; `2` = C¹-smooth quadratic knee with zero derivative at knee). */
  readonly loadExponent: number;
  /** Enable prompt-size-bucketed TTFT scoring (`small` / `medium` / `large`). */
  readonly ttftSizeBuckets: boolean;
  /** Minimum qualifying samples in a size bucket before using bucket TTFT over overall TTFT (`[1, 1000]`). */
  readonly ttftBucketMinSamples: number;
  /** Enable per-model observed workload cache-read/write mix for effective pricing. */
  readonly observedWorkload: boolean;
  /** Minimum observed requests before blending observed workload into preset (`[1, 100_000]`). */
  readonly workloadMinRequests: number;
  /** Empirical-Bayes prior weight (requests) shrinking observed workload toward preset (`[0, 100_000]`). */
  readonly workloadPriorRequests: number;
}

/** Fail-closed defaults: every Layer-2 adaptive feature is off until explicitly enabled via `/ops/routing-policy`. */
export const DEFAULT_ADAPTIVE_ROUTING: AdaptiveRoutingPolicy = {
  softTailRatio: 0,
  softTailTauFactor: 0.5,
  softTailMaxPriceMultiple: ADAPTIVE_SOFT_TAIL_MAX_PRICE_MULTIPLE,
  loadPenaltyScale: 0,
  loadKnee: 0.6,
  loadExponent: 2,
  ttftSizeBuckets: false,
  ttftBucketMinSamples: 10,
  observedWorkload: false,
  workloadMinRequests: 50,
  workloadPriorRequests: 100,
};

/** Whether `a` equals `DEFAULT_ADAPTIVE_ROUTING` on every field (omitted from `routingPolicyDocument` for zero-downtime rollout). */
export function isDefaultAdaptiveRouting(a: AdaptiveRoutingPolicy | undefined): boolean {
  if (a === undefined) return true;
  const d = DEFAULT_ADAPTIVE_ROUTING;
  return (
    a.softTailRatio === d.softTailRatio &&
    a.softTailTauFactor === d.softTailTauFactor &&
    a.softTailMaxPriceMultiple === d.softTailMaxPriceMultiple &&
    a.loadPenaltyScale === d.loadPenaltyScale &&
    a.loadKnee === d.loadKnee &&
    a.loadExponent === d.loadExponent &&
    a.ttftSizeBuckets === d.ttftSizeBuckets &&
    a.ttftBucketMinSamples === d.ttftBucketMinSamples &&
    a.observedWorkload === d.observedWorkload &&
    a.workloadMinRequests === d.workloadMinRequests &&
    a.workloadPriorRequests === d.workloadPriorRequests
  );
}

/** Returns `policy.adaptive` when set, else `DEFAULT_ADAPTIVE_ROUTING`. */
export function adaptivePolicyOf(policy: { readonly adaptive?: AdaptiveRoutingPolicy }): AdaptiveRoutingPolicy {
  return policy.adaptive ?? DEFAULT_ADAPTIVE_ROUTING;
}

/**
 * Maps a request body size in bytes to its prompt-size TTFT bucket (total, monotone in `requestBytes`):
 * - `< 262_144` (< 256 KiB): `"small"`
 * - `262_144 .. 1_572_864` (256 KiB .. 1.5 MiB): `"medium"`
 * - `> 1_572_864` (> 1.5 MiB): `"large"`
 * Negative or non-finite values fail closed to `"small"`.
 */
export function ttftSizeBucketOf(requestBytes: number): TtftSizeBucket {
  if (!Number.isFinite(requestBytes) || requestBytes < TTFT_SIZE_SMALL_MAX_BYTES) return "small";
  if (requestBytes <= TTFT_SIZE_MEDIUM_MAX_BYTES) return "medium";
  return "large";
}

/** Finite decision input gating whether a route outside the core window enters the adaptive soft-tail. */
export interface AdaptiveSoftTailGateInput {
  /** True when `softTailRatio > 0` and `delta > 0`. */
  readonly enabled: boolean;
  /** True when the route is already in the core draw window (core routes never enter soft-tail). */
  readonly inCoreWindow: boolean;
  /** True when `delta < (lnMax - lnU) < delta * (1 + softTailRatio)`. */
  readonly withinUtilityTail: boolean;
  /** True when route customer cost sits within `softTailMaxPriceMultiple <= 1.25x` of the base-window anchor cost. */
  readonly withinPriceCap: boolean;
  /** True when the ranking feed is unavailable or effective availability meets `CONGESTION_MIN_AVAILABILITY` (0.80). */
  readonly meetsAvailabilityFloor: boolean;
  /** True when protocol/tier precedence admits the route (not translated under `nativeLed`, not standard under `acceleratedLed`). */
  readonly protocolEligible: boolean;
}

/**
 * Total finite soft-tail admission gate (table-verified against `specs/lean/GraySpecs/AdaptiveRouting.lean`).
 * Every safety guard must hold simultaneously: enabled, outside core window, strictly inside utility tail,
 * within the `<= 1.25x` price cap, meeting the `0.80` availability floor, and protocol/tier eligible.
 */
export function adaptiveSoftTailAllowed(input: AdaptiveSoftTailGateInput): boolean {
  return (
    input.enabled &&
    !input.inCoreWindow &&
    input.withinUtilityTail &&
    input.withinPriceCap &&
    input.meetsAvailabilityFloor &&
    input.protocolEligible
  );
}

/**
 * C⁰-continuous soft-tail draw weight for a route with log-utility deficit `deficit = lnMax - lnU > delta`:
 *   `w_tail(deficit) = exp(-delta / tau) * exp(-excess / tailTau) * (1 - excess / tailSpan)`
 * where `excess = deficit - delta`, `tailSpan = delta * softTailRatio`, `tailTau = tau * softTailTauFactor`.
 *
 * Boundary properties:
 * - At `deficit <= delta` (`excess <= 0`): matches core-window edge `exp(-delta / tau)` continuously.
 * - At `deficit >= delta * (1 + softTailRatio)` (`excess >= tailSpan`): equals exact `0` continuously.
 * - Strictly monotone decreasing across `(delta, delta * (1 + softTailRatio))`.
 */
export function softTailWeight(
  deficit: number,
  delta: number,
  tau: number,
  policy: Pick<AdaptiveRoutingPolicy, "softTailRatio" | "softTailTauFactor">,
): number {
  if (!Number.isFinite(deficit) || !Number.isFinite(delta) || !Number.isFinite(tau)) return 0;
  if (policy.softTailRatio <= 0 || delta <= 0 || tau <= 0 || policy.softTailTauFactor <= 0) return 0;
  const tailSpan = delta * policy.softTailRatio;
  const excess = deficit - delta;
  if (excess <= 0) return Math.exp(-delta / tau);
  if (excess >= tailSpan) return 0;
  const tailTau = tau * policy.softTailTauFactor;
  return Math.exp(-delta / tau) * Math.exp(-excess / tailTau) * (1 - excess / tailSpan);
}

/** Maximum customer workload cost (USD) a soft-tail route may have against base-window anchor cost `anchorCost`. */
export function softTailPriceCapFor(anchorCost: number, maxMultiple: number, costFloorUsd: number, boundarySlack: number): number {
  const clamped = Math.max(1, Math.min(ADAPTIVE_SOFT_TAIL_MAX_PRICE_MULTIPLE, Number.isFinite(maxMultiple) ? maxMultiple : 1));
  return Math.max(anchorCost, costFloorUsd) * clamped * (1 + boundarySlack);
}

/** Whether `routeCost` sits within the `<= 1.25x` soft-tail price cap anchored at `anchorCost` (fail-closed on non-finite). */
export function withinSoftTailPriceCap(
  routeCost: number,
  anchorCost: number,
  maxMultiple: number,
  costFloorUsd: number,
  boundarySlack: number,
): boolean {
  if (!Number.isFinite(routeCost) || !Number.isFinite(anchorCost)) return false;
  return routeCost <= softTailPriceCapFor(anchorCost, maxMultiple, costFloorUsd, boundarySlack);
}

/**
 * Whether continuous load-adaptive attenuation is active for a candidate group (zero penalty when disabled or when
 * every candidate's utilization ratio sits at or below `loadKnee`).
 */
export function adaptiveLoadActive(loadPenaltyScale: number, maxLoadRatio: number, loadKnee: number): boolean {
  if (!Number.isFinite(loadPenaltyScale) || !Number.isFinite(maxLoadRatio) || !Number.isFinite(loadKnee)) return false;
  return loadPenaltyScale > 0 && maxLoadRatio > loadKnee;
}

/**
 * Continuous C¹-smooth (for `loadExponent >= 2`) knee-threshold load-ratio penalty in `[0, ADAPTIVE_LOAD_PENALTY_MAX]`:
 *   `0` for `u <= knee`,
 *   `min(ln(1.25), scale * ((min(1, u) - knee) / (1 - knee)) ^ exponent)` for `u > knee`.
 * Zero derivative at `u = knee` prevents threshold chatter; strict monotonicity above `knee` ensures a unique,
 * oscillation-free Wardrop equilibrium across parallel routes.
 */
export function loadAdaptivePenalty(
  loadRatio: number,
  policy: Pick<AdaptiveRoutingPolicy, "loadPenaltyScale" | "loadKnee" | "loadExponent">,
): number {
  if (!Number.isFinite(loadRatio) || !Number.isFinite(policy.loadPenaltyScale) || policy.loadPenaltyScale <= 0) return 0;
  const knee = Number.isFinite(policy.loadKnee) ? Math.max(0, Math.min(ADAPTIVE_LOAD_KNEE_MAX, policy.loadKnee)) : 0.6;
  const u = Math.max(0, Math.min(1, loadRatio));
  if (u <= knee) return 0;
  const exp = Number.isFinite(policy.loadExponent) ? Math.max(ADAPTIVE_LOAD_EXPONENT_MIN, Math.min(ADAPTIVE_LOAD_EXPONENT_MAX, policy.loadExponent)) : 2;
  const normalized = (u - knee) / (1 - knee);
  const scale = Math.min(ADAPTIVE_LOAD_PENALTY_MAX, policy.loadPenaltyScale);
  return Math.min(ADAPTIVE_LOAD_PENALTY_MAX, scale * Math.pow(normalized, exp));
}

/**
 * Joint cap on pre-dial decline penalty + live concurrency load penalty: both signals are additive up to
 * `ADAPTIVE_LOAD_PENALTY_MAX = ln(1.25)`, so combined pressure never pushes traffic past the 1.25x price envelope.
 */
export function combinedPressurePenalty(declinePenalty: number, loadPenalty: number): number {
  const d = Number.isFinite(declinePenalty) && declinePenalty > 0 ? declinePenalty : 0;
  const l = Number.isFinite(loadPenalty) && loadPenalty > 0 ? loadPenalty : 0;
  return Math.min(ADAPTIVE_LOAD_PENALTY_MAX, d + l);
}

/** Integer basis-point counterpart of `combinedPressurePenalty`, proved bounded in `AdaptiveRouting.lean`. */
export function combinedPressurePenaltyBps(declinePenaltyBps: number, loadPenaltyBps: number): number {
  const d = Number.isFinite(declinePenaltyBps) && declinePenaltyBps > 0 ? Math.floor(declinePenaltyBps) : 0;
  const l = Number.isFinite(loadPenaltyBps) && loadPenaltyBps > 0 ? Math.floor(loadPenaltyBps) : 0;
  return Math.min(ADAPTIVE_LOAD_PENALTY_MAX_BPS, d + l);
}

/** Rolling observed token totals for a model (from `route_usage_hours`), used for real-workload effective pricing. */
export interface ObservedWorkloadTotals {
  readonly requests: number;
  /** Total billed input tokens (includes `cacheReadTokens` and `cacheWriteTokens`, matching `route_usage_hours`). */
  readonly inputTokens: number;
  readonly cacheReadTokens: number;
  readonly cacheWriteTokens: number;
  readonly outputTokens: number;
}

/** Per-model observed workload as carried in a snapshot (`SnapshotRouting.observedWorkloads`). */
export interface ModelObservedWorkload extends ObservedWorkloadTotals {
  readonly model: string;
}

/** Workload parameters used by `workloadCost`, with optional `cacheWriteRatio` (0/absent for preset/legacy workloads). */
export interface AdaptiveWorkloadShape {
  readonly avgInputTokens: number;
  readonly avgOutputTokens: number;
  readonly cacheHitRatio: number;
  readonly cacheWriteRatio?: number;
}

/** Result of resolving effective workload for a model/request (`resolveEffectiveWorkload`). */
export interface ResolvedWorkload {
  readonly workload: AdaptiveWorkloadShape;
  readonly source: WorkloadSource;
  /** Empirical-Bayes shrinkage weight in `[0, 1]` placed on observed totals (`0` for `"request"` or `"preset"`). */
  readonly weight: number;
  readonly observedRequests: number;
}

/** Finite decision input determining the effective workload source (table-verified in `AdaptiveRouting.lean`). */
export interface WorkloadSourceInput {
  readonly explicitRequestWorkload: boolean;
  readonly adaptiveEnabled: boolean;
  readonly hasObserved: boolean;
  readonly requests: number;
  readonly minRequests: number;
  readonly priorRequests: number;
}

/** Total finite decision function selecting the workload source (customer explicit workload always takes precedence). */
export function workloadSourceOf(input: WorkloadSourceInput): WorkloadSource {
  if (input.explicitRequestWorkload) return "request";
  if (!input.adaptiveEnabled || !input.hasObserved || input.requests < input.minRequests) return "preset";
  return input.priorRequests <= 0 ? "observed" : "blended";
}

function clamp01(x: number): number {
  if (!Number.isFinite(x) || x <= 0) return 0;
  return x >= 1 ? 1 : x;
}

/**
 * Resolves effective workload for utility pricing with empirical-Bayes shrinkage:
 * - Explicit customer `routing.workload` always wins (`source: "request"`).
 * - When `policy.observedWorkload` is false, `observed` is absent/empty, or `observed.requests < workloadMinRequests`,
 *   returns `presetWorkload` unchanged (`source: "preset"`).
 * - Otherwise blends observed per-request averages and cache read/write ratios toward `presetWorkload` with weight
 *   `w = n / (n + prior)` (`source: "observed"` when `prior === 0`, else `"blended"`), clamping ratios so
 *   `0 <= cacheHitRatio`, `0 <= cacheWriteRatio`, and `cacheHitRatio + cacheWriteRatio <= 1`.
 */
export function resolveEffectiveWorkload(
  presetWorkload: AdaptiveWorkloadShape,
  observed: ObservedWorkloadTotals | null | undefined,
  policy: Pick<AdaptiveRoutingPolicy, "observedWorkload" | "workloadMinRequests" | "workloadPriorRequests">,
  explicitRequestWorkload = false,
): ResolvedWorkload {
  const validObserved =
    observed !== null &&
    observed !== undefined &&
    Number.isFinite(observed.requests) &&
    observed.requests > 0 &&
    Number.isFinite(observed.inputTokens) &&
    observed.inputTokens >= 0 &&
    Number.isFinite(observed.outputTokens) &&
    observed.outputTokens >= 0 &&
    observed.inputTokens + observed.outputTokens > 0;
  const requests = validObserved ? observed.requests : 0;
  const source = workloadSourceOf({
    explicitRequestWorkload,
    adaptiveEnabled: policy.observedWorkload,
    hasObserved: validObserved,
    requests,
    minRequests: policy.workloadMinRequests,
    priorRequests: policy.workloadPriorRequests,
  });
  if (source === "request" || source === "preset") {
    return { workload: presetWorkload, source, weight: 0, observedRequests: requests };
  }
  const obs = observed!;
  const obsAvgIn = obs.inputTokens / requests;
  const obsAvgOut = obs.outputTokens / requests;
  const obsReadRatio = obs.inputTokens > 0 ? clamp01(Math.max(0, obs.cacheReadTokens) / obs.inputTokens) : 0;
  const obsWriteRatio =
    obs.inputTokens > 0 ? Math.min(1 - obsReadRatio, clamp01(Math.max(0, obs.cacheWriteTokens) / obs.inputTokens)) : 0;
  const prior = Math.max(0, policy.workloadPriorRequests);
  const w = source === "observed" ? 1 : requests / (requests + prior);
  const avgInputTokens = w * obsAvgIn + (1 - w) * presetWorkload.avgInputTokens;
  const avgOutputTokens = w * obsAvgOut + (1 - w) * presetWorkload.avgOutputTokens;
  const cacheHitRatio = clamp01(w * obsReadRatio + (1 - w) * presetWorkload.cacheHitRatio);
  const presetWrite = clamp01(presetWorkload.cacheWriteRatio ?? 0);
  const cacheWriteRatio = Math.min(1 - cacheHitRatio, clamp01(w * obsWriteRatio + (1 - w) * presetWrite));
  return {
    workload: {
      avgInputTokens,
      avgOutputTokens,
      cacheHitRatio,
      ...(cacheWriteRatio > 0 ? { cacheWriteRatio } : {}),
    },
    source,
    weight: w,
    observedRequests: requests,
  };
}
