/**
 * The r17 utility routing contract (docs/utility-routing.md): the shapes every lane builds to. Types and defaults only;
 * the functions live in their modules (params.ts, utility.ts, record.ts, session.ts, policy.ts). A change here is a
 * contract change: the lead makes it on the integration branch.
 *
 * Mirrored by crates/gray-gateway/src/utility_types.rs; the server is the reference.
 */
import type { BufferedFigures, BufferedPoint } from "../../perf-metrics/src/buffered.ts";
import type { DecodeTokensPerSecond } from "../../perf-metrics/src/facts.ts";
import type { AdaptiveRankReason, AdaptiveRoutingPolicy, ObservedWorkloadTotals, TtftBasisSource, TtftSizeBucket, WorkloadSource } from "./adaptive.ts";
import { STANDARD_WORKLOAD } from "./price-band.ts";

/** The four presets of the routing parameter design (appendix A). */
export type Preset = "interactive" | "autonomous" | "standard" | "flex";
export const PRESETS: readonly Preset[] = ["interactive", "autonomous", "standard", "flex"];

/** A TTFT percentile the formula or a constraint names. */
export type TtftPercentile = "p50" | "p90" | "p99";
export const TTFT_PERCENTILES: readonly TtftPercentile[] = ["p50", "p90", "p99"];

/**
 * What the customer asked the eligible candidates to be ordered by (`RequestedSort`). Since r17
 * (docs/utility-routing.md) every request is ordered by the utility formula, and a `sort` still sent is accepted
 * whatever it holds and ignored (`ignoredSort`): the request log records one of these when it names one, nothing
 * orders or admits by it.
 */
export type RequestedSort = "balanced" | "latency" | "throughput" | "price";
export const REQUESTED_SORTS = ["balanced", "latency", "throughput", "price"] as const satisfies readonly RequestedSort[];

/** Whether a request may return to the endpoint that last served the same cache prefix (`AffinityMode`). */
export type AffinityMode = "auto" | "off";
export const AFFINITY_MODES = ["auto", "off"] as const satisfies readonly AffinityMode[];

/** A request's routing parameters as it states them (appendix A), every member optional; `parseRoutingRequest` reads it. */
export interface RoutingRequest {
  readonly preset?: Preset;
  readonly throughput?: { readonly pay_for_2x?: number; readonly max_useful_tps?: number | null };
  readonly ttft?: { readonly pay_for_half?: number; readonly percentile?: TtftPercentile };
  readonly require?: {
    readonly min_availability?: number;
    readonly max_ttft_ms?: { readonly p50?: number; readonly p90?: number; readonly p99?: number };
    readonly min_tps?: { readonly p50: number };
    readonly min_context_tokens?: number;
  };
  readonly max_price_multiple?: number;
  readonly workload?: { readonly avg_input_tokens?: number; readonly avg_output_tokens?: number; readonly cache_hit_ratio?: number };
  readonly failure_cost_usd?: number;
}

/** A preset's values (the routing policy holds the four). */
export interface PresetValues {
  readonly payFor2x: number;
  readonly maxUsefulTps: number | null;
  readonly payForHalf: number;
  readonly ttftPercentile: TtftPercentile;
  readonly minAvailability: number | null;
  readonly workload: Workload;
  readonly failureCostUsd: number;
}

export interface Workload {
  readonly avgInputTokens: number;
  readonly avgOutputTokens: number;
  readonly cacheHitRatio: number;
  /** Optional fraction of input tokens billed at `cacheWrite` (`[0, 1 - cacheHitRatio]`); absent/0 for preset/legacy workloads. */
  readonly cacheWriteRatio?: number;
}

/** A request's resolved parameters: request > preset > the policy's `standard` (`resolveRoutingParams`). */
export interface RoutingParams {
  readonly preset: Preset;
  /** The request stated a preset or at least one member. */
  readonly explicit: boolean;
  /** log2(pay_for_2x), log2(pay_for_half). */
  readonly alpha: number;
  readonly beta: number;
  readonly maxUsefulTps: number | null;
  readonly ttftPercentile: TtftPercentile;
  readonly minAvailability: number | null;
  readonly maxTtftMs: { readonly p50?: number; readonly p90?: number; readonly p99?: number };
  readonly minTps: number | null;
  readonly minContextTokens: number | null;
  readonly maxPriceMultiple: number | null;
  readonly workload: Workload;
  readonly failureCostUsd: number;
}

/** The record parameters an endpoint root uses (docs "Parameters at the root"); version 0: the code's defaults. */
export interface RecordParams {
  readonly version: number;
  readonly halfLifeTtftMs: number;
  readonly halfLifeTpsMs: number;
  readonly halfLifeAvailMs: number;
  readonly floorTtft: number;
  readonly floorTps: number;
  readonly floorAvail: number;
  readonly maxRateTps: number;
  readonly unmeasuredInflight: number;
  readonly threshold: number;
}

export const DEFAULT_RECORD_PARAMS: RecordParams = {
  version: 0,
  halfLifeTtftMs: 3_600_000,
  halfLifeTpsMs: 3_600_000,
  halfLifeAvailMs: 86_400_000,
  floorTtft: 50,
  floorTps: 50,
  floorAvail: 0,
  maxRateTps: 5000,
  unmeasuredInflight: 20,
  threshold: 50,
};

/**
 * The half-life of a throughput group's weight below its floor (`floorTps`), once the group has counted `floorTps`
 * samples in all: 12 h, beside `halfLifeTpsMs` (1 h). Above the floor the group decays by the 1 h half-life and never
 * below the floor in one merge; below it, it decays by this one, so an old speed is no longer held at the floor's weight
 * for as long as samples keep coming: a route whose samples come hours apart reads its recent ones within days, while
 * a merge whose decayed weight stays at or above the floor (dense traffic) is the 1 h decay alone, as before. A constant,
 * not a record parameter: the configure wire and the stored record do not carry it.
 */
export const TPS_FLOOR_HALF_LIFE_MS = 43_200_000;

/**
 * The least weight that decay below the floor leaves a throughput group: 3 samples (or the group's weight, if less).
 * Without it a group idle for a week decays to almost nothing, and the next sample alone, however short, becomes the
 * route's speed (5 tokens in 2 ms would read 2,500 tok/s); with it that sample counts against 3 samples of the old speed
 * until normal samples come. Dense traffic never reaches it (it acts below the floor only).
 */
export const TPS_FLOOR_MIN_WEIGHT = 3;

/**
 * The half-life of a TTFT group's weight below its floor (`floorTtft`), once the group has counted `floorTtft` samples
 * in all: 12 h, beside `halfLifeTtftMs` (1 h), symmetric with `TPS_FLOOR_HALF_LIFE_MS`. Above the floor the group decays
 * by the 1 h half-life and never below the floor in one merge; below it, it decays by this one, so a stale TTFT
 * histogram on a sparse or paused route fades instead of remaining pinned at weight 50 while dense traffic stays on the
 * 1 h decay alone, bit for bit. A constant, not a record parameter: the configure wire and the stored record do not
 * carry it.
 */
export const TTFT_FLOOR_HALF_LIFE_MS = 43_200_000;

/**
 * The least weight that decay below the floor leaves a TTFT group: 3 samples (or the group's weight, if less), symmetric
 * with `TPS_FLOOR_MIN_WEIGHT`. Without it a route idle for days decays to almost nothing and one outlier sample alone
 * becomes its p50 and p90; with it that sample weighs against 3 samples of the prior histogram until normal samples
 * arrive. Dense traffic never reaches it (it acts below the floor only).
 */
export const TTFT_FLOOR_MIN_WEIGHT = 3;

/** The operator's routing policy as the snapshot carries it (docs "Configuration"); version 0: no row, the defaults. */
export interface RoutingPolicy {
  readonly version: number;
  /** Δ (natural log units). */
  readonly delta: number;
  /** τ; null: Δ / 2. */
  readonly tau: number | null;
  readonly unselectedShare: number;
  /**
   * κ, what a failed attempt costs as a multiple of the route's own workload cost (docs "Score"): the score reads
   * `c_workload × (1 + κ × (1 − A) / A)`. 0: failures cost only the preset's `failureCostUsd`.
   */
  readonly failureCostKappa: number;
  readonly sessionIdleMs: number;
  readonly start: StartRules;
  readonly record: Omit<RecordParams, "version" | "threshold">;
  readonly presets: Readonly<Record<Preset, PresetValues>>;
  /** Operator overrides of the reference price, by model, in micro-USD per million tokens. */
  readonly referencePrices: Readonly<Record<string, ReferencePriceValues>>;
  /**
   * The operator's preference weights (docs "Score", `route_preference`), by endpoint id or supplier (operator) id, each
   * with weights per model if it states them (`routePreferenceOf` resolves a route's). `ln w` is added to the route's
   * score while the entry has not expired (`expiresAtMs`). Each weight is within `ROUTE_PREFERENCE_BOUNDS`.
   */
  readonly routePreference: Readonly<Record<string, RoutePreference>>;
  /** How far a preset's own availability floor widens within the band (`relaxedFloor` and `presetBandFloor`). */
  readonly relaxedFloor: RelaxedFloorRule;
  /** Optional live-tunable Layer-2 load-adaptive calibration parameters (`adaptive.ts`); absent means `DEFAULT_ADAPTIVE_ROUTING` (all off). */
  readonly adaptive?: AdaptiveRoutingPolicy;
}

/**
 * The preset availability floor band (docs "Constraints and the price cap"): when `band > 0`, routes within `band`
 * below the highest availability among candidates passing every other check (never below `min`) are admitted under the
 * preset's own floor without requiring a manual `route_preference`; when no route meets the preset floor at all, the
 * floor relaxes by the same band while keeping the best route. A floor stated explicitly by the request is never widened.
 */
export interface RelaxedFloorRule {
  /** Availability below the best route's that still keeps a route; [0, 0.5]. */
  readonly band: number;
  /** The lowest the band reaches; [0, 1]. A best route below it is still kept, alone with its ties. */
  readonly min: number;
}

/**
 * What `route_preference` states of one endpoint or supplier: its weight for every model (null: none stated), per-model
 * weights, and when it expires (`expiresAtMs`, UTC epoch ms; null when no expiry was stated in a legacy document).
 */
export interface RoutePreference {
  readonly weight: number | null;
  readonly models: Readonly<Record<string, number>>;
  readonly expiresAtMs?: number | null;
}

/** The least and the most a route preference weight may be (`route_preference`). */
export const ROUTE_PREFERENCE_BOUNDS: readonly [least: number, most: number] = [0.25, 4];

/** Maximum TTL allowed when publishing a manual `route_preference` entry (14 days). */
export const MAX_ROUTE_PREFERENCE_TTL_MS = 14 * 86_400_000;

/**
 * The most an explored outside-W route may cost the customer, as a multiple of the drawn in-W route's workload cost
 * (2026-12-22, 1.25x; 1.05x from 2026-12-17). At a 5% share the average request costs at most 1.25% more. The same
 * multiple as congestion spillover's (`CONGESTION_MAX_PRICE_MULTIPLE`), and apart from the 1.5x failover price guard
 * (`DEFAULT_PRICE_OVERFLOW_MULTIPLE`), which still filters the candidates first.
 */
export const EXPLORE_MAX_PRICE_MULTIPLE = 1.25;

/**
 * The least effective availability an outside-`W_base` route needs to enter the congestion spillover pool while the
 * ranking feed is available. Exploration has no such floor since 2026-12-22: a failing route's record is what
 * exploration refreshes, and its circuit already keeps an outage out.
 */
export const CONGESTION_MIN_AVAILABILITY = 0.8;

/** Route tiers admitted by `service_tier: "priority"` (handle-free dedicated priority routing). */
export const PRIORITY_ROUTE_TIERS = ["fast", "priority"] as const;
export type PriorityRouteTier = (typeof PRIORITY_ROUTE_TIERS)[number];

/** Route tiers admitted by the `:nitro` model suffix (handle-free throughput-first routing). */
export const NITRO_ROUTE_TIERS = ["fast", "priority", "turbo"] as const;
export type NitroRouteTier = (typeof NITRO_ROUTE_TIERS)[number];

/** Whether `tier` is admitted by `service_tier: "priority"` (`"fast"` or `"priority"`). */
export function isPriorityRouteTier(tier: string | null | undefined): tier is PriorityRouteTier {
  return tier === "fast" || tier === "priority";
}

/** Whether `tier` is admitted by `:nitro` (`"fast"`, `"priority"`, or `"turbo"`). */
export function isNitroRouteTier(tier: string | null | undefined): tier is NitroRouteTier {
  return tier === "fast" || tier === "priority" || tier === "turbo";
}

/**
 * Closeness bounds gating when `:nitro` lets accelerated routes lead the draw window ahead of standard routes:
 * - Availability must be at least `NITRO_LEAD_MIN_AVAILABILITY` (`0.8`, matching `CONGESTION_MIN_AVAILABILITY`)
 *   and within `NITRO_LEAD_AVAIL_BAND` (`0.05`, 5 percentage points) of the best standard route's availability.
 * - Once an accelerated route has its own measured or buffered-estimated throughput (`source.tps` is `"own"` or
 *   `"estimated"`), its throughput must be at least `NITRO_LEAD_TPS_MIN_RATIO` (`0.9`) of the best standard
 *   route's throughput. Cold-start accelerated routes (`source.tps` `"start"` or `"fixed"`) still lead while
 *   availability is healthy so new accelerated supply gathers samples.
 * When no accelerated route satisfies both bounds, all candidates rank together by `lnNitroUtility`.
 */
export const NITRO_LEAD_MIN_AVAILABILITY = CONGESTION_MIN_AVAILABILITY;
export const NITRO_LEAD_AVAIL_BAND = 0.05;
export const NITRO_LEAD_TPS_MIN_RATIO = 0.9;
/** Minimum failure-cost kappa applied in `lnNitroUtility` so degraded routes cannot outrank healthy standard supply on raw TPS alone. */
export const NITRO_MIN_FAILURE_KAPPA = 4;

/**
 * Minimum utility-equivalent savings required for a cross-protocol translated route to outrank a native route
 * (2026-12-21, 3%): when a native route's utility is within 3% of (or better than) the best translated route,
 * native leads 100% of the draw window so requests skip translation CPU and heap overhead on near-ties.
 */
export const TRANSLATION_NATIVE_SAVINGS_THRESHOLD = 0.03;

/**
 * Natural-log utility penalty subtracted from cross-protocol translated routes whenever both native and translated
 * candidates compete in the same pool (`-ln(1 - 0.03)`). At equal speed and availability, a translated route priced
 * at `0.97 * c_native` ties native (native wins); anything strictly cheaper (`< 0.97 * c_native`) beats native.
 */
export const TRANSLATION_PENALTY_LN_U = -Math.log(1 - TRANSLATION_NATIVE_SAVINGS_THRESHOLD);

/**
 * Candidate reason recorded on `routing_candidates[].reasons` (`gray.requests_v2.routing_candidates`) whenever a
 * ranked candidate route serves on an upstream protocol different from the client request protocol (PR #3242,
 * 2026-12-21).
 */
export const TRANSLATED_CANDIDATE_REASON = "translated" as const;

export interface StartRules {
  readonly discount: number;
  readonly quantile: number;
  readonly threshold: number;
  readonly thresholdP99: number;
  readonly priorRecords: number;
  readonly priorFailures: number;
  readonly fixed: { readonly ttftP50Ms: number; readonly ttftP90Ms: number; readonly ttftP99Ms: number; readonly tps: number };
}

export interface ReferencePriceValues {
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number | null;
}

/** A model's reference price as the snapshot carries it, micro-USD per million tokens, without the platform fee. */
export interface ReferencePrice extends ReferencePriceValues {
  readonly model: string;
  readonly source: "catalog" | "override";
}

/** Provenance of a strictly first-party official reference price (never market `pricing_raw`). */
export const OFFICIAL_REFERENCE_PRICE_SOURCES = ["override", "openrouter_1p_top", "openrouter_1p_endpoint"] as const;
export type OfficialReferencePriceSource = (typeof OFFICIAL_REFERENCE_PRICE_SOURCES)[number];

/** Long-context tier rates for a model's first-party official API price (micro-USD per million tokens, without Gray's platform fee). */
export interface OfficialReferencePriceLongContext {
  readonly thresholdInputTokens: number;
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number | null;
  readonly cacheWrite: number | null;
  readonly cacheWrite1h?: number | null;
}

/** First-party official API price values (micro-USD per million tokens, without Gray's platform fee) with freshness timestamp. */
export interface OfficialReferencePriceValues extends ReferencePriceValues {
  readonly cacheWrite?: number | null;
  readonly cacheWrite1h?: number | null;
  readonly longContext?: OfficialReferencePriceLongContext | null;
  readonly source: OfficialReferencePriceSource;
  /** Unix epoch milliseconds when this official price was recorded or verified. */
  readonly asOfMs: number;
}

/** A model's first-party official API price as the snapshot carries it (OD-270 Option C, 2026-12-19). */
export interface OfficialReferencePrice extends OfficialReferencePriceValues {
  readonly model: string;
}

/** What a gateway snapshot holds for routing (`GatewaySnapshot.routing`). */
export interface GatewayRouting {
  readonly policy: RoutingPolicy;
  /** The routed models' reference prices, by model; a model absent has none (no catalog price, a dynamic one, no override). */
  readonly referencePrices: ReadonlyMap<string, ReferencePrice>;
  /**
   * First-party official API prices for Option C cross-protocol anchoring, by model.
   * Absent on pre-upgrade snapshots or when no routed model has a verified 1P official price (fail closed).
   */
  readonly officialPrices?: ReadonlyMap<string, OfficialReferencePrice>;
  /**
   * Optional rolling per-model observed workload totals (from `route_usage_hours`), keyed by model.
   * Read only when `policy.adaptive.observedWorkload` is enabled and request omits an explicit `routing.workload`.
   */
  readonly observedWorkloads?: ReadonlyMap<string, ObservedWorkloadTotals>;
}

export const DEFAULT_PRESETS: Readonly<Record<Preset, PresetValues>> = {
  interactive: { payFor2x: 1.5, maxUsefulTps: 30, payForHalf: 2, ttftPercentile: "p90", minAvailability: 0.995, workload: { avgInputTokens: 10_000, avgOutputTokens: 300, cacheHitRatio: 0.4 }, failureCostUsd: 0 },
  autonomous: { payFor2x: 3, maxUsefulTps: null, payForHalf: 1.5, ttftPercentile: "p50", minAvailability: null, workload: { avgInputTokens: 70_000, avgOutputTokens: 400, cacheHitRatio: 0.9 }, failureCostUsd: 0 },
  standard: { payFor2x: 1.2, maxUsefulTps: null, payForHalf: 1.2, ttftPercentile: "p50", minAvailability: null, workload: STANDARD_WORKLOAD, failureCostUsd: 0 },
  flex: { payFor2x: 1, maxUsefulTps: null, payForHalf: 1, ttftPercentile: "p50", minAvailability: null, workload: STANDARD_WORKLOAD, failureCostUsd: 0 },
};

export const DEFAULT_ROUTING_POLICY: RoutingPolicy = {
  version: 0,
  delta: Math.log(1.05),
  tau: null,
  unselectedShare: 0,
  failureCostKappa: 0,
  sessionIdleMs: 600_000,
  start: { discount: 1, quantile: 0.5, threshold: 50, thresholdP99: 200, priorRecords: 200, priorFailures: 1, fixed: { ttftP50Ms: 1000, ttftP90Ms: 2000, ttftP99Ms: 4000, tps: 30 } },
  record: { halfLifeTtftMs: 3_600_000, halfLifeTpsMs: 3_600_000, halfLifeAvailMs: 86_400_000, floorTtft: 50, floorTps: 50, floorAvail: 0, maxRateTps: 5000, unmeasuredInflight: 20 },
  presets: DEFAULT_PRESETS,
  referencePrices: {},
  routePreference: {},
  relaxedFloor: { band: 0, min: 0.9 },
};

/** Per-prompt-size-bucket decayed TTFT histogram stored inside `LongRecord.ttftBySize`. */
export interface TtftBucketRecord {
  readonly buckets: readonly (readonly [bucket: number, weight: number])[];
  readonly at: number | null;
  readonly count: number;
}

/** Per-prompt-size-bucket TTFT histograms on a `LongRecord`; keys omitted until samples arrive for that bucket. */
export type TtftBySizeRecord = Partial<Record<TtftSizeBucket, TtftBucketRecord>>;

/** Per-prompt-size-bucket TTFT increments carried on a `RecordDelta`. */
export type TtftBySizeDelta = Partial<Record<TtftSizeBucket, readonly (readonly [bucket: number, count: number])[]>>;

/** Per-prompt-size-bucket TTFT quantiles carried on a `RecordSummary` / `ScoringSummary`. */
export interface TtftBucketSummary {
  readonly p50: number | null;
  readonly p90: number | null;
  readonly p99: number | null;
  readonly count: number;
  /** Last bucket merge time when `avail.at` outran this bucket past `STALE_TTFT_MS` (symmetric with `ttftAt`). */
  readonly at?: number;
  /** Set while this bucket is in post-reset warmup (`count >= STALE_RESET_MIN_WEIGHT`, weight `< STALE_RESET_MIN_WEIGHT`). */
  readonly warming?: true;
}

/** Per-prompt-size-bucket TTFT summaries carried on `RecordSummary` / `ScoringSummary`. */
export type TtftBySizeSummary = Partial<Record<TtftSizeBucket, TtftBucketSummary>>;

/** The long record of one route (one endpoint root: endpoint + model + protocol), docs "The long record". */
export interface LongRecord {
  readonly v: 1;
  readonly params: number;
  readonly avail: { readonly s: number; readonly f: number; readonly at: number | null };
  readonly tps: { readonly tokens: number; readonly decodeMs: number; readonly n: number; readonly at: number | null };
  /** Decayed weight per bucket (`route_speed_bucket_v1` numbers), ascending, no zero weights. */
  readonly ttft: { readonly buckets: readonly (readonly [bucket: number, weight: number])[]; readonly at: number | null };
  readonly ttftCount: number;
  readonly tpsCount: number;
  /** The buffered estimate's window and what was published from it (r26, docs "The buffered estimate"); absent until the route's first buffered point. */
  readonly est?: RecordEstimation;
  /** Optional prompt-size-bucketed TTFT histograms (`small` / `medium` / `large`); omitted when no sized samples arrived. */
  readonly ttftBySize?: TtftBySizeRecord;
}

/**
 * The coarse state of a buffered estimate's p50/p90 pair, as the estimator says it (@gray/perf-metrics
 * `BufferedFigures.ttftState`): published, too few points, or enough points that give no reliable pair.
 */
export type EstimateState = BufferedFigures["ttftState"];

/**
 * The buffered estimate in a long record (r26): the route's latest buffered points (`points`, oldest first, at most
 * @gray/perf-metrics `BUFFERED.window`), the points ever accepted (`n`, the evicted ones too), the root time of the last
 * accepted merge (`at`), and what was published from the window: its revision and figures (@gray/perf-metrics
 * `BufferedFigures`). Each change of the figures or the state is the next revision (`reviseEstimate`), so the summary is
 * read from the record alone and a record on disk says what was shown from it.
 */
export interface RecordEstimation extends BufferedFigures {
  readonly n: number;
  readonly rev: number;
  readonly at: number;
  readonly points: readonly BufferedPoint[];
}

/** What attempts add to a record (a shard's increments between reports; one attempt's on the server). */
export interface RecordDelta {
  readonly s: number;
  readonly f: number;
  readonly tokens: number;
  readonly decodeMs: number;
  readonly n: number;
  readonly ttft: readonly (readonly [bucket: number, count: number])[];
  /** Optional prompt-size-bucketed TTFT increments; omitted when no attempt carried `requestBytes`. */
  readonly ttftBySize?: TtftBySizeDelta;
}

/**
 * A record as the root pushes it and the feed carries it (the transport shape): the decode totals stay in it, so the
 * readers that merge or compare records (the collector, the replicas, the conformance replays) have them. The formula
 * reads a `ScoringSummary` instead.
 */
export interface RecordSummary {
  readonly s: number;
  readonly f: number;
  readonly tokens: number;
  readonly decodeMs: number;
  readonly ttftP50: number | null;
  readonly ttftP90: number | null;
  readonly ttftP99: number | null;
  readonly ttftCount: number;
  readonly tpsCount: number;
  readonly at: number | null;
  /** The buffered estimate (r24): absent before the route's first buffered point and from a root of an earlier release. */
  readonly est?: SummaryEstimate;
  /**
   * Last TTFT merge time when `avail.at` has advanced more than `STALE_TTFT_MS` past `ttft.at` (e.g. non-TTFT model
   * checks or failures keeping `at` fresh while TTFT is stale). Absent when TTFT is fresh or withheld, so peer-gated
   * expiry (`expireStaleMetrics`) can expire stale TTFT when an active peer exists without collapsing all-stale models.
   */
  readonly ttftAt?: number;
  /**
   * Last throughput merge time when `avail.at` has advanced more than `STALE_TPS_MS` past `tps.at` without streamed
   * TTFT samples outrunning `tps.at`. Absent when TPS is fresh or withheld, allowing peer-gated expiry without
   * collapsing all-stale models.
   */
  readonly tpsAt?: number;
  /**
   * Set when a previously warm route (`ttftCount >= STALE_RESET_MIN_WEIGHT`) reset its stale TTFT histogram after a
   * `> STALE_TTFT_MS` gap and has accumulated fewer than `STALE_RESET_MIN_WEIGHT` fresh samples. Absent otherwise.
   * Treated as non-fresh by `expireStaleMetrics` so a single outlier cannot dictate latency when an active peer exists,
   * while still allowing a single-route or all-stale model to keep its fresh sample without deadlocking on `fixed`.
   */
  readonly ttftWarming?: true;
  /** Symmetric post-reset warmup tag for throughput (`tpsCount >= STALE_RESET_MIN_WEIGHT`, fresh `tps.n < 4`). */
  readonly tpsWarming?: true;
  /** Optional prompt-size-bucketed TTFT quantiles (`small` / `medium` / `large`); omitted when absent. */
  readonly ttftBySize?: TtftBySizeSummary;
  /** Optional live utilization ratio `inFlight / maxConcurrency` in `[0, 1]`; omitted when unknown. */
  readonly loadRatio?: number;
}

/**
 * What the utility formula reads of a route's record (docs "Effective metrics"): the summary's counts, TTFT
 * percentiles, merge time and buffered estimate, and its measured decode speed made once where the record was read
 * (`Ranker.scoringSummary`: a `streamedText` figure of its own record, or the feed adapter's of a fed one). No decode
 * totals: nothing that scores a route can make a speed of its own from them.
 */
export type ScoringSummary = Pick<RecordSummary, "s" | "f" | "ttftP50" | "ttftP90" | "ttftP99" | "ttftCount" | "tpsCount" | "at" | "est" | "ttftAt" | "tpsAt" | "ttftWarming" | "tpsWarming" | "ttftBySize" | "loadRatio"> & {
  readonly measuredTps: DecodeTokensPerSecond | null;
};

/**
 * A route's buffered estimate as the gateways read it (r26): the points ever accepted, the revision, and the figures, each
 * null while withheld (a withdrawal: null figures at a higher `rev`): the TTFT's p50, p90 and p99 (ms) at the route's
 * typical input and the decode rate (tok/s). `ttftState` says why the pair is withheld; the main feed carries it, the lane
 * wire does not (a reader there has the figures alone). Nothing of the window or the fit leaves the root.
 */
export interface SummaryEstimate {
  readonly n: number;
  readonly rev: number;
  readonly ttftState?: EstimateState;
  readonly ttftP50Ms: number | null;
  readonly ttftP90Ms: number | null;
  readonly ttftP99Ms: number | null;
  readonly tps: number | null;
}

/** A rank key's circuit as the feed carries it: open, the cooldown's end while open, a probe lease out. */
export interface FeedCircuit {
  readonly open: boolean;
  readonly until: number | null;
  readonly probe: boolean;
}

/** A root's record in a feed answer. */
export interface FeedRecord {
  readonly root: string;
  readonly summary: RecordSummary;
}

/** Where a route's metric came from: its own measured figures, its buffered estimate (r24), start values, the fixed ones. */
export type MetricSource = "own" | "estimated" | "start" | "fixed";

/** Where a route's TTFT head (p50 and p90 together) and tail came from. */
export interface TimeSources {
  readonly ttft: MetricSource;
  readonly ttftP99: MetricSource;
}

/**
 * A route's rate with its source, chosen together (docs "Effective metrics"): its own measured decode speed, which only
 * a `DecodeTokensPerSecond` fills, or a plain number of any other source (the buffered estimate, start values, the
 * fixed value). An estimate or a whole-request speed cannot be labelled `own`, and an own rate cannot be a number
 * worked out in place.
 */
export type RouteSpeed =
  | { readonly tps: DecodeTokensPerSecond; readonly source: TimeSources & { readonly tps: "own" } }
  | { readonly tps: number; readonly source: TimeSources & { readonly tps: Exclude<MetricSource, "own"> } };

/** A route's metrics as the formula and the constraints read them (docs "Effective metrics"); its JSON: `ttftMs`, `tps`, `availability`, `source`. */
export type EffectiveMetrics = RouteSpeed & {
  readonly ttftMs: { readonly p50: number; readonly p90: number; readonly p99: number };
  readonly availability: number;
};

/** A route's customer price for the formula: per token (micro-USD per million tokens) or per unit (micro-USD per unit). */
export type RoutePrice =
  | { readonly meter: "tokens"; readonly input: bigint; readonly output: bigint; readonly cacheRead: bigint | null; readonly cacheWrite?: bigint | null }
  | { readonly meter: "units"; readonly unit: bigint };

/** A route as the utility pipeline reads it. */
export interface UtilityRoute {
  /** The rank key: the canonical order and the identity the order is made of. */
  readonly key: string;
  readonly endpointId: string;
  /** The supplier workspace that runs it (one draw share, one start-value vote). */
  readonly operator: string;
  /** The model it serves as customers name it: what a preference weight per model matches. */
  readonly model: string;
  /** Its own protocol: the start values' population is the same model and protocol. */
  readonly protocol: string;
  readonly price: RoutePrice;
  /** What the formula reads of its root's record (`Ranker.scoringSummary`), or null for none (a new route, or the feed unavailable). */
  readonly summary: ScoringSummary | null;
  /** Its circuit for the request's mode is open (cooling, probing, or due). */
  readonly open: boolean;
  /** Optional handle-free route tier (`"fast"`, `"priority"`, etc.); null/absent for standard routes. */
  readonly tier?: string | null;
}

import type { CongestionMode } from "./soft-capacity.ts";

/** The constraints, in the order they filter. */
export type Constraint = "min_availability" | "max_ttft_ms" | "min_tps" | "min_context_tokens" | "max_price_multiple";
export const CONSTRAINTS: readonly Constraint[] = ["min_availability", "max_ttft_ms", "min_tps", "min_context_tokens", "max_price_multiple"];

/** What the utility pipeline reads of one request (`rankByUtility`). */
export interface UtilityInput {
  readonly params: RoutingParams;
  readonly policy: RoutingPolicy;
  /** The session key, else the request key. */
  readonly seed: string;
  /**
   * Independent seed for bounded exploration draws (`"unselected"`, `"unselected:pick"`). Defaults to `seed` when
   * absent; callers pass an hour-bucketed client session seed (`hourlyExploreSeed`, computed once per request so
   * admission and ranking agree across hour boundaries and all entry replicas agree within an hour) for `client`
   * sessions, and `requestKey` for non-client traffic (`cache` / `key` / sessionless) and declined-session redraws.
   */
  readonly exploreSeed?: string;
  /**
   * Evaluation timestamp (UTC epoch ms) for expiring `route_preference` entries (`expiresAtMs`). An entry with
   * `expiresAtMs !== null` applies only while `nowMs !== undefined && nowMs < expiresAtMs`.
   */
  readonly nowMs?: number;
  /** The request has a session hit: the unselected share does not fire. */
  readonly sessionHit: boolean;
  /** The candidates after the customer's filters and the circuit, rest and block filters, in any order. */
  readonly candidates: readonly UtilityRoute[];
  /** Every route of the model in the snapshot (the start values' population), candidates included. */
  readonly population: readonly UtilityRoute[];
  /** The feed is available (docs "Effective metrics"). */
  readonly feedAvailable: boolean;
  /** The model's reference price, or null for none. */
  readonly reference: ReferencePrice | null;
  /** The model's context window, or null when unknown. */
  readonly contextTokens: number | null;
  /** A streaming generation API (else price only, docs "Score"). */
  readonly generative: boolean;
  /**
   * Each route's draw factor for its relay's recent pre-dial declines (`declineDrawFactor`, docs "Draw and order"), by
   * endpoint id; a route absent, or no map, draws at 1. It scales the route's weight in W only: never its score, a
   * check, whether it is in W, or its share of exploration, which is even between operators.
   */
  readonly drawFactors?: ReadonlyMap<string, number>;
  /**
   * The widened preset availability floor applied to all candidates in place of `params.minAvailability` when that
   * floor is the preset's own (`presetBandFloor`); null or absent: every route is held to `params.minAvailability`.
   * The caller computes it once per ranking and never for a floor the request states explicitly.
   */
  readonly presetBandFloor?: number | null;
  /**
   * `params.minAvailability` is the preset's own (or that floor relaxed), not one the request states: exploration may
   * draw a route that floor alone leaves out (docs "Draw and order" 5). Absent: the floor holds for exploration too.
   */
  readonly floorIsPreset?: boolean;
  /**
   * Congestion-priced utility switch (2026-12-19, `soft-capacity.ts`). Defaults to `"off"` so existing callers and
   * conformance fixtures stay bit-for-bit identical until explicitly enabled.
   */
  readonly congestionMode?: CongestionMode;
  /**
   * Whether this ranking is redrawing a session whose pinned route just declined before dialing a vendor.
   * Read only when `congestionMode === "redraw_only"`.
   */
  readonly sessionDeclined?: boolean;
  /**
   * Explicit per-endpoint posterior decline rate `p_decline` in `[0, 1]` from `SoftCapacity` (`softCapacityDeclineRate`),
   * keyed by `endpointId`. Absent endpoints (or null / omitted map) have `p_decline = 0`.
   */
  readonly declineRates?: ReadonlyMap<string, number> | null;
  /**
   * Client API protocol when ranking a mixed-protocol pool containing both native (`route.protocol === clientProtocol`)
   * and cross-protocol translated routes (`route.protocol !== clientProtocol`). Omitted (or when all candidates share
   * one protocol): no translation penalty applies and ranking stays bit-for-bit identical to single-protocol mode.
   */
  readonly clientProtocol?: string;
  /**
   * True when the request opted into throughput-first `:nitro` routing: lets healthy, close-throughput accelerated
   * (`fast` / `priority`) routes lead the draw window while keeping standard routes ranked behind them for
   * failover, and ranks all candidates together by throughput-first `lnNitroUtility` whenever accelerated supply is
   * degraded or slower than standard supply.
   */
  readonly nitro?: boolean;
  /** Request body size in bytes for prompt-size-bucketed TTFT calibration (`adaptive.ttftSizeBuckets`). */
  readonly requestBytes?: number;
  /** Per-model rolling observed workload totals for real-workload effective pricing (`adaptive.observedWorkload`). */
  readonly observedWorkload?: ObservedWorkloadTotals | null;
  /** True when the customer explicitly stated `routing.workload` (always takes precedence over observed workload). */
  readonly explicitWorkload?: boolean;
  /** Live per-endpoint utilization ratios `inFlight / maxConcurrency` in `[0, 1]`, keyed by `endpointId`. */
  readonly loadRatios?: ReadonlyMap<string, number> | null;
}

/** Per-route structured diagnostic breakdown returned by `diagnoseUtilityRouting` for `/ops` monitoring. */
export interface RouteDiagnostic {
  readonly route_key: string;
  readonly endpoint_id: string;
  readonly operator: string;
  readonly model: string;
  readonly protocol: string;
  readonly tier: string | null;
  readonly open: boolean;
  /** Effective customer workload cost (USD per call) used in utility scoring. */
  readonly effective_price: number;
  /** Where the workload token mix came from (`"request" | "observed" | "blended" | "preset"`). */
  readonly cache_mix_source: WorkloadSource;
  /** Request prompt-size bucket (`"small" | "medium" | "large"` or null when `requestBytes` absent). */
  readonly ttft_bucket: TtftSizeBucket | null;
  /** Route's own bucket TTFT at the active percentile (ms), or null when bucket has insufficient/no samples. */
  readonly ttft_bucket_ms: number | null;
  /** Number of samples in `ttft_bucket` (0 when unavailable). */
  readonly ttft_bucket_count: number;
  /** Route's overall TTFT at the active percentile (ms) from its summary, or null when unmeasured. */
  readonly ttft_overall_ms: number | null;
  /** Effective TTFT (ms) actually used by the formula at the active percentile. */
  readonly ttft_effective_ms: number;
  /** Basis of `ttft_effective_ms` (`"bucket" | "overall" | "estimated" | "start" | "fixed"`). */
  readonly ttft_source: TtftBasisSource;
  /** Effective decode throughput (tok/s) used by the formula. */
  readonly tps: number;
  /** Basis of `tps` (`"own" | "estimated" | "start" | "fixed"`). */
  readonly tps_source: MetricSource;
  /** Effective availability in `(0, 1]`. */
  readonly availability: number;
  /** Live concurrency load ratio in `[0, 1]` (`inFlight / maxConcurrency`, 0 when unknown). */
  readonly load_ratio: number;
  /** Additive log-utility penalty applied from `load_ratio` (`[0, ln(1.25)]`). */
  readonly load_penalty: number;
  /** Posterior pre-dial decline rate in `[0, 1]` from `SoftCapacity` (0 when inactive/healthy). */
  readonly decline_rate: number;
  /** Additive log-utility penalty applied from `decline_rate` before cap (`[0, ln(1.25)]`). */
  readonly decline_penalty: number;
  /** Combined capped pressure penalty `min(ln(1.25), decline_penalty + load_penalty)`. */
  readonly congestion_penalty: number;
  /** Multiplicative congestion factor `exp(-congestion_penalty)` in `[0.8, 1.0]` (or legacy `drawFactor`). */
  readonly congestion_factor: number;
  /** Raw soft-tail weight assigned to this route (`0` unless admitted via soft-tail). */
  readonly soft_tail_weight: number;
  /** Base log-utility `ln U` (including preference weight and translation penalty, before pressure penalty). */
  readonly ln_u_base: number;
  /** Effective log-utility `ln U - congestion_penalty` used for adaptive windowing. */
  readonly ln_u_effective: number;
  /** Deficit below band leader (`ln_u_max - ln_u_base`, `0` for leader). */
  readonly deficit_ln_u: number;
  /** Exact first-choice draw probability in `[0, 1]` for a new session (`sessionHit = false`). */
  readonly final_share: number;
  /** Primary classification explaining this route's standing in the draw. */
  readonly rank_reason: AdaptiveRankReason;
  /** Constraint that excluded this route, or null when passing. */
  readonly excluded_by: Constraint | null;
}

/** Model-level + per-route diagnostic report returned by `diagnoseUtilityRouting` for `/ops` monitoring. */
export interface RoutingDiagnosticReport {
  readonly policy_version: number;
  readonly preset: Preset;
  readonly feed_available: boolean;
  readonly ttft_percentile: TtftPercentile;
  readonly ttft_size_bucket: TtftSizeBucket | null;
  readonly cache_mix_source: WorkloadSource;
  readonly effective_workload: {
    readonly avg_input_tokens: number;
    readonly avg_output_tokens: number;
    readonly cache_hit_ratio: number;
    readonly cache_write_ratio: number;
  };
  readonly adaptive: {
    readonly soft_tail_active: boolean;
    readonly load_adaptive_active: boolean;
    readonly ttft_size_buckets_active: boolean;
    readonly observed_workload_active: boolean;
    readonly soft_tail_ratio: number;
    readonly soft_tail_span: number;
    readonly load_penalty_scale: number;
    readonly load_knee: number;
    readonly load_exponent: number;
  };
  readonly delta: number;
  readonly tau: number;
  readonly ln_u_max: number | null;
  readonly anchor_cost: number | null;
  readonly core_window_count: number;
  readonly soft_tail_count: number;
  readonly spillover_count: number;
  readonly ok: boolean;
  readonly refusal_constraint: Constraint | "reference_price_unavailable" | null;
  readonly routes: readonly RouteDiagnostic[];
}

/** One candidate's part of the evidence. */
export interface UtilityCandidateEvidence {
  readonly key: string;
  readonly lnU: number;
  /** `c_workload` in USD at the customer price. */
  readonly cWorkload: number;
  readonly metrics: EffectiveMetrics;
  readonly inWindow: boolean;
  /** The constraint that excluded it, or null. */
  readonly excludedBy: Constraint | null;
}

export interface UtilityEvidence {
  /** Candidates entering the constraints. */
  readonly candidates: number;
  /** How many each constraint excluded. */
  readonly excluded: Readonly<Record<Constraint, number>>;
  /** Routes inside Δ. */
  readonly window: number;
  readonly lnUMax: number | null;
  /** The cheapest passing route's `c_workload` over the reference's, when `max_price_multiple` is set. */
  readonly priceMultiple: number | null;
  /** The unselected share moved a route to the head. */
  readonly unselected: boolean;
  /** Present only when `unselected`: the in-window pick the draw had put first and the price cap exploration applied. */
  readonly explore?: UtilityExploreEvidence;
  /**
   * Present only when congestion-priced utility admitted at least one route from outside the base window `W_base`
   * into the draw (`congestionMode !== "off"`). Uses reason `"decline_spillover"` (never `"unselected"`) so
   * guarded exploration telemetry remains unpolluted.
   */
  readonly spillover?: UtilitySpilloverEvidence;
  readonly routes: readonly UtilityCandidateEvidence[];
}

/** What congestion-priced utility admitted from outside the base window `W_base` (`soft-capacity.ts`). */
export interface UtilitySpilloverEvidence {
  readonly reason: "decline_spillover";
  /** Route keys (`UtilityRoute.key`) admitted from outside `W_base` into the congestion draw, in canonical order. */
  readonly keys: readonly string[];
  /** True when the group's final head (`order[0]`) is one of `keys` (never true alongside `unselected: true`). */
  readonly head: boolean;
  /** The cheapest workload cost (`c_workload`, USD) in `W_base` that anchored the 1.25x spillover price cap. */
  readonly anchorCost: number;
  /** The spillover cost cap applied (`congestionPriceCap(anchorCost)`, USD). */
  readonly cap: number;
}

/** What guarded exploration compared against when it moved an outside-window route to the head (docs "Draw and order" 5). */
export interface UtilityExploreEvidence {
  /** The route key (`UtilityRoute.key`) of the pick: the first drawn of the base window, a congestion spillover route aside. */
  readonly pickKey: string;
  /** The in-window pick's `c_workload` in USD at the customer price. */
  readonly pickCost: number;
  /** The cap the explored route's `c_workload` was held to, in USD (`explorePriceCap(pickCost)`). */
  readonly cap: number;
}

export type UtilityResult =
  | { readonly ok: true; readonly order: readonly string[]; readonly evidence: UtilityEvidence }
  | {
      readonly ok: false;
      readonly constraint: Constraint;
      readonly best: number | null;
      /** For `max_ttft_ms`, the percentile whose check left nothing. */
      readonly percentile?: TtftPercentile;
      readonly evidence: UtilityEvidence;
    }
  | { readonly ok: false; readonly constraint: "reference_price_unavailable"; readonly best: null; readonly evidence: UtilityEvidence };

/** Why a session re-draws (docs "Sessions"). */
export type SessionRedraw = "failed" | "circuit" | "rest" | "blocked" | "price" | "preference" | "constraint" | "gone";

/** The session's part of a request (evidence and the 429 rule). */
export type SessionState = { readonly kind: "none" } | { readonly kind: "off" } | { readonly kind: "new" } | { readonly kind: "hit" } | { readonly kind: "redraw"; readonly reason: SessionRedraw };

/** What kind of identity a session key came from, in order of preference. */
export type SessionKind = "client" | "cache" | "key";

/**
 * A request's routing evidence (docs/utility-routing.md "Evidence"): what the wide event's routing columns are written
 * from. Lane `gateway` fills it and writes the columns.
 */
export interface RoutingEvidence {
  readonly preset: Preset;
  readonly policyVersion: number;
  readonly snapshotVersion: number;
  /** The feed the request ranked by; null: unavailable (fixed values). */
  readonly feed: { readonly epoch: string; readonly seq: number } | null;
  readonly session: SessionState;
  readonly sessionKeyPresent: boolean;
  /** The session's provider (endpoint id) when it has one. */
  readonly sessionEndpoint: string | null;
  /** The formula's first route (endpoint id), before the plan's reordering. */
  readonly formulaFirst: string | null;
  readonly utility: UtilityEvidence | null;
}
