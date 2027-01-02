/**
 * Shared defaults for the gateway's default failover price band (OD-270 / OD-275-B, 2026-12-16).
 *
 * Kept dependency-free and browser-safe so `@gray/routing`, `workers/gateway`, and `frontend`
 * import the exact same overflow multiple, relative boundary slack, and `standard` preset workload.
 */

export interface StandardWorkload {
  readonly avgInputTokens: number;
  readonly avgOutputTokens: number;
  readonly cacheHitRatio: number;
}

/** Maximum workload-cost multiple over the cheapest eligible route under default routing (`price_overflow: "capped"`). */
export const DEFAULT_PRICE_OVERFLOW_MULTIPLE = 1.5;

/**
 * Hard upper workload-cost multiple over Band 0's cheapest eligible anchor for automatic cross-band
 * capacity fallback (2026-12-23): covers real multi-tier spreads across models (e.g. 1.5x–5.25x) while
 * rejecting extreme rogue outliers under permissionless offer admission (`MAX_PRICE_MICROUSD_PER_MILLION`).
 */
export const CAPACITY_FALLBACK_MAX_PRICE_MULTIPLE = 6;

/** Hard ceiling on stepped cross-band capacity fallback passes per model so a saturated request terminates promptly. */
export const MAX_CAPACITY_FALLBACK_BANDS = 3;

/** Tiny relative slack at an exact multiple boundary to avoid IEEE-754 false rejection (`minCost * multiple * (1 + slack)`). */
export const PRICE_OVERFLOW_BOUNDARY_SLACK = 1e-12;

/** Pure policy inputs deciding whether a permit-saturated in-band pass may step across the 1.5x price band. */
export interface CapacityCrossBandFallbackInput {
  /** Layered `allow_fallbacks` preference (`true` by default; `false` at any level blocks cross-band fallback). */
  readonly allowFallbacks: boolean;
  /** Layered `price_overflow` stance (`null` = implicit default; `"capped"` = explicit lock blocking fallback). */
  readonly priceOverflow: "capped" | "allow" | null;
  /** Whether an explicit `max_price` ceiling is active at any preference level. */
  readonly hasExplicitMaxPrice: boolean;
  /** Whether an explicit `max_price_multiple` routing constraint is active. */
  readonly hasExplicitMaxPriceMultiple: boolean;
  /** Private pool, model check, continuation pin, or pool fallback: never cross-band fallback. */
  readonly isolated: boolean;
  /** Number of live eligible out-of-band routes still remaining for this model. */
  readonly remainingOutOfBand: number;
  /** Number of cross-band fallback passes already attempted for this model. */
  readonly bandsTried: number;
  /** Total live eligible candidate routes in the just-exhausted price band (before rests, open circuits, or dispatch skips). */
  readonly bandCandidates: number;
  /** Candidates in that band rejected strictly for non-cold permit `"busy"` with `retryAfterMs == null` (excluding `"unanswered"`, `coldPasses`, and shard-rebuild faults). */
  readonly busyPassedCount: number;
  /** True if any candidate in that band was excluded or skipped for a non-`"busy"` reason (rest, circuit, cold borrow, unanswered shard, rebuild fault, decline, quote, etc.). */
  readonly hasNonBusyBandSkip: boolean;
  /** Whether any upstream vendor was dialed on the just-exhausted band (must be false: zero vendor contact). */
  readonly vendorDialed: boolean;
  /** Whether response headers were already sent to the client (must be false). */
  readonly headersSent: boolean;
}

/**
 * Canonical pure fail-closed predicate for cross-band capacity fallback (2026-12-23):
 * applies one uniform rule across every price band (`Band 0`, `Band 1`, `Band 2`, ...), allowing a step
 * to the next cheapest eligible out-of-band routes ONLY when EVERY candidate in the just-exhausted band was
 * rejected strictly for non-cold permit `"busy"` with `retryAfterMs == null` (zero resting, open-circuit,
 * declined, cold-borrowing, shard-rebuilding, or unanswered-shard routes), zero vendor attempts were sent,
 * no headers went out, `allow_fallbacks` is enabled, `price_overflow` was not explicitly locked (`"capped"`),
 * no explicit `max_price` / `max_price_multiple` cap applies, the request is not isolated (private pool /
 * model check / pin), and bounded fallback budget remains. Upstream 429/503 failures, resting routes,
 * open-circuit routes, shard-rebuild faults, and partial outages stay governed by OD-270's 1.5x guard;
 * `availabilityDown` and model-check-held routes sit outside Band 0.
 */
export function allowsCapacityCrossBandFallback(input: CapacityCrossBandFallbackInput): boolean {
  return (
    input.allowFallbacks &&
    input.priceOverflow === null &&
    !input.hasExplicitMaxPrice &&
    !input.hasExplicitMaxPriceMultiple &&
    !input.isolated &&
    input.remainingOutOfBand > 0 &&
    input.bandsTried < MAX_CAPACITY_FALLBACK_BANDS &&
    input.bandCandidates > 0 &&
    input.busyPassedCount === input.bandCandidates &&
    !input.hasNonBusyBandSkip &&
    !input.vendorDialed &&
    !input.headersSent
  );
}

/**
 * Maximum age of a first-party official reference price (`asOfMs` / `official_pricing_as_of`) before
 * Option C official-reference anchoring and buyer "vs Official" comparisons fail closed (30 days).
 */
export const OFFICIAL_PRICE_MAX_AGE_MS = 30 * 86_400_000;

/**
 * Maximum tolerated forward clock skew on an official reference price timestamp relative to `nowMs` (24 hours).
 * Timestamps further in the future fail closed rather than looking permanently fresh.
 */
export const OFFICIAL_PRICE_MAX_FUTURE_SKEW_MS = 86_400_000;

/**
 * Whether an official first-party reference price recorded at `asOfMs` (Unix ms) is valid and fresh at `nowMs`:
 * positive finite timestamps, age <= `OFFICIAL_PRICE_MAX_AGE_MS` (30 days), and forward skew <= `OFFICIAL_PRICE_MAX_FUTURE_SKEW_MS`.
 */
export function isOfficialPriceFresh(asOfMs: number, nowMs: number): boolean {
  if (!Number.isFinite(asOfMs) || !Number.isFinite(nowMs) || asOfMs <= 0 || nowMs <= 0) return false;
  const ageMs = nowMs - asOfMs;
  return ageMs >= -OFFICIAL_PRICE_MAX_FUTURE_SKEW_MS && ageMs <= OFFICIAL_PRICE_MAX_AGE_MS;
}

/** Token workload of the `standard` (and `flex`) routing preset: 6,000 input tokens at 50% cache hit and 400 output tokens. */
export const STANDARD_WORKLOAD: StandardWorkload = Object.freeze({
  avgInputTokens: 6_000,
  avgOutputTokens: 400,
  cacheHitRatio: 0.5,
});

/**
 * Unscaled token-cost numerator for `STANDARD_WORKLOAD` (positive scaling cancels in ratios across routes).
 * Matches `workloadCost` in `utility.ts`: `in * (1 - hit) * input + in * hit * (cacheRead ?? input) + out * output`.
 */
export function standardWorkloadCost(input: number, output: number, cacheRead: number | null | undefined): number {
  const tokensIn = STANDARD_WORKLOAD.avgInputTokens;
  const hit = STANDARD_WORKLOAD.cacheHitRatio;
  const effectiveCacheRead = cacheRead ?? input;
  return tokensIn * (1 - hit) * input + tokensIn * hit * effectiveCacheRead + STANDARD_WORKLOAD.avgOutputTokens * output;
}

/**
 * Workload cost in USD of a token-billed rate (`input`, `output`, `cacheRead` in micro-USD per million tokens)
 * under `workload`. Matches `workloadCost` (`utility.ts` `tokenCost`) operation-for-operation.
 */
export function tokenWorkloadCostUsd(
  input: number,
  output: number,
  cacheRead: number | null | undefined,
  workload: StandardWorkload,
): number {
  const tokensIn = workload.avgInputTokens;
  const hit = workload.cacheHitRatio;
  return (
    tokensIn * (1 - hit) * (input / 1e12) +
    tokensIn * hit * ((cacheRead ?? input) / 1e12) +
    workload.avgOutputTokens * (output / 1e12)
  );
}

/** Options for the default failover price-overflow guard (`exceedsDefaultPriceOverflowGuard` / `isProtocolGatedByPriceOverflow`). */
export interface PriceOverflowGuardOptions {
  /** Maximum workload-cost multiple over the cheapest anchor route (defaults to `DEFAULT_PRICE_OVERFLOW_MULTIPLE`, 1.5). */
  readonly multiple?: number;
  /**
   * Server-computed generation protocols admitted under official-reference anchoring (omitted/empty fails closed).
   * When `isProtocolGatedByPriceOverflow` checks a generation protocol present here, it returns `false`.
   */
  readonly officialPriceAnchoredProtocols?: readonly string[] | ReadonlySet<string> | null;
}

/**
 * Whether `protocol` shares the cross-protocol generation price-floor anchor pool in the gateway
 * (`@gray/protocol` `isGeneration`). Non-generation protocols (embeddings, images, audio, video, rerank)
 * anchor only on their own protocol.
 */
export function isGenerationPriceAnchorProtocol(protocol: string): boolean {
  return (
    protocol === "open_ai_chat" ||
    protocol === "open_ai_responses" ||
    protocol === "anthropic_messages" ||
    protocol === "gemini"
  );
}

/**
 * Effective workload-cost ceiling under the default price-overflow guard for a strictly positive finite
 * `cheapestAnchorCost`, including `PRICE_OVERFLOW_BOUNDARY_SLACK` to avoid IEEE-754 false rejection at an
 * exact multiple boundary. Returns `null` when `cheapestAnchorCost` or `multiple` is not strictly positive finite.
 */
export function priceOverflowCap(
  cheapestAnchorCost: number,
  options?: PriceOverflowGuardOptions,
): number | null {
  const multiple = options?.multiple ?? DEFAULT_PRICE_OVERFLOW_MULTIPLE;
  if (!Number.isFinite(cheapestAnchorCost) || cheapestAnchorCost <= 0) return null;
  if (!Number.isFinite(multiple) || multiple <= 0) return null;
  return cheapestAnchorCost * multiple * (1 + PRICE_OVERFLOW_BOUNDARY_SLACK);
}

/**
 * Canonical pure predicate for the default failover price-overflow guard: returns `true` iff a route with
 * workload cost `routeCost` is held back against `cheapestAnchorCost` (the cheapest strictly positive same-meter
 * anchor route cost). Shared directly by `workers/gateway`, `@gray/control`, and `frontend`.
 */
export function exceedsDefaultPriceOverflowGuard(
  routeCost: number,
  cheapestAnchorCost: number,
  options?: PriceOverflowGuardOptions,
): boolean {
  const cap = priceOverflowCap(cheapestAnchorCost, options);
  if (cap === null) return false;
  return Number.isFinite(routeCost) && routeCost > cap;
}

/**
 * Whether every candidate route on `protocol` (`protocolRouteCosts`) is held back by the default price-overflow
 * guard against `anchorRoutes` (all eligible same-meter serving routes of the model). Follows the gateway's
 * cross-protocol generation anchor rule (`isGenerationPriceAnchorProtocol`): generation protocols anchor across
 * all generation protocols, while non-generation protocols anchor on `protocol` alone. When the server explicitly
 * lists a generation `protocol` in `options.officialPriceAnchoredProtocols`, returns `false` (default requests are
 * admitted under official-reference anchoring without requiring overflow opt-in).
 */
export function isProtocolGatedByPriceOverflow(
  protocol: string,
  protocolRouteCosts: readonly number[],
  anchorRoutes: readonly { readonly protocol: string; readonly cost: number }[],
  options?: PriceOverflowGuardOptions,
): boolean {
  if (protocolRouteCosts.length === 0) return false;
  const generation = isGenerationPriceAnchorProtocol(protocol);
  const anchored = options?.officialPriceAnchoredProtocols;
  if (
    generation &&
    anchored != null &&
    (anchored instanceof Set ? anchored.has(protocol) : Array.isArray(anchored) && anchored.includes(protocol))
  ) {
    return false;
  }
  let cheapestAnchor = Infinity;
  for (const anchor of anchorRoutes) {
    if (generation ? !isGenerationPriceAnchorProtocol(anchor.protocol) : anchor.protocol !== protocol) continue;
    if (Number.isFinite(anchor.cost) && anchor.cost > 0 && anchor.cost < cheapestAnchor) {
      cheapestAnchor = anchor.cost;
    }
  }
  if (!Number.isFinite(cheapestAnchor)) return false;
  for (const cost of protocolRouteCosts) {
    if (!exceedsDefaultPriceOverflowGuard(cost, cheapestAnchor, options)) return false;
  }
  return true;
}

/** Component rates (micro-USD per million tokens) checked by official-reference anchoring. */
export interface OfficialComponentTarget {
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number | null;
  readonly cacheWrite?: number | null;
  readonly cacheWrite1h?: number | null;
}

/** Long-context tier rates of a first-party official reference price (micro-USD per million tokens). */
export interface OfficialLongContextTarget extends OfficialComponentTarget {
  readonly thresholdInputTokens: number;
}

/** First-party official reference price shape consumed by official-reference anchoring (`OfficialReferencePrice` satisfies this). */
export interface OfficialReferenceTarget extends OfficialComponentTarget {
  readonly longContext?: OfficialLongContextTarget | null;
  readonly asOfMs: number;
}

/** All-in buyer token rate components (micro-USD per million tokens) checked against an official reference price. */
export interface OfficialCheckedTokenRate {
  readonly input: bigint;
  readonly output: bigint;
  readonly cacheRead?: bigint | undefined;
  readonly cacheWrite?: bigint | undefined;
  readonly cacheWrite1h?: bigint | undefined;
  readonly media?: { readonly unit?: bigint | undefined } | undefined;
}

/** One long-context buyer rate tier (threshold + all-in buyer rates) checked by official-reference anchoring. */
export interface OfficialCheckedLongContext {
  readonly thresholdInputTokens: number;
  readonly rate: OfficialCheckedTokenRate;
}

/** Resolved all-in buyer token-rate profile of one route (base rate(s) + any active long-context tier(s)). */
export interface OfficialCheckedRouteRates {
  readonly baseRates: readonly OfficialCheckedTokenRate[];
  readonly longContextTiers?: readonly OfficialCheckedLongContext[];
}

/** Price meter of an anchor or candidate route (`"tokens"` or `"units"`). */
export type PriceAnchorMeter = "tokens" | "units";

/** Workload cost and meter of one anchor or candidate route. */
export interface OfficialReferenceAnchorCost {
  readonly meter: PriceAnchorMeter;
  readonly cost: number;
}

function validNonNegWhole(n: number | null | undefined): n is number {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
}

/**
 * Checks every billed token component of `rate` (all-in buyer micro-USD/M) against `target` (official 1P micro-USD/M):
 * - `input <= target.input` and `output <= target.output`
 * - `cacheRead`: when `target.cacheRead != null`, effective buyer `cacheRead` (`rate.cacheRead ?? rate.input`) `<= target.cacheRead`;
 *   when `target.cacheRead == null` and the route bills a separate `cacheRead`, fail closed.
 * - `cacheWrite`: when `target.cacheWrite != null`, effective buyer `cacheWrite` (`rate.cacheWrite ?? rate.input`) `<= target.cacheWrite`;
 *   when `target.cacheWrite == null` and the route bills a separate `cacheWrite`, fail closed.
 * - `cacheWrite1h`: when `target.cacheWrite1h != null`, effective buyer `cacheWrite1h` (`rate.cacheWrite1h ?? rate.cacheWrite ?? rate.input`) `<= target.cacheWrite1h`;
 *   when `target.cacheWrite1h == null` and the route bills a separate `cacheWrite1h`, fail closed.
 */
export function rateWithinOfficialComponents(rate: OfficialCheckedTokenRate, target: OfficialComponentTarget): boolean {
  if (rate.media?.unit !== undefined) return false;
  if (rate.input === 0n && rate.output === 0n) return false;
  if (!validNonNegWhole(target.input) || !validNonNegWhole(target.output)) return false;
  if (target.input === 0 && target.output === 0) return false;
  if (rate.input > BigInt(target.input)) return false;
  if (rate.output > BigInt(target.output)) return false;

  if (target.cacheRead !== null && target.cacheRead !== undefined) {
    if (!validNonNegWhole(target.cacheRead)) return false;
    const effCr = rate.cacheRead ?? rate.input;
    if (effCr > BigInt(target.cacheRead)) return false;
  } else if (rate.cacheRead !== undefined) {
    return false;
  }

  if (target.cacheWrite !== null && target.cacheWrite !== undefined) {
    if (!validNonNegWhole(target.cacheWrite)) return false;
    const effCw = rate.cacheWrite ?? rate.input;
    if (effCw > BigInt(target.cacheWrite)) return false;
  } else if (rate.cacheWrite !== undefined) {
    return false;
  }

  if (target.cacheWrite1h !== null && target.cacheWrite1h !== undefined) {
    if (!validNonNegWhole(target.cacheWrite1h)) return false;
    const effCw1h = rate.cacheWrite1h ?? rate.cacheWrite ?? rate.input;
    if (effCw1h > BigInt(target.cacheWrite1h)) return false;
  } else if (rate.cacheWrite1h !== undefined) {
    return false;
  }
  return true;
}

/**
 * Checks whether a token-billed route's resolved buyer rate profile sits at or below `official` on every billed
 * component across both its base rate(s) and (when configured on the route) its long-context tier(s). Long-context
 * components are compared against `official.longContext` when present at `<= routeThreshold`, or against `official`
 * base when official has no long-context tier (or triggers at a higher token threshold). Missing official components
 * fail closed. Shared directly by `workers/gateway` and `@gray/control/catalog`.
 */
export function routeRatesWithinOfficialReference(
  rates: OfficialCheckedRouteRates,
  official: OfficialReferenceTarget,
): boolean {
  if (rates.baseRates.length === 0) return false;
  for (const baseRate of rates.baseRates) {
    if (!rateWithinOfficialComponents(baseRate, official)) return false;
  }
  if (rates.longContextTiers !== undefined) {
    for (const lc of rates.longContextTiers) {
      if (!Number.isSafeInteger(lc.thresholdInputTokens) || lc.thresholdInputTokens <= 0) return false;
      const officialLc: OfficialComponentTarget =
        official.longContext != null &&
        Number.isSafeInteger(official.longContext.thresholdInputTokens) &&
        official.longContext.thresholdInputTokens > 0 &&
        lc.thresholdInputTokens >= official.longContext.thresholdInputTokens
          ? official.longContext
          : official;
      if (!rateWithinOfficialComponents(lc.rate, officialLc)) return false;
    }
  }
  return true;
}

/**
 * Workload cost (USD) of a model's first-party official reference price when present, valid, and fresh
 * (`<= 30 days` old, forward skew `<= 24 hours`); null otherwise (fail closed).
 */
export function officialReferenceWorkloadCost(
  official: OfficialReferenceTarget | undefined,
  workload: StandardWorkload,
  nowMs: number,
): number | null {
  if (official === undefined) return null;
  if (!isOfficialPriceFresh(official.asOfMs, nowMs)) return null;
  if (!validNonNegWhole(official.input) || !validNonNegWhole(official.output)) return null;
  if (official.input === 0 && official.output === 0) return null;
  if (official.cacheRead !== null && !validNonNegWhole(official.cacheRead)) return null;
  const cost = tokenWorkloadCostUsd(official.input, official.output, official.cacheRead, workload);
  return Number.isFinite(cost) && cost > 0 ? cost : null;
}

/**
 * Canonical pure official-reference anchor filter (OD-270 Option C, 2026-12-19) shared by `workers/gateway` and
 * `@gray/control/catalog` so runtime admission and public catalog eligibility evaluate the exact same rule:
 * - fails closed when `explicitlyCapped === true` or `!hasCheaperLiveOtherApi`,
 * - fails closed if ANY anchor matching `isSameApiAnchor` (live or transiently unavailable/outage) sits within
 *   `multiple` of the global cross-protocol floor (same-API outage never opens official-reference anchoring),
 * - fails closed when `official` is missing, invalid, or stale (`> 30 days` / `> 24h` future skew),
 * - enforces the within-API `multiple` guard against `allAnchors.filter(isSameApiAnchor)` (honoring `exempt`),
 * - keeps only token-billed routes passing `routeRatesWithinOfficialReference(routeRates(route), official)`.
 * Returns `null` whenever any precondition fails or zero routes qualify.
 */
export function evaluateOfficialReferenceAnchor<TRoute, TAnchor>(input: {
  readonly routes: readonly TRoute[];
  readonly allAnchors: readonly TAnchor[];
  readonly hasCheaperLiveOtherApi: boolean;
  readonly official: OfficialReferenceTarget | undefined;
  readonly workload: StandardWorkload;
  readonly nowMs: number;
  readonly explicitlyCapped?: boolean;
  readonly multiple?: number;
  readonly routeCost: (route: TRoute) => OfficialReferenceAnchorCost;
  readonly anchorCost: (anchor: TAnchor) => OfficialReferenceAnchorCost;
  readonly isSameApiAnchor: (anchor: TAnchor) => boolean;
  readonly routeRates: (route: TRoute) => OfficialCheckedRouteRates | null;
  readonly exempt?: (route: TRoute) => boolean;
}): { readonly kept: TRoute[]; readonly excluded: TRoute[] } | null {
  if (input.explicitlyCapped === true) return null;
  if (!input.hasCheaperLiveOtherApi) return null;
  const multiple = input.multiple ?? DEFAULT_PRICE_OVERFLOW_MULTIPLE;

  const globalMin = new Map<PriceAnchorMeter, number>();
  for (const anchor of input.allAnchors) {
    const { meter, cost } = input.anchorCost(anchor);
    if (!Number.isFinite(cost) || cost <= 0) continue;
    const prev = globalMin.get(meter);
    if (prev === undefined || cost < prev) globalMin.set(meter, cost);
  }
  for (const anchor of input.allAnchors) {
    if (!input.isSameApiAnchor(anchor)) continue;
    const { meter, cost } = input.anchorCost(anchor);
    const floor = globalMin.get(meter);
    if (floor === undefined) continue;
    if (Number.isFinite(cost) && cost > 0 && !exceedsDefaultPriceOverflowGuard(cost, floor, { multiple })) {
      return null;
    }
  }

  const official = input.official;
  if (official === undefined || officialReferenceWorkloadCost(official, input.workload, input.nowMs) === null) {
    return null;
  }

  const sameApiMin = new Map<PriceAnchorMeter, number>();
  for (const anchor of input.allAnchors) {
    if (!input.isSameApiAnchor(anchor)) continue;
    const { meter, cost } = input.anchorCost(anchor);
    if (!Number.isFinite(cost) || cost <= 0) continue;
    const prev = sameApiMin.get(meter);
    if (prev === undefined || cost < prev) sameApiMin.set(meter, cost);
  }

  const withinApiKept: TRoute[] = [];
  const excluded: TRoute[] = [];
  for (const route of input.routes) {
    if (input.exempt?.(route) === true) {
      withinApiKept.push(route);
      continue;
    }
    const { meter, cost } = input.routeCost(route);
    const minCost = sameApiMin.get(meter);
    if (minCost !== undefined && exceedsDefaultPriceOverflowGuard(cost, minCost, { multiple })) {
      excluded.push(route);
    } else {
      withinApiKept.push(route);
    }
  }

  const kept: TRoute[] = [];
  for (const route of withinApiKept) {
    const resolved = input.routeRates(route);
    if (resolved !== null && routeRatesWithinOfficialReference(resolved, official)) {
      kept.push(route);
    } else {
      excluded.push(route);
    }
  }
  return kept.length > 0 ? { kept, excluded } : null;
}
