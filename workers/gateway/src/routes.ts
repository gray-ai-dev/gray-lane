import { RECEIPT_PRICE_GUARD_MIN_MULTIPLE_BPS } from "@gray/attest/price-guard";
import { ApiError, catalog } from "@gray/errors";
import { billsUnits, customerRate, includeRate, rateBound, reserveOutput, tokenRates, within, type BilledInput, type CustomerRate, type RateBound } from "@gray/holds";
import { parseStrict } from "@gray/json";
import {
  DEFAULT_UNBOUNDED_TOOL_USES,
  NO_PRICING_FEATURES,
  type CanonicalRequest,
  type Protocol,
  type RequestedPricingFeatures,
  type ServiceTierName,
  hasMediaInput,
  isGeneration,
  reasoningRequested,
  structured,
  type Refusal,
} from "@gray/protocol";
import { refusalError } from "@gray/translation";
import {
  CAPACITY_FALLBACK_MAX_PRICE_MULTIPLE,
  DEFAULT_PRICE_OVERFLOW_MULTIPLE,
  DEFAULT_ROUTING_POLICY,
  MAX_CAPACITY_FALLBACK_BANDS,
  adaptivePolicyOf,
  allowsCapacityCrossBandFallback,
  drawsExploration,
  effectiveMetrics,
  effectiveWorkloadForRoute,
  evaluateOfficialReferenceAnchor,
  exceedsDefaultPriceOverflowGuard,
  excludesEveryRankedCandidate,
  expireStaleMetrics,
  explorePriceCap,
  failedConstraint,
  idleDecayed,
  isCongestionModeActive,
  nitroHasQualifyingLead,
  officialReferenceWorkloadCost,
  presetBandFloor,
  measurementKeySync,
  rankByUtility,
  rankedEstimate,
  rateWithinOfficialComponents,
  relaxedFloor,
  resolvedWorkloadForInput,
  routeRatesWithinOfficialReference,
  Ranker,
  workloadCost,
  type Candidate,
  type CongestionMode,
  type MaxPrice,
  type ObservedWorkloadTotals,
  type OfficialCheckedLongContext,
  type OfficialCheckedRouteRates,
  type OfficialComponentTarget,
  type OfficialReferencePrice,
  type PriceMeter,
  type PriceOverflowDisclosureReason,
  type QuotedPrice,
  type RankingResult,
  type RecordedEstimate,
  type ReferencePrice,
  type RestView,
  type RoutePrice,
  type RoutingParams,
  type RoutingPolicy,
  type ScoringSummary,
  type UtilityInput,
  type UtilityResult,
  type UtilityRoute,
  type Workload,
} from "@gray/routing";
import { emitStructuredLog } from "@gray/config/wide-log";
import { STACK_UNCOVERED_TRAFFIC_UNTIL_MS, imageUsageKnown as imageGate, poolRoutesOf, routeTierOf, trafficEnded } from "@gray/snapshot";
import { effectiveSupplierQuote, generationPriceOf, holdGenerationPriceOf, priorityRouteKind, quoteLongContextThreshold, quoteServiceTierFor, routingGenerationPriceOf } from "./money.ts";
import { rankKeyLeases, type Ordered, type ProbeLeases } from "./plan-order.ts";
import { routingMaxPriceExcludedError, type PreferenceSource } from "./preference.ts";
import { RankingBase } from "./ranking-base.ts";
import { REST_EGRESS_REGION } from "@gray/endpoint";
import { chatFor, type GatewaySnapshot, namesOnly, type RouteRecord, routeServes } from "./snapshot.ts";

/**
 * Which routes may serve a request, at what price, and in what order (the server's route filter,
 * `capable`, `in_region`, `price_routes` and the ranking half of `admit`,
 * crates/gray-gateway/src/inference.rs).
 */

/**
 * A route with its expected customer rate (`rate`: used for utility ranking, price-overflow guards,
 * session comparisons, and `max_price`) and optional conservative hold rate (`holdRate`, set when
 * distinct from `rate`: used strictly for credit-hold bounding and failover `withinBound` checks).
 */
export interface Route {
  readonly record: RouteRecord;
  readonly rate: CustomerRate;
  readonly holdRate?: CustomerRate;
}

/** The conservative customer rate used to size credit holds and verify failover bounds. */
export function holdRateOf(route: Route): CustomerRate {
  return route.holdRate ?? route.rate;
}

function sameCustomerRate(a: CustomerRate, b: CustomerRate): boolean {
  if (a === b) return true;
  return (
    a.input === b.input &&
    a.output === b.output &&
    a.cacheRead === b.cacheRead &&
    a.cacheWrite === b.cacheWrite &&
    a.cacheWrite1h === b.cacheWrite1h &&
    a.feeBps === b.feeBps &&
    a.media.imageInput === b.media.imageInput &&
    a.media.audioInput === b.media.audioInput &&
    a.media.imageOutput === b.media.imageOutput &&
    a.media.audioOutput === b.media.audioOutput &&
    a.media.unit === b.media.unit
  );
}

/**
 * `capable`: the route's proven capabilities cover what the request asks for, in the request's mode: a streamed
 * request needs a route that streams, a buffered one a route that does not serve streamed requests only, and each
 * capability the request needs must be proved in its mode (`chatFor`, decision (a) of 2026-10-23).
 */
export function capable(route: Pick<RouteRecord, "capabilities">, request: CanonicalRequest, mediaUnknown: boolean): boolean {
  const caps = route.capabilities;
  const chat = chatFor(caps, request.stream);
  const media = mediaUnknown || hasMediaInput(request);
  return (
    (request.stream ? caps.streaming : caps.streamedOnly !== true) &&
    ((request.tools.length === 0 && !request.hasHostedTools) || chat.tools) &&
    (request.response_format === null || !structured(request.response_format) || chat.structuredOutput) &&
    (request.reasoning === null || !reasoningRequested(request.reasoning) || chat.reasoning) &&
    (!media || chat.vision)
  );
}

/** Whether a Chat request asks for reasoning by the `reasoning` object or `include_reasoning` alone, which prefers a route and requires none. */
export const prefersReasoning = (request: CanonicalRequest): boolean => request.chat_reasoning?.asks === true && request.reasoning === null;

export const provesReasoning = (route: Pick<RouteRecord, "capabilities">, stream: boolean): boolean => chatFor(route.capabilities, stream).reasoning;

/**
 * `ordered`, a ranking's order, with the routes that proved reasoning in the request's mode first, when the request
 * prefers them (`prefersReasoning`). Both parts keep their order and no route is left out: the others stay the
 * failover, and the price cap, the price guard and capacity have judged every route before.
 * With `reasoning_effort` too, `capable` has already kept only the routes that proved it.
 */
export function reasoningFirst<T>(ordered: readonly T[], request: CanonicalRequest, routeOf: (item: T) => Pick<RouteRecord, "capabilities"> | undefined): T[] {
  if (!prefersReasoning(request)) return [...ordered];
  const proved = new Set(ordered.filter((item) => {
    const route = routeOf(item);
    return route !== undefined && provesReasoning(route, request.stream);
  }));
  return [...ordered.filter((item) => proved.has(item)), ...ordered.filter((item) => !proved.has(item))];
}

/**
 * The live public routes of `model` under `protocol` that can carry `request`. A route reserved for a group
 * (`reservedFor`) is never one: one met here is a snapshot fault, dropped with an error line (the second line of
 * defence behind the writer's split, @gray/snapshot `buildSnapshot`).
 */
export function nativeRoutes(snapshot: GatewaySnapshot, request: CanonicalRequest, protocol: Protocol, nowMs: number, mediaUnknown: boolean): RouteRecord[] {
  let reserved = 0;
  const routes = snapshot.routes.filter((r) => {
    if (r.reservedFor !== undefined) {
      reserved += 1;
      return false;
    }
    return routeServes(r.expiresAt, nowMs) && r.model === request.model && r.protocol === protocol && capable(r, request, mediaUnknown);
  });
  if (reserved > 0) reservedInPublicRoutes(snapshot.version, reserved);
  return routes;
}

/** The snapshot version `reserved_route_in_public_routes` was last said for in this isolate (once per version, not per request). */
let reservedFaultVersion: number | null = null;

/** Says once per snapshot version per isolate that its public routes carried `count` reserved routes (dropped). */
function reservedInPublicRoutes(version: number, count: number): void {
  if (reservedFaultVersion === version) return;
  reservedFaultVersion = version;
  emitStructuredLog({ level: "error", event: "reserved_route_in_public_routes", version, reserved_routes: count }, { stream: "error" });
}

/**
 * The live routes a request resolved into the group `poolId` may be served by: the public ones (`nativeRoutes`) and
 * the routes reserved for that group alone (`poolRoutesOf`). Only serve-model.ts' pool branch calls it (the CI ratchet
 * `scripts/ratchet-pool-routes.mjs` holds it there); the group's overlays then narrow both to the endpoints they price.
 */
export function nativeRoutesForPool(snapshot: GatewaySnapshot, poolId: string, request: CanonicalRequest, protocol: Protocol, nowMs: number, mediaUnknown: boolean): RouteRecord[] {
  const reserved = poolRoutesOf(snapshot, poolId).filter((r) => routeServes(r.expiresAt, nowMs) && r.model === request.model && r.protocol === protocol && capable(r, request, mediaUnknown));
  return [...nativeRoutes(snapshot, request, protocol, nowMs, mediaUnknown), ...reserved];
}

/**
 * The release traffic window (@gray/control release-traffic.ts): a relay stack's route past `trafficUntil` takes no
 * traffic, as a route that is not available; the request record names it as passed over for this word.
 */
export const RELEASE_OUTDATED = "release_outdated";

/**
 * The `routing_skipped` reason of a relay stack route published only to name its relay
 * (`trafficUntil === STACK_UNCOVERED_TRAFFIC_UNTIL_MS`, `0`). Nothing can serve it now, for one of three reasons this
 * word does not tell apart: no account of the relay can serve the model, the relay's VM is starting, restarting or
 * failed, or the vendor retired the model.
 */
export const STACK_UNCOVERED = "stack_uncovered";

/**
 * The `routing_skipped` reason of an entry's stack route left out because its relay's VM has no usable peer now (resting
 * after dials that sent nothing, or being attested again after its workerd restarted): the request goes to the routes it
 * has, and its record says which relay it did not ask (production 2026-11-19: a relay left out named nothing).
 */
export const RELAY_VM_UNAVAILABLE = "relay_vm_unavailable";

/**
 * The `routing_skipped` reason of a route currently down by live availability (`route_performance_hours` failure rule
 * or a failed stack daily check): customer traffic skips it until the next success, while pinned model checks still reach it.
 */
export const ROUTE_AVAILABILITY_DOWN = "route_availability_down";

/**
 * The `routing_skipped` reason of a route excluded by the default failover price guard (OD-270, 2026-12-16):
 * its workload cost exceeds `DEFAULT_PRICE_OVERFLOW_MULTIPLE` (1.5×) of the cheapest eligible route.
 */
export const PRICE_OVERFLOW_SKIP = "price_overflow";

const PRICE_OVERFLOW_GUIDANCE =
  'Higher-priced backup routes (> 1.5x cheapest) were held back by the default price guard. Retry shortly, enable "High-availability overflow" on your API key, or pass `"price_overflow": "allow"` in your routing settings.';

const PROTOCOL_API_PATH: Partial<Record<Protocol, string>> = {
  anthropic_messages: "/v1/messages",
  open_ai_responses: "/v1/responses",
  open_ai_chat: "/v1/chat/completions",
  gemini: "/v1beta/models",
};

const PROTOCOL_API_ORDER: readonly Protocol[] = ["anthropic_messages", "open_ai_responses", "open_ai_chat", "gemini"];

/**
 * Eligible public routes of `request.model` (including confidential `lane_relay` routes and transiently unavailable
 * routes) that can serve this caller and satisfy the request's proven capabilities, tier, client policy, trust filter,
 * preference filters, and region. Text-generation requests anchor across all text-generation protocols; non-generation
 * requests (embeddings, images, audio, video) anchor on `request.protocol` alone.
 *
 * Used as the price-floor anchor pool for the 1.5x default failover price guard (OD-270 / 2026-12-18) on both
 * native and cross-protocol translation paths so neither skipping `lane_relay` during translation nor holding a
 * sole expensive route on another protocol can silently escalate callers into > 1.5x routes.
 */
export function modelPriceFloorAnchors(
  snapshot: GatewaySnapshot,
  request: CanonicalRequest,
  nowMs: number,
  mediaUnknown: boolean,
  admit: {
    readonly tier: (route: RouteRecord) => boolean;
    readonly client: (route: RouteRecord) => boolean;
    readonly trusted: (route: RouteRecord) => boolean;
    readonly preference: (route: RouteRecord) => boolean;
    readonly region: (route: RouteRecord) => boolean;
    readonly chatCap: (route: RouteRecord) => boolean;
  },
): RouteRecord[] {
  const generation = isGeneration(request.protocol);
  return snapshot.routes.filter(
    (r) =>
      r.reservedFor === undefined &&
      !namesOnly(r) &&
      routeServes(r.expiresAt, nowMs) &&
      !releaseOutdated(r, nowMs) &&
      r.modelCheckHeld !== true &&
      r.availabilityDown !== true &&
      r.model === request.model &&
      (generation ? isGeneration(r.protocol) : r.protocol === request.protocol) &&
      capable(r, request, mediaUnknown) &&
      admit.tier(r) &&
      admit.client(r) &&
      admit.trusted(r) &&
      admit.preference(r) &&
      admit.region(r) &&
      admit.chatCap(r),
  );
}

/**
 * The anchors the default price guard takes its floor from: `anchors` without the routes that are failing but kept
 * serving (`availabilityFailing`), as long as one that is not failing remains. A failing route's low price is no price
 * a customer can rely on, and as the floor it would hold back the healthy routes that can answer. With every anchor
 * failing the floor stays as it is. A snapshot without the mark: every anchor.
 */
export function healthyPriceAnchors<T extends { readonly record: Pick<RouteRecord, "availabilityFailing"> }>(anchors: readonly T[]): readonly T[] {
  const healthy = anchors.filter((a) => a.record.availabilityFailing !== true);
  return healthy.length === 0 ? anchors : healthy;
}

/**
 * When every route on `clientProtocol` was held back by `filterByPriceOverflow`, returns the other protocols
 * (in `PROTOCOL_API_ORDER`) that currently have live, reachable supply within the price guard (`<= multiple` of
 * the cheapest anchor of the same price meter), or `[]` when an anchor on `clientProtocol` itself sits within
 * the price guard (temporarily down/resting) or no cross-protocol anchor within the price guard is currently live.
 */
export function cheaperLiveProtocolsForPriceOverflow(
  excluded: readonly Route[],
  anchors: readonly Route[],
  clientProtocol: Protocol,
  workload: Workload,
  isLive: (route: RouteRecord) => boolean,
  multiple = DEFAULT_PRICE_OVERFLOW_MULTIPLE,
): readonly Protocol[] {
  const excludedMinByMeter = new Map<PriceMeter, number>();
  for (const r of excluded) {
    const rp = routePrice(r.rate);
    const cost = workloadCost(rp, workload);
    if (!Number.isFinite(cost) || cost <= 0) continue;
    const prev = excludedMinByMeter.get(rp.meter);
    if (prev === undefined || cost < prev) excludedMinByMeter.set(rp.meter, cost);
  }
  if (excludedMinByMeter.size === 0) return [];
  const minByMeter = new Map<PriceMeter, number>();
  for (const anchor of anchors) {
    const rp = routePrice(anchor.rate);
    if (!excludedMinByMeter.has(rp.meter)) continue;
    const cost = workloadCost(rp, workload);
    if (!Number.isFinite(cost) || cost <= 0) continue;
    const prev = minByMeter.get(rp.meter);
    if (prev === undefined || cost < prev) minByMeter.set(rp.meter, cost);
  }
  const floorAnchorByMeter = new Map<PriceMeter, number>();
  for (const [meter, minCost] of minByMeter) {
    const excludedMin = excludedMinByMeter.get(meter)!;
    if (exceedsDefaultPriceOverflowGuard(excludedMin, minCost, { multiple })) {
      floorAnchorByMeter.set(meter, minCost);
    }
  }
  if (floorAnchorByMeter.size === 0) return [];
  const cheaperOtherProtocols = new Set<Protocol>();
  for (const anchor of anchors) {
    const rp = routePrice(anchor.rate);
    const minCost = floorAnchorByMeter.get(rp.meter);
    if (minCost === undefined) continue;
    const cost = workloadCost(rp, workload);
    if (!Number.isFinite(cost) || cost <= 0 || exceedsDefaultPriceOverflowGuard(cost, minCost, { multiple })) continue;
    if (anchor.record.protocol === clientProtocol) return [];
    if (isLive(anchor.record)) cheaperOtherProtocols.add(anchor.record.protocol);
  }
  return PROTOCOL_API_ORDER.filter((proto) => cheaperOtherProtocols.has(proto));
}

/** Public API paths for protocols returned by `cheaperLiveProtocolsForPriceOverflow`. */
export function priceOverflowApiPaths(protocols: readonly Protocol[]): readonly string[] {
  const paths: string[] = [];
  for (const proto of protocols) {
    const path = PROTOCOL_API_PATH[proto];
    if (path !== undefined) paths.push(path);
  }
  return paths;
}

/**
 * When every route on `clientProtocol` was held back by `filterByPriceOverflow`, returns the public API paths of
 * other protocols that currently have live, reachable supply within the price guard (`<= multiple` of the cheapest
 * anchor of the same price meter), or `[]` when an anchor on `clientProtocol` itself sits within the price guard
 * (temporarily down/resting) or no cross-protocol anchor within the price guard is currently live.
 */
export function cheaperLiveApisForPriceOverflow(
  excluded: readonly Route[],
  anchors: readonly Route[],
  clientProtocol: Protocol,
  workload: Workload,
  isLive: (route: RouteRecord) => boolean,
  multiple = DEFAULT_PRICE_OVERFLOW_MULTIPLE,
): readonly string[] {
  return priceOverflowApiPaths(
    cheaperLiveProtocolsForPriceOverflow(excluded, anchors, clientProtocol, workload, isLive, multiple),
  );
}

/**
 * Cheapest strictly positive finite workload cost per price meter (`tokens` / `units`) across `anchors`.
 * When `clientProtocol` is provided (unified mixed-protocol pools), translated targets that forfeit automatic
 * prompt caching (`anthropic_messages`) are priced at their effective `cacheHitRatio = 0`.
 */
export function minAnchorWorkloadCostByMeter(
  anchors: readonly { readonly rate: CustomerRate; readonly record?: Pick<RouteRecord, "protocol"> }[],
  workload: Workload,
  clientProtocol?: Protocol,
): Map<PriceMeter, number> {
  const minByMeter = new Map<PriceMeter, number>();
  for (const anchor of anchors) {
    const rp = routePrice(anchor.rate);
    const effective =
      clientProtocol !== undefined && anchor.record !== undefined
        ? effectiveWorkloadForRoute(workload, anchor.record.protocol, clientProtocol)
        : workload;
    const cost = workloadCost(rp, effective);
    if (!Number.isFinite(cost) || cost <= 0) continue;
    const prev = minByMeter.get(rp.meter);
    if (prev === undefined || cost < prev) minByMeter.set(rp.meter, cost);
  }
  return minByMeter;
}

/** Per-endpoint workload cost (USD) and meter for priced candidate routes. */
export function routeCostsByEndpoint(
  routes: readonly Route[],
  workload: Workload,
  clientProtocol?: Protocol,
): Map<string, { readonly meter: PriceMeter; readonly cost: number }> {
  const out = new Map<string, { readonly meter: PriceMeter; readonly cost: number }>();
  for (const r of routes) {
    if (out.has(r.record.endpointId)) continue;
    const rp = routePrice(r.rate);
    const effective =
      clientProtocol !== undefined
        ? effectiveWorkloadForRoute(workload, r.record.protocol, clientProtocol)
        : workload;
    const cost = workloadCost(rp, effective);
    if (Number.isFinite(cost) && cost > 0) out.set(r.record.endpointId, { meter: rp.meter, cost });
  }
  return out;
}

export { officialReferenceWorkloadCost, rateWithinOfficialComponents, type OfficialComponentTarget };

function resolveGatewayOfficialRouteRates(
  route: { readonly rate: CustomerRate; readonly record: Pick<RouteRecord, "quote"> & Partial<Pick<RouteRecord, "tier" | "tag">> },
  options?: {
    readonly feeBps?: number;
    readonly serviceTier?: ServiceTierName | null;
    readonly pricedAtMs?: number;
  },
): OfficialCheckedRouteRates | null {
  if (billsUnits(route.rate)) return null;
  const feeBps = options?.feeBps ?? route.rate.feeBps ?? 0;
  const serviceTier = quoteServiceTierFor(route.record, options?.serviceTier ?? null);
  const pricedAtMs = options?.pricedAtMs ?? 0;
  const quote = route.record.quote;
  const lcThreshold = quoteLongContextThreshold(quote, serviceTier, pricedAtMs);
  const stdLcThreshold = serviceTier !== null ? quoteLongContextThreshold(quote, null, pricedAtMs) : undefined;

  const baseRates: CustomerRate[] = [];
  if (lcThreshold !== undefined || stdLcThreshold !== undefined) {
    const baseQuote = effectiveSupplierQuote(quote, serviceTier, false, pricedAtMs);
    if (baseQuote === undefined) return null;
    const basePriced = generationPriceOf(baseQuote, feeBps, pricedAtMs);
    if (basePriced === undefined) return null;
    baseRates.push(basePriced.rate);
    if (serviceTier !== null) {
      const stdQuote = effectiveSupplierQuote(quote, null, false, pricedAtMs);
      if (stdQuote !== undefined) {
        const stdPriced = generationPriceOf(stdQuote, feeBps, pricedAtMs);
        if (stdPriced === undefined) return null;
        baseRates.push(stdPriced.rate);
      }
    }
  } else {
    baseRates.push(route.rate);
  }

  const longContextTiers: OfficialCheckedLongContext[] = [];
  const addLongContext = (tier: ServiceTierName | null, threshold: number): boolean => {
    const lcQuote = effectiveSupplierQuote(quote, tier, true, pricedAtMs);
    if (lcQuote === undefined) return false;
    const lcPriced = generationPriceOf(lcQuote, feeBps, pricedAtMs);
    if (lcPriced === undefined) return false;
    longContextTiers.push({ thresholdInputTokens: threshold, rate: lcPriced.rate });
    return true;
  };

  if (lcThreshold !== undefined && !addLongContext(serviceTier, lcThreshold)) return null;
  if (stdLcThreshold !== undefined && !addLongContext(null, stdLcThreshold)) return null;
  return { baseRates, ...(longContextTiers.length > 0 ? { longContextTiers } : {}) };
}

/**
 * Checks whether a token-billed route sits at or below `official` on every billed component across both its base
 * rate and (when configured on the route) its long-context tier, delegating to `@gray/routing`'s canonical
 * `routeRatesWithinOfficialReference` shared with `@gray/control/catalog`.
 */
export function routeWithinOfficialReference(
  route: { readonly rate: CustomerRate; readonly record: Pick<RouteRecord, "quote"> },
  official: OfficialReferencePrice,
  options?: {
    readonly feeBps?: number;
    readonly serviceTier?: ServiceTierName | null;
    readonly pricedAtMs?: number;
  },
): boolean {
  const resolved = resolveGatewayOfficialRouteRates(route, options);
  return resolved !== null && routeRatesWithinOfficialReference(resolved, official);
}

/**
 * OD-270 Option C official-reference anchor filter (2026-12-19), delegating to `@gray/routing`'s canonical
 * `evaluateOfficialReferenceAnchor` shared with `@gray/control/catalog`.
 * Returns null to fail closed to 503 whenever any precondition fails or zero routes qualify.
 */
export function filterByOfficialReferenceAnchor<T extends { readonly rate: CustomerRate; readonly record: Pick<RouteRecord, "protocol" | "quote"> }>(input: {
  readonly routes: readonly T[];
  readonly allAnchors: readonly T[];
  readonly clientProtocol: Protocol;
  readonly upstreamProtocol: Protocol;
  readonly cheaperApis: readonly string[];
  readonly official: OfficialReferencePrice | undefined;
  readonly workload: Workload;
  readonly nowMs: number;
  readonly explicitlyCapped?: boolean;
  readonly feeBps?: number;
  readonly serviceTier?: ServiceTierName | null;
  readonly pricedAtMs?: number;
  readonly multiple?: number;
  readonly exempt?: (route: T) => boolean;
  readonly sameProtocolAnchor?: (record: T["record"]) => boolean;
}): { readonly kept: T[]; readonly excluded: T[] } | null {
  const isSameApi =
    input.sameProtocolAnchor ??
    ((record: T["record"]) => record.protocol === input.clientProtocol || record.protocol === input.upstreamProtocol);
  const costOf = (route: T) => {
    const rp = routePrice(route.rate);
    return { meter: rp.meter, cost: workloadCost(rp, input.workload) };
  };
  const checkOpts = {
    feeBps: input.feeBps,
    serviceTier: input.serviceTier ?? null,
    pricedAtMs: input.pricedAtMs ?? input.nowMs,
  };
  return evaluateOfficialReferenceAnchor({
    routes: input.routes,
    allAnchors: input.allAnchors,
    hasCheaperLiveOtherApi: input.cheaperApis.length > 0,
    official: input.official,
    workload: input.workload,
    nowMs: input.nowMs,
    explicitlyCapped: input.explicitlyCapped,
    multiple: input.multiple,
    routeCost: costOf,
    anchorCost: costOf,
    isSameApiAnchor: (anchor) => isSameApi(anchor.record),
    routeRates: (route) => resolveGatewayOfficialRouteRates(route, checkOpts),
    exempt: input.exempt,
  });
}

/** Context captured during admission/translation to compute exact served-vs-floor price-guard disclosure. */
export interface PriceGuardContext {
  readonly reason: PriceOverflowDisclosureReason;
  readonly floorCostByMeter: ReadonlyMap<PriceMeter, number>;
  readonly routeCostByEndpoint: ReadonlyMap<string, { readonly meter: PriceMeter; readonly cost: number }>;
}

/**
 * Computes the rounded disclosure multiple (2 decimals) and exact basis-points integer (`bigint`) when `routeCost`
 * exceeds `DEFAULT_PRICE_OVERFLOW_MULTIPLE` (1.5x) of `floorCost`, or null otherwise.
 */
export function priceGuardMultipleOf(
  routeCost: number,
  floorCost: number,
  multiple = DEFAULT_PRICE_OVERFLOW_MULTIPLE,
): { readonly multiple: number; readonly multipleBps: bigint } | null {
  if (!Number.isFinite(routeCost) || !Number.isFinite(floorCost) || floorCost <= 0) return null;
  if (!exceedsDefaultPriceOverflowGuard(routeCost, floorCost, { multiple })) return null;
  const ratio = routeCost / floorCost;
  if (!Number.isFinite(ratio) || ratio <= 1 || ratio > 1e9) return null;
  const rounded = Math.round(ratio * 100) / 100;
  const multipleBps = BigInt(Math.round(ratio * 10_000));
  if (rounded <= 1 || multipleBps < RECEIPT_PRICE_GUARD_MIN_MULTIPLE_BPS) return null;
  return { multiple: rounded, multipleBps };
}

/**
 * Keeps only routes whose workload cost is at most `multiple` times the cheapest strictly positive route in `anchorRoutes`
 * of the same price meter (`tokens` or `units`). `anchorRoutes` includes live routes plus transiently unavailable and
 * cross-protocol eligible public routes so neither an outage on the sole low-price provider nor a protocol/translation
 * split can silently escalate traffic into a higher-priced route.
 */
export function filterByPriceOverflow<T extends { readonly rate: CustomerRate; readonly record?: Pick<RouteRecord, "protocol"> }>(
  routes: readonly T[],
  anchorRoutes: readonly { readonly rate: CustomerRate; readonly record?: Pick<RouteRecord, "protocol"> }[],
  workload: Workload,
  multiple = DEFAULT_PRICE_OVERFLOW_MULTIPLE,
  exempt?: (route: T) => boolean,
  clientProtocol?: Protocol,
): { readonly kept: T[]; readonly excluded: T[] } {
  const minByMeter = minAnchorWorkloadCostByMeter(anchorRoutes, workload, clientProtocol);
  const kept: T[] = [];
  const excluded: T[] = [];
  for (const route of routes) {
    if (exempt?.(route) === true) {
      kept.push(route);
      continue;
    }
    const rp = routePrice(route.rate);
    const minCost = minByMeter.get(rp.meter);
    if (minCost === undefined) {
      kept.push(route);
      continue;
    }
    const effective =
      clientProtocol !== undefined && route.record !== undefined
        ? effectiveWorkloadForRoute(workload, route.record.protocol, clientProtocol)
        : workload;
    const cost = workloadCost(rp, effective);
    if (exceedsDefaultPriceOverflowGuard(cost, minCost, { multiple })) excluded.push(route);
    else kept.push(route);
  }
  return { kept, excluded };
}

export { CAPACITY_FALLBACK_MAX_PRICE_MULTIPLE, MAX_CAPACITY_FALLBACK_BANDS, allowsCapacityCrossBandFallback };

/**
 * Selects the next stepped 1.5x fallback band from out-of-band `candidates` during cross-band capacity fallback
 * (2026-12-23):
 * 1. Drops any extreme outlier exceeding `maxMultiple` (default `CAPACITY_FALLBACK_MAX_PRICE_MULTIPLE`, 6x) of
 *    Band 0's cheapest eligible anchor (`originalFloorByMeter`) into `overCeiling` (never admitted or held).
 * 2. Anchors a tight `bandMultiple` (default `DEFAULT_PRICE_OVERFLOW_MULTIPLE`, 1.5x) band at the cheapest
 *    surviving candidate so each fallback step tries the lowest-priced available tier first and keeps the credit
 *    hold bounded to that tier; costlier surviving routes stay in `remaining` for a subsequent step if needed.
 */
export function selectCapacityFallbackBand<T extends { readonly rate: CustomerRate; readonly record?: Pick<RouteRecord, "protocol"> }>(
  candidates: readonly T[],
  originalFloorByMeter: ReadonlyMap<PriceMeter, number>,
  workload: Workload,
  clientProtocol?: Protocol,
  options?: { readonly maxMultiple?: number; readonly bandMultiple?: number },
): { readonly band: T[]; readonly remaining: T[]; readonly overCeiling: T[] } {
  const maxMultiple = options?.maxMultiple ?? CAPACITY_FALLBACK_MAX_PRICE_MULTIPLE;
  const bandMultiple = options?.bandMultiple ?? DEFAULT_PRICE_OVERFLOW_MULTIPLE;
  const withinCeiling: T[] = [];
  const overCeiling: T[] = [];
  for (const route of candidates) {
    const rp = routePrice(route.rate);
    const floorCost = originalFloorByMeter.get(rp.meter);
    if (floorCost === undefined) {
      withinCeiling.push(route);
      continue;
    }
    const effective =
      clientProtocol !== undefined && route.record !== undefined
        ? effectiveWorkloadForRoute(workload, route.record.protocol, clientProtocol)
        : workload;
    const cost = workloadCost(rp, effective);
    if (exceedsDefaultPriceOverflowGuard(cost, floorCost, { multiple: maxMultiple })) {
      overCeiling.push(route);
    } else {
      withinCeiling.push(route);
    }
  }
  if (withinCeiling.length === 0) return { band: [], remaining: [], overCeiling };
  const stepped = filterByPriceOverflow(withinCeiling, withinCeiling, workload, bandMultiple, undefined, clientProtocol);
  return { band: stepped.kept, remaining: stepped.excluded, overCeiling };
}

function formatOrList(items: readonly string[]): string {
  if (items.length <= 2) return items.join(" or ");
  return `${items.slice(0, -1).join(", ")}, or ${items.at(-1)}`;
}

/** Retryable 503 returned when every live route exceeds the default 1.5x cheapest-route price guard. */
export function priceOverflowUnavailableError(cheaperLiveApis: readonly string[] = []): ApiError {
  if (cheaperLiveApis.length > 0) {
    const apis = formatOrList(cheaperLiveApis);
    return new ApiError(503, "provider_at_capacity")
      .withRetryAfter(5n)
      .withMessage(
        `Lower-priced providers for this model serve on ${apis}. Higher-priced routes on this endpoint (> 1.5x cheapest) were held back by the default price guard. To use this endpoint directly, enable "High-availability overflow" on your API key or pass \`"price_overflow": "allow"\` in your routing settings; otherwise switch to ${apis}.`,
      )
      .withHelp("keys");
  }
  return new ApiError(503, "provider_at_capacity")
    .withRetryAfter(5n)
    .withMessage(`Low-price providers for this model are temporarily unavailable. ${PRICE_OVERFLOW_GUIDANCE}`)
    .withHelp("keys");
}

/** The most of a refusal an error repeats: a client may name a member anything. */
const REFUSAL_TOLD_MAX = 200;

/**
 * 400 returned when every live route of the client's API exceeds the price guard and the cheaper APIs (`cheaperLiveApis`)
 * cannot take the request, because the translation refuses a field of it (`refusal`). The same request is refused for
 * as long as the cheaper routes are on those APIs alone, so it is not retryable. Names the field's place, never the field's own value.
 */
export function priceOverflowUntranslatableError(cheaperLiveApis: readonly string[], refusal: Refusal): ApiError {
  const apis = cheaperLiveApis.length === 0 ? "another API" : formatOrList(cheaperLiveApis);
  const why = refusal.message.length > REFUSAL_TOLD_MAX ? `${refusal.message.slice(0, REFUSAL_TOLD_MAX)}…` : refusal.message;
  return refusalError(refusal)
    .withMessage(
      `Lower-priced providers for this model serve on ${apis}, and this request cannot be translated to them: ${why}. Remove or change it, or switch to ${apis}. To use the higher-priced routes on this endpoint (> 1.5x cheapest), enable "High-availability overflow" on your API key or pass \`"price_overflow": "allow"\` in your routing settings.`,
    )
    .withHelp("keys");
}

/** Appends price-guard guidance to retryable capacity/upstream failures when expensive backup routes were held back. */
export function withPriceOverflowGuidance(error: ApiError, excluded: number): ApiError {
  if (excluded <= 0 || (error.status !== 429 && error.status !== 502 && error.status !== 503 && error.status !== 504)) return error;
  const base = error.ownMessage ?? catalog(error.code)[0];
  if (base.includes("price_overflow")) return error;
  const withMsg = error.withMessage(`${base} ${PRICE_OVERFLOW_GUIDANCE}`);
  return withMsg.help === undefined && catalog(error.code)[1] === null ? withMsg.withHelp("keys") : withMsg;
}

/**
 * The `routing_skipped` reason of a route its model check holds (`modelCheckHeld`: it stands `not_model` or `mixed`):
 * customer traffic skips it until a later round clears it, while pinned model checks still reach it.
 */
export const MODEL_CHECK_HELD = "model_check_held";

/**
 * The `routing_skipped` reason (main gateway only) and 400 error code when a route's declared
 * `accepted_clients` allowlist does not admit this request's identified client (`@gray/client-apps`
 * `clientAdmitted`). M13 (B4): lane records omit client-policy skips from `routing_skipped` entirely
 * and rewrite `errorCode` from `CLIENT_NOT_ACCEPTED` to `ROUTE_INELIGIBLE` before leaving the CVM.
 */
export const CLIENT_NOT_ACCEPTED = "client_not_accepted";

/** Generic non-identifying replacement for `CLIENT_NOT_ACCEPTED` on records and logs leaving the confidential entry CVM (M13). */
export const ROUTE_INELIGIBLE = "route_ineligible";

/**
 * The `routing_skipped` reason when a single-cap-field Chat Completions route (`chatCapField`) cannot carry a
 * confidential-entry request whose body uses the opposite output-cap field (or omits `max_completion_tokens` on a
 * `max_completion_tokens`-only route) without renaming under `gray-lane-rewrites-v1`.
 */
export const CHAT_CAP_FIELD_MISMATCH = "chat_cap_field_mismatch";

/**
 * Whether `route` is out of traffic at `nowMs` because its traffic limit has passed (@gray/snapshot `trafficEnded`, the
 * rule the model lists read too): its relay's VM still serves an older release, or it is published only to name its relay.
 */
export function releaseOutdated(route: Pick<RouteRecord, "trafficUntil">, nowMs: number): boolean {
  return trafficEnded(route.trafficUntil, nowMs);
}

/**
 * Classifies why `route` is out of traffic at `nowMs` for `routing_skipped` and 0-attempt skip attribution:
 * `null` while its traffic limit has not passed, `STACK_UNCOVERED` when published with
 * `trafficUntil === STACK_UNCOVERED_TRAFFIC_UNTIL_MS` (`0`) solely to name its relay,
 * or `RELEASE_OUTDATED` when a positive release traffic window has elapsed.
 */
export function trafficLimitSkipReason(
  route: Pick<RouteRecord, "trafficUntil">,
  nowMs: number,
): typeof STACK_UNCOVERED | typeof RELEASE_OUTDATED | null {
  if (!trafficEnded(route.trafficUntil, nowMs)) return null;
  return route.trafficUntil === STACK_UNCOVERED_TRAFFIC_UNTIL_MS ? STACK_UNCOVERED : RELEASE_OUTDATED;
}

/** The offer service regions a preference names (crates/gray-gateway/src/provider_offers.rs `SERVICE_REGIONS`, `region_matches`). */
const US = new Set(["US East", "US West"]);
const EU = new Set(["Germany", "France", "Netherlands"]);

export function regionMatches(preference: string, serviceRegion: string | null): boolean {
  if (preference === "any") return true;
  if (preference === "us") return serviceRegion !== null && US.has(serviceRegion);
  if (preference === "eu") return serviceRegion !== null && EU.has(serviceRegion);
  return serviceRegion === preference;
}

export type PricingRefusalCode =
  | "routing_max_price_excluded_all"
  | "supplier_quote_unavailable"
  | "unsupported_service_tier"
  | "unsupported_hosted_tool"
  | "unsupported_long_context";

export interface PricingOptions {
  /** Single UTC pricing instant (Unix ms) captured once at admission start. */
  readonly pricedAtMs: number;
  readonly features?: RequestedPricingFeatures;
  /** Conservative upper bound on input tokens (`bodyBound + promptOverhead`), or undefined when unbounded. */
  readonly inputUpperBound?: bigint;
  /** Expected input tokens for routing quote selection (when absent, falls back to `inputUpperBound`). */
  readonly estimatedInputTokens?: bigint;
  /** Vendor long-context input token threshold for this model (from reference catalog), when tiered. */
  readonly modelLongContextThreshold?: number;
  /** Uniform customer rate override supplied by `PrivatePricingSession` (preserves per-route supplier `record.quote`). */
  readonly customerRateOverride?: CustomerRate;
}

export type Priced =
  | { readonly ok: true; readonly routes: Route[]; readonly bound: RateBound; readonly toolReserve: bigint; readonly unpriced?: readonly RouteRecord[] }
  // The status follows the code: only a missing supplier quote is Gray's (503); every other refusal is the request's.
  | { readonly ok: false; readonly status: 400; readonly code: Exclude<PricingRefusalCode, "supplier_quote_unavailable">; readonly serviceTier?: ServiceTierName; readonly pricedOut?: readonly PricedOut<RouteRecord>[] }
  | { readonly ok: false; readonly status: 503; readonly code: "supplier_quote_unavailable"; readonly serviceTier?: undefined; readonly pricedOut?: undefined };

/** Turns a `priceRoutes` refusal into a public `ApiError`, naming the requested service tier or `max_price` source when known. */
export function pricingRefusalError(
  priced: Extract<Priced, { readonly ok: false }>,
  context?: { readonly model?: string | null; readonly maxPriceSources?: readonly PreferenceSource[] },
): ApiError {
  if (priced.code === "routing_max_price_excluded_all" && context?.model != null) {
    return routingMaxPriceExcludedError(context.model, context.maxPriceSources);
  }
  const err = new ApiError(priced.status, priced.code);
  if (priced.code === "unsupported_service_tier") {
    if (priced.serviceTier === "fast") {
      return err
        .withParam("speed")
        .withMessage(
          'No verified provider of this model currently supports fast mode (`speed: "fast"`). Turn off fast mode (for example `/fast` in Claude Code) and send the request again without it, or choose another model.',
        );
    }
    if (priced.serviceTier === "priority") {
      return err
        .withParam("service_tier")
        .withMessage(
          'No verified provider of this model currently supports the `priority` service tier (`service_tier: "priority"`). Send the request again without `service_tier: "priority"` to use standard routing, or choose another model.',
        );
    }
  }
  return err;
}

/**
 * Whether a route may serve under its quote (`image_gate`, then `image_usage_known`, @gray/snapshot
 * image-gate.ts): what the gate reads of the route is its own protocol, whether its report proved
 * `image_output` (which requires an `IMAGE` entry in `candidatesTokensDetails`) and whether its quote
 * prices image output tokens. Its route view says `image_usage_unproved`. The image APIs bill by their own
 * meters (apis.ts) and never come here.
 */
export function imageUsageKnown(record: RouteRecord): boolean {
  return imageGate(record.protocol, (record.proved ?? []).includes("image_output"), record.quote.media.imageOutput !== null);
}

/** A customer's price ceiling (routing.rs `MaxPrice`, @gray/routing), micro-USD per million tokens; null for none. */
export type { MaxPrice };

/**
 * `within_max_price`: a rate within the request's `maxPrice` (`Preference::within_max_price`): its input
 * at the dearest rate the request can bill its own input at (input; the cache-write rates where the
 * request states a write; the image and audio rates where it may carry media), its output at the dearest
 * output rate. A rate that bills units is within any ceiling.
 */
export function withinMaxPrice(maxPrice: MaxPrice | null, rate: CustomerRate, billed: BilledInput): boolean {
  if (maxPrice === null || billsUnits(rate)) return true;
  const { input, output } = comparedRates(rate, billed);
  return (maxPrice.input === null || input <= maxPrice.input) && (maxPrice.output === null || output <= maxPrice.output);
}

/** The two rates a `maxPrice` ceiling is compared with (`compared_rates`): the dearest input rate the request can be billed at, and the output rate. */
export function comparedRates(rate: CustomerRate, billed: BilledInput): { readonly input: bigint; readonly output: bigint } {
  const r = tokenRates(rate);
  let input = r.input;
  if (billed.cacheWrite && r.cacheWrite > input) input = r.cacheWrite;
  if (billed.cacheWrite1h && r.cacheWrite1h > input) input = r.cacheWrite1h;
  if (billed.media) {
    if (r.imageInput > input) input = r.imageInput;
    if (r.audioInput > input) input = r.audioInput;
  }
  return { input, output: reserveOutput(rate) };
}

/** A route the request's `maxPrice` priced out, with the two rates the ceiling was compared with (`comparedRates`). */
export interface PricedOut<T> {
  readonly route: T;
  readonly input: bigint;
  readonly output: bigint;
}

/**
 * `bound_routes` (`price_routes` after its quote filter): drops the routes whose image usage is not known
 * (`imageGate` of what `gateOf` reads of each), then those without a customer rate (`rateOf` or `holdRateOfFn`)
 * and those whose conservative hold rate exceeds the request's `maxPrice`, in that order, and bounds the rest at
 * their hold rates and whether each bills the cache lifetime asked for (`ttlOf`, read only for a route that
 * enters the bound). With no route left, the refusal: 400 `routing_max_price_excluded_all` when the ceiling
 * excluded any, else 503 `supplier_quote_unavailable`; a route the image gate dropped was never priced, so it
 * never makes it the first. The kept routes keep their order. The ceiling's refusal names the routes it priced
 * out, with the hold rates it compared (`bound_routes_noting`): what the request's routing record says of it.
 */
export function boundRoutes<T>(
  routes: readonly T[],
  gateOf: (route: T) => { readonly protocol: Protocol; readonly proved: boolean; readonly pricesImageTokens: boolean },
  rateOf: (route: T) => CustomerRate | undefined,
  ttlOf: (route: T) => boolean,
  maxPrice: MaxPrice | null,
  billed: BilledInput,
  holdRateOfFn?: (route: T) => CustomerRate | undefined,
):
  | { readonly ok: true; readonly kept: { readonly route: T; readonly rate: CustomerRate; readonly holdRate: CustomerRate }[]; readonly bound: RateBound; readonly unpriced?: readonly T[] }
  | { readonly ok: false; readonly status: 400; readonly code: "routing_max_price_excluded_all"; readonly pricedOut: readonly PricedOut<T>[] }
  | { readonly ok: false; readonly status: 503; readonly code: "supplier_quote_unavailable"; readonly pricedOut?: undefined } {
  const gated = routes.filter((r) => {
    const gate = gateOf(r);
    return imageGate(gate.protocol, gate.proved, gate.pricesImageTokens);
  });
  let bound = rateBound(billed);
  // A customer price ceiling is applied here against the conservative hold rate rather than after ranking,
  // so no route that could settle above `maxPrice` survives and the reservation is sized from the survivors.
  const pricedOut: PricedOut<T>[] = [];
  const unpriced: T[] = [];
  const kept: { route: T; rate: CustomerRate; holdRate: CustomerRate }[] = [];
  for (const route of gated) {
    const rate = rateOf(route);
    const holdRate = holdRateOfFn !== undefined ? holdRateOfFn(route) : rate;
    if (rate === undefined || holdRate === undefined) {
      unpriced.push(route);
      continue;
    }
    if (!withinMaxPrice(maxPrice, holdRate, billed)) {
      pricedOut.push({ route, ...comparedRates(holdRate, billed) });
      continue;
    }
    bound = includeRate(bound, holdRate, ttlOf(route));
    kept.push({ route, rate, holdRate });
  }
  if (kept.length === 0) return pricedOut.length > 0 ? { ok: false, status: 400, code: "routing_max_price_excluded_all", pricedOut } : { ok: false, status: 503, code: "supplier_quote_unavailable" };
  return unpriced.length > 0 ? { ok: true, kept, bound, unpriced } : { ok: true, kept, bound };
}

const I64_MAX = 0x7fff_ffff_ffff_ffffn;

/**
 * Conservative micro-USD reserve covering per-call hosted tool surcharges across `routes`
 * (using explicit `max_uses` when declared by the request, or `DEFAULT_UNBOUNDED_TOOL_USES`).
 */
export function toolReserveMicrousd(routes: readonly Route[], features: RequestedPricingFeatures, feeBps: number): bigint {
  if (features.hostedTools.length === 0 || routes.length === 0) return 0n;
  let total = 0n;
  for (const reqTool of features.hostedTools) {
    let maxRate = 0n;
    for (const r of routes) {
      const raw = r.record.quote.toolPrices?.[reqTool.tool];
      if (raw === undefined || !Number.isSafeInteger(raw) || raw < 0) continue;
      const c = customerRate(BigInt(raw), feeBps);
      if (c !== undefined && c > maxRate) maxRate = c;
    }
    const uses = reqTool.maxUses !== null ? BigInt(reqTool.maxUses) : DEFAULT_UNBOUNDED_TOOL_USES;
    const part = uses * maxRate;
    total = total + part > I64_MAX ? I64_MAX : total + part;
  }
  return total;
}

/** Per-route worst-case hosted tool reserve (micro-USD) across the request's requested hosted tools. */
export function routeToolReserveMicrousd(route: Route, features: RequestedPricingFeatures, feeBps: number): bigint {
  if (features.hostedTools.length === 0) return 0n;
  let total = 0n;
  for (const reqTool of features.hostedTools) {
    const raw = route.record.quote.toolPrices?.[reqTool.tool];
    if (raw === undefined || !Number.isSafeInteger(raw) || raw < 0) continue;
    const c = customerRate(BigInt(raw), feeBps);
    if (c === undefined) continue;
    const uses = reqTool.maxUses !== null ? BigInt(reqTool.maxUses) : DEFAULT_UNBOUNDED_TOOL_USES;
    const part = uses * c;
    total = total + part > I64_MAX ? I64_MAX : total + part;
  }
  return total;
}

/**
 * 1.25x integer safety margin (5/4) applied when comparing `estimatedInputTokens` (`floor(utf8Bytes / 4)`)
 * against a route's `long_context` threshold. Across the frozen calibration corpus
 * (`docs/research/partial-token-divisor.md`), `floor(bytes / 4)` measures aggregate `est / real` of
 * 0.92 (`o200k`) and 0.83 (`cl100k`), and lower for CJK/code-dense inputs. Comparing
 * `estimatedInput * 5n > BigInt(th) * 4n` switches prompts whose true token count can cross `th`
 * (e.g. ~220k–272k estimated against a 272k threshold) to the long-context routing quote while keeping
 * prompts up to 0.8 * `th` (~217.6k for 272k) on the base routing quote.
 */
const LONG_CONTEXT_ESTIMATE_MARGIN_NUM = 5n;
const LONG_CONTEXT_ESTIMATE_MARGIN_DEN = 4n;

function estimateExceedsThreshold(estimatedInput: bigint, threshold: number): boolean {
  return estimatedInput * LONG_CONTEXT_ESTIMATE_MARGIN_NUM > BigInt(threshold) * LONG_CONTEXT_ESTIMATE_MARGIN_DEN;
}

/**
 * `price_routes`: each route's customer rate from its approved quote and the platform fee (its image and
 * audio token prices included, plus optional service-tier, long-context and hosted-tool filtering and
 * hold bounding), through `boundRoutes`.
 */
export function priceRoutes(records: readonly RouteRecord[], billed: BilledInput, feeBps: number, maxPrice: MaxPrice | null, options: PricingOptions): Priced {
  const { pricedAtMs } = options;
  const features = options.features ?? NO_PRICING_FEATURES;
  let pool = records;
  if (features.serviceTier !== null && pool.length > 0) {
    // Admit native `serviceTiers[tier]` offers and, for `service_tier: "priority"`, dedicated `fast` / `priority`
    // endpoints (Option A still excludes time-windowed offers). Strict: if none qualify, return 400.
    pool = pool.filter((r) => priorityRouteKind(r, features.serviceTier) !== "none");
    if (pool.length === 0) return { ok: false, status: 400, code: "unsupported_service_tier", serviceTier: features.serviceTier };
  }
  // Offers without `tool_prices` (or without a price for a given hosted tool) remain eligible and include
  // hosted tool calls in their token price with no per-call reserve or surcharge; providers that want
  // per-call billing set `tool_prices`, and providers that do not want to serve hosted tools decline them
  // in their own software.
  if (options.customerRateOverride !== undefined) {
    const uniformRate = options.customerRateOverride;
    const bounded = boundRoutes(
      pool,
      (record) => ({ protocol: record.protocol, proved: (record.proved ?? []).includes("image_output"), pricesImageTokens: record.quote.media.imageOutput !== null }),
      () => uniformRate,
      (record) => record.cacheTtlAsRequested,
      maxPrice,
      billed,
    );
    if (!bounded.ok) return bounded;
    const routes = bounded.kept.map(({ route, rate }) => ({ record: route, rate }));
    return { ok: true, routes, bound: bounded.bound, toolReserve: 0n, ...(bounded.unpriced !== undefined ? { unpriced: bounded.unpriced } : {}) };
  }
  const modelThreshold = options.modelLongContextThreshold;
  const inputUpper = options.inputUpperBound;
  // A route whose quote carries no long_context threshold is flat-priced (legacy/subscription) and never dropped here;
  // its hold and charge use base rates regardless of inputUpperBound (including undefined). Routes that do declare a
  // long_context threshold above the catalog threshold are excluded once input may cross the catalog threshold.
  if (modelThreshold !== undefined && (inputUpper === undefined || inputUpper > BigInt(modelThreshold)) && pool.length > 0) {
    pool = pool.filter((r) => {
      const quoteTier = quoteServiceTierFor(r, features.serviceTier);
      const th = quoteLongContextThreshold(r.quote, quoteTier, pricedAtMs);
      if (th !== undefined && th > modelThreshold) return false;
      if (quoteTier !== null) {
        const baseTh = quoteLongContextThreshold(r.quote, null, pricedAtMs);
        if (baseTh !== undefined && baseTh > modelThreshold) return false;
      }
      return true;
    });
    if (pool.length === 0) return { ok: false, status: 400, code: "unsupported_long_context" };
  }
  const estimatedInput = options.estimatedInputTokens;
  const bounded = boundRoutes(
    pool,
    (record) => ({ protocol: record.protocol, proved: (record.proved ?? []).includes("image_output"), pricesImageTokens: record.quote.media.imageOutput !== null }),
    (record) => {
      const quoteTier = quoteServiceTierFor(record, features.serviceTier);
      const th = quoteLongContextThreshold(record.quote, quoteTier, pricedAtMs);
      const mayHitLongContext = th !== undefined && (inputUpper === undefined || inputUpper > BigInt(th));
      const expectLongContext = th !== undefined && (estimatedInput !== undefined ? estimateExceedsThreshold(estimatedInput, th) : mayHitLongContext);
      return routingGenerationPriceOf(record.quote, feeBps, quoteTier, expectLongContext, pricedAtMs)?.rate;
    },
    (record) => record.cacheTtlAsRequested,
    maxPrice,
    billed,
    (record) => {
      const quoteTier = quoteServiceTierFor(record, features.serviceTier);
      const th = quoteLongContextThreshold(record.quote, quoteTier, pricedAtMs);
      const mayHitLongContext = th !== undefined && (inputUpper === undefined || inputUpper > BigInt(th));
      const expectLongContext = th !== undefined && estimatedInput !== undefined && estimateExceedsThreshold(estimatedInput, th);
      const baseTh = quoteTier !== null ? quoteLongContextThreshold(record.quote, null, pricedAtMs) : undefined;
      const baseMayHitLongContext = baseTh !== undefined && (inputUpper === undefined || inputUpper > BigInt(baseTh));
      const baseExpectLongContext = baseTh !== undefined && estimatedInput !== undefined && estimateExceedsThreshold(estimatedInput, baseTh);
      return holdGenerationPriceOf(
        record.quote,
        feeBps,
        quoteTier,
        mayHitLongContext || expectLongContext,
        pricedAtMs,
        baseMayHitLongContext || baseExpectLongContext,
      )?.rate;
    },
  );
  if (!bounded.ok) return bounded;
  const routes = bounded.kept.map(({ route, rate, holdRate }) => (sameCustomerRate(rate, holdRate) ? { record: route, rate } : { record: route, rate, holdRate }));
  return { ok: true, routes, bound: bounded.bound, toolReserve: toolReserveMicrousd(routes, features, feeBps), ...(bounded.unpriced !== undefined ? { unpriced: bounded.unpriced } : {}) };
}

/** A route still priced within the admitted bound (`CustomerRate::within`): failover never moves above it. */
export function withinBound(route: Route, bound: RateBound): boolean {
  return within(holdRateOf(route), bound, route.record.cacheTtlAsRequested);
}

/** The largest prompt allowance any route declared (`prompt_overhead`), or the reserved default. */
export function promptOverhead(routes: readonly Route[], reserved: bigint): bigint {
  let most: bigint | undefined;
  for (const r of routes) {
    const v = r.record.promptOverheadTokens === null ? reserved : BigInt(r.record.promptOverheadTokens);
    if (most === undefined || v > most) most = v;
  }
  return most ?? reserved;
}

/** The largest output allowance any route declared (`output_overhead`), or none. */
export function outputOverhead(routes: readonly Route[]): bigint {
  let most = 0n;
  for (const r of routes) {
    const v = BigInt(r.record.outputOverheadTokens ?? 0);
    if (v > most) most = v;
  }
  return most;
}

const U64_MAX = 0xffff_ffff_ffff_ffffn;

/**
 * The price ranking compares a route by (`customer_reference_price`, `reference_price`, `reference_basket`), in customer
 * micro-USD: a token-billed route's one million input and one million output tokens at its input and output rates (cache
 * and image or audio token prices are not part of it), a unit-billed route's one million billing units at its unit
 * price, each in its own meter, which price ranking compares only with routes of the same meter. Past u64, as the
 * server's `checked_add`, no price.
 */
export function referencePrice(rate: CustomerRate): QuotedPrice | undefined {
  if (billsUnits(rate)) return { meter: "units", amount: rate.media.unit ?? 0n };
  const amount = rate.input + rate.output;
  return amount <= U64_MAX ? { meter: "tokens", amount } : undefined;
}

/**
 * One Ranker per snapshot version restored from a checkpoint the snapshot carries as text (a test's own snapshot, as the
 * server's restart reads one). Its checkpoint is part of the key: a snapshot of another source may reach the same version.
 */
let restored: { version: number; checkpoint: string; ranker: Ranker } | null = null;

/** A ranker with no samples: what ranking reads without a ranking base, or past its age (design D4). Holds nothing: no circuit, no lease. */
const UNMEASURED = new Ranker();

/**
 * The ranker `snapshot`'s routes rank with at `nowMs`: the isolate's ranking base (ranking-base.ts, the endpoint roots'
 * samples from the ranking feed) while it is within CONFIG_ALERT_AGE_MS; a checkpoint the snapshot carries as text (a
 * test's); else none (every route unmeasured, as before the feed). The base's age is judged at `feedAt`: a request's
 * one freshness verdict (inference/state.ts `rankingFeedAt`), `nowMs` for a caller without one. Every function below
 * that takes a `feedAt` passes it here, so the reads of one request agree on whether it has a feed.
 */
function rankerFor(snapshot: GatewaySnapshot, nowMs: number, feedAt = nowMs): Ranker {
  const r = snapshot.ranking;
  if (r instanceof RankingBase) return r.current(feedAt) ?? UNMEASURED;
  if (r === null) return UNMEASURED;
  if (restored?.version !== snapshot.version || restored.checkpoint !== r) {
    const fresh = new Ranker();
    try {
      fresh.restore(parseStrict(r), nowMs);
    } catch {
      // A checkpoint that does not parse ranks every route as unmeasured.
    }
    restored = { version: snapshot.version, checkpoint: r, ranker: fresh };
  }
  return restored.ranker;
}

/** Each route record's rank keys, buffered and streamed (`rank_key`), worked out once per record (a snapshot version's). */
const rankKeys = new WeakMap<RouteRecord, [buffered: string | undefined, streamed: string | undefined]>();

/** Each route record's rank keys in an egress region other than the gateway's (`rankKeyOf`), by region and mode. */
const regionRankKeys = new WeakMap<RouteRecord, Map<string, string>>();

/**
 * The egress region each route's rank key names (inference.ts `rankRegion`): the gateway's own (`REST_EGRESS_REGION`)
 * for every route of the main gateway, a confidential entry's `lane-<env>` for its endpoint routes, whose attempts are
 * measured, judged and rested under it (docs/design/lane-provider-routes.md section 5). Absent: the gateway's own.
 */
export type RankRegionOf = (record: RouteRecord) => string;

/**
 * `route`'s rank key in the request's mode (rests.ts `rankKey`, the server's `rank_key` with egress `local`): what ranking
 * keys its candidates and samples by, as the server's ranker does (inference.rs `admit`, design G3), so a route's
 * streamed and buffered requests are measured apart and ties hash the rank key. `region`: the egress region of the key
 * (`RankRegionOf`), the gateway's own by default; a route is ranked under the key its attempts are measured under.
 */
export function rankKeyOf(record: RouteRecord, stream: boolean, region: string = REST_EGRESS_REGION): string {
  if (region !== REST_EGRESS_REGION) {
    let byRegion = regionRankKeys.get(record);
    if (byRegion === undefined) {
      byRegion = new Map();
      regionRankKeys.set(record, byRegion);
    }
    const name = `${stream ? "s" : "b"}${region}`;
    let key = byRegion.get(name);
    if (key === undefined) {
      key = measurementKeySync(record.endpointId, record.model, record.protocol, record.configFingerprint, BigInt(record.credentialGeneration), region, stream);
      byRegion.set(name, key);
    }
    return key;
  }
  let keys = rankKeys.get(record);
  if (keys === undefined) {
    keys = [undefined, undefined];
    rankKeys.set(record, keys);
  }
  const i = stream ? 1 : 0;
  return (keys[i] ??= measurementKeySync(record.endpointId, record.model, record.protocol, record.configFingerprint, BigInt(record.credentialGeneration), REST_EGRESS_REGION, stream));
}

/**
 * The routes as the ranker's circuits leave them, until the utility formula orders them (r17, docs/utility-routing.md
 * "Draw and order"; the server's `circuit_ranking`): every route whose circuit is closed and that does not rest, the due
 * recovery probes and the trials in the evidence, and with `probe` the recovery probe it leases when nothing else is
 * selectable (`rank_without_probe` without). Circuit state is the endpoint root's (its shards refuse a permit), so the
 * order here only decides who is asked first. A route resting after a failure (`rests`: the rests its endpoint shard
 * holds, rests.ts `shardRestView`) is passed over, as its shard refuses it. `stream`: the request's mode, whose rank keys
 * rank it; `regionOf`: each route's keys' egress region (`RankRegionOf`, the gateway's own by default). The ranking
 * policies and exploration are gone ("The rankers"): what `rankWith` still takes of them is passed as nothing, here only,
 * until it goes.
 */
export async function rank(snapshot: GatewaySnapshot, routes: readonly Route[], requestKey: string, nowMs: number, rests: RestView, stream: boolean, regionOf?: RankRegionOf): Promise<Route[]> {
  return (await rankDetailed(snapshot, routes, requestKey, nowMs, rests, stream, true, regionOf)).ordered;
}

/**
 * `rank` and the ranking itself, which admission orders its plan from (plan-order.ts `orderPlan`, through `orderedOf`).
 * `probe: false` ranks without a recovery probe (`rank_without_probe`). The routes' rests are read from `rests`, the
 * rests their endpoint shards hold (rests.ts `shardRestView`), never from the ranker: the shards' are the only ones the
 * gateway keeps.
 *
 * The candidates are the routes' rank keys in the request's mode (`rankKeyOf`), each in its egress region (`regionOf`);
 * the ranking's ids are given back as the routes' endpoint ids, which the plan's ordering, the steering and the request
 * log read (the server's log maps them back too, capture.rs `ranking`).
 */
export async function rankDetailed(
  snapshot: GatewaySnapshot,
  routes: readonly Route[],
  requestKey: string,
  nowMs: number,
  rests: RestView,
  stream: boolean,
  probe = true,
  regionOf?: RankRegionOf,
  feedAt = nowMs,
): Promise<{ readonly ordered: Route[]; readonly result: RankingResult }> {
  const byKey = new Map<string, Route>();
  const candidates: Candidate[] = [];
  for (const r of routes) {
    const key = rankKeyOf(r.record, stream, regionOf?.(r.record));
    if (!byKey.has(key)) byKey.set(key, r);
    candidates.push({ endpointId: key, quotedPrice: referencePrice(r.rate), behavioralScore: r.record.behavioralScore });
  }
  const ranker = rankerFor(snapshot, nowMs, feedAt);
  const ranked = probe ? await ranker.rankWith(candidates, "balanced", requestKey, nowMs, "suppressed", rests) : await ranker.rankWithoutProbe(candidates, "balanced", requestKey, nowMs, "suppressed", rests);
  const idOf = (key: string) => byKey.get(key)?.record.endpointId ?? key;
  const result: RankingResult = {
    ...ranked,
    orderedIds: ranked.orderedIds.map(idOf),
    explorationId: undefined,
    recoveryProbeId: ranked.recoveryProbeId === undefined ? undefined : idOf(ranked.recoveryProbeId),
    evidence: ranked.evidence.map((e) => ({ ...e, endpointId: idOf(e.endpointId) })),
  };
  const ordered: Route[] = [];
  for (const key of ranked.orderedIds) {
    const route = byKey.get(key);
    if (route !== undefined && !ordered.includes(route)) ordered.push(route);
  }
  return { ordered, result };
}

/**
 * Whether ranking reads the feed (docs/utility-routing.md "Effective metrics", "The feed"): the isolate's ranking base
 * while it is current and its producer carries the roots' records (`RankingBase.recordsSupported`); a checkpoint a
 * snapshot carries as text (a test's) ranks as the server's own ranker does, whose records are always there; without a
 * base, none.
 */
export function feedAvailable(snapshot: GatewaySnapshot, nowMs: number): boolean {
  const r = snapshot.ranking;
  if (r instanceof RankingBase) return r.current(nowMs) !== null && r.recordsSupported();
  return r !== null;
}

/** Why ranking of `snapshot` at `nowMs` reads no feed (`feedAvailable` false): the base's reason, `base_missing` without one. */
export function feedUnavailableReason(snapshot: GatewaySnapshot, nowMs: number): "base_missing" | "base_stale" | "records_unsupported" | null {
  const r = snapshot.ranking;
  if (r instanceof RankingBase) return r.unfedReason(nowMs);
  return r === null ? "base_missing" : null;
}

/** A route's customer price as the formula reads it (docs/utility-routing.md "Score"): per token, or its unit price. */
export function routePrice(rate: CustomerRate): RoutePrice {
  if (billsUnits(rate)) return { meter: "units", unit: rate.media.unit ?? 0n };
  return {
    meter: "tokens",
    input: rate.input,
    output: rate.output,
    cacheRead: rate.cacheRead ?? null,
    ...(rate.cacheWrite === undefined ? {} : { cacheWrite: rate.cacheWrite }),
  };
}

/** What a request ranks its routes by besides them (docs/utility-routing.md "Request parameters", "Score", "Draw and order"). */
export interface UtilityAsk {
  readonly params: RoutingParams;
  readonly policy: RoutingPolicy;
  /** The draw's seed: the session's (`sessionSeed`), else the request key. */
  readonly seed: string;
  /** Independent seed for bounded exploration draws; defaults to `seed` when absent. */
  readonly exploreSeed?: string;
  /** Evaluation timestamp (ms) for expiring `route_preference` entries. */
  readonly nowMs?: number;
  readonly sessionHit: boolean;
  readonly reference: ReferencePrice | null;
  readonly contextTokens: number | null;
  /** A generation API's request; else price only. */
  readonly generative: boolean;
  /** The routes' draw factors for their relays' recent pre-dial declines, by endpoint id (@gray/routing `DeclineMemory`); none: 1. */
  readonly drawFactors?: ReadonlyMap<string, number>;
  /** The widened preset availability floor applied to all candidates (`presetBandAsk`); null or absent: the preset's. */
  readonly presetBandFloor?: number | null;
  /** The ask's availability floor is its preset's own, which does not hold exploration (@gray/routing `UtilityInput.floorIsPreset`). */
  readonly floorIsPreset?: boolean;
  /** Congestion-priced utility switch (`ROUTING_CONGESTION_MODE`): omitted or `"off"` keeps legacy `DeclineMemory` behavior. */
  readonly congestionMode?: CongestionMode;
  /** Whether this ranking is redrawing a session whose pinned route declined before dialing a vendor. */
  readonly sessionDeclined?: boolean;
  /** Posterior pre-dial pacing decline rates (`SoftCapacityMemory.declineRates`), by endpoint id; null/absent: 0. */
  readonly declineRates?: ReadonlyMap<string, number> | null;
  /** Client API protocol when ranking a mixed-protocol pool (`@gray/routing` 3% native tie-breaker). */
  readonly clientProtocol?: Protocol;
  /** True when the request opted into throughput-first `:nitro` routing. */
  readonly nitro?: boolean;
  /** Request body size in bytes for prompt-size-bucketed TTFT calibration. */
  readonly requestBytes?: number;
  /** Rolling observed workload totals for this model (`snapshot.routing.observedWorkloads`). */
  readonly observedWorkload?: ObservedWorkloadTotals | null;
  /** True when the request explicitly stated `routing.workload`. */
  readonly explicitWorkload?: boolean;
  /** Live concurrency load ratios (`inFlight / maxConcurrency`), by endpoint id. */
  readonly loadRatios?: ReadonlyMap<string, number> | null;
}

/** A request's routes as the formula reads them (`utilityRoutesOf`). */
export interface UtilityRoutes {
  /** One per rank key in the request's mode, its first route's. */
  readonly routes: readonly UtilityRoute[];
  /** Every serving route of the request's model in the snapshot, candidates included: the start values' population. */
  readonly population: readonly UtilityRoute[];
  readonly feedAvailable: boolean;
}

/** The price of a population route that is no candidate: the start values read none. */
const UNPRICED: RoutePrice = { meter: "tokens", input: 0n, output: 0n, cacheRead: null };

/**
 * `routes`, a request's of one model, and their population as the formula reads them (docs/utility-routing.md "The
 * rankers"): each route's rank key in the request's mode, operator, protocol and customer price, what the formula reads
 * of its record at its capacity key and whether its circuit for that key is open, as the snapshot's ranker holds them
 * (`scoringSummary`, `circuitOf`), with availability counts decayed (`idleDecayed`) and stale or post-reset warming
 * TTFT/throughput/buffered estimates expired to `nowMs` when at least one active closed-circuit peer on the same model
 * and protocol holds fresh data (`expireStaleMetrics`: the one place they are, so the formula, the checks, the standing
 * and the record view read the same). Each key is in the route's egress region (`regionOf`, the gateway's own by default): an entry reads its
 * endpoint routes' circuits under the keys their attempts take permits under; the record is the endpoint root's, one for
 * every region.
 */
export function utilityRoutesOf(snapshot: GatewaySnapshot, routes: readonly Route[], nowMs: number, stream: boolean, regionOf?: RankRegionOf, feedAt = nowMs): UtilityRoutes {
  const ranker = rankerFor(snapshot, nowMs, feedAt);
  const policy = snapshot.routing?.policy ?? DEFAULT_ROUTING_POLICY;
  const decay = policy.record;
  const read = (capacityKey: string) => {
    const summary = ranker.scoringSummary(capacityKey);
    return summary === null ? null : idleDecayed(summary, nowMs, decay);
  };
  const of = (record: RouteRecord, price: RoutePrice): UtilityRoute => {
    const key = rankKeyOf(record, stream, regionOf?.(record));
    const tier = routeTierOf(record);
    return {
      key,
      endpointId: record.endpointId,
      operator: record.operator,
      model: record.model,
      protocol: record.protocol,
      price,
      summary: read(record.capacityKey),
      open: ranker.circuitOf(key, nowMs)?.open === true,
      ...(tier === null ? {} : { tier }),
    };
  };
  const keyed = new Map<string, UtilityRoute>();
  for (const r of routes) {
    const route = of(r.record, routePrice(r.rate));
    if (!keyed.has(route.key)) keyed.set(route.key, route);
  }
  const model = routes[0]?.record.model;
  const rawPopulation = model === undefined ? [] : snapshot.routes.filter((r) => r.model === model && routeServes(r.expiresAt, nowMs)).map((r) => keyed.get(rankKeyOf(r, stream, regionOf?.(r))) ?? of(r, UNPRICED));
  const settled = expireStaleMetrics([...keyed.values()], rawPopulation, nowMs, policy.start, adaptivePolicyOf(policy).ttftBucketMinSamples);
  return { routes: settled.routes, population: settled.population, feedAvailable: feedAvailable(snapshot, feedAt) };
}

/** `route` passes the request's constraints and price cap (`failedConstraint`), as a due probe must (docs "Draw and order"). */
export function passesConstraints(route: UtilityRoute, ask: UtilityAsk, routes: UtilityRoutes): boolean {
  const metrics = effectiveMetrics(route, routes.population, ask.policy, routes.feedAvailable, ask.requestBytes);
  return (
    failedConstraint(route, metrics, {
      params: ask.params,
      policy: ask.policy,
      reference: ask.reference,
      contextTokens: ask.contextTokens,
      generative: ask.generative,
      feedAvailable: routes.feedAvailable,
      presetBandFloor: ask.presetBandFloor ?? null,
      ...(ask.clientProtocol === undefined ? {} : { clientProtocol: ask.clientProtocol }),
      ...(ask.observedWorkload === undefined ? {} : { observedWorkload: ask.observedWorkload }),
      ...(ask.explicitWorkload === undefined ? {} : { explicitWorkload: ask.explicitWorkload }),
    }) === null
  );
}

/**
 * `routes` parted into those the request's constraints and price cap pass, as the formula reads them now
 * (`passesConstraints`; no draw), and those they exclude (review r17-gateway-5 finding 31): the hold and the cost ceiling
 * are sized over the passing ones alone, as over the routes within the customer's max price, while the formula still ranks
 * every route and names the ones it excludes. When none passes, every route is sized for and the formula's ranking refuses
 * the model, recording what it ranked by (finding 33; the server's `screen_constraints`).
 *
 * A request that draws exploration (`drawsExploration`, known from its seeds before it is ranked) may be sent to a route
 * its preset's own floor alone leaves out (`UtilityAsk.floorIsPreset`), so such routes within the exploration cap of the
 * dearest passing one are sized for too; every other request's hold is as without them.
 */
export function screenConstraints(routes: readonly Route[], ask: UtilityAsk, u: UtilityRoutes, stream: boolean, regionOf?: RankRegionOf): { readonly passing: Route[]; readonly excluded: Route[] } {
  const passing: Route[] = [];
  const excluded: Route[] = [];
  for (const r of routes) {
    const key = rankKeyOf(r.record, stream, regionOf?.(r.record));
    const route = u.routes.find((x) => x.key === key);
    (route === undefined || passesConstraints(route, ask, u) ? passing : excluded).push(r);
  }
  if (passing.length === 0) return { passing: [...routes], excluded: [] };
  if (ask.floorIsPreset !== true || !drawsExploration(ask)) return { passing, excluded };
  const effWorkload = resolvedWorkloadForInput({
    params: ask.params,
    policy: ask.policy,
    ...(ask.observedWorkload === undefined ? {} : { observedWorkload: ask.observedWorkload }),
    ...(ask.explicitWorkload === undefined ? {} : { explicitWorkload: ask.explicitWorkload }),
  }).workload;
  const cost = (r: Route) => workloadCost(routePrice(r.rate), effWorkload);
  const cap = explorePriceCap(Math.max(...passing.map(cost)));
  const explorable = new Set(presetFloorAlone(excluded, passing, ask, u, stream, regionOf).filter((r) => cost(r) <= cap));
  return { passing: routes.filter((r) => explorable.has(r) || passing.includes(r)), excluded: excluded.filter((r) => !explorable.has(r)) };
}

/**
 * Whether the request's constraints and price cap exclude every one of `routes` its ranking judges (`rests`: those that
 * do not rest, or all of them when every one rests; @gray/routing `excludesEveryRankedCandidate`, no draw): a translation
 * target whose ranking would refuse the model or keep nothing, so the selection tries the next target first (the server's
 * `constraints_exclude_all`; docs/utility-routing.md "Constraints and the price cap").
 */
export function constraintsExcludeAll(snapshot: GatewaySnapshot, routes: readonly Route[], ask: UtilityAsk, nowMs: number, stream: boolean, rests: RestView, regionOf?: RankRegionOf, feedAt = nowMs, relax = false): boolean {
  const u = utilityRoutesOf(snapshot, routes, nowMs, stream, regionOf, feedAt);
  const input = utilityInputOf(ask, u);
  const resting = (key: string) => rests(key, nowMs) !== undefined;
  // A request that may relax its preset's floor (`relax`) is not excluded by that floor alone (`relaxedAsk`).
  return excludesEveryRankedCandidate(input, resting) && !(relax && relaxedFloor(input, resting) !== null);
}

/** What the formula reads of `ask` over `u` (@gray/routing `UtilityInput`): the one builder, for the order, the checks and the shares. */
export function utilityInputOf(ask: UtilityAsk, u: UtilityRoutes): UtilityInput {
  // Single decline signal per draw (2026-12-19):
  // - `"off"` or `"redraw_only"` on a fresh non-declined draw: legacy `DeclineMemory` `drawFactors` only.
  // - `"redraw_only"` on a declined-session redraw or `"all"`: `SoftCapacity` `declineRates` only (`drawFactors` stripped).
  const congestionMode = ask.congestionMode ?? "off";
  const sessionDeclined = ask.sessionDeclined === true;
  const congestionActive = isCongestionModeActive(congestionMode, sessionDeclined);
  return {
    params: ask.params,
    policy: ask.policy,
    seed: ask.seed,
    ...(ask.exploreSeed === undefined ? {} : { exploreSeed: ask.exploreSeed }),
    ...(ask.nowMs === undefined ? {} : { nowMs: ask.nowMs }),
    sessionHit: ask.sessionHit,
    candidates: u.routes,
    population: u.population,
    feedAvailable: u.feedAvailable,
    reference: ask.reference,
    contextTokens: ask.contextTokens,
    generative: ask.generative,
    ...(congestionMode === "off"
      ? ask.drawFactors === undefined
        ? {}
        : { drawFactors: ask.drawFactors }
      : congestionActive
        ? {
            congestionMode,
            sessionDeclined,
            ...(ask.declineRates === undefined ? {} : { declineRates: ask.declineRates }),
          }
        : {
            congestionMode,
            sessionDeclined: false,
            ...(ask.drawFactors === undefined ? {} : { drawFactors: ask.drawFactors }),
          }),
    presetBandFloor: ask.presetBandFloor ?? null,
    ...(ask.floorIsPreset === true ? { floorIsPreset: true } : {}),
    ...(ask.clientProtocol === undefined ? {} : { clientProtocol: ask.clientProtocol }),
    ...(ask.nitro === true ? { nitro: true } : {}),
    ...(ask.requestBytes === undefined ? {} : { requestBytes: ask.requestBytes }),
    ...(ask.observedWorkload === undefined ? {} : { observedWorkload: ask.observedWorkload }),
    ...(ask.explicitWorkload === undefined ? {} : { explicitWorkload: ask.explicitWorkload }),
    ...(ask.loadRatios === undefined ? {} : { loadRatios: ask.loadRatios }),
  };
}

/**
 * `ask` as a failover ranks the routes left: as a session's hit, so that nothing explores. The seeds are the admission's,
 * so a request that explored would draw exploration again when it re-ranks (its next planned route had no permit, or a
 * customer order applies), and go outside the window once more instead of to the best route left.
 */
export function failoverAsk(ask: UtilityAsk): UtilityAsk {
  return { ...ask, sessionHit: true };
}

/**
 * `ask` with its preset's own `min_availability` relaxed (@gray/routing `relaxedFloor`, docs/utility-routing.md
 * "Constraints and the price cap") when that floor alone leaves the routes a ranking of `u` judges with `rests` none:
 * the floor becomes the highest availability among those that pass every other check, so every later read of the ask
 * (the formula, the open routes kept behind it, a session's route, a refit) judges the same routes. Null when nothing
 * relaxes. The caller passes the preset's floor only: a floor the request states is never relaxed.
 */
export function relaxedAsk(ask: UtilityAsk, u: UtilityRoutes, rests: RestView, nowMs: number): UtilityAsk | null {
  const floor = relaxedFloor(utilityInputOf({ ...ask, presetBandFloor: null }, u), (key) => rests(key, nowMs) !== undefined);
  return floor === null ? null : { ...ask, presetBandFloor: null, params: { ...ask.params, minAvailability: floor } };
}

/**
 * `ask` with the widened preset availability band applied to all candidates while at least one judged route meets the
 * preset's own floor (`floor`, inference/state.ts `presetFloor`; null when the request has none from its preset or
 * stated its own floor explicitly): @gray/routing `presetBandFloor`, decoupled from `route_preference > 1`
 * (2026-12-17). Returns `ask` unchanged when `floor === null`, `band === 0`, or no band applies.
 */
export function presetBandAsk(ask: UtilityAsk, floor: number | null, u: UtilityRoutes, rests: RestView, nowMs: number): UtilityAsk {
  if (floor === null) return ask;
  const bandFloor = presetBandFloor(utilityInputOf(ask, u), (key) => rests(key, nowMs) !== undefined);
  return bandFloor === null ? ask : { ...ask, presetBandFloor: bandFloor };
}

/**
 * Whether a refusal of `ranking` is its preset's own floor's while no route passes the other checks either (a relaxed
 * floor would serve none, `relaxedAsk` null): the request is then refused for the constraint that left nothing besides
 * the floor, the one its customer can change, and the caller ranks again without the floor (`unflooredAsk`) for that
 * refusal (docs/utility-routing.md "Constraints and the price cap").
 */
export function floorHidesRefusal(ranking: UtilityRanking, relaxed: UtilityAsk | null, stated: boolean): boolean {
  return !ranking.ok && !stated && relaxed === null && ranking.utility.ok === false && ranking.utility.constraint === "min_availability";
}

/**
 * The ask a failover re-ranks the routes left with (`u`) once a relay declined the request (`declined`): the preset's own
 * floor (`floor`, inference/state.ts `presetFloor`; null when the request has none from its preset) relaxed over the
 * routes left when it alone leaves none, whether or not admission relaxed it, so the routes only that floor left out
 * (`DispatchPlan.afterDecline`) can be ranked; otherwise `ask` as it is.
 */
export function afterDeclineAsk(ask: UtilityAsk, floor: number | null, declined: boolean, u: UtilityRoutes, rests: RestView, nowMs: number): UtilityAsk {
  if (floor === null || !declined) return ask;
  return relaxedAsk({ ...ask, nowMs, presetBandFloor: null, params: { ...ask.params, minAvailability: floor } }, u, rests, nowMs) ?? ask;
}

/**
 * Those of `routes` the ask's availability floor alone leaves out of `kept`: they pass every other constraint and the
 * price cap (`passesConstraints` of `unflooredAsk`). It ranks nothing, so it draws nothing and leases no recovery probe.
 */
export function presetFloorAlone(routes: readonly Route[], kept: readonly Route[], ask: UtilityAsk, u: UtilityRoutes, stream: boolean, regionOf?: RankRegionOf): Route[] {
  const keptIds = new Set(kept.map((r) => r.record.endpointId));
  const unfloored = unflooredAsk(ask);
  return routes.filter((r) => {
    if (keptIds.has(r.record.endpointId)) return false;
    const route = u.routes.find((x) => x.key === rankKeyOf(r.record, stream, regionOf?.(r.record)));
    return route !== undefined && passesConstraints(route, unfloored, u);
  });
}

/** `ask` without its `min_availability` (`floorHidesRefusal`). */
export function unflooredAsk(ask: UtilityAsk): UtilityAsk {
  return { ...ask, params: { ...ask.params, minAvailability: null } };
}

/**
 * A request's ranking by the formula (`rankUtility`): its routes in order and the ranking's facts, and the routes the
 * formula kept, which are the only ones any attempt may go to (review r17-gateway-5 blocker 26: a same-operator repeat
 * included); or the formula's refusal.
 */
export type UtilityRanking =
  | { readonly ok: true; readonly ordered: Route[]; readonly result: RankingResult; readonly utility: UtilityResult | null; readonly routes: UtilityRoutes; readonly kept: readonly Route[] }
  | { readonly ok: false; readonly utility: UtilityResult; readonly routes: UtilityRoutes };

/**
 * The estimates a ranking of `routes` read (r29, docs/live-speed.md "The estimate on the record"), in `held` by rank key
 * for the attempts it chooses to record: each route its published estimate in `u`, the ranking's own input, as a
 * buffered attempt records it (@gray/routing `rankedEstimate`; none while the ranking reads no feed). Each ranking
 * replaces the whole of `held` (review r1 finding 1): a route it did not rank, or ranked without one, has none, so an
 * attempt there records none. An attempt already open keeps its copy, and a repeat that no new ranking preceded takes
 * what the latest one read. `u` null: a ranking without the formula's input, whose routes get none.
 */
export function noteEstimates(held: Map<string, RecordedEstimate>, routes: readonly Route[], u: UtilityRoutes | null, stream: boolean, regionOf?: RankRegionOf): void {
  held.clear();
  const read = new Map((u?.routes ?? []).map((r) => [r.key, rankedEstimate(r, u!.feedAvailable)]));
  for (const r of routes) {
    const key = rankKeyOf(r.record, stream, regionOf?.(r.record));
    const estimate = read.get(key);
    if (estimate !== undefined && (estimate.ttftP50Ms !== undefined || estimate.outputTps !== undefined)) held.set(key, estimate);
  }
}

/** What the ranking that last ranked `record` read of its estimate (`noteEstimates`), for an attempt there to record; undefined: none. */
export function estimateOf(held: ReadonlyMap<string, RecordedEstimate>, record: RouteRecord, stream: boolean, regionOf?: RankRegionOf): RecordedEstimate | undefined {
  return held.get(rankKeyOf(record, stream, regionOf?.(record)));
}

/**
 * Whether a `:nitro` session currently pinned to a standard route should upgrade back to accelerated supply:
 * uses the exact same closed/non-resting candidate filter and constraint-filtered `nitroHasQualifyingLead` check
 * (`prepare()` + `nitroLeadIndices()`) as `rankUtility()`, so a fast route that fails a preset or request constraint
 * (for example `interactive`'s `min_availability`) never triggers useless redraws.
 */
export function nitroHasUpgradeLead(
  sizedRoutes: readonly Route[],
  u: UtilityRoutes,
  ask: UtilityAsk,
  rests: RestView,
  nowMs: number,
  stream: boolean,
  regionOf?: RankRegionOf,
): boolean {
  const sizedKeys = new Set(sizedRoutes.map((r) => rankKeyOf(r.record, stream, regionOf?.(r.record))));
  const candidates = u.routes.filter((r) => sizedKeys.has(r.key) && !r.open && rests(r.key, nowMs) === undefined);
  if (candidates.length === 0) return false;
  return nitroHasQualifyingLead({ ...utilityInputOf(ask, u), candidates });
}

/**
 * The utility formula's order of `routes` (as `utilityRoutesOf` reads them: `u`) and the circuits' stage after it
 * (docs/utility-routing.md "Draw and order"; the server's `admit`). The formula orders the routes whose circuit is closed and that do not rest, or, when none can serve,
 * every route that does not rest; the ranker then takes them in that order (`rankDetailed`: the closed ones as given, the
 * probe it leases when nothing else serves, the trials), with the open routes that pass the request's constraints and
 * price cap behind them, whose due probes the plan may carry, and the resting ones that pass them, which it leaves out and
 * dates. A route the constraints excluded is no candidate; a refusal of the formula (`utilityRefusal`) leaves none.
 * `regionOf`: each route's keys' egress region, and `feedAt` the time the base is judged at, as `u` was read with
 * (`utilityRoutesOf`).
 */
export async function rankUtility(
  snapshot: GatewaySnapshot,
  routes: readonly Route[],
  u: UtilityRoutes,
  ask: UtilityAsk,
  requestKey: string,
  nowMs: number,
  rests: RestView,
  stream: boolean,
  probe = true,
  regionOf?: RankRegionOf,
  feedAt = nowMs,
): Promise<UtilityRanking> {
  const free = u.routes.filter((r) => rests(r.key, nowMs) === undefined);
  let closed = free.filter((r) => !r.open);
  const formula = closed.length > 0 ? closed : free;
  const rank = (candidates: readonly UtilityRoute[]) => rankByUtility({ ...utilityInputOf(ask, u), candidates });
  let utility = formula.length === 0 ? null : rank(formula);
  // The constraints and the price cap left no closed route: while an open one passes them, nothing is left out yet, and
  // the request ranks as when every candidate is open, the formula over every route that does not rest (the open ones
  // that pass are its order), for the shard's probe and trial rules to decide (docs/utility-routing.md "Constraints and
  // the price cap"; review combined-r1 finding 3; the server's `utility_order`). The model fails only when no route
  // passes, closed or open.
  if (utility !== null && !utility.ok && closed.length > 0 && free.length > closed.length) {
    utility = rank(free);
    closed = [];
  }
  if (utility !== null && !utility.ok) return { ok: false, utility, routes: u };
  const byKey = new Map<string, Route>();
  for (const r of routes) {
    const key = rankKeyOf(r.record, stream, regionOf?.(r.record));
    if (!byKey.has(key)) byKey.set(key, r);
  }
  // A resting route is kept only if it passes the constraints and the price cap, as every other kept route (review
  // combined-r1 blocker 1): one that fails them is no candidate once its rest ends, and its rest dates no refusal.
  const keys = [...(utility?.order ?? []), ...(closed.length > 0 ? u.routes.filter((r) => r.open && rests(r.key, nowMs) === undefined && passesConstraints(r, ask, u)).map((r) => r.key) : []), ...u.routes.filter((r) => rests(r.key, nowMs) !== undefined && passesConstraints(r, ask, u)).map((r) => r.key)];
  // The formula's population includes price / preference explanations. Only the caller's
  // candidates may enter rankDetailed, which can already claim a recovery probe.
  const kept = new Set(keys.filter((key) => byKey.has(key)));
  const ranked = await rankDetailed(snapshot, Array.from(kept, (key) => byKey.get(key)!), requestKey, nowMs, rests, stream, probe, regionOf, feedAt);
  return { ok: true, ...ranked, utility, routes: u, kept: routes.filter((r) => kept.has(rankKeyOf(r.record, stream, regionOf?.(r.record)))) };
}

/**
 * The endpoint of the route the formula's unselected share moved to the head of its order (`u` its routes), when it did
 * (docs/utility-routing.md "Draw and order" 5; the server's `unselected_of`): what a plan's `Ordered.unselected` is, so
 * that its head's reason names it (review r17-gateway-5 finding 34).
 */
export function unselectedOf(utility: UtilityResult | null, u: UtilityRoutes): string | null {
  if (utility === null || !utility.ok || !utility.evidence.unselected) return null;
  const key = utility.order[0];
  return key === undefined ? null : (u.routes.find((r) => r.key === key)?.endpointId ?? key);
}

/**
 * What a plan is ordered from in a ranking (`rankDetailed`'s `result`; the server's `ordered_of`): its order, the probe
 * it leased, the routes it files as due (in candidate order) and its trials; the formula's unselected head is set by its
 * caller (`unselectedOf`).
 */
export function orderedOf(result: Pick<RankingResult, "orderedIds" | "evidence" | "recoveryProbeId">): Ordered {
  const withReason = (reason: string) => result.evidence.filter((e) => e.reasons.includes(reason)).map((e) => e.endpointId);
  return {
    order: [...result.orderedIds],
    leased: result.recoveryProbeId ?? null,
    due: withReason("recovery_probe_due"),
    trials: withReason("recovery_trial"),
    unselected: null,
  };
}

/**
 * The age of the ranking base a ranking of `snapshot` at `nowMs` reads (ms since the collector's word on it,
 * ranking-base.ts), or null when ranking reads none (no base, or one past CONFIG_ALERT_AGE_MS: unmeasured): the soak's
 * base age at ranking (criterion (b), endpoint.md section 12).
 */
export function rankingBaseAge(snapshot: GatewaySnapshot, nowMs: number, feedAt = nowMs): number | null {
  const r = snapshot.ranking;
  return r instanceof RankingBase ? r.ageAt(nowMs, feedAt) : null;
}

/**
 * What a ranking of `snapshot` at `nowMs` read, for its dispatches' points (sinks.ts `rankingPoints`, criterion (b1),
 * endpoint.md section 12.2): the base's age (`rankingBaseAge`) and the base's span (ranking-base.ts `spanAt`: since the
 * start of the check before the last one that brought it a ranking answer, both from one replica), each null when none.
 */
export function rankedWith(snapshot: GatewaySnapshot, nowMs: number, feedAt = nowMs): { readonly ageMs: number | null; readonly spanMs: number | null } {
  const r = snapshot.ranking;
  return r instanceof RankingBase ? { ageMs: r.ageAt(nowMs, feedAt), spanMs: r.spanAt(nowMs, feedAt) } : { ageMs: null, spanMs: null };
}

/**
 * The feed a ranking of `snapshot` at `nowMs` reads (its evidence's `feed`, docs/utility-routing.md "Evidence"): the
 * epoch and sequence number the isolate's ranking base holds while it is current, else null (none: no base, one past
 * CONFIG_ALERT_AGE_MS, or a test's checkpoint).
 */
export function rankedFeed(snapshot: GatewaySnapshot, nowMs: number): { readonly epoch: string; readonly seq: number } | null {
  const r = snapshot.ranking;
  const feed = r instanceof RankingBase ? (r.current(nowMs)?.feed() ?? null) : null;
  return feed === null ? null : { epoch: feed.epoch, seq: feed.seq };
}

/**
 * What the formula reads of the record of the route of capacity key `capacityKey`, as the ranker that ranks
 * `snapshot`'s routes holds it at `nowMs` (`Ranker.scoringSummary`), its availability counts as merged (`utilityRoutesOf`
 * decays them for the formula), for the reads beside it (routing-views.ts `routeEstimates`). Null: none, and none while ranking reads no feed.
 */
export function scoringSummaryAt(snapshot: GatewaySnapshot, capacityKey: string, nowMs: number): ScoringSummary | null {
  return rankerFor(snapshot, nowMs).scoringSummary(capacityKey);
}

/** The recovery leases of the ranker that ranks `snapshot`'s routes, which settle a plan's head (plan-order.ts `settleHead`). */
export function probeLeases(snapshot: GatewaySnapshot, nowMs: number, feedAt = nowMs): ProbeLeases {
  return rankerFor(snapshot, nowMs, feedAt);
}

/**
 * How many probe ceilings (ENDPOINT_PROBE_CEILING_SECONDS) a due probe waits before a session's own request may carry it.
 * The root asks for a synthetic check after one ceiling and again after the second: past three, neither took it.
 */
export const PROBE_OVERDUE_CEILINGS = 3;

/** When a warm session's request may carry an overdue probe: the ceiling, and whether a decline paused the rank key's. */
export interface WarmCarry {
  readonly ceilingMs: number;
  readonly paused: (rankKey: string, nowMs: number) => boolean;
}

/** Whether `circuit`'s probe has been due and unclaimed for `PROBE_OVERDUE_CEILINGS` ceilings at `nowMs`. */
export function probeOverdue(circuit: { readonly open: boolean; readonly until: number | null; readonly probe: boolean } | null, nowMs: number, ceilingMs: number): boolean {
  return circuit !== null && circuit.open && !circuit.probe && circuit.until !== null && nowMs - circuit.until >= PROBE_OVERDUE_CEILINGS * ceilingMs;
}

/**
 * The recovery leases of the snapshot's ranker for the endpoint ids of `routes` (a plan's, plan-order.ts `settleHead`):
 * each id as its route's rank key in the request's mode (`stream`), the ranker's own keys (plan-order.ts
 * `rankKeyLeases`). With `carry`, the leases also say which overdue probes a warm session may carry (`probeOverdue`,
 * and no decline of such a carry within the last ceiling).
 */
export function routeProbeLeases(snapshot: GatewaySnapshot, nowMs: number, routes: Iterable<Route>, stream: boolean, regionOf?: RankRegionOf, feedAt = nowMs, carry: WarmCarry | null = null): ProbeLeases {
  const records = new Map<string, RouteRecord>();
  for (const r of routes) records.set(r.record.endpointId, r.record);
  const ranker = rankerFor(snapshot, nowMs, feedAt);
  const leases: ProbeLeases = {
    claimRecovery: (key, requestKey, at) => ranker.claimRecovery(key, requestKey, at),
    abandonRecovery: (key, requestKey) => ranker.abandonRecovery(key, requestKey),
    ...(carry === null ? {} : { overdue: (key: string, at: number) => probeOverdue(ranker.circuitOf(key, at), at, carry.ceilingMs) && !carry.paused(key, at) }),
  };
  return rankKeyLeases(leases, (id) => {
    const record = records.get(id);
    return record === undefined ? id : rankKeyOf(record, stream, regionOf?.(record));
  });
}
