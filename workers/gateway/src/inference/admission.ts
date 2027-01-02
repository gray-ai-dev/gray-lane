/**
 * Admission (`InferenceRun`, inference.ts): the request key, the pricing, the trust gate's look at the request, the hold
 * with its refits, the ranking and the plan, the admit on the account shards, and then dispatch.
 */
import { UNROUTED, releaseWithRetry, shardName } from "@gray/account";
import { listsWorkspace, requestBucket } from "@gray/config/gateway";
import { emitStructuredLog } from "@gray/config/wide-log";
import { ApiError, onlySearchTools, scopeOf, scopeWithRoutes } from "@gray/errors";
import { type BilledInput, type DebtTerms, type KeySpend, MAX_REFITS, type RateBound, Room, type Sizing, requestCeiling, debtTerms, reduceLadder } from "@gray/holds";
import { fallbackRequestId, requestKey as ledgerRequestKey } from "@gray/ledger-keys";
import { type CanonicalRequest, Overlay, type PromptUnits, type Protocol, type RequestedPricingFeatures, capOverlay, extractPricingFeatures, requestCompacts } from "@gray/protocol";
import { debtBreakerRead, listsRoute, routeTierOf } from "@gray/snapshot";
import { DEFAULT_ROUTING_POLICY, isNitroRouteTier, type PriceMeter, type RoutingPoolRefusalReason } from "@gray/routing";
import { admitOnce } from "../admission.ts";
import { billedInputOf } from "../billed.ts";
import type { Body } from "../body.ts";
import { releasePermit, settledWithin } from "../endpoints.ts";
import { GateCapacity, type GateVerdict } from "../gate.ts";
import { admissionUnavailable, countModelCheck } from "../key-rate.ts";
import { laneSafeLog } from "../lane/hooks.ts";
import { barredFromTranslation } from "../confidential.ts";
import { routeClassOfRoutes } from "../lane/observability.ts";
import { decisionOverlay, rewriteDecisions } from "../lane/plan.ts";
import { withheldTiming } from "../withheld.ts";
import { safeAmount } from "../money.ts";
import type { ParsedRequest } from "../parse.ts";
import { shardRestView } from "../rests.ts";
import { PRICE_OVERFLOW_SKIP, type Priced, type PriceGuardContext, type Route, type UtilityAsk, allowsCapacityCrossBandFallback, capable, cheaperLiveProtocolsForPriceOverflow, filterByOfficialReferenceAnchor, filterByPriceOverflow, healthyPriceAnchors, minAnchorWorkloadCostByMeter, priceOverflowApiPaths, priceOverflowUnavailableError, priceRoutes, pricingRefusalError, presetBandAsk, rankKeyOf, relaxedAsk, routeCostsByEndpoint, screenConstraints, selectCapacityFallbackBand, utilityRoutesOf } from "../routes.ts";
import type { GatewaySnapshot, KeyRecord, RouteRecord } from "../snapshot.ts";
import { conversationSource } from "../conversation-source.ts";
import { heavyTurn } from "./heavy-step.ts";
import { hexDigest, provesImageOutput } from "./attempt-pure.ts";
import { type CapacityBandSaturated, type DispatchRun, dispatchAndRelay, stoppedResult } from "./dispatch.ts";
import { geminiCapRequired, stackCapRequired } from "./errors.ts";
import { admissionTiming, releaseDetail, releaseHold, releasingHold, timing } from "./hold.ts";
import { prefixPlan, readsPrefixes } from "./billed-prefix.ts";
import { type CoverSizing, narrowedCover, byPrefix } from "./hold-cover.ts";
import { poolRefused, poolUnavailable } from "./pool-unavailable.ts";
import { inspected, noteCapacityFallback, noteRelaxable, rateCount, refuse, unserved } from "./record.ts";
import { type FallbackBandUnadmitted, type RankInput, type RankedPlan, pinnedSessionEndpointForPriceGuard, preferenceRefusedFactsOf, rankedParams, rankPlan } from "./ranking.ts";
import { estimatedInputTokens, inputTokenBound, requestDeadline, upstreamPromptUnits } from "./request-body.ts";
import { type SizingRun, admitRefusal, laneAppendReserve, mixedProtocolInputSlack, pricingOptionsFor, size } from "./sizing.ts";
import { type MixedPriceResult, MixedTranslationPool, priceMixedRoutes } from "./mixed-translation.ts";
import { translationSourceForLane } from "./zdr.ts";
import { stackPlan } from "./stack-peer.ts";
import { laneRoutes, rankRegion, stackRoute } from "./stack-routes.ts";
import { presetFloor, pricedAtMsOf, rankingFeedAt, requestExploreSeed } from "./state.ts";
import type { ModelResult } from "./types.ts";
import { gatewayMemoryCapacityError } from "../lane/body-limits.ts";
import { isolateUnfunded } from "../unfunded.ts";

const encoder = new TextEncoder();

/** What admission.ts needs of the run beyond its state: the steps of other sections it calls. */
export interface AdmissionRun extends DispatchRun, SizingRun {}

/** The routes a model is admitted from: its native routes, a translation's, or a unified mixed-protocol pool. */
type Eligible =
  | { readonly kind: "native"; readonly records: readonly RouteRecord[]; readonly ignoreSingleSupplier: boolean; readonly priceFloorAnchors?: readonly RouteRecord[] }
  | {
      readonly kind: "mixed";
      readonly nativeRecords: readonly RouteRecord[];
      readonly crossRecords: readonly RouteRecord[];
      readonly targetOrder: readonly Protocol[];
      readonly ignoreSingleSupplier: boolean;
      readonly priceFloorAnchors?: readonly RouteRecord[];
    }
  | {
      readonly kind: "priced";
      readonly routes: Route[];
      readonly bound: RateBound;
      readonly toolReserve: bigint;
      readonly features: RequestedPricingFeatures;
      readonly ignoreSingleSupplier: boolean;
      readonly capacityFallback?: { readonly excludedRoutes: readonly Route[]; readonly floorCostByMeter: ReadonlyMap<PriceMeter, number> };
    };

/** State carried across stepped cross-band capacity fallback passes (`admit`). */
interface CapacityFallbackPool {
  readonly remaining: readonly Route[];
  readonly overCeiling: readonly RouteRecord[];
  readonly originalFloorByMeter: ReadonlyMap<PriceMeter, number>;
  readonly mixedClientProtocol?: Protocol;
  readonly mixedTargetOrder?: readonly Protocol[];
  readonly mixedNativeIds?: ReadonlySet<string>;
  readonly bandsTried: number;
}

/** One stepped cross-band capacity fallback pass passed into `admitPlanned` (`Band k >= 1`). */
interface CapacityFallbackPass {
  readonly records: readonly RouteRecord[];
  readonly pool: CapacityFallbackPool;
  readonly admitAttemptFloor: number;
}

/** Returned by `admitPlanned` when dispatch hit permit saturation (`capacity/busy`, 0 vendor calls) with out-of-band routes left. */
interface AdmittedCapacitySaturated extends CapacityBandSaturated {
  readonly pool: CapacityFallbackPool;
  readonly nextAdmitAttempt: number;
}

/** Snapshot of Band 0's routing/skip state restored if every subsequent cross-band fallback pass fails to admit. */
interface InitialSaturatedSnapshot {
  readonly dispatcher: CapacityBandSaturated["dispatcher"];
  readonly stop: CapacityBandSaturated["stop"];
  readonly skippedRoutes: { readonly endpointId: string; readonly reason: string; readonly protocol?: Protocol }[];
  readonly dispatchSkip: AdmissionRun["admitting"]["dispatchSkip"];
  readonly noAttemptRefusal: AdmissionRun["admitting"]["noAttemptRefusal"];
  readonly routingFacts: AdmissionRun["routing"]["routingFacts"];
  readonly routingEvidence: AdmissionRun["routing"]["routingEvidence"];
  readonly routingCandidates: AdmissionRun["admitting"]["routingCandidates"];
  readonly headReason: AdmissionRun["admitting"]["headReason"];
  readonly priceOverflowExcluded: number;
  readonly priceOverflowGuarded: boolean;
  readonly priceGuard: AdmissionRun["routing"]["priceGuard"];
  readonly routeClass: AdmissionRun["routing"]["routeClass"];
  readonly recoveryOnly: boolean;
  readonly modelPasses: number;
  readonly recoveryEnds: Map<string, number>;
  readonly rebuildingEnds: number | null;
}

/**
 * Every candidate in a mixed-protocol admission was excluded by the 1.5x price guard or refused translation:
 * `serveModel` cleanly runs the native-only path (preserving Option C / exact native 503) or `serveTranslation`.
 */
export interface MixedExhausted {
  readonly kind: "mixed_exhausted";
  readonly untranslatable: boolean;
}

/** Routes as priced: the routes, the rates the hold is bounded at, and their tool reserve. */
interface PricedRoutes {
  readonly routes: Route[];
  readonly bound: RateBound;
  readonly toolReserve: bigint;
}

/** What a model's hold is sized, ranked and admitted from (`admitPlanned`): the request, its keys and its pricing. */
interface AdmitInput extends RankInput {
  readonly candidates: number;
  readonly accountKey: string;
  /** Whether the request key is the client's Idempotency-Key's. */
  readonly clientKey: boolean;
  readonly units: PromptUnits | null;
  readonly upstreamProto: Protocol;
  readonly compacts: boolean;
  readonly features: RequestedPricingFeatures;
  readonly estimatedInputTokens: bigint;
  /** The routes as first priced, which every refit sizes from. */
  readonly initial: PricedRoutes;
}

/** What the refits of one model's hold share: what the account said is left, the key's spend limit, the next admit's number. */
interface Refits {
  readonly room: Room;
  keySpend: KeySpend;
  /** The model is admitted under the request's base key (`baseKeyAttempt`). */
  readonly baseKey: boolean;
  nextAttempt: number;
}

/** An admission's refusal a refit may get past: the hold it refused, and the client's error when the refit cannot. */
interface Refused {
  readonly held: bigint;
  readonly refusal: ApiError;
}

/** One refit's hold: its sizing over its routes, the overlay it is sent with, its bound (`m`) and that bound as an amount. */
interface SizedHold {
  readonly sizing: Sizing;
  readonly routes: Route[];
  readonly bound: RateBound;
  readonly overlay: Overlay;
  readonly m: bigint;
  readonly amount: number;
  /** Debt mode: H, what the request is expected to cost, sent as the admit's expectedCost; unset holds M. */
  readonly expected: bigint | undefined;
  /** What a hold of the first tier alone is sized from (hold-cover.ts). */
  readonly cover: CoverSizing;
}

/**
 * A clearing pool's reservation refused for its capacity while the pool lets the model go public (`admitPlanned`): what
 * the pool attempt took is back, and the caller serves the model again as public traffic.
 */
interface PoolSaturated {
  readonly kind: "pool_saturated";
}

/**
 * Every live native route was excluded by the 1.5x default price-overflow guard while cheaper live supply exists on
 * another protocol (`admitPlanned`): `serveModel` attempts cross-protocol translation onto those cheaper protocols
 * before failing closed to `error`.
 */
export interface PriceOverflowFallback {
  readonly kind: "price_overflow_fallback";
  readonly error: ApiError;
  readonly excluded: readonly RouteRecord[];
  readonly cheaperProtocols: readonly Protocol[];
}

/**
 * `admitPlanned`, after which a recovery lease the plan's head took goes back when no attempt was sent: a request
 * refused, unrouted or gone before it dispatched holds no probe another request could carry (the server's
 * `ProbeLease`, dropped unsent). `saturated`: given when the model's private pool allows public fallback (serve-model.ts
 * `publicInstead`), the public pass a reservation the pool's capacity refused is served by instead of 503
 * `private_pool_unavailable`, after the lease went back. `allowPriceOverflowFallback`: when `true`, returns
 * `PriceOverflowFallback` instead of recording 503 when every live native route is excluded by the 1.5x cross-protocol
 * price guard while cheaper live protocols exist, so `serveModel` can attempt translation before failing closed.
 */
function capacityFallbackStaticAllowed(run: AdmissionRun, pool: CapacityFallbackPool | null): boolean {
  if (pool === null) return false;
  return allowsCapacityCrossBandFallback({
    allowFallbacks: run.routing.preference.allowsOtherOperators(),
    priceOverflow: run.routing.preference.priceOverflow,
    hasExplicitMaxPrice: run.routing.preference.maxPrice !== null,
    hasExplicitMaxPriceMultiple: run.routing.routingParams.maxPriceMultiple !== null,
    isolated: run.facts.privatePoolId !== null || run.caller.modelCheck || run.admitting.pinned || run.routing.poolFallbackCap !== null,
    remainingOutOfBand: pool.remaining.length,
    bandsTried: pool.bandsTried,
    bandCandidates: 1,
    busyPassedCount: 1,
    hasNonBusyBandSkip: false,
    vendorDialed: false,
    headersSent: run.answer.headersSent,
  });
}

function captureInitialSaturated(run: AdmissionRun, saturated: CapacityBandSaturated): InitialSaturatedSnapshot {
  return {
    dispatcher: saturated.dispatcher,
    stop: saturated.stop,
    skippedRoutes: [...run.admitting.skippedRoutes],
    dispatchSkip: run.admitting.dispatchSkip,
    noAttemptRefusal: run.admitting.noAttemptRefusal,
    routingFacts: run.routing.routingFacts,
    routingEvidence: run.routing.routingEvidence,
    routingCandidates: [...run.admitting.routingCandidates],
    headReason: run.admitting.headReason,
    priceOverflowExcluded: run.routing.priceOverflowExcluded,
    priceOverflowGuarded: run.routing.priceOverflowGuarded,
    priceGuard: run.routing.priceGuard,
    routeClass: run.routing.routeClass,
    recoveryOnly: run.admitting.recoveryOnly,
    modelPasses: run.admitting.modelPasses,
    recoveryEnds: new Map(run.admitting.recoveryEnds),
    rebuildingEnds: run.admitting.rebuildingEnds,
  };
}

function restoreInitialSaturated(run: AdmissionRun, snap: InitialSaturatedSnapshot): void {
  run.admitting.skippedRoutes.length = 0;
  run.admitting.skippedRoutes.push(...snap.skippedRoutes);
  run.admitting.dispatchSkip = snap.dispatchSkip;
  run.admitting.noAttemptRefusal = snap.noAttemptRefusal;
  run.routing.routingFacts = snap.routingFacts;
  run.routing.routingEvidence = snap.routingEvidence;
  run.admitting.routingCandidates = [...snap.routingCandidates];
  run.admitting.headReason = snap.headReason;
  run.routing.priceOverflowExcluded = snap.priceOverflowExcluded;
  run.routing.priceOverflowGuarded = snap.priceOverflowGuarded;
  run.routing.priceGuard = snap.priceGuard;
  run.routing.routeClass = snap.routeClass;
  run.admitting.recoveryOnly = snap.recoveryOnly;
  run.admitting.modelPasses = snap.modelPasses;
  run.admitting.recoveryEnds.clear();
  for (const [k, v] of snap.recoveryEnds) run.admitting.recoveryEnds.set(k, v);
  run.admitting.rebuildingEnds = snap.rebuildingEnds;
}

/**
 * Releases the unused hold of a permit-saturated in-band pass (`UNROUTED`, zero vendor attempts) before stepping
 * across the 1.5x price band so the fallback pass admits afresh under a hold sized for its own band.
 */
async function returnCapacityBandAttempt(run: AdmissionRun): Promise<void> {
  await releasingHold(run, { reason: UNROUTED, detail: { code: "capacity_band_saturated" } }, "none");
  run.settlement.token = null;
  run.settlement.holdDegraded = false;
  run.settlement.holdDecided = false;
  run.settlement.heldMicrousd = null;
  run.settlement.billing = "none";
  run.settlement.releaseReason = null;
  run.admitting.admissions.pop();
  run.admitting.reserved = run.admitting.beforeAdmission.reserved;
  if (!run.admitting.reserved) run.admitting.baseKeyModel = null;
  run.admitting.firstAdmittedAt = run.admitting.beforeAdmission.firstAdmittedAt;
}

export async function admit(
  run: AdmissionRun,
  snapshot: GatewaySnapshot,
  key: KeyRecord,
  parsed: ParsedRequest,
  body: Body,
  canonical: CanonicalRequest,
  candidates: number,
  eligible: Exclude<Eligible, { readonly kind: "mixed" }>,
  billed: () => ReturnType<typeof billedInputOf>,
  bodyRead: number,
  saturated?: (() => Promise<ModelResult>) | null,
  allowPriceOverflowFallback?: false,
): Promise<ModelResult>;
export async function admit(
  run: AdmissionRun,
  snapshot: GatewaySnapshot,
  key: KeyRecord,
  parsed: ParsedRequest,
  body: Body,
  canonical: CanonicalRequest,
  candidates: number,
  eligible: Exclude<Eligible, { readonly kind: "mixed" }>,
  billed: () => ReturnType<typeof billedInputOf>,
  bodyRead: number,
  saturated: (() => Promise<ModelResult>) | null,
  allowPriceOverflowFallback: boolean,
): Promise<ModelResult | PriceOverflowFallback>;
export async function admit(
  run: AdmissionRun,
  snapshot: GatewaySnapshot,
  key: KeyRecord,
  parsed: ParsedRequest,
  body: Body,
  canonical: CanonicalRequest,
  candidates: number,
  eligible: Eligible,
  billed: () => ReturnType<typeof billedInputOf>,
  bodyRead: number,
  saturated: (() => Promise<ModelResult>) | null,
  allowPriceOverflowFallback: boolean,
): Promise<ModelResult | PriceOverflowFallback | MixedExhausted>;
export async function admit(
  run: AdmissionRun,
  snapshot: GatewaySnapshot,
  key: KeyRecord,
  parsed: ParsedRequest,
  body: Body,
  canonical: CanonicalRequest,
  candidates: number,
  eligible: Eligible,
  billed: () => ReturnType<typeof billedInputOf>,
  bodyRead: number,
  saturated: (() => Promise<ModelResult>) | null = null,
  allowPriceOverflowFallback = false,
): Promise<ModelResult | PriceOverflowFallback | MixedExhausted> {
  let initialSaturated: InitialSaturatedSnapshot | null = null;
  let fallbackPass: CapacityFallbackPass | null = null;
  const deadline = requestDeadline(run, bodyRead);
  try {
    for (;;) {
      run.routing.crossBandFallback = fallbackPass !== null;
      const result = await admitPlanned(
        run,
        snapshot,
        key,
        parsed,
        body,
        canonical,
        candidates,
        eligible,
        billed,
        bodyRead,
        saturated !== null,
        allowPriceOverflowFallback,
        fallbackPass,
      );
      await run.routing.heldProbe.giveBack();
      if (result.kind === "pool_saturated") {
        // `admitPlanned` answers it only when `saturated` is given.
        return saturated === null ? final(refuse(run, refusedByRunPool(run, "pool_capacity_saturated"), "reservation")) : saturated();
      }
      if (result.kind === "fallback_unadmitted") {
        run.facts.mixedPool?.releaseAll();
        run.facts.mixedPool = null;
        if (eligible.kind !== "priced") {
          run.facts.translation = null;
          run.facts.translationCap = null;
        }
        // One uniform rule across every band: a band is stepped over ONLY when every route in that band is refused
        // at dispatch strictly as non-cold `"busy"` (`retryAfterMs == null`). Any resting, open-circuit, constrained,
        // unpriced, or unaffordable band stops the walk and restores Band 0's truthful 503.
        run.routing.crossBandFallback = false;
        restoreInitialSaturated(run, initialSaturated!);
        return await stoppedResult(run, initialSaturated!.dispatcher, initialSaturated!.stop);
      }
      if (result.kind === "capacity_band_saturated") {
        const allBusy = result.dispatcher.allBandCandidatesBusy(result.bandEndpointIds);
        const canStep =
          allowsCapacityCrossBandFallback({
            allowFallbacks: run.routing.preference.allowsOtherOperators(),
            priceOverflow: run.routing.preference.priceOverflow,
            hasExplicitMaxPrice: run.routing.preference.maxPrice !== null,
            hasExplicitMaxPriceMultiple: run.routing.routingParams.maxPriceMultiple !== null,
            isolated: run.facts.privatePoolId !== null || run.caller.modelCheck || run.admitting.pinned || run.routing.poolFallbackCap !== null,
            remainingOutOfBand: result.pool.remaining.length,
            bandsTried: result.pool.bandsTried,
            bandCandidates: result.bandEndpointIds.size,
            busyPassedCount: result.dispatcher.tried.busyPassed.size,
            hasNonBusyBandSkip: !allBusy,
            vendorDialed: result.dispatcher.hasNonDeclinedAttempt(),
            headersSent: run.answer.headersSent,
          }) &&
          !run.presence.gone &&
          run.deps.clock() < deadline &&
          (run.lane !== null || run.budget.preLeft() > 0);
        const step = canStep
          ? selectCapacityFallbackBand(
              result.pool.remaining,
              result.pool.originalFloorByMeter,
              run.routing.routingParams.workload,
              result.pool.mixedClientProtocol,
            )
          : null;
        if (step === null || step.band.length === 0) {
          return await stoppedResult(run, result.dispatcher, result.stop);
        }
        // Multi-model list (`models: [A, B]`): on Pass 1, try every listed model's Band 0 before stepping any model
        // across the price band. Release Band 0's unused hold and queue this model for the Pass 2 cross-band loop.
        if (fallbackPass === null && run.routing.deferCrossBandFallback) {
          noteCapacityFallback(run);
          await returnCapacityBandAttempt(run);
          return await stoppedResult(run, result.dispatcher, result.stop);
        }
        if (initialSaturated === null) initialSaturated = captureInitialSaturated(run, result);
        await returnCapacityBandAttempt(run);
        run.facts.mixedPool?.releaseAll();
        run.facts.mixedPool = null;
        if (eligible.kind !== "priced") {
          run.facts.translation = null;
          run.facts.translationCap = null;
        }
        const bandIds = new Set(step.band.map((r) => r.record.endpointId));
        for (let i = run.admitting.skippedRoutes.length - 1; i >= 0; i--) {
          const s = run.admitting.skippedRoutes[i]!;
          if (s.reason === PRICE_OVERFLOW_SKIP && bandIds.has(s.endpointId)) run.admitting.skippedRoutes.splice(i, 1);
        }
        const nextOverCeiling = [...result.pool.overCeiling, ...step.overCeiling.map((r) => r.record)];
        run.routing.priceOverflowExcluded = step.remaining.length + nextOverCeiling.length;
        const nextBandsTried = result.pool.bandsTried + 1;
        const line = {
          level: "info" as const,
          event: "routing_cross_band_fallback",
          request_id: run.requestId,
          model: canonical.model,
          attempt: nextBandsTried,
          candidates: step.band.length,
        };
        emitStructuredLog(run.lane === null ? line : laneSafeLog(line), { stream: "log" });
        fallbackPass = {
          records: step.band.map((r) => r.record),
          pool: { ...result.pool, remaining: step.remaining, overCeiling: nextOverCeiling, bandsTried: nextBandsTried },
          admitAttemptFloor: result.nextAdmitAttempt,
        };
        continue;
      }
      return result;
    }
  } finally {
    run.routing.crossBandFallback = false;
    await run.routing.heldProbe.giveBack();
  }
}

/**
 * 503 `private_pool_unavailable` from the pool admission was reserving in, and why (`pool_refusal`). Refused after
 * ranking: the record keeps the model's ranked facts and adds the reason.
 */
function refusedByRunPool(run: AdmissionRun, reason: RoutingPoolRefusalReason): ApiError {
  const poolId = run.facts.privatePoolId;
  return poolId === null ? poolUnavailable() : poolRefused(run, poolId, reason);
}

/** The request's keys, the gate's look at it, the hold (with refits) and admission; then dispatch. */
export async function admitPlanned(
  run: AdmissionRun,
  snapshot: GatewaySnapshot,
  key: KeyRecord,
  parsed: ParsedRequest,
  body: Body,
  canonical: CanonicalRequest,
  candidates: number,
  eligible: Eligible,
  billed: () => ReturnType<typeof billedInputOf>,
  bodyRead: number,
  poolFallback = false,
  allowPriceOverflowFallback = false,
  fallbackPass: CapacityFallbackPass | null = null,
): Promise<ModelResult | PoolSaturated | PriceOverflowFallback | MixedExhausted | AdmittedCapacitySaturated | FallbackBandUnadmitted> {
  const { clock } = run.deps;
  const protocol = run.protocol;
  const keys = await requestKeys(run, key);
  if (keys instanceof ApiError) return final(refuse(run, keys, "idempotency"));
  const priced = await pricedRoutes(run, snapshot, key.workspaceId, parsed, canonical, eligible, billed, keys.requestKey, allowPriceOverflowFallback, fallbackPass);
  if ("kind" in priced) return priced;
  // Decide `ignoreSingleSupplier` once on the initial pass (`fallbackPass === null`) over all eligible bands and carry
  // it untouched across stepped cross-band fallback passes so stepping into a dearer band never marks an unpinned
  // request as pinned (2026-12-23 anti-griefing).
  if (fallbackPass === null) run.routing.ignoreSingleSupplier = eligible.ignoreSingleSupplier;
  if (fallbackPass === null && !(await heavyTurn(run, "tools"))) return final(refuse(run, new ApiError(499, "client_cancelled"), "trust_request"));
  const untrusted = fallbackPass !== null ? null : trustRequest(run, parsed, canonical);
  if (untrusted !== null) return untrusted;
  const held = await holdAndAdmit(run, { snapshot, key, parsed, canonical, candidates, billed, bodyRead, ...keys, ...priced }, fallbackPass?.admitAttemptFloor ?? 0);
  if ("kind" in held) return held;
  const { sized, ranked, canonical: admittedCanonical, nextAdmitAttempt } = held;
  const session = run.facts.privatePricingSession;
  if (session !== null) {
    const reserved = await session.reserveBeforeDispatch({
      requestId: run.requestId,
      accountKey: keys.accountKey,
      holdExpiresAtMs: run.settlement.token?.expiresAt ?? 0,
      runOutbound: (call, countAsWait) => run.outbound.run(call, countAsWait),
      waitUntil: (work) => run.ctx.waitUntil(work),
    });
    if (!reserved.ok) {
      run.admitting.admissions.pop();
      const unused =
        ranked.head === null
          ? null
          : ranked.head.then((h) =>
              h.ok ? releasePermit(run.io.endpoints, run.deps.region, h.permit, { kind: "not_counted", reason: "not_dispatched" }, false) : undefined,
            );
      if (unused !== null) run.ctx.waitUntil(unused);
      // The pool's loss budget refused for its capacity and the pool allows public fallback: the pool attempt is given
      // back whole and the caller serves the model as public traffic (`pool_capacity_saturated`). Any other refusal,
      // or a pool without the fallback, is 503 `private_pool_unavailable` as before.
      if (reserved.saturated && poolFallback) {
        await returnPoolAttempt(run, unused);
        return { kind: "pool_saturated" };
      }
      releaseHold(run, { reason: reserved.releaseReason, detail: reserved.releaseDetail }, "released");
      return final(refuse(run, refusedByRunPool(run, reserved.saturated ? "pool_capacity_saturated" : "pool_budget_unavailable"), "reservation"));
    }
  }
  // A model tried after this one is a request of its own: this one's record stays as it ends.
  run.admitting.beforeAdmission = { reserved: run.admitting.reserved, firstAdmittedAt: run.admitting.firstAdmittedAt };
  if (!run.admitting.reserved) run.admitting.baseKeyModel = run.admitting.modelIndex;
  run.admitting.reserved = true;
  // Admitted: never served again by the relaxed floor's pass, whatever another translation target of it was (intake.ts).
  noteRelaxable(run, false);
  run.admitting.admission = "admitted";
  for (const block of run.routing.steeredKinds) run.admitting.retryEvents.push({ kind: "account_block_steer", block });
  const admittedAt = clock();
  // A stream's headers go STREAM_HEADERS_MS after the request's first admission: a model tried after
  // another has what is left (`Turn::headers_at`).
  run.admitting.firstAdmittedAt ??= admittedAt;
  const imageRoutes = ranked.plan.some(provesImageOutput);
  const scope = scopeWithRoutes(scopeOf(protocol, parsed.value), protocol, parsed.value, imageRoutes);
  const outputPasses = priced.compacts ? 2 : 1;
  const fallbackPool = priced.capacityFallbackPool;
  const armFallback = capacityFallbackStaticAllowed(run, fallbackPool);
  const bandEndpointIds = armFallback ? new Set(priced.initial.routes.map((r) => r.record.endpointId)) : undefined;
  const dispatched = await dispatchAndRelay(
    run,
    { snapshot, parsed, body, canonical: admittedCanonical, routes: ranked.routes, kept: ranked.kept, afterDecline: ranked.afterDecline, bound: sized.bound, sizing: sized.sizing, overlay: sized.overlay, candidates: candidates * outputPasses, plan: ranked.plan, head: ranked.head, bodyRead, admittedAt, scope, searchOnly: scope === "side_effect" && onlySearchTools(protocol, parsed.value, imageRoutes), ...(bandEndpointIds === undefined ? {} : { bandEndpointIds }) },
    armFallback,
  );
  if (dispatched.kind === "capacity_band_saturated") {
    return { ...dispatched, pool: fallbackPool!, nextAdmitAttempt };
  }
  return dispatched;
}

/**
 * What a pool attempt whose reservation was refused for the pool's capacity took, given back before the model is served
 * again as public traffic (`admitPlanned`): the hold goes back as never the request's (@gray/account `UNROUTED`, as
 * `unroutedResult` gives one back: the projection keeps no row of it and the request key is admitted afresh), waited
 * for, so the public pass's admission under the same request key is no duplicate of it, and numbered past it
 * (`baseKeyAttempt`) should the release not land; the head's permit goes back as a refit's does, waited for within the
 * pre phase; and the run forgets the hold, so the public pass holds, settles or releases its own. The pool's
 * reservation was refused, so its session holds nothing (`onHoldReleased` is a no-op on it), and no admission of the
 * model is listed (the caller popped it).
 */
async function returnPoolAttempt(run: AdmissionRun, unusedPermit: Promise<unknown> | null): Promise<void> {
  await releasingHold(run, { reason: UNROUTED, detail: { code: "pool_capacity_saturated" } }, "none");
  if (unusedPermit !== null) {
    const releaseWait = run.budget.preWait(run.deps.cfg.endpointAcquireWaitMs);
    if (releaseWait > 0) await settledWithin(unusedPermit, releaseWait, run.deps.permitTimers);
  }
  run.settlement.token = null;
  run.settlement.holdDegraded = false;
  run.settlement.holdDecided = false;
  run.settlement.heldMicrousd = null;
  run.settlement.billing = "none";
  run.settlement.releaseReason = null;
}

/** The answer of a step that ends the request: no later model is tried. */
function final(response: Response): ModelResult {
  return { kind: "response", response };
}

/**
 * The request key and the shards' key of the model being admitted (`request_id`, `request_key`), noted on the run; the
 * client's error when its Idempotency-Key cannot be one.
 */
async function requestKeys(run: AdmissionRun, key: KeyRecord): Promise<Pick<AdmitInput, "requestKey" | "accountKey" | "clientKey"> | ApiError> {
  // The request key (`request_id`): from the client's Idempotency-Key, else this request's own id. A
  // model tried after an earlier model of the request was admitted is a request of its own, named after
  // the call's base id and its position in the customer's list (@gray/ledger-keys `fallbackRequestId`):
  // the ledger keeps one record per request id, and the earlier model's stays as it ended.
  run.admitting.admission = "idempotency";
  if (run.caller.baseRequestKey === null) {
    const idempotency = run.request.headers.get("idempotency-key");
    if (idempotency !== null) {
      // `request_id`: the value must be visible ASCII (http's `HeaderValue::to_str`), 1 to 256 bytes.
      if (!/^[\t\x20-\x7e]{1,256}$/.test(idempotency)) return new ApiError(400, "invalid_idempotency_key");
      run.caller.baseRequestKey = await hexDigest(encoder.encode(`${key.workspaceId}:${key.keyId}:${idempotency}`));
      run.caller.clientKey = true;
    } else {
      run.caller.baseRequestKey = run.requestId;
    }
  }
  const clientKey = run.caller.clientKey;
  // A model after one already admitted is a request of its own, `<base>-<position>`. The first model of the list is only
  // admitted after another when the relaxed floor's pass serves it (intake.ts): it takes the position of the model admitted
  // under the base id, whose own position's id no admission has used.
  const position = run.admitting.modelIndex > 0 ? run.admitting.modelIndex : (run.admitting.baseKeyModel ?? 0);
  run.caller.requestKey = run.admitting.reserved ? fallbackRequestId(run.caller.baseRequestKey, position) : run.caller.baseRequestKey;
  const requestKey: string = run.caller.requestKey;
  // The shards key a request as the ledger does (`request_key`), so the projection finds the same row.
  const accountKey = ledgerRequestKey(key.workspaceId, requestKey);
  run.caller.accountKey = accountKey;
  return { requestKey, accountKey, clientKey };
}

/** Outcome of applying the default 1.5x cheapest-route price guard (`applyPriceOverflowGuard`). */
export type PriceOverflowGuardResult =
  | { readonly ok: true; readonly changed: false }
  | {
      readonly ok: true;
      readonly changed: true;
      readonly routes: Route[];
      readonly bound: RateBound;
      readonly toolReserve: bigint;
      readonly excluded: readonly RouteRecord[];
      readonly excludedRoutes?: readonly Route[];
      readonly floorCostByMeter?: ReadonlyMap<PriceMeter, number>;
      readonly priceGuard?: PriceGuardContext;
    }
  | {
      readonly ok: false;
      readonly reason: "price_overflow";
      readonly error: ApiError;
      readonly excluded: readonly RouteRecord[];
      readonly cheaperProtocols: readonly Protocol[];
    }
  | {
      readonly ok: false;
      readonly reason: "pricing";
      readonly error: ApiError;
      readonly excluded: readonly RouteRecord[];
    };

/** Builds a `price_overflow_allowed` disclosure context when the caller explicitly opted into `price_overflow: "allow"`. */
export function priceOverflowAllowedContext(
  run: AdmissionRun,
  snapshot: GatewaySnapshot,
  model: string,
  routes: readonly Route[],
  anchorRecords: readonly RouteRecord[],
  billed: BilledInput,
  feeBps: number,
  units: PromptUnits | null,
  features: RequestedPricingFeatures,
  compacts: boolean,
  upstreamProto: Protocol,
  estimatedInput?: bigint,
): PriceGuardContext {
  const maxPrice = run.routing.preference.maxPrice;
  const anchorRoutes =
    anchorRecords.length === 0
      ? []
      : (() => {
          const ap = priceRoutes(
            anchorRecords,
            billed,
            feeBps,
            maxPrice,
            pricingOptionsFor(run, snapshot, model, anchorRecords, units, features, compacts, upstreamProto, estimatedInput),
          );
          return ap.ok ? ap.routes : [];
        })();
  const workload = run.routing.routingParams.workload;
  return {
    reason: "price_overflow_allowed",
    floorCostByMeter: minAnchorWorkloadCostByMeter(healthyPriceAnchors([...routes, ...anchorRoutes]), workload),
    routeCostByEndpoint: routeCostsByEndpoint(routes, workload),
  };
}

/**
 * Whether `r`'s accelerated tier price is published in the public buyer catalog (`/v1/models` and `/api/v1/catalog`):
 * - private pools (`privatePoolId !== null` or `r.reservedFor !== undefined`) are never published in the public catalog;
 * - declining routes (`!listsRoute(r)`) are excluded from both `/v1/models` (`listedIn`) and `/api/v1/catalog` (`catalogRoutes`);
 * - held or unavailable routes (`r.modelCheckHeld === true || r.availabilityDown === true`) are excluded from live catalog listings;
 * - the route's tier must be an admitted accelerated tier (`"fast"`, `"priority"`, or `"turbo"`).
 */
function hasCatalogPublishedTierPrice(run: AdmissionRun, r: RouteRecord): boolean {
  if (run.facts.privatePoolId !== null || r.reservedFor !== undefined) return false;
  if (!listsRoute(r)) return false;
  if (r.modelCheckHeld === true || r.availabilityDown === true) return false;
  return isNitroRouteTier(routeTierOf(r));
}

/**
 * Applies the default 1.5x cheapest-route price guard (`filterByPriceOverflow`) against `routes` and the model's
 * cross-protocol / transiently unavailable `anchorRecords`. Reprices surviving routes when any are excluded so the
 * hold bound shrinks, or returns 503 `provider_at_capacity` naming cheaper live APIs (checking `availabilityDown`,
 * `laneRoutes`, and `shardRestView` so resting routes are never recommended) when every live route is excluded.
 */
export async function applyPriceOverflowGuard(
  run: AdmissionRun,
  snapshot: GatewaySnapshot,
  workspaceId: string,
  model: string,
  stream: boolean,
  routes: readonly Route[],
  anchorRecords: readonly RouteRecord[],
  billed: BilledInput,
  feeBps: number,
  units: PromptUnits | null,
  features: RequestedPricingFeatures,
  compacts: boolean,
  upstreamProto: Protocol,
  options?: {
    readonly allowOfficialAnchor?: boolean;
    readonly repriceKept?: (records: readonly RouteRecord[]) => Priced;
    readonly mixedClientProtocol?: Protocol;
    readonly estimatedInputTokens?: bigint;
  },
): Promise<PriceOverflowGuardResult> {
  const maxPrice = run.routing.preference.maxPrice;
  const estimatedInput = options?.estimatedInputTokens;
  const anchorRoutes =
    anchorRecords.length === 0
      ? []
      : (() => {
          const ap = priceRoutes(
            anchorRecords,
            billed,
            feeBps,
            maxPrice,
            pricingOptionsFor(run, snapshot, model, anchorRecords, units, features, compacts, upstreamProto, estimatedInput),
          );
          return ap.ok ? ap.routes : [];
        })();
  const allAnchors = healthyPriceAnchors([...routes, ...anchorRoutes]);
  const pinnedEndpoint = pinnedSessionEndpointForPriceGuard(run, snapshot, workspaceId, routes);
  const workload = run.routing.routingParams.workload;
  const pinnedExempt = pinnedEndpoint === null ? undefined : (r: Route) => r.record.endpointId === pinnedEndpoint;
  // On `:nitro` requests (unless the caller/key/workspace explicitly locked `price_overflow: "capped"`),
  // exempt accelerated routes (`fast` / `priority` / `turbo`) whose tier price is published in the public buyer
  // catalog from the 1.5x cheapest-standard floor while keeping the guard active on standard routes, unlisted/private
  // routes, and still honoring explicit `max_price` / `price_overflow: "capped"`.
  const nitroExempt =
    run.routing.nitro && run.routing.preference.priceOverflow !== "capped"
      ? (r: Route) => hasCatalogPublishedTierPrice(run, r.record)
      : undefined;
  const overflowExempt =
    pinnedExempt !== undefined && nitroExempt !== undefined
      ? (r: Route) => pinnedExempt(r) || nitroExempt(r)
      : (pinnedExempt ?? nitroExempt);
  const mixedProto = options?.mixedClientProtocol;
  const overflow = filterByPriceOverflow(routes, allAnchors, workload, undefined, overflowExempt, mixedProto);
  if (overflow.excluded.length === 0) return { ok: true, changed: false };
  const excluded = overflow.excluded.map((r) => r.record);
  if (overflow.kept.length === 0) {
    const at = run.deps.clock();
    const rests = await shardRestView(run.deps.shardRests, allAnchors, stream, at, run.deps.cfg.endpointReportMs, snapshot.version, run.rankRegionOf);
    const cheaperProtocols = cheaperLiveProtocolsForPriceOverflow(
      overflow.excluded,
      allAnchors,
      run.protocol,
      workload,
      (r) =>
        (run.lane !== null || r.auth !== "lane_relay") &&
        r.availabilityDown !== true &&
        laneRoutes(run, r) &&
        rests(rankKeyOf(r, stream, run.rankRegionOf(r)), at) === undefined,
    );
    const cheaperApis = priceOverflowApiPaths(cheaperProtocols);
    // OD-270 Option C (2026-12-19): when `price_overflow` was omitted at every level (never explicit `"capped"`)
    // and a true cross-protocol price split excludes every route on the requested API, allow serving routes on the
    // requested API whose every billed buyer component sits <= fresh (<= 30d) first-party official API price while
    // keeping the within-API 1.5x guard active. Explicit `"capped"`, missing, stale, or over-official routes fail closed to 503.
    const officialAnchor =
      options?.allowOfficialAnchor === false
        ? null
        : filterByOfficialReferenceAnchor({
            routes,
            allAnchors,
            clientProtocol: run.protocol,
            upstreamProtocol: upstreamProto,
            cheaperApis,
            official: snapshot.routing?.officialPrices?.get(model),
            workload,
            nowMs: at,
            explicitlyCapped: !run.routing.preference.priceOverflowAllowsOfficialAnchor(),
            feeBps,
            serviceTier: features.serviceTier,
            pricedAtMs: pricedAtMsOf(run),
            exempt: pinnedExempt,
            sameProtocolAnchor: (record) => {
              if (record.protocol === run.protocol) return true;
              if (record.protocol !== upstreamProto) return false;
              return run.lane === null || (record.auth !== "lane_relay" && !barredFromTranslation(snapshot, record, run.lane.attestedUpstreams));
            },
          });
    if (officialAnchor === null) {
      return { ok: false, reason: "price_overflow", error: priceOverflowUnavailableError(cheaperApis), excluded, cheaperProtocols };
    }
    const anchorKeptRecords = officialAnchor.kept.map((r) => r.record);
    const anchorRepriced = priceRoutes(
      anchorKeptRecords,
      billed,
      feeBps,
      maxPrice,
      pricingOptionsFor(run, snapshot, model, anchorKeptRecords, units, features, compacts, upstreamProto, estimatedInput),
    );
    if (!anchorRepriced.ok) {
      return {
        ok: false,
        reason: "pricing",
        error: pricingRefusalError(anchorRepriced, { model, maxPriceSources: run.routing.preferenceSettingSources.maxPrice }),
        excluded: officialAnchor.excluded.map((r) => r.record),
      };
    }
    return {
      ok: true,
      changed: true,
      routes: anchorRepriced.routes,
      bound: anchorRepriced.bound,
      toolReserve: anchorRepriced.toolReserve,
      excluded: officialAnchor.excluded.map((r) => r.record),
      priceGuard: {
        reason: "official_reference_anchor",
        floorCostByMeter: minAnchorWorkloadCostByMeter(allAnchors, workload),
        routeCostByEndpoint: routeCostsByEndpoint(anchorRepriced.routes, workload),
      },
    };
  }
  const keptRecords = overflow.kept.map((r) => r.record);
  const repriced =
    options?.repriceKept !== undefined
      ? options.repriceKept(keptRecords)
      : priceRoutes(
          keptRecords,
          billed,
          feeBps,
          maxPrice,
          pricingOptionsFor(run, snapshot, model, keptRecords, units, features, compacts, upstreamProto, estimatedInput),
        );
  if (!repriced.ok) {
    return { ok: false, reason: "pricing", error: pricingRefusalError(repriced, { model, maxPriceSources: run.routing.preferenceSettingSources.maxPrice }), excluded };
  }
  return {
    ok: true,
    changed: true,
    routes: repriced.routes,
    bound: repriced.bound,
    toolReserve: repriced.toolReserve,
    excluded,
    excludedRoutes: overflow.excluded,
    floorCostByMeter: minAnchorWorkloadCostByMeter(allAnchors, workload, mixedProto),
  };
}

/**
 * The routes priced by the body the upstream executes, those the request's constraints and price cap exclude screened
 * out and priced again; the model's refusal when no route is left at a price the request can afford.
 */
async function pricedRoutes(
  run: AdmissionRun,
  snapshot: GatewaySnapshot,
  workspaceId: string,
  parsed: ParsedRequest,
  canonical: CanonicalRequest,
  eligible: Eligible,
  billed: () => ReturnType<typeof billedInputOf>,
  requestKey: string,
  allowPriceOverflowFallback = false,
  fallbackPass: CapacityFallbackPass | null = null,
): Promise<
  | ModelResult
  | PriceOverflowFallback
  | MixedExhausted
  | FallbackBandUnadmitted
  | (Pick<AdmitInput, "units" | "upstreamProto" | "compacts" | "features" | "estimatedInputTokens" | "initial" | "excluded"> & {
      readonly capacityFallbackPool: CapacityFallbackPool | null;
    })
> {
  const { cfg, clock } = run.deps;
  const feeBps = run.facts.privatePoolFeeBps ?? cfg.platformFeeBps;
  const protocol = run.protocol;
  // Pricing: what the request can be billed at, by the body the upstream executes.
  run.admitting.admission = "pricing";
  if (!(await heavyTurn(run, "price"))) return final(refuse(run, new ApiError(499, "client_cancelled"), "pricing"));
  const units = upstreamPromptUnits(run, parsed, canonical, readsPrefixes(run));
  const upstreamProto = run.facts.translation !== null ? run.facts.translation.upstream : protocol;
  const compacts = units?.compacts() ?? requestCompacts(upstreamProto, run.facts.translation !== null ? run.facts.translation.body : parsed.value);
  const features =
    eligible.kind === "priced"
      ? eligible.features
      : run.facts.translation !== null
        ? extractPricingFeatures(run.facts.translation.contract.protocol, run.facts.translation.body)
        : extractPricingFeatures(protocol, parsed.value);
  run.settlement.pricingFeatures = features;
  let initialRoutes: Route[];
  let initialBound: RateBound;
  let initialToolReserve: bigint;
  let mixedBilledByProto: Map<Protocol, BilledInput> | null = null;
  let mixedTargetOrder: readonly Protocol[] | null = null;
  let mixedShadowed: readonly Route[] = [];
  let capacityFallbackPool: CapacityFallbackPool | null = fallbackPass?.pool ?? null;
  const mixedSourceValue =
    eligible.kind === "mixed" ? translationSourceForLane(run, protocol, parsed.value, canonical.model, parsed.strip) : parsed.value;
  const mixedSourceCanonical =
    eligible.kind === "mixed" && run.zdr.laneTranslatedCanonical !== null ? run.zdr.laneTranslatedCanonical : canonical;
  const estimatedInput = estimatedInputTokens(run, parsed, mixedSourceCanonical);
  run.routing.conversationSource = conversationSource({
    sessionId: run.client.sessionId,
    continues: run.zdr.laneSealedResponses.size > 0 || run.zdr.laneSealedItems.size > 0,
    request: canonical,
    whole: parsed.whole,
    estimatedInput,
  });
  const repriceRecords = (records: readonly RouteRecord[]): Priced => {
    if (mixedTargetOrder === null) {
      return priceRoutes(
        records,
        billed(),
        feeBps,
        run.routing.preference.maxPrice,
        pricingOptionsFor(run, snapshot, canonical.model, records, units, features, compacts, upstreamProto, estimatedInput),
      );
    }
    return priceMixedRoutes({
      run,
      snapshot,
      canonical: mixedSourceCanonical,
      parsedValue: mixedSourceValue,
      records,
      clientProtocol: protocol,
      nativeBilled: billed(),
      feeBps,
      maxPrice: run.routing.preference.maxPrice,
      nativeUnits: units,
      nativeFeatures: features,
      nativeCompacts: compacts,
      workload: run.routing.routingParams.workload,
      targetOrder: mixedTargetOrder,
      estimatedInputTokens: estimatedInput,
      ...(mixedBilledByProto === null ? {} : { billedByProto: mixedBilledByProto }),
    });
  };
  if (fallbackPass !== null) {
    // Stepped cross-band capacity fallback pass (`2026-12-23`): this band's routes were already selected by
    // `selectCapacityFallbackBand` within `CAPACITY_FALLBACK_MAX_PRICE_MULTIPLE` (6x) of Band 0's floor.
    // Leaving `priceOverflowGuarded = false` causes `attempt.ts` to mark any established session pin unguarded so
    // subsequent turns return to cheap Band 0 once capacity frees.
    run.routing.priceOverflowGuarded = false;
    run.routing.priceGuard = null;
    const poolTargetOrder = fallbackPass.pool.mixedTargetOrder ?? null;
    if (poolTargetOrder !== null && fallbackPass.records.some((r) => r.protocol !== protocol)) {
      mixedTargetOrder = poolTargetOrder;
      const priced = priceMixedRoutes({
        run,
        snapshot,
        canonical: mixedSourceCanonical,
        parsedValue: mixedSourceValue,
        records: fallbackPass.records,
        clientProtocol: protocol,
        nativeBilled: billed(),
        feeBps,
        maxPrice: run.routing.preference.maxPrice,
        nativeUnits: units,
        nativeFeatures: features,
        nativeCompacts: compacts,
        workload: run.routing.routingParams.workload,
        targetOrder: poolTargetOrder,
        estimatedInputTokens: estimatedInput,
      });
      if (!priced.ok) return { kind: "fallback_unadmitted" };
      mixedBilledByProto = priced.billedByProto;
      mixedShadowed = priced.shadowed;
      initialRoutes = priced.routes;
      initialBound = priced.bound;
      initialToolReserve = priced.toolReserve;
    } else {
      const priced = priceRoutes(
        fallbackPass.records,
        billed(),
        feeBps,
        run.routing.preference.maxPrice,
        pricingOptionsFor(run, snapshot, canonical.model, fallbackPass.records, units, features, compacts, upstreamProto, estimatedInput),
      );
      if (!priced.ok) return { kind: "fallback_unadmitted" };
      initialRoutes = priced.routes;
      initialBound = priced.bound;
      initialToolReserve = priced.toolReserve;
    }
    run.routing.routeClass = routeClassOfRoutes(initialRoutes.map((r) => r.record));
    // Disclose the higher price over Band 0's floor on both the request record (`price_guard_reason: "capacity_fallback"`,
    // `price_guard_multiple`) and any signed entry receipt (`price_guard: { reason: "capacity_fallback", multiple_bps }`).
    run.routing.priceGuard = {
      reason: "capacity_fallback",
      floorCostByMeter: fallbackPass.pool.originalFloorByMeter,
      routeCostByEndpoint: routeCostsByEndpoint(
        initialRoutes,
        run.routing.routingParams.workload,
        fallbackPass.pool.mixedClientProtocol,
      ),
    };
  } else if (eligible.kind === "mixed") {
    mixedTargetOrder = eligible.targetOrder;
    const allRecords = [...eligible.nativeRecords, ...eligible.crossRecords];
    const priced = priceMixedRoutes({
      run,
      snapshot,
      canonical: mixedSourceCanonical,
      parsedValue: mixedSourceValue,
      records: allRecords,
      clientProtocol: protocol,
      nativeBilled: billed(),
      feeBps,
      maxPrice: run.routing.preference.maxPrice,
      nativeUnits: units,
      nativeFeatures: features,
      nativeCompacts: compacts,
      workload: run.routing.routingParams.workload,
      targetOrder: eligible.targetOrder,
      estimatedInputTokens: estimatedInput,
    });
    if (!priced.ok) {
      if (priced.code === "routing_max_price_excluded_all" && priced.pricedOut !== undefined && priced.pricedOut.length > 0) {
        const filtered = priced.pricedOut.map(({ route, input, output }) => ({ key: rankKeyOf(route, canonical.stream === true, rankRegion(run, route)), record: route, by: { by: "max_price" as const, input: Number(input), output: Number(output) } }));
        run.routing.routingFacts = preferenceRefusedFactsOf(run, snapshot, canonical.model, filtered);
      }
      return unserved(run, pricingRefusalError(priced, { model: canonical.model, maxPriceSources: run.routing.preferenceSettingSources.maxPrice }), "pricing");
    }
    if (priced.unpriced.length > 0) {
      for (const r of priced.unpriced) run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: "unpriced" });
    }
    mixedBilledByProto = priced.billedByProto;
    mixedShadowed = priced.shadowed;
    initialRoutes = priced.routes;
    initialBound = priced.bound;
    initialToolReserve = priced.toolReserve;
    if (
      run.facts.privatePoolId === null &&
      !run.caller.modelCheck &&
      !run.admitting.pinned &&
      run.routing.poolFallbackCap === null
    ) {
      if (run.routing.preference.priceOverflowGuardActive(run.routing.routingParams.maxPriceMultiple !== null)) {
        run.routing.priceOverflowGuarded = true;
        const guarded = await applyPriceOverflowGuard(
          run,
          snapshot,
          workspaceId,
          canonical.model,
          canonical.stream === true,
          initialRoutes,
          eligible.priceFloorAnchors ?? [],
          billed(),
          feeBps,
          units,
          features,
          compacts,
          upstreamProto,
          { allowOfficialAnchor: false, repriceKept: repriceRecords, mixedClientProtocol: protocol, estimatedInputTokens: estimatedInput },
        );
        if (!guarded.ok) {
          if (eligible.nativeRecords.length > 0 && guarded.reason === "price_overflow") {
            // Neither native nor translated routes survived the 1.5x guard: delegate cleanly to native-only
            // admission so Option C (for <= official native routes) or exact native 503 skip parity runs.
            return { kind: "mixed_exhausted", untranslatable: false };
          }
          run.routing.priceOverflowExcluded = guarded.excluded.length;
          for (const r of guarded.excluded) run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: PRICE_OVERFLOW_SKIP });
          return unserved(run, guarded.error, "pricing");
        }
        if (guarded.changed) {
          run.routing.priceOverflowExcluded = guarded.excluded.length;
          for (const r of guarded.excluded) run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: PRICE_OVERFLOW_SKIP });
          initialRoutes = guarded.routes;
          initialBound = guarded.bound;
          initialToolReserve = guarded.toolReserve;
          if (guarded.priceGuard !== undefined) {
            run.routing.priceGuard = guarded.priceGuard;
          } else if (guarded.excludedRoutes !== undefined && guarded.excludedRoutes.length > 0 && guarded.floorCostByMeter !== undefined) {
            capacityFallbackPool = {
              remaining: guarded.excludedRoutes,
              overCeiling: [],
              originalFloorByMeter: guarded.floorCostByMeter,
              mixedClientProtocol: protocol,
              mixedTargetOrder: eligible.targetOrder,
              bandsTried: 0,
            };
          }
        }
        if (mixedShadowed.length > 0) {
          mixedShadowed = filterByPriceOverflow(
            mixedShadowed,
            healthyPriceAnchors([...initialRoutes, ...mixedShadowed]),
            run.routing.routingParams.workload,
            undefined,
            undefined,
            protocol,
          ).kept;
        }
      } else if (run.routing.preference.priceOverflow === "allow") {
        run.routing.priceGuard = priceOverflowAllowedContext(
          run,
          snapshot,
          canonical.model,
          initialRoutes,
          eligible.priceFloorAnchors ?? [],
          billed(),
          feeBps,
          units,
          features,
          compacts,
          upstreamProto,
          estimatedInput,
        );
      }
    }
  } else if (eligible.kind === "native") {
    const priced = priceRoutes(
      eligible.records,
      billed(),
      feeBps,
      run.routing.preference.maxPrice,
      pricingOptionsFor(run, snapshot, canonical.model, eligible.records, units, features, compacts, upstreamProto, estimatedInput),
    );
    if (!priced.ok) {
      // The ceiling priced out every route the request had: its routing record says so.
      if (priced.pricedOut !== undefined && priced.pricedOut.length > 0) {
        const filtered = priced.pricedOut.map(({ route, input, output }) => ({ key: rankKeyOf(route, canonical.stream === true, rankRegion(run, route)), record: route, by: { by: "max_price" as const, input: Number(input), output: Number(output) } }));
        run.routing.routingFacts = preferenceRefusedFactsOf(run, snapshot, canonical.model, filtered);
      }
      return unserved(run, pricingRefusalError(priced, { model: canonical.model, maxPriceSources: run.routing.preferenceSettingSources.maxPrice }), "pricing");
    }
    if (priced.unpriced !== undefined) {
      for (const r of priced.unpriced) run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: "unpriced" });
    }
    initialRoutes = priced.routes;
    initialBound = priced.bound;
    initialToolReserve = priced.toolReserve;
    // Default failover price guard (OD-270, 2026-12-16): bound public routing to <= 1.5x the cheapest eligible
    // route's workload cost unless the caller opted into `price_overflow: "allow"` or stated an explicit price
    // cap or provider selection. Re-pricing the kept routes also shrinks the pre-hold `bound` accordingly.
    if (
      run.facts.privatePoolId === null &&
      !run.caller.modelCheck &&
      !run.admitting.pinned &&
      run.routing.poolFallbackCap === null
    ) {
      if (run.routing.preference.priceOverflowGuardActive(run.routing.routingParams.maxPriceMultiple !== null)) {
        run.routing.priceOverflowGuarded = true;
        const guarded = await applyPriceOverflowGuard(
          run,
          snapshot,
          workspaceId,
          canonical.model,
          canonical.stream === true,
          initialRoutes,
          eligible.priceFloorAnchors ?? [],
          billed(),
          feeBps,
          units,
          features,
          compacts,
          upstreamProto,
          { estimatedInputTokens: estimatedInput },
        );
        if (!guarded.ok) {
          if (allowPriceOverflowFallback && guarded.reason === "price_overflow" && guarded.cheaperProtocols.length > 0) {
            return {
              kind: "price_overflow_fallback",
              error: guarded.error,
              excluded: guarded.excluded,
              cheaperProtocols: guarded.cheaperProtocols,
            };
          }
          run.routing.priceOverflowExcluded = guarded.excluded.length;
          for (const r of guarded.excluded) run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: PRICE_OVERFLOW_SKIP });
          return unserved(run, guarded.error, "pricing");
        }
        if (guarded.changed) {
          run.routing.priceOverflowExcluded = guarded.excluded.length;
          for (const r of guarded.excluded) run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: PRICE_OVERFLOW_SKIP });
          initialRoutes = guarded.routes;
          initialBound = guarded.bound;
          initialToolReserve = guarded.toolReserve;
          if (guarded.priceGuard !== undefined) {
            run.routing.priceGuard = guarded.priceGuard;
          } else if (guarded.excludedRoutes !== undefined && guarded.excludedRoutes.length > 0 && guarded.floorCostByMeter !== undefined) {
            capacityFallbackPool = {
              remaining: guarded.excludedRoutes,
              overCeiling: [],
              originalFloorByMeter: guarded.floorCostByMeter,
              bandsTried: 0,
            };
          }
        }
      } else if (run.routing.preference.priceOverflow === "allow") {
        run.routing.priceGuard = priceOverflowAllowedContext(
          run,
          snapshot,
          canonical.model,
          initialRoutes,
          eligible.priceFloorAnchors ?? [],
          billed(),
          feeBps,
          units,
          features,
          compacts,
          upstreamProto,
          estimatedInput,
        );
      }
    }
  } else {
    initialRoutes = eligible.routes;
    initialBound = eligible.bound;
    initialToolReserve = eligible.toolReserve;
    if (eligible.capacityFallback !== undefined && eligible.capacityFallback.excludedRoutes.length > 0) {
      capacityFallbackPool = {
        remaining: eligible.capacityFallback.excludedRoutes,
        overCeiling: [],
        originalFloorByMeter: eligible.capacityFallback.floorCostByMeter,
        bandsTried: 0,
      };
    }
  }
  // The routes the request's constraints and price cap exclude are none of its candidates: the hold and the cost ceiling
  // below are sized over the others alone, as over the routes within the customer's max price, and the formula, which
  // ranks every route, still names them (review r17-gateway-5 finding 31; the server's `screen_routes`). When they pass
  // none, the formula's ranking refuses the model.
  const policy = snapshot.routing?.policy ?? DEFAULT_ROUTING_POLICY;
  // Only the second model pass may relax a preset. Include its non-resting
  // fallback in the rate bound before any permit, even if a resting route
  // passes the original floor. Ranking rechecks the current rests on refits.
  // When the policy sets a preset availability band (`relaxedFloor.band > 0`),
  // routes within the band are sized for too (`presetBandAsk`); no other request waits here.
  const stream = run.facts.stream === true;
  const rests = (run.routing.relaxFloor || policy.relaxedFloor.band > 0) && presetFloor(run) !== null
    ? await shardRestView(run.deps.shardRests, initialRoutes, stream, clock(), cfg.endpointReportMs, snapshot.version, run.rankRegionOf)
    : null;
  const now = clock();
  const observedWorkload = snapshot.routing?.observedWorkloads?.get(canonical.model) ?? null;
  const strict: UtilityAsk = {
    params: rankedParams(run),
    policy,
    seed: requestKey,
    // Matches ranking.ts (`requestExploreSeed`: precomputed UTC-hour client seed, or `requestKey` otherwise) so hold
    // sizing and exploration agree even across a UTC hour boundary.
    exploreSeed: requestExploreSeed(run, requestKey, now),
    floorIsPreset: presetFloor(run) !== null && !run.routing.crossBandFallback,
    nowMs: now,
    sessionHit: run.routing.crossBandFallback,
    reference: snapshot.routing?.referencePrices.get(canonical.model) ?? null,
    contextTokens: snapshot.models[canonical.model]?.window ?? null,
    generative: true,
    ...(run.routing.nitro ? { nitro: true } : {}),
    ...(eligible.kind === "mixed" && initialRoutes.some((r) => r.record.protocol !== protocol) ? { clientProtocol: protocol } : {}),
    ...(run.facts.requestBytes > 0 ? { requestBytes: run.facts.requestBytes } : {}),
    ...(observedWorkload === null ? {} : { observedWorkload }),
    ...(run.routing.routingStated.workload ? { explicitWorkload: true } : {}),
  };
  const utility = utilityRoutesOf(snapshot, initialRoutes, now, stream, run.rankRegionOf, rankingFeedAt(run));
  const relaxed = rests === null || !run.routing.relaxFloor ? null : relaxedAsk(strict, utility, rests, now);
  const asked = relaxed ?? (rests === null ? strict : presetBandAsk(strict, presetFloor(run), utility, rests, now));
  const screened = screenConstraints(initialRoutes, asked, utility, stream, run.rankRegionOf);
  const excluded = screened.excluded;
  if (excluded.length > 0) {
    const passingRecords = screened.passing.map((r) => r.record);
    const repriced = repriceRecords(passingRecords);
    if (!repriced.ok) {
      if (fallbackPass !== null) return { kind: "fallback_unadmitted" };
      return unserved(run, pricingRefusalError(repriced, { model: canonical.model, maxPriceSources: run.routing.preferenceSettingSources.maxPrice }), "pricing");
    }
    initialRoutes = repriced.routes;
    initialBound = repriced.bound;
    initialToolReserve = repriced.toolReserve;
  }
  if (eligible.kind === "mixed" && mixedBilledByProto !== null && mixedTargetOrder !== null && initialRoutes.some((r) => r.record.protocol !== protocol)) {
    run.facts.mixedPool = new MixedTranslationPool({
      client: protocol,
      model: canonical.model,
      stream: canonical.stream,
      pathModel: run.facts.pathModel ?? undefined,
      parsed,
      canonical,
      sourceValue: mixedSourceValue,
      sourceCanonical: mixedSourceCanonical,
      maxBodyBytes: BigInt(cfg.bodyParseMaxBytes),
      nativeBilled: billed(),
      billedByProto: mixedBilledByProto,
      targetOrder: mixedTargetOrder,
      requireLossless: eligible.nativeRecords.length > 0,
      shadowedRoutes: mixedShadowed,
    });
    run.routing.routeClass = routeClassOfRoutes(initialRoutes.map((r) => r.record));
  }
  return { units, upstreamProto, compacts, features, estimatedInputTokens: estimatedInput, initial: { routes: initialRoutes, bound: initialBound, toolReserve: initialToolReserve }, excluded, capacityFallbackPool };
}

/** The trust gate's verdict on the request: null when it passes, else the request's refusal. */
function trustRequest(run: AdmissionRun, parsed: ParsedRequest, canonical: CanonicalRequest): ModelResult | null {
  // The trust gate's look at the request itself; a translated request in both forms.
  run.admitting.admission = "trust_request";
  const translation = run.facts.translation;
  let verdict: GateVerdict;
  try {
    verdict = run.deps.gate.inspectRequest({ request: canonical, body: parsed.value }, !parsed.whole);
    if (verdict.ok && translation !== null) {
      const upstream = run.deps.gate.inspectRequest({ request: translation.contract, body: translation.body }, false);
      verdict = upstream.ok ? { ok: true, violations: [...verdict.violations, ...upstream.violations], passed: [...verdict.passed, ...upstream.passed] } : upstream;
    }
  } catch (error) {
    if (!(error instanceof GateCapacity)) throw error;
    return final(refuse(run, gatewayMemoryCapacityError(), "trust_request"));
  }
  if (!inspected(run, verdict, false)) return final(refuse(run, new ApiError(400, "request_trust_policy_rejected"), "trust_request"));
  return null;
}

/** Reprices a subset of routes using `priceMixedRoutes` when a mixed-protocol pool is active, else `priceRoutes`. */
function repriceForPool(
  run: AdmissionRun,
  a: AdmitInput,
  records: readonly RouteRecord[],
  feeBps: number,
): Priced | MixedPriceResult {
  const pool = run.facts.mixedPool;
  if (pool === null) {
    return priceRoutes(
      records,
      a.billed(),
      feeBps,
      run.routing.preference.maxPrice,
      pricingOptionsFor(run, a.snapshot, a.canonical.model, records, a.units, a.features, a.compacts, a.upstreamProto, a.estimatedInputTokens),
    );
  }
  return priceMixedRoutes({
    run,
    snapshot: a.snapshot,
    canonical: pool.sourceCanonical,
    parsedValue: pool.sourceValue,
    records,
    clientProtocol: run.protocol,
    nativeBilled: pool.nativeBilled,
    feeBps,
    maxPrice: run.routing.preference.maxPrice,
    nativeUnits: a.units,
    nativeFeatures: a.features,
    nativeCompacts: a.compacts,
    workload: run.routing.routingParams.workload,
    targetOrder: pool.targetOrder,
    billedByProto: pool.billedByProto,
    estimatedInputTokens: a.estimatedInputTokens,
  });
}

/** The hold sized, the plan ranked and the hold admitted, refitted while the account says how much is left. */
async function holdAndAdmit(
  run: AdmissionRun,
  a: AdmitInput,
  admitAttemptFloor = 0,
): Promise<
  | ModelResult
  | MixedExhausted
  | FallbackBandUnadmitted
  | { readonly sized: SizedHold; readonly ranked: RankedPlan; readonly canonical: CanonicalRequest; readonly nextAdmitAttempt: number }
> {
  // Size the hold, admit it; refit a smaller one when the account says how much is left.
  // No part of the answer is sized here: a non-streaming answer passes as it arrives, what it keeps
  // weighed against ANSWER_HELD_MAX_BYTES as it goes (answer.ts), and a held stream is bounded as it
  // runs (relay.ts `heldLimit`), so a large output cap is never refused for memory at admission.
  const info = a.snapshot.models[a.canonical.model] ?? {};
  run.settlement.ceiling = requestCeiling(info.maxRequestMicrousd === undefined ? undefined : BigInt(info.maxRequestMicrousd), run.protocol);
  const room = new Room();
  const keySpend: KeySpend = { limitMicrousd: a.key.limitMicrousd === null ? undefined : BigInt(a.key.limitMicrousd), limitPeriod: a.key.limitPeriod ?? undefined };
  // A refit admits the same request again: its attempts are numbered past the ones used before,
  // as a shard answers a number it has seen as a duplicate (or a conflict, the bound being smaller). So
  // is a model after one that ended `unrouted`, admitted under the same request key (`baseKeyAttempt`),
  // and a cross-band capacity fallback pass after Band 0's unused hold went back (`admitAttemptFloor`).
  const baseKey = !run.admitting.reserved;
  const refits: Refits = { room, keySpend, baseKey, nextAttempt: Math.max(admitAttemptFloor, baseKey ? run.caller.baseKeyAttempt : 0) };
  let previous: Refused | null = null;
  let currentA: AdmitInput = a;
  let mixedStrips = 0;
  for (let refit = 0; ; refit++) {
    if (run.presence.gone) return final(refuse(run, new ApiError(499, "client_cancelled"), "reservation"));
    const pool = run.facts.mixedPool;
    if (pool !== null) {
      run.facts.translation = null;
      run.facts.translationCap = null;
    }
    let sized = sizeHold(run, currentA, refits, previous);
    if ("kind" in sized) return sized;
    if (pool !== null) {
      const baseInputBound = inputTokenBound(run, currentA.units);
      pool.noteAdmittedSizing({
        defaultCap: sized.sizing.defaultCap,
        writeCap: sized.sizing.writeCap,
        outputCap: sized.sizing.outputCap,
        heldOutput: sized.sizing.heldOutput,
        inputBound: baseInputBound === undefined ? undefined : baseInputBound + mixedProtocolInputSlack(run, sized.routes, baseInputBound),
        inputCost: sized.sizing.inputCost,
        inputKind: sized.sizing.inputKind,
        appendReserve: laneAppendReserve(run, sized.routes),
      });
    }
    const initialRanked = await rankPlan(run, currentA, sized.routes);
    if ("kind" in initialRanked) return initialRanked;
    let ranked: RankedPlan = initialRanked;
    if (run.presence.gone) {
      if (ranked.head !== null) run.ctx.waitUntil(ranked.head.then((h) => (h.ok ? releasePermit(run.io.endpoints, run.deps.region, h.permit, { kind: "not_counted", reason: "not_dispatched" }, false) : undefined)));
      return final(refuse(run, new ApiError(499, "client_cancelled"), "reservation"));
    }
    // Lazy head materialization on a mixed-protocol pool: zero translations run when plan[0] is native (<= 3%
    // tie-breaker or cheaper native). When plan[0] is translated, materialize ONLY that one protocol before
    // admitting the hold so capability, trust, output cap, and prompt-unit bounds are verified upfront. Keep
    // `currentA` at the clean native `units` and `canonical` cap across refits so a bloated translation tried on
    // an earlier refit never poisons native or alternate-protocol sizing after that translation is shed.
    let admitA: AdmitInput = currentA;
    if (pool !== null) {
      let retryRefit = false;
      for (;;) {
        const headRoute = ranked.plan[0];
        const releaseHead = async (): Promise<void> => {
          if (ranked.head !== null) {
            run.ctx.waitUntil(ranked.head.then((h) => (h.ok ? releasePermit(run.io.endpoints, run.deps.region, h.permit, { kind: "not_counted", reason: "not_dispatched" }, false) : undefined)));
          }
          await run.routing.heldProbe.giveBack();
        };
        if (headRoute === undefined || headRoute.record.protocol === run.protocol) {
          run.facts.translation = null;
          run.facts.translationCap = null;
          if (admitA !== currentA && sized.sizing.defaultCap && sized.sizing.writeCap) {
            const nativeSized = sizeHold(run, admitA, refits, previous);
            if ("kind" in nativeSized) {
              await releaseHead();
              return nativeSized;
            }
            sized = nativeSized;
          }
          break;
        }
        const targetProto = headRoute.record.protocol;
        const stripAndRetry = async (dropAllTranslated: boolean, dropEndpointId?: string): Promise<ModelResult | MixedExhausted | FallbackBandUnadmitted | "retry"> => {
          await releaseHead();
          run.facts.translation = null;
          run.facts.translationCap = null;
          const keepRoute = (r: Route) =>
            dropAllTranslated
              ? r.record.protocol === run.protocol
              : dropEndpointId !== undefined
                ? !(r.record.endpointId === dropEndpointId && r.record.protocol === targetProto)
                : r.record.protocol !== targetProto;
          const remaining = currentA.initial.routes.filter(keepRoute);
          const remainingExcluded = currentA.excluded.filter(keepRoute);
          const survivingEndpoints = new Set<string>();
          for (const r of remaining) survivingEndpoints.add(r.record.endpointId);
          for (const r of remainingExcluded) survivingEndpoints.add(r.record.endpointId);
          // Restore any native or alternate-protocol route for a dual-protocol endpoint whose winning translated copy
          // was just stripped (e.g., rejected as lossy), so dedup never drops the endpoint's native route.
          const restoredRecords: RouteRecord[] = [];
          for (const s of pool.shadowedRoutes) {
            if (!keepRoute(s)) continue;
            if (survivingEndpoints.has(s.record.endpointId)) continue;
            if (pool.isRejected(s.record.protocol)) continue;
            restoredRecords.push(s.record);
          }
          const nextRecords = [...remaining.map((r) => r.record), ...restoredRecords];
          if (nextRecords.length === 0 || mixedStrips >= 8) {
            const untranslatable = pool.requestUntranslatable;
            pool.releaseAll();
            run.facts.mixedPool = null;
            if (run.routing.crossBandFallback) return { kind: "fallback_unadmitted" };
            return { kind: "mixed_exhausted", untranslatable };
          }
          mixedStrips += 1;
          const feeBps = run.facts.privatePoolFeeBps ?? run.deps.cfg.platformFeeBps;
          const repriced = repriceForPool(run, currentA, nextRecords, feeBps);
          if (!repriced.ok) {
            const untranslatable = pool.requestUntranslatable;
            pool.releaseAll();
            run.facts.mixedPool = null;
            if (run.routing.crossBandFallback) return { kind: "fallback_unadmitted" };
            return { kind: "mixed_exhausted", untranslatable };
          }
          pool.shadowedRoutes = "shadowed" in repriced ? repriced.shadowed : [];
          currentA = {
            ...currentA,
            initial: { routes: repriced.routes, bound: repriced.bound, toolReserve: repriced.toolReserve },
            excluded: remainingExcluded,
          };
          if (!repriced.routes.some((r) => r.record.protocol !== run.protocol)) {
            pool.releaseAll();
            run.facts.mixedPool = null;
          }
          run.routing.routeClass = routeClassOfRoutes(repriced.routes.map((r) => r.record));
          previous = null;
          return "retry";
        };

        const mat = pool.materialize(run, targetProto);
        if (!mat.ok) {
          if (mat.memoryCapacity === true) {
            await releaseHead();
            return final(refuse(run, gatewayMemoryCapacityError(), "trust_request"));
          }
          const next = await stripAndRetry(mat.allTranslated);
          if (next === "retry") {
            retryRefit = true;
            break;
          }
          return next;
        }
        if (mat.verdict !== null) inspected(run, mat.verdict, false);
        if (!capable(headRoute.record, mat.translation.contract, false)) {
          const next = await stripAndRetry(false, headRoute.record.endpointId);
          if (next === "retry") {
            retryRefit = true;
            break;
          }
          return next;
        }
        const applied = pool.applySizingCap(sized.sizing);
        if (!applied.ok) {
          pool.rejectProtocol(targetProto);
          const next = await stripAndRetry(false);
          if (next === "retry") {
            retryRefit = true;
            break;
          }
          return next;
        }
        run.facts.translation = mat.translation;
        run.facts.translationCap = applied.translationCap;
        run.facts.opencodeTurn = false;
        run.facts.turnThinking = null;
        if (sized.sizing.defaultCap) {
          run.facts.outputCap = applied.written ? applied.effectiveOutputCap : null;
          run.facts.outputCapSource = applied.written ? "default" : null;
        }
        const prevBound = inputTokenBound(run, admitA.units);
        const tBound = mat.units?.bodyBound();
        const capChanged = mat.cap !== admitA.canonical.max_output_tokens;
        const needsLargerInput = prevBound !== undefined && (tBound === undefined || tBound > prevBound);
        if (capChanged || needsLargerInput) {
          const updatedA: AdmitInput = {
            ...admitA,
            canonical: capChanged ? { ...admitA.canonical, max_output_tokens: mat.cap } : admitA.canonical,
            units: needsLargerInput ? mat.units : admitA.units,
            estimatedInputTokens: estimatedInputTokens(run, admitA.parsed, admitA.canonical),
          };
          const canStripTarget = sized.routes.some((r) => r.record.protocol !== targetProto);
          const hasOtherInitialProto = currentA.initial.routes.some((r) => r.record.protocol !== targetProto);
          const resized = sizeHold(run, updatedA, refits, previous, run.routing.crossBandFallback || hasOtherInitialProto);
          if ("kind" in resized) {
            if (canStripTarget) {
              pool.rejectProtocol(targetProto);
              const next = await stripAndRetry(false);
              if (next === "retry") {
                retryRefit = true;
                break;
              }
              return next;
            }
            if (hasOtherInitialProto) {
              // Check whether another protocol from `currentA.initial.routes` fits `refits` on its own (e.g.
              // dropped earlier only because the combined multi-protocol bound + input slack exceeded `room`,
              // while `targetProto` then grew past `room` after materialization).
              const otherRecords = currentA.initial.routes.filter((r) => r.record.protocol !== targetProto).map((r) => r.record);
              const feeBps = run.facts.privatePoolFeeBps ?? run.deps.cfg.platformFeeBps;
              const altRepriced = repriceForPool(run, currentA, otherRecords, feeBps);
              if (altRepriced.ok) {
                const savedTranslation = run.facts.translation;
                const savedTranslationCap = run.facts.translationCap;
                run.facts.translation = null;
                run.facts.translationCap = null;
                const altSized = sizeHold(
                  run,
                  { ...currentA, initial: { routes: altRepriced.routes, bound: altRepriced.bound, toolReserve: altRepriced.toolReserve } },
                  refits,
                  null,
                  true,
                );
                run.facts.translation = savedTranslation;
                run.facts.translationCap = savedTranslationCap;
                if (!("kind" in altSized)) {
                  pool.rejectProtocol(targetProto);
                  const next = await stripAndRetry(false);
                  if (next === "retry") {
                    retryRefit = true;
                    break;
                  }
                  return next;
                }
              }
              const finalResized = sizeHold(run, updatedA, refits, previous, run.routing.crossBandFallback);
              await releaseHead();
              if ("kind" in finalResized) return finalResized;
              return final(refuse(run, new ApiError(503, "supplier_quote_unavailable"), "cost_ceiling"));
            }
            await releaseHead();
            return resized;
          }
          // If resizing after lazy translation dropped routes from the pool (e.g. a balance/key-limit refit shed
          // heavier routes once the translated body's larger bound applied), re-rank strictly over the narrowed set
          // so no dropped route can remain in `ranked.plan` or `ranked.kept`. If `targetProto` itself was dropped,
          // strip it via `stripAndRetry(false)` so native/other protocols keep their own `units` and `canonical` cap.
          if (resized.routes.length < sized.routes.length) {
            if (!resized.routes.some((r) => r.record.protocol === targetProto)) {
              pool.rejectProtocol(targetProto);
              const next = await stripAndRetry(false);
              if (next === "retry") {
                retryRefit = true;
                break;
              }
              return next;
            }
            await releaseHead();
            run.facts.translation = null;
            run.facts.translationCap = null;
            sized = resized;
            admitA = updatedA;
            const reranked = await rankPlan(run, admitA, sized.routes);
            if ("kind" in reranked) return reranked;
            ranked = reranked;
            if (run.presence.gone) {
              if (ranked.head !== null) run.ctx.waitUntil(ranked.head.then((h) => (h.ok ? releasePermit(run.io.endpoints, run.deps.region, h.permit, { kind: "not_counted", reason: "not_dispatched" }, false) : undefined)));
              return final(refuse(run, new ApiError(499, "client_cancelled"), "reservation"));
            }
            const resizedInputBound = inputTokenBound(run, admitA.units);
            pool.noteAdmittedSizing({
              defaultCap: sized.sizing.defaultCap,
              writeCap: sized.sizing.writeCap,
              outputCap: sized.sizing.outputCap,
              heldOutput: sized.sizing.heldOutput,
              inputBound: resizedInputBound === undefined ? undefined : resizedInputBound + mixedProtocolInputSlack(run, sized.routes, resizedInputBound),
              inputCost: sized.sizing.inputCost,
              inputKind: sized.sizing.inputKind,
              appendReserve: laneAppendReserve(run, sized.routes),
            });
            continue;
          }
          sized = resized;
          admitA = updatedA;
          const resizedInputBound = inputTokenBound(run, admitA.units);
          pool.noteAdmittedSizing({
            defaultCap: sized.sizing.defaultCap,
            writeCap: sized.sizing.writeCap,
            outputCap: sized.sizing.outputCap,
            heldOutput: sized.sizing.heldOutput,
            inputBound: resizedInputBound === undefined ? undefined : resizedInputBound + mixedProtocolInputSlack(run, sized.routes, resizedInputBound),
            inputCost: sized.sizing.inputCost,
            inputKind: sized.sizing.inputKind,
            appendReserve: laneAppendReserve(run, sized.routes),
          });
        }
        break;
      }
      if (retryRefit) {
        refit -= 1;
        continue;
      }
    }
    const admitted = await admitHold(run, admitA, refits, sized, ranked, refit);
    if (admitted === "admitted") return { sized, ranked, canonical: admitA.canonical, nextAdmitAttempt: refits.nextAttempt };
    if ("kind" in admitted) return admitted;
    previous = admitted;
  }
}

/**
 * One refit's hold: sized over the routes the request can afford, a stack relay's routes left out when Gray would have to
 * write a cap into its body, the rewrite decisions and the overlay, and the output cap the record names. `previous`: the
 * refusal of the refit before, which a hold no smaller than its answers.
 */
function sizeHold(
  run: AdmissionRun,
  a: AdmitInput,
  refits: Refits,
  previous: Refused | null,
  suppressRefusal = run.routing.crossBandFallback,
): ModelResult | FallbackBandUnadmitted | SizedHold {
  const { cfg } = run.deps;
  const feeBps = run.facts.privatePoolFeeBps ?? cfg.platformFeeBps;
  const protocol = run.protocol;
  const { snapshot, parsed, canonical, candidates, units, billed, compacts, upstreamProto, features, estimatedInputTokens: estimatedInput } = a;
  const { room, keySpend } = refits;
  const translation = run.facts.translation;
  const terms = debtTermsFor(run, snapshot, canonical.model, a.key.workspaceId);
  run.settlement.prefix = prefixPlan(run, parsed.value, canonical.model, units, a.initial.routes.map((r) => r.record.endpointId));
  // Sized again from every route the request had: a refit may serve a route an earlier sizing left out.
  let routes = a.initial.routes;
  let bound = a.initial.bound;
  let toolReserve = a.initial.toolReserve;
  let sizing: Sizing;
  let cover: CoverSizing;
  let overlay: Overlay;
  const pool = run.facts.mixedPool;
  const repriceSubset = pool === null ? undefined : (records: readonly RouteRecord[]) => repriceForPool(run, a, records, feeBps);
  run.admitting.admission = "cost_ceiling";
  let sized = size(run, snapshot, canonical, candidates, routes, bound, toolReserve, room, keySpend, units, billed, compacts, upstreamProto, terms, repriceSubset, estimatedInput, suppressRefusal);
  // A refusal on what the model costs (its ceiling, the output at its price) is the model's: a cheaper
  // model the customer listed may serve the request. One on memory, balance or the key's limit is final.
  if ("error" in sized) {
    if (canonical.max_output_tokens === null && routes.some((r) => stackRoute(run, r.record) && stackPlan(run, r).ok)) {
      const direct = routes.filter((r) => !(stackRoute(run, r.record) && stackPlan(run, r).ok));
      if (direct.length > 0) {
        const directRecords = direct.map((r) => r.record);
        const repriced =
          repriceSubset !== undefined
            ? repriceSubset(directRecords)
            : priceRoutes(
                directRecords,
                billed(),
                feeBps,
                run.routing.preference.maxPrice,
                pricingOptionsFor(run, snapshot, canonical.model, directRecords, units, features, compacts, upstreamProto, estimatedInput),
              );
        if (!repriced.ok) {
          if (suppressRefusal) return { kind: "fallback_unadmitted" };
          return unserved(run, pricingRefusalError(repriced, { model: canonical.model, maxPriceSources: run.routing.preferenceSettingSources.maxPrice }), "pricing");
        }
        sized = size(run, snapshot, canonical, candidates, repriced.routes, repriced.bound, repriced.toolReserve, room, keySpend, units, billed, compacts, upstreamProto, terms, repriceSubset, estimatedInput, suppressRefusal);
      }
    }
    if ("error" in sized) {
      if (suppressRefusal) return { kind: "fallback_unadmitted" };
      return sized.nextModel ? unserved(run, sized.error, "cost_ceiling") : final(refuse(run, sized.error, "cost_ceiling"));
    }
  }
  ({ sizing, routes, bound, toolReserve, cover } = sized);
  let m = sizing.priced.bound(sizing.heldOutput);
  // The rewrite decisions, made once (design v2 §C.7, M2): the main lane derives this refit's
  // request overlay from them, exactly as it built one inline before; the lane derives its declared
  // ops from them and the received body. The overlay below is unchanged in every field.
  let written = sizing.defaultCap && sizing.writeCap;
  // S23: Gray writes nothing into a stack relay's body, so an output the hold covers only with a cap
  // Gray would write (no cap from the request or the relay's route, and the balance, the key's limit or
  // the ceiling lowered the model's own) cannot be held to. When non-Stack routes are also in the pool,
  // drop the Stack routes and re-price/re-size so Direct/endpoint routes can serve with an injected cap;
  // when only Stack routes remain, refuse and tell the client to state its own limit.
  const hasStack = routes.some((r) => stackRoute(run, r.record) && stackPlan(run, r).ok);
  const stackStuckOnTightRoom = previous !== null && m >= previous.held && canonical.max_output_tokens === null && hasStack;
  if ((written && hasStack) || stackStuckOnTightRoom) {
    const direct = routes.filter((r) => !(stackRoute(run, r.record) && stackPlan(run, r).ok));
    if (direct.length === 0) {
      if (suppressRefusal) return { kind: "fallback_unadmitted" };
      return previous !== null && m >= previous.held ? final(refuse(run, previous.refusal, "reservation")) : final(refuse(run, stackCapRequired(), "cost_ceiling"));
    }
    const directRecords = direct.map((r) => r.record);
    const repriced =
      repriceSubset !== undefined
        ? repriceSubset(directRecords)
        : priceRoutes(
            directRecords,
            billed(),
            feeBps,
            run.routing.preference.maxPrice,
            pricingOptionsFor(run, snapshot, canonical.model, directRecords, units, features, compacts, upstreamProto, estimatedInput),
          );
    if (!repriced.ok) {
      if (suppressRefusal) return { kind: "fallback_unadmitted" };
      return unserved(run, pricingRefusalError(repriced, { model: canonical.model, maxPriceSources: run.routing.preferenceSettingSources.maxPrice }), "pricing");
    }
    const resized = size(run, snapshot, canonical, candidates, repriced.routes, repriced.bound, repriced.toolReserve, room, keySpend, units, billed, compacts, upstreamProto, terms, repriceSubset, estimatedInput, suppressRefusal);
    if ("error" in resized) {
      if (suppressRefusal) return { kind: "fallback_unadmitted" };
      return resized.nextModel ? unserved(run, resized.error, "cost_ceiling") : final(refuse(run, resized.error, "cost_ceiling"));
    }
    ({ sizing, routes, bound, toolReserve, cover } = resized);
    m = sizing.priced.bound(sizing.heldOutput);
    written = sizing.defaultCap && sizing.writeCap;
  }
  if (previous !== null && m >= previous.held) {
    if (suppressRefusal) return { kind: "fallback_unadmitted" };
    return final(refuse(run, previous.refusal, "reservation"));
  }
  // Nor into a Gemini body at the lane's entry (docs/design/lane-provider-routes.md section 5): the published rewrite
  // policy (`gray-lane-rewrites-v1`) declares no op on Gemini's `generationConfig`, and a receipt names only declared
  // changes, so a request whose hold needs a cap Gray would write is refused the same way. A translated body is
  // another matter: the cap goes into it with the translation, which its receipt names (`request.translated.output_cap`).
  if (written && run.lane !== null && protocol === "gemini" && translation === null) {
    const nonGemini = pool === null ? [] : routes.filter((r) => r.record.protocol !== "gemini");
    if (nonGemini.length === 0) {
      if (suppressRefusal) return { kind: "fallback_unadmitted" };
      return final(refuse(run, geminiCapRequired(), "cost_ceiling"));
    }
    const repriced = repriceForPool(run, a, nonGemini.map((r) => r.record), feeBps);
    if (!repriced.ok) {
      if (suppressRefusal) return { kind: "fallback_unadmitted" };
      return unserved(run, pricingRefusalError(repriced, { model: canonical.model, maxPriceSources: run.routing.preferenceSettingSources.maxPrice }), "pricing");
    }
    const resized = size(run, snapshot, canonical, candidates, repriced.routes, repriced.bound, repriced.toolReserve, room, keySpend, units, billed, compacts, upstreamProto, terms, repriceSubset, estimatedInput, suppressRefusal);
    if ("error" in resized) {
      if (suppressRefusal) return { kind: "fallback_unadmitted" };
      return resized.nextModel ? unserved(run, resized.error, "cost_ceiling") : final(refuse(run, resized.error, "cost_ceiling"));
    }
    ({ sizing, routes, bound, toolReserve, cover } = resized);
    m = sizing.priced.bound(sizing.heldOutput);
    written = sizing.defaultCap && sizing.writeCap;
  }
  const decisions = rewriteDecisions({
    protocol,
    stream: canonical.stream,
    body: parsed.value,
    cap: written && translation === null && protocol !== "gemini" ? BigInt(sizing.outputCap) : null,
    stripModels: parsed.strip,
    stripProvider: run.routing.stripProvider,
    stripRouting: run.routing.stripRouting,
    collapsed: parsed.collapsed,
  });
  // The request's own overlay, from the same decisions: the collapsed members, the customer's
  // `models` list and the cap. The three lane protocols' cap is already in it (`decisionOverlay`);
  // a Gemini body's cap is not a top-level member, so `capOverlay` writes it into the same overlay
  // here, exactly as before the plan existed.
  overlay = decisionOverlay(decisions);
  run.laneRelays.laneDecisions = decisions;
  let translationCapWritten = written;
  let effectiveOutputCap = sizing.outputCap;
  if (translation !== null) {
    if (pool !== null) {
      const applied = pool.applySizingCap(sizing);
      if (!applied.ok) {
        if (suppressRefusal) return { kind: "fallback_unadmitted" };
        return final(refuse(run, applied.error, "output_cap"));
      }
      run.facts.translationCap = applied.translationCap;
      translationCapWritten = applied.written;
      effectiveOutputCap = applied.effectiveOutputCap;
    } else {
      // The cap Gray chose goes into the upstream body, with the upstream's field.
      // When `written` is false (e.g. a model with no listed `maxOutput` in `snapshot.models`), a translated
      // Anthropic legacy-thinking body may carry a pre-admission placeholder `max_tokens` above `sizing.heldOutput`:
      // clamp it to `sizing.heldOutput` so an upstream never receives a larger cap than the hold covers.
      const heldCap = Number(sizing.heldOutput > 4_294_967_295n ? 4_294_967_295n : sizing.heldOutput);
      const placeholderExceedsHold =
        sizing.defaultCap &&
        !written &&
        translation.upstream === "anthropic_messages" &&
        typeof translation.body.max_tokens === "bigint" &&
        translation.body.max_tokens > BigInt(heldCap);
      if (written) {
        translation.writeOutputCap(sizing.outputCap);
        run.facts.translationCap = BigInt(sizing.outputCap);
      } else if (placeholderExceedsHold) {
        translation.writeOutputCap(heldCap);
        run.facts.translationCap = BigInt(heldCap);
        translationCapWritten = true;
        effectiveOutputCap = heldCap;
      }
      const stated = !sizing.defaultCap || translationCapWritten ? effectiveOutputCap : null;
      const refreshed = translation.refreshContract(canonical.model, canonical.stream, stated);
      if (refreshed !== null) {
        if (suppressRefusal) return { kind: "fallback_unadmitted" };
        return final(refuse(run, refreshed, "output_cap"));
      }
    }
  } else if (written && capOverlay(protocol, parsed.value, sizing.outputCap, overlay) !== undefined) {
    if (suppressRefusal) return { kind: "fallback_unadmitted" };
    return final(refuse(run, new ApiError(400, "invalid_generation_config"), "output_cap"));
  }
  const amount = safeAmount(m);
  if (amount === undefined) {
    if (suppressRefusal) return { kind: "fallback_unadmitted" };
    return unserved(run, new ApiError(400, "request_exceeds_cost_ceiling"), "cost_ceiling");
  }
  // A model check is sized as a customer's request (its output cap, the request's ceiling), but nothing is held for
  // it: it has no bound, and the record names none.
  if (!run.caller.modelCheck) {
    run.settlement.boundM = m;
    run.settlement.boundMicrousd = amount;
  }
  run.facts.outputCap = sizing.defaultCap ? (translationCapWritten ? effectiveOutputCap : null) : sizing.outputCap;
  run.facts.outputCapSource = sizing.defaultCap ? (translationCapWritten ? "default" : null) : "client";
  run.facts.outputCapReason = sizing.outputLimitReason ?? null;
  // H at the cap the record names; unset outside debt mode (`Priced.expected`). A model check never reaches an admit
  // (`admitHold` answers it first), so it never sends this.
  const expected = sizing.priced.expected(sizing.heldOutput);
  return { sizing, routes, bound, overlay, m, amount, expected, cover };
}

/**
 * Debt mode's terms for this refit (@gray/holds `debtTerms`, the one place it is decided): the switch (DEBT_MODE) and
 * whether its list (DEBT_MODE_WORKSPACES) names the workspace, whether the model states its window and maximum output,
 * and the breaker reading as @gray/snapshot `debtBreakerRead` judges it now.
 *
 * The switch is the reader's when the reader states one (the confidential lane: lane-bridge's, `debt.mode`, off when
 * no answer is fresh), else this Worker's own settings. A reader that states the switch is always read, since only its
 * answer can say the switch is on: on the lane that is one call per CONFIG_VERSION_CHECK_MS, which a bridge whose switch
 * is off answers without asking any replica. With its own switch off the Workers gateway asks for no reading (and
 * gatewayDeps builds no reader).
 */
function debtTermsFor(run: AdmissionRun, snapshot: GatewaySnapshot, model: string, workspace: string): DebtTerms {
  const { cfg, clock } = run.deps;
  const now = clock();
  const reader = run.deps.debtMode;
  const stated = reader?.switchAt !== undefined;
  const view = stated || cfg.debtMode === "auto" ? (run.deps.debtMode?.read(now, (work) => run.ctx.waitUntil(work)) ?? null) : null;
  const switched = reader?.switchAt?.(now) ?? { mode: cfg.debtMode, workspaces: cfg.debtModeWorkspaces };
  const read = debtBreakerRead(view, now);
  const info = snapshot.models[model];
  return debtTerms({
    switchOn: switched.mode === "auto",
    listed: listsWorkspace(switched.workspaces, workspace),
    text: info?.window !== undefined && info.maxOutput !== undefined,
    fresh: read.fresh,
    closed: read.closed,
    client: run.client.client,
    model,
    learned: view?.statistics?.learned ?? null,
  });
}

/**
 * What this refit holds: the price tier of the route its plan tries first, while the bridge says holds may be narrowed and
 * the tier costs less than the whole candidate set (hold-cover.ts), its input bounded by what the route's endpoint billed
 * for an earlier prefix where that switch is on too (billed-prefix.ts); else the whole set, as sized. Decided after the
 * ranking, which it does not change. A private pool's hold is never narrowed, nor one whose first route takes a
 * translated body.
 */
function narrowed(run: AdmissionRun, sized: SizedHold, ranked: RankedPlan, keySpend: KeySpend): { readonly m: bigint; readonly amount: number; readonly expected: bigint | undefined } {
  run.settlement.cover = null;
  const head = ranked.plan[0]?.record;
  const may = run.deps.holdRaise?.on() === true && run.facts.privatePoolId === null && run.facts.privatePricingSession === null && run.facts.translation === null;
  const plan = may ? run.settlement.prefix : null;
  const at = (sizing: CoverSizing) => (may && head !== undefined ? narrowedCover(sizing, head.endpointId, sized.m, keySpend) : null);
  const narrow = at(plan?.mode === "on" ? byPrefix(sized.cover, plan) : sized.cover);
  const amount = narrow === null ? undefined : safeAmount(narrow.m);
  const held = narrow === null || amount === undefined ? { m: sized.m, amount: sized.amount, expected: sized.expected } : { m: narrow.m, amount, expected: narrow.expected };
  if (narrow !== null && amount !== undefined) run.settlement.cover = narrow.cover;
  run.settlement.boundM = held.m;
  run.settlement.boundMicrousd = held.amount;
  if (plan?.mode === "shadow") plan.shadow = { held: held.m, would: at(byPrefix(sized.cover, plan))?.m ?? sized.m };
  return held;
}

/**
 * One refit's admission on the account shards (a model check's count against its key's minute instead): `admitted`, the
 * request's refusal, or the refusal a refit may get past, after the head's permit went back.
 */
async function admitHold(run: AdmissionRun, a: AdmitInput, refits: Refits, sized: SizedHold, ranked: RankedPlan, refit: number): Promise<ModelResult | FallbackBandUnadmitted | "admitted" | Refused> {
  const { cfg, clock } = run.deps;
  const { key, canonical, requestKey, accountKey, clientKey } = a;
  const { room, keySpend } = refits;
  const { head: headPermit, home } = ranked;
  run.admitting.admission = "reservation";
  if (run.caller.modelCheck) {
    // A model check holds nothing on the account shards (docs/model-authenticity-workflow.md, "Probes are not
    // billed"): no admission, so nothing is ever charged, released or accrued for it. It counts against its key's
    // minute once, where an admission would have counted it, within what the pre phase has left, and is answered
    // as that admission is: over its minute 429, and 503 billing_admission_unavailable when the count cannot be made
    // (the pre phase spent, or no shard answered), so it is never sent uncounted (review r6 finding 3). With the pre
    // phase spent no count is asked, and its key is counted at its end (`closeRate`), as a customer's refusal there is.
    const waitMs = run.budget.preWait(cfg.accountAdmitAttemptMs);
    let refused: ApiError | null;
    if (waitMs === 0) {
      refused = admissionUnavailable();
    } else {
      run.caller.rateOpen = false;
      refused = await countModelCheck(rateCount(run, key, home, waitMs));
    }
    if (refused !== null) {
      if (headPermit !== null) run.ctx.waitUntil(headPermit.then((h) => (h.ok ? releasePermit(run.io.endpoints, run.deps.region, h.permit, { kind: "not_counted", reason: "not_dispatched" }, false) : undefined)));
      return final(refuse(run, refused, refused.code === "key_rate_limit" || refused.code === "free_disconnect_throttled" ? "key_rate" : "reservation"));
    }
    return "admitted";
  }
  const { m, amount, expected } = narrowed(run, sized, ranked, keySpend);
  // The pre phase spent: no admit is made, the request is answered at once (docs/request-path-availability.md 3.3, rule 1).
  const admission = admissionTiming(run);
  if (admission.budgetMs === 0) {
    if (headPermit !== null) run.ctx.waitUntil(headPermit.then((h) => (h.ok ? releasePermit(run.io.endpoints, run.deps.region, h.permit, { kind: "not_counted", reason: "not_dispatched" }, false) : undefined)));
    if (run.routing.crossBandFallback) return { kind: "fallback_unadmitted" };
    return final(refuse(run, new ApiError(503, "billing_admission_unavailable").withRetryAfter(1n), "reservation"));
  }
  // A balance refusal marks the workspace, an admission clears it (unfunded.ts): only the order of its next requests'
  // steps changes (inference/ranking.ts), and every one of them is still admitted here.
  const unfunded = run.deps.unfunded ?? isolateUnfunded();
  const pooled = run.facts.privatePoolId !== null;
  let privateAdmitFields: Readonly<Record<string, unknown>> = {};
  const privateSession = run.facts.privatePricingSession;
  if (privateSession !== null) {
    const prepared = privateSession.prepareAdmit({
      holdBoundMicrousd: sized.m,
      candidateQuotes: [...sized.routes, ...ranked.kept].map((r) => r.record.quote),
    });
    if (!prepared.ok) {
      if (headPermit !== null) {
        run.ctx.waitUntil(
          headPermit.then((h) =>
            h.ok ? releasePermit(run.io.endpoints, run.deps.region, h.permit, { kind: "not_counted", reason: "not_dispatched" }, false) : undefined,
          ),
        );
      }
      // The session cannot bound the hold's loss (a pricing invariant: a used session, a loss past every safe amount),
      // which is no capacity of the pool: never a public fallback.
      return final(refuse(run, refusedByRunPool(run, "pool_budget_unavailable"), "reservation"));
    }
    privateAdmitFields = prepared.admitFields;
  } else if (run.facts.privatePoolId !== null && run.deps.overlayPoolAdmit === true) {
    // A rate-overlay pool's request names its pool to the shard, so a committed pool's request draws the term's
    // commitment before the spend allowance (@gray/account `commitmentFor`). Only where the account path says it carries
    // one: the lane's (`lane/deps.ts`), whose bridge binds the pool's settlement mode (its remote client sends the pool only
    // to a bridge that reads it, `lane/remote/account.ts`), and the hosted Workers gateway's (gateway-edge), whose
    // `overlayPoolAdmitFields` names the mode itself.
    privateAdmitFields = run.deps.overlayPoolAdmitFields?.(run.facts.privatePoolId) ?? { privatePoolId: run.facts.privatePoolId };
  }
  // The group of models the request counts in: the admitted model's, whichever route serves it. A model the customer listed
  // next has its own.
  const bucket = requestBucket(run.protocol, canonical.model, a.snapshot.limitBuckets);
  const admitted = await admitOnce({
    locate: run.io.accounts,
    counts: run.deps.shardCounts,
    workspace: key.workspaceId,
    region: run.deps.region,
    // The snapshot's workspace row: where its root is, and where a client's Idempotency-Key is admitted.
    home,
    clientKeyFallback: cfg.accountClientKeyFallback,
    flow: run.requestId,
    // The request counts against its key's minute once, at its first admission (`countsRate`): a model the customer
    // listed next is the same request (the server counts it in its preflight, inference.rs `key_rate`).
    request: {
      requestKey: accountKey,
      clientKey,
      keyId: key.keyId,
      bound: amount,
      // H in debt mode (`debtTermsFor`), at most the bound; null holds the bound, as outside debt mode.
      // Only where the sizing gave one, whatever tier is held: a narrowed hold's own H is sized on the same terms.
      expectedCost: sized.expected === undefined || expected === undefined ? null : (safeAmount(expected) ?? null),
      minVersion: 0,
      requestAt: run.started,
      countsRate: !run.caller.rateUnit.taken,
      ...(bucket === undefined ? {} : { bucket }),
      ...privateAdmitFields,
    },
    timing: admission,
    firstAttempt: refits.nextAttempt,
    background: (work) => run.ctx.waitUntil(work),
    release: (token, detail, countedElsewhere) =>
      releaseWithRetry(
        run.io.accounts,
        { token, reason: "superseded_by_attempt", detail: releaseDetail(run, detail), ...(countedElsewhere ? { countedElsewhere } : {}) },
        run.lane !== null ? withheldTiming(timing(run)) : timing(run),
      ),
    unit: run.caller.rateUnit,
  });
  refits.nextAttempt = admitted.attempt + 1;
  if (refits.baseKey) run.caller.baseKeyAttempt = refits.nextAttempt;
  run.caller.rateAdmissions.push(admitted.mayHaveCounted);
  // The client's key's home shard answered (an admission or a refusal) after this isolate alerted it degraded.
  if (admitted.home !== null && !admitted.degraded && (admitted.result.ok || admitted.result.code !== "unavailable")) {
    const resolved = run.deps.degraded.answered(shardName(admitted.home));
    if (resolved !== null) {
      // The alert key and the shard name carry the workspace id: the entry's log line keeps the event (laneSafeLog).
      const line = { level: "info", event: "admission_degraded_resolved", alert_key: resolved, home_shard: shardName(admitted.home), workspace: key.workspaceId };
      emitStructuredLog(run.lane === null ? line : laneSafeLog(line), { stream: "log" });
    }
  }
  // The admission counted the request against its key's minute, refused it for the minute or a revoked key, or
  // no account shard answered (`unavailable`, the budget spent): either way its end makes no second shard count.
  if (
    admitted.result.ok ||
    admitted.result.code === "key_rate_limit" ||
    admitted.result.code === "free_disconnect_throttled" ||
    admitted.result.code === "revoked" ||
    admitted.result.code === "unavailable"
  ) {
    run.caller.rateOpen = false;
  }
  if (!pooled) {
    if (admitted.result.ok) unfunded.admitted(key.workspaceId);
    else if (admitted.result.code === "insufficient" && !run.routing.crossBandFallback) unfunded.refused(key.workspaceId, clock());
  }
  if (admitted.result.ok) {
    run.settlement.token = admitted.result.token;
    run.settlement.holdDegraded = admitted.degraded;
    run.settlement.heldMicrousd = admitted.result.held;
    if (run.settlement.cover !== null) run.settlement.cover.state = reduceLadder(run.settlement.cover.state, { kind: "admitted" }).state;
    // The server's `request` event `accepted`, the route view's demand (sinks.ts `admissions`).
    run.admitting.admissions.push({ model: canonical.model, atMs: clock() });
    if (admitted.degraded) {
      // The home shard of the client's key did not answer, so the request was admitted in its own
      // region without the key (ACCOUNT_CLIENT_KEY_FALLBACK local): a repeat of the key there is
      // not refused at admission and may run and be charged again, which only the projection
      // finds afterwards (@gray/account README, "选分片"). Recorded and alerted on: an alert per
      // isolate and home shard at most every half ALERT_GROUP_MS, a warning for every other such
      // request, all under one key (../admission.ts DegradedAdmissions; docs/cloudflare-native/jobs.md 1.4).
      run.admitting.admissionDegraded = true;
      const home = admitted.home === null ? null : shardName(admitted.home);
      const said = home === null ? { level: "alert" as const, alertKey: null } : run.deps.degraded.degraded(home, clock(), cfg.alertGroupMs);
      const event = {
        level: said.level,
        event: "admission_degraded",
        ...(said.alertKey === null ? {} : { alert_key: said.alertKey }),
        request_id: run.requestId,
        request_key: requestKey,
        workspace: key.workspaceId,
        key: key.keyId,
        attempt: admitted.attempt,
        home_shard: home,
        shard: shardName(admitted.shard),
      };
      // The workspace, the key id, the shards' names and the alert key (a shard name) identify the customer, and the
      // request key is the same for every request under one Idempotency-Key: the entry's line keeps the request id
      // and the attempt (laneSafeLog; deploy/tee/IMPLEMENTATION_NOTES.md §9, "public_logs").
      const line = run.lane === null ? event : laneSafeLog(event);
      emitStructuredLog(line, { stream: said.level === "alert" ? "error" : "warn" });
    }
    return "admitted";
  }
  // Refused: the head's permit goes back unused, before a refit asks for the next one, for as long as a
  // permit may wait (ENDPOINT_ACQUIRE_WAIT_MS) within the pre phase; a release still on its way then goes
  // on in the background (a refit's permit carries a new attempt number anyway, see `acquire`).
  const unused = headPermit === null ? Promise.resolve() : headPermit.then((h) => (h.ok ? releasePermit(run.io.endpoints, run.deps.region, h.permit, { kind: "not_counted", reason: "not_dispatched" }, false) : undefined));
  const refusal = admitRefusal(run, admitted.result, m, keySpend, expected, bucket);
  if (refusal.short === null || refit >= MAX_REFITS) {
    run.ctx.waitUntil(unused);
    // A cross-band fallback pass whose higher-priced hold no longer fits the account's balance, key limit, or
    // admission availability restores Band 0's truthful 503 `provider_at_capacity` rather than surfacing a misleading
    // 402/503 for a band the caller never asked for. Account-level blocks (`revoked`, `frozen`, `key_rate_limit`,
    // `free_disconnect_throttled`, `duplicate`, `conflict`) still fail closed as usual.
    if (
      run.routing.crossBandFallback &&
      (admitted.result.code === "insufficient" || admitted.result.code === "key_limit" || admitted.result.code === "unavailable")
    ) {
      return { kind: "fallback_unadmitted" };
    }
    // The key's minute refuses where the server's preflight does (`Stage::KeyRate`); anything else at the hold.
    return final(
      refuse(
        run,
        refusal.error,
        admitted.result.code === "key_rate_limit" || admitted.result.code === "free_disconnect_throttled" ? "key_rate" : "reservation",
      ),
    );
  }
  run.ctx.waitUntil(unused);
  const releaseWait = run.budget.preWait(cfg.endpointAcquireWaitMs);
  if (releaseWait > 0) await settledWithin(unused, releaseWait, run.deps.permitTimers);
  // The refit ranks again: a probe its head took goes back first, so that its ranking may take it again.
  await run.routing.heldProbe.giveBack();
  room.learn(refusal.short.source, refusal.short.room, refusal.short.exposure);
  if (refusal.short.resetMs !== undefined) refits.keySpend = { ...refits.keySpend, resetMs: refusal.short.resetMs };
  return { held: m, refusal: refusal.error };
}

