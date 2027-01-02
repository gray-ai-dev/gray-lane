/**
 * One model of the customer's list (`InferenceRun`, inference.ts): its state before it is served and after it failed,
 * and its service, from its routes, its continuation and its translation to admission.
 */
import { parseContinuationEarlierBuckets } from "@gray/config/gateway";
import { emitStructuredLog } from "@gray/config/wide-log";
import { CONTINUATION_ERRORS, continuationReferences, pinContinuation, restrictToPinned, storesContinuation } from "@gray/continuation";
import { ApiError } from "@gray/errors";
import type { RateBound } from "@gray/holds";
import { type Json, type JsonObject, isObject } from "@gray/json";
import { type CanonicalRequest, NO_PRICING_FEATURES, PromptUnits, type Protocol, type RequestedPricingFeatures, estimateCanonicalRequestInputTokens, extractPricingFeatures, parseRequest, requestCompacts } from "@gray/protocol";
import { DEFAULT_ROUTING_POLICY, hourlyExploreSeed, type PriceMeter, type RoutingPoolFallback, type RoutingPoolFallbackReason, type RoutingPoolRefusalReason, type SessionKind, affinityKey, sessionKey } from "@gray/routing";
import { ENTRY_TRANSLATED_APIS } from "@gray/snapshot";
import { POOL_FALLBACK_PRICE_CAP_BPS, type PrivatePoolFallbackRoutes, resolvePrivatePoolEntry } from "@gray/snapshot/rate-overlay";
import { RESPONSES_FALLBACK, admissionOutputCap, selectTranslation, translationTargets } from "@gray/translation";
import { billedInputOf, bodyWithoutPreviousResponseId, ownBodyHasMedia } from "../billed.ts";
import { type Body, bodyTooLarge, formatMiB } from "../body.ts";
import { viaEntryOf } from "../entry-forward.ts";
import { VM_BODY_LIMIT_SOURCE } from "../lane/body-limits.ts";
import { continuesEarlierResponse, isAttestedRequiredRoute, laneContinuationTranslated } from "../lane/hooks.ts";
import { barredFromTranslation, confidentialBodyRefusal, confidentialUnserved, confidentialView, isConfidentialView, toldAfter } from "../confidential.ts";
import { routeClassOfRoutes } from "../lane/observability.ts";
import { ExpandedBodyTooLargeError } from "../lane/responses-continuation.ts";
import { type ParsedRequest, continuationBody, hasNativeProviderState } from "../parse.ts";
import { priorityRouteKind } from "../money.ts";
import { clientLimitsSentence, refsOf, registeredOf, retainAdmitted, routingFilterExcludedError, tierAdmitted, trustedRoute, type Unadmitted, unadmitted, unverifiable, verifiableRoute, verifiableUnavailableError, withClientLimits } from "../preference.ts";
import { listFilter } from "../request-routing.ts";
import { chatCapFieldMatches, chatCapPresenceOf, incompatibleChatCapField, regionUnavailableError, unrouted } from "../resolution.ts";
import { shardRestView } from "../rests.ts";
import { CHAT_CAP_FIELD_MISMATCH, CLIENT_NOT_ACCEPTED, MODEL_CHECK_HELD, PRICE_OVERFLOW_SKIP, RELAY_VM_UNAVAILABLE, ROUTE_AVAILABILITY_DOWN, type PriceGuardContext, type Route, type UtilityAsk, capable, constraintsExcludeAll, modelPriceFloorAnchors, priceOverflowApiPaths, priceOverflowUntranslatableError, nativeRoutes, nativeRoutesForPool, priceRoutes, pricingRefusalError, rankKeyOf, regionMatches, releaseOutdated, trafficLimitSkipReason } from "../routes.ts";
import type { Refusal } from "@gray/protocol";
import { type GatewaySnapshot, type KeyRecord, NO_MEDIA_TERMS, type RouteRecord, type SupplierQuote, namesOnly, routeServes } from "../snapshot.ts";
import { NO_TRANSLATION, entryMixedTranslationTargets, entryRulesWithout, mixedModelCandidateRoutes, translationPolicy, translationRules } from "../translate.ts";
import { heavyTurn } from "./heavy-step.ts";
import { type AdmissionRun, type PriceOverflowFallback, admit, applyPriceOverflowGuard, priceOverflowAllowedContext } from "./admission.ts";
import { poolRefusedFactsOf, preferenceRefusedFactsOf, rankedParams } from "./ranking.ts";
import { settleHeld } from "./attempt.ts";
import { ignoreNarrowedToSingleSupplier } from "./settle-pure.ts";
import { continuationStoreTiming } from "./hold.ts";
import { restartLaneResponse } from "./lane-receipt.ts";
import { noteRelaxable, refuse, unserved } from "./record.ts";
import { poolRefused, poolUnavailable } from "./pool-unavailable.ts";
import { estimatedInputTokens, estimatedTranslatedInputTokens, promptUnits, upstreamPromptUnits } from "./request-body.ts";
import { pricingOptionsFor } from "./sizing.ts";
import { entryPeers, laneRoutes, rankRegion, stackPeersOf, stackRoute } from "./stack-routes.ts";
import { clientMaySend, clientServedByRoute } from "../route-clients.ts";
import { rankingFeedAt } from "./state.ts";
import { resolveToolIds } from "./tool-call-ids.ts";
import type { ModelResult } from "./types.ts";
import {
  expandedValueForModel,
  hasConversationReference,
  laneDecryptSealedContinuation,
  lanePin,
  laneTranslatedContinuationEnabled,
  laneTranslatedExpansionFor,
  laneVmBodyLimit,
  laneZdrBodyLimit,
  laneZdrSizingFor,
  laneZeroRetentionRoute,
  translationSourceForLane,
  tryDecryptSealedContinuation,
} from "./zdr.ts";

/** What serve-model.ts needs of the run beyond its state: the steps of other sections it calls. */
export interface ServeModelRun extends AdmissionRun {}

/**
 * The state of the model at `index` of the customer's list, before it is served: a later model starts
 * afresh (its routes, translation, hold and dispatcher), keeping the request's own (its body, its
 * attempts, its admission's first moment). While a later model may follow, a failure's record waits
 * (`record`), since the request goes on.
 */
/**
 * The hidden-context floor (A-28) a pinned Responses request is billed for on an early disconnect: the parent binding's
 * `contextFloor`, or 0 when it stored none or the request sets `truncation: "auto"` (the provider may then drop
 * earlier context, so no part of it is a floor).
 */
export function continuationFloorOf(contextFloor: number | undefined, body: Json): bigint {
  if (contextFloor === undefined || !Number.isSafeInteger(contextFloor) || contextFloor <= 0) return 0n;
  if (isObject(body) && body.truncation === "auto") return 0n;
  return BigInt(contextFloor);
}

export function beginModel(run: ServeModelRun, index: number, model: string, last: boolean, again = false): void {
  run.admitting.modelIndex = index;
  run.facts.model = model;
  run.log.deferRecord = !last;
  run.log.pendingRecord = null;
  run.admitting.pinned = false;
  run.admitting.continuationInputHasMedia = true;
  run.admitting.continuationSizing = null;
  run.admitting.continuationFloor = 0n;
  run.admitting.dispatchSkip = null;
  run.admitting.noAttemptRefusal = null;
  run.facts.privatePoolId = null;
  run.facts.privatePoolFeeBps = null;
  run.facts.privatePricingSession = null;
  run.routing.priceOverflowExcluded = 0;
  run.routing.priceOverflowGuarded = false;
  run.routing.crossBandFallback = false;
  run.routing.priceGuard = null;
  run.routing.nitro = false;
  run.routing.exploreSeed = null;
  run.settlement.servedServiceTier = null;
  // The first model starts from the request's own state; a model served again (the relaxed floor's pass, intake.ts)
  // starts afresh like any later one.
  if (index === 0 && !again) return;
  run.facts.translation = null;
  run.facts.mixedPool?.releaseAll();
  run.facts.mixedPool = null;
  run.facts.translationCap = null;
  // What the model before this one dropped of its native body is not this model's (`next_model` starts the log's
  // routing again): a translated answer names what its translation dropped alone (`mark_response`).
  run.facts.nativeDropped = [];
  // Nor its routing record's facts: this model's routing replaces them (`next_model`), and a model that does not reach
  // routing leaves none.
  run.routing.routingFacts = null;
  run.routing.routeClass = "unrouted";
  run.routing.peerSkippedAll = false;
  run.settlement.token = null;
  run.settlement.holdDegraded = false;
  run.settlement.holdDecided = false;
  run.settlement.heldMicrousd = null;
  run.settlement.boundMicrousd = null;
  run.facts.outputCap = null;
  run.facts.outputCapSource = null;
  run.facts.outputCapReason = null;
  run.settlement.boundM = 0n;
  run.settlement.cover = null;
  run.settlement.ceiling = 0n;
  run.settlement.pricingFeatures = NO_PRICING_FEATURES;
  run.settlement.billing = "none";
  run.settlement.releaseReason = null;
  run.settlement.freeDisconnectClass = null;
  run.admitting.admission = "routes";
  run.admitting.current = null;
  // The model before this one refused: its error body was not the answer.
  run.answer.pendingErrorBody = null;
  run.answer.responseBytes = 0;
  run.admitting.dispatcher = null;
  run.admitting.recoveryRetryAfterS = null;
  run.receipt.winningReceipt = null;
  run.stackPeer.peerHops.clear();
  run.stackPeer.peerHopEvents.clear();
  run.zdr.laneSealedResponses.clear();
  run.zdr.laneSealedItems.clear();
  run.zdr.laneZdrAffinityId = null;
  run.stackPeer.lanePeerExpansions.clear();
  run.zdr.laneZdrRequestBody = null;
  run.zdr.laneTranslatedExpansion = null;
  run.zdr.laneTranslatedCanonical = null;
  run.zdr.bodyLimitRefusal = null;
  run.zdr.zdrFallbackUsed = false;
  run.zdr.zdrSuppressInclude = false;
  run.zdr.zdrStripEncryptedReasoning = false;
  // F2 hooks-1: that model's error body is not the answer either, and it was hashed when it was
  // rendered (`errorResponse`). A model is replaced only before its headers go, so nothing the
  // client got is dropped: the lane's `response.returned` starts again with this model's bytes.
  if (run.lane !== null) restartLaneResponse(run);
}

/**
 * The model just served left the request to the next one: its held refusal is dropped. Its pending record stays until
 * the next model begins (`beginModel` forgets it), so a request whose time runs out before that one still writes it
 * (`flushRecord`).
 */
export function endModel(run: ServeModelRun): void {
  settleHeld(run, false);
}

function resolveTranslationTargets(
  run: ServeModelRun,
  snapshot: GatewaySnapshot,
  canonical: CanonicalRequest,
  protocol: Protocol,
  now: number,
  parsed: ParsedRequest,
  pinBody: ReturnType<typeof continuationBody>,
  laneMode: boolean,
  ignoreNativeRoutes = false,
) {
  const { cfg } = run.deps;
  const isAttested = (r: Pick<RouteRecord, "auth" | "baseUrl" | "attestedUpstream">) =>
    barredFromTranslation(snapshot, r, run.lane?.attestedUpstreams);
  const live = (upstream: Protocol) =>
    snapshot.routes.some(
      (r) =>
        routeServes(r.expiresAt, now) &&
        r.availabilityDown !== true &&
        r.model === canonical.model &&
        r.protocol === upstream &&
        tierAdmitted(run.routing.preference, r) &&
        clientMaySend(run.client.client, r, stackPeersOf(run, r)) &&
        (!laneMode || !(upstream === "open_ai_chat" && r.chatCapField !== undefined)),
    );
  // A snapshot without the mapped pairs says it by its routes, as `unrouted` reads it.
  const responsesMapped =
    snapshot.mapped !== undefined ? snapshot.mapped.some((m) => m.model === canonical.model && m.protocol === "open_ai_responses") : snapshot.routes.some((r) => r.model === canonical.model && r.protocol === "open_ai_responses");
  // The confidential entry translates by its own rule (docs/design/lane-provider-routes.md section 10, translate.ts
  // `entryRules`): onto endpoint routes alone, never a lane relay's, whose receipt promises the vendor got the
  // client's bytes; its receipt names each translation (`request.translated`). No operator rule and no implied
  // fallback there, and never for a verifiable preference: an endpoint route is not one. A request the entry
  // forwarded to this gateway is not translated here either (`translationRules`): the entry translates for itself.
  const viaEntry = !laneMode && viaEntryOf(run.request.headers) !== null;
  const excludeAttested =
    laneMode &&
    run.lane?.attestedUpstreams !== undefined &&
    run.lane.attestedUpstreams.hasAttestedAnchors?.() !== false
      ? isAttested
      : undefined;
  let rules = laneMode && run.routing.preference.verifiable ? NO_TRANSLATION : translationRules(snapshot, laneMode, viaEntry, excludeAttested);
  // At the entry, a model with routes of its own on this API gets no targets from `entryRules`. When the capability
  // filter alone left the request none (each of its unexpired routes here lacks what the request needs in its mode,
  // as a Chat route proved for buffered answers only lacks a stream), or when every live native route was excluded by
  // the 1.5x cross-protocol price guard (`ignoreNativeRoutes`, 2026-12-21), it is translated onto the model's endpoint
  // routes of the other text APIs (`entryRulesWithout`). A native route that could carry it and was left out for
  // another reason (its traffic limit, its relay's VM, the customer's filter) keeps its own answer. A body not read
  // whole, which no translation takes, and a continuation of an earlier response, which no translation carries, keep
  // the native answer too.
  if (
    laneMode &&
    !run.routing.preference.verifiable &&
    parsed.whole &&
    rules.upstreams(canonical.model, protocol) === undefined &&
    (!continuesEarlierResponse(protocol, pinBody) || run.zdr.laneTranslatedExpansion?.changed === true)
  ) {
    if (ignoreNativeRoutes) {
      rules = entryRulesWithout(snapshot, canonical.model, protocol, excludeAttested);
    } else {
      const offered = (r: RouteRecord) => routeServes(r.expiresAt, now) && r.availabilityDown !== true && !namesOnly(r) && r.model === canonical.model && r.protocol === protocol && tierAdmitted(run.routing.preference, r);
      if (snapshot.routes.some(offered) && !snapshot.routes.some((r) => offered(r) && capable(r, canonical, false))) rules = entryRulesWithout(snapshot, canonical.model, protocol, excludeAttested);
    }
  }
  const targets = translationTargets(rules, laneMode || viaEntry ? "off" : cfg.translationFallback, canonical.model, protocol, responsesMapped, live, laneMode ? "entry" : "operator");
  return { rules, targets };
}

function resolveMixedCrossRecords(input: {
  readonly run: ServeModelRun;
  readonly snapshot: GatewaySnapshot;
  readonly canonical: CanonicalRequest;
  readonly protocol: Protocol;
  readonly parsed: ParsedRequest;
  readonly pinBody: ReturnType<typeof continuationBody>;
  readonly now: number;
  readonly laneMode: boolean;
  readonly region: string;
  readonly hasNative: boolean;
  readonly sealedFromNative?: boolean;
  readonly isPrivatePool: boolean;
  readonly confidentialOnly: boolean;
}): { readonly crossRecords: RouteRecord[]; readonly preIgnoreCrossRecords: RouteRecord[]; readonly targetOrder: readonly Protocol[] } | null {
  const { run, snapshot, canonical, protocol, parsed, pinBody, now, laneMode, region, hasNative, sealedFromNative, isPrivatePool, confidentialOnly } = input;
  // Rollback switch (ENTRY_MIXED_RANKING, default on): when flipped off, fall straight into the pre-PR native-only path.
  if (snapshot.entryMixedRanking === "off") return null;
  const preference = run.routing.preference;
  const hasExpandedTranslatedContinuation = run.zdr.laneTranslatedExpansion?.changed === true && !hasConversationReference(pinBody);
  if (
    isPrivatePool ||
    confidentialOnly ||
    run.caller.modelCheck ||
    run.admitting.pinned ||
    preference.verifiable ||
    !parsed.whole ||
    (continuesEarlierResponse(protocol, pinBody) && !hasExpandedTranslatedContinuation) ||
    (protocol === "open_ai_responses" && isObject(parsed.value) && parsed.value.store === true && !laneTranslatedContinuationEnabled(run)) ||
    !ENTRY_TRANSLATED_APIS.includes(protocol)
  ) {
    return null;
  }
  let targets: readonly Protocol[] | undefined;
  if (laneMode) {
    targets = entryMixedTranslationTargets(snapshot, canonical.model, protocol);
  } else if (viaEntryOf(run.request.headers) === null) {
    const policyTargets = translationPolicy(snapshot).upstreams(canonical.model, protocol);
    if (policyTargets !== undefined) {
      targets = policyTargets;
    } else if (protocol === "open_ai_responses" && run.deps.cfg.translationFallback === "open_ai_responses") {
      const responsesMapped =
        snapshot.mapped !== undefined
          ? snapshot.mapped.some((m) => m.model === canonical.model && m.protocol === "open_ai_responses")
          : snapshot.routes.some((r) => r.model === canonical.model && r.protocol === "open_ai_responses");
      if (responsesMapped) targets = RESPONSES_FALLBACK;
    }
  }
  if (targets === undefined || targets.length === 0) return null;

  // Accelerated service tiers (`service_tier: "priority"`, `speed: "fast"`) stay on the native or explicit
  // translation path rather than mixed-protocol ranking (where cross-protocol translation drops `service_tier`).
  if (extractPricingFeatures(protocol, parsed.value).serviceTier !== null) return null;

  // Preserve opaque provider state (signed thinking, Responses encrypted_content — including encrypted_content carried in
  // Turn 1 native ZDR sealed state) and native-only features (hosted tools, accelerated service tiers, server-side
  // compaction) when native routes exist; what an earlier translated turn left (a `gr1.` carrier) is no native state, and a
  // native route could not read it. Unified mixed-protocol ranking only moves a request onto a translated route
  // when translation is strictly lossless.
  if (hasNative) {
    if (
      (parsed.opaqueProviderState && hasNativeProviderState(protocol, parsed.value)) ||
      (hasExpandedTranslatedContinuation &&
        sealedFromNative === true &&
        hasNativeProviderState(protocol, run.zdr.laneTranslatedExpansion!.expandedValue))
    ) {
      return null;
    }
    if (canonical.hasHostedTools) return null;
    if (requestCompacts(protocol, parsed.value)) return null;
  }

  const crossRecords: RouteRecord[] = [];
  const preIgnoreCrossRecords: RouteRecord[] = [];
  for (const r of mixedModelCandidateRoutes(snapshot, canonical.model)) {
    if (
      r.protocol === protocol ||
      !targets.includes(r.protocol) ||
      !routeServes(r.expiresAt, now) ||
      releaseOutdated(r, now) ||
      r.availabilityDown === true ||
      !tierAdmitted(preference, r) ||
      !clientMaySend(run.client.client, r, stackPeersOf(run, r)) ||
      !regionMatches(region, r.serviceRegion) ||
      !capable(r, canonical, false)
    ) {
      continue;
    }
    if (
      laneMode &&
      (r.auth === "lane_relay" ||
        barredFromTranslation(snapshot, r, run.lane?.attestedUpstreams) ||
        !laneRoutes(run, r) ||
        (r.protocol === "open_ai_chat" && r.chatCapField !== undefined))
    ) {
      continue;
    }
    preIgnoreCrossRecords.push(r);
    if (!preference.isDefault() && !preference.admits(...refsOf(r))) continue;
    crossRecords.push(r);
  }
  if (crossRecords.length === 0 && preIgnoreCrossRecords.length === 0) return null;
  return { crossRecords, preIgnoreCrossRecords, targetOrder: targets };
}

function floorAnchorsFor(
  run: ServeModelRun,
  snapshot: GatewaySnapshot,
  request: CanonicalRequest,
  now: number,
  mediaUnknown: boolean,
  region: string,
  laneMode: boolean,
  trusted: (route: RouteRecord) => boolean,
  chatCap: (route: RouteRecord) => boolean,
): RouteRecord[] {
  const preference = run.routing.preference;
  const requireTrusted = preference.verifiable || preference.trustedHosts !== null;
  return modelPriceFloorAnchors(snapshot, request, now, mediaUnknown, {
    tier: (r) => tierAdmitted(preference, r),
    client: (r) => clientServedByRoute(run.client.client, r),
    trusted: (r) => !requireTrusted || trusted(r),
    preference: (r) => preference.isDefault() || preference.admits(...refsOf(r)),
    region: (r) => regionMatches(region, r.serviceRegion),
    chatCap,
  }).filter(
    (r) =>
      (laneMode || r.auth !== "lane_relay") &&
      // An attested route is no price to hold others to for a request that can never reach it: one on another API of the
      // client's. `request` may be the translation's own, already on the target's API, so the client's is asked.
      (r.protocol === run.protocol || !barredFromTranslation(snapshot, r, run.lane?.attestedUpstreams)),
  );
}

interface TranslationServeContext {
  readonly run: ServeModelRun;
  readonly snapshot: GatewaySnapshot;
  readonly key: KeyRecord;
  readonly parsed: ParsedRequest;
  readonly body: Body;
  readonly canonical: CanonicalRequest;
  readonly candidates: number;
  readonly bodyRead: number;
  readonly now: number;
  readonly laneMode: boolean;
  readonly region: string;
  readonly pinBody: ReturnType<typeof continuationBody>;
  readonly trusted: (route: RouteRecord) => boolean;
  readonly chatCapCompatible: (route: RouteRecord) => boolean;
  readonly billed: () => ReturnType<typeof billedInputOf>;
  readonly noRouteError: (rules?: Parameters<typeof unrouted>[5]) => ApiError;
  /** The answer every client gets when the request's conditions leave the model no route, whoever asks; null when they do not. */
  readonly refusedForAll?: (() => ModelResult) | null;
  readonly ignoreSingleSupplier?: boolean;
  readonly preIgnoreNative?: readonly RouteRecord[];
}

/**
 * Serves a request via cross-protocol translation, either because no native route could carry it (`priceOverflowFallback
 * === null`) or because every live native route was excluded by the 1.5x cross-protocol price guard while cheaper live
 * supply exists on another protocol (`priceOverflowFallback !== null`). Kept as a top-level function so normal native
 * requests allocate no translation closure on the hot path.
 */
async function serveTranslation(
  ctx: TranslationServeContext,
  priceOverflowFallback: PriceOverflowFallback | null,
): Promise<ModelResult> {
  const { run, snapshot, key, parsed, body, canonical, candidates, bodyRead, now, laneMode, region, pinBody, trusted, chatCapCompatible, billed, noRouteError, refusedForAll } = ctx;
  const { cfg } = run.deps;
  const protocol = run.protocol;
  const skippedBeforeFallback = run.admitting.skippedRoutes.length;
  const failPriceOverflowClosed = (refusal?: Refusal): ModelResult => {
    const fb = priceOverflowFallback!;
    run.admitting.skippedRoutes.length = skippedBeforeFallback;
    run.routing.priceOverflowExcluded = fb.excluded.length;
    run.routing.priceOverflowGuarded = true;
    run.routing.priceGuard = null;
    noteRelaxable(run, false);
    for (const r of fb.excluded) run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: PRICE_OVERFLOW_SKIP });
    // The translation's own refusal stands while the cheaper routes are on other APIs alone: told as such, not as capacity.
    return unserved(run, refusal === undefined ? fb.error : priceOverflowUntranslatableError(priceOverflowApiPaths(fb.cheaperProtocols), refusal), "pricing");
  };
  // Native routes always win, including their failures. A translation is considered when none can carry the request
  // (or when every live native route is held back by the 1.5x cross-protocol price guard while cheaper live supply
  // exists on another translatable protocol, 2026-12-21), and then only into the upstream protocols an operator opted
  // in for this exact model and client protocol, or, for a Responses request of a model some endpoint maps on
  // Responses, those of the implied rule (decision (b) of 2026-10-23, `translationTargets`), or at the confidential
  // entry onto endpoint routes of the other text APIs (`entryRules` / `entryRulesWithout`).
  const { rules, targets } = resolveTranslationTargets(
    run,
    snapshot,
    canonical,
    protocol,
    now,
    parsed,
    pinBody,
    laneMode,
    priceOverflowFallback !== null,
  );
  if (targets === null) {
    return priceOverflowFallback === null ? (refusedForAll?.() ?? unserved(run, noRouteError(rules), "routes")) : failPriceOverflowClosed();
  }
  // A translated request without entry TEE-expanded continuation state has nothing on the upstream protocol to
  // continue from: refuse with 400 `lane_continuation_unsupported`.
  if (laneMode && continuesEarlierResponse(protocol, pinBody) && run.zdr.laneTranslatedExpansion?.changed !== true) {
    return priceOverflowFallback === null
      ? { kind: "response", response: refuse(run, laneContinuationTranslated(), "continuation") }
      : failPriceOverflowClosed();
  }
  const upstreams =
    priceOverflowFallback === null
      ? targets.upstreams
      : targets.upstreams.filter((u) => priceOverflowFallback.cheaperProtocols.includes(u));
  if (upstreams.length === 0) {
    return priceOverflowFallback === null ? unserved(run, noRouteError(rules), "routes") : failPriceOverflowClosed();
  }
  // The implied rule takes only a body read whole, as any translation does, and a body that is not keeps the
  // answer it gets without a translation (decisions of 2026-10-23, the critic's finding): the rule never turns
  // that answer into a refusal of its size.
  if (!parsed.whole && targets.rule === "implied") {
    return priceOverflowFallback === null ? unserved(run, noRouteError(rules), "routes") : failPriceOverflowClosed();
  }
  // A translated body is made from the parse: only a body read whole can be translated
  // (docs/cloudflare-native.md section 3, tier A).
  if (!parsed.whole) {
    if (priceOverflowFallback !== null) return failPriceOverflowClosed();
    return {
      kind: "response",
      response: refuse(
        run,
        new ApiError(413, "request_body_limit")
          .withMessage(
            `This model is served through another API here, and Gray translates request bodies of at most ${formatMiB(cfg.bodyParseMaxBytes)} (${cfg.bodyParseMaxBytes} bytes); this request is ${formatMiB(body.length)} (${body.length} bytes). Send a smaller request.`,
          )
          .withMeta("limit_bytes", BigInt(cfg.bodyParseMaxBytes)),
        "translation",
      ),
    };
  }
  run.admitting.admission = "translation";
  // At the entry an endpoint route alone (`entryRules`): a lane relay's route, a relay stack's or a peer's is never a target.
  const candidateRoutes = (upstream: Protocol) =>
    snapshot.routes.filter(
      (r) =>
        routeServes(r.expiresAt, now) &&
        !releaseOutdated(r, now) &&
        r.availabilityDown !== true &&
        r.model === canonical.model &&
        r.protocol === upstream &&
        tierAdmitted(run.routing.preference, r) &&
        clientMaySend(run.client.client, r, stackPeersOf(run, r)) &&
        (!laneMode || (r.auth !== "lane_relay" && !barredFromTranslation(snapshot, r, run.lane?.attestedUpstreams) && laneRoutes(run, r) && !(upstream === "open_ai_chat" && r.chatCapField !== undefined))),
    );
  const clientServiceTier = extractPricingFeatures(protocol, parsed.value).serviceTier;
  // Decide `ignoreSingleSupplier` once across native + all eligible translation targets rather than per target
  // so ignoring one target's supplier on a multi-target translation still counts as pinning (2026-12-23 anti-griefing).
  const translationIgnoreSingleSupplier =
    ctx.ignoreSingleSupplier ??
    (() => {
      const preference = run.routing.preference;
      const preIgnoreAll: RouteRecord[] = [...(ctx.preIgnoreNative ?? [])];
      for (const upstream of upstreams) {
        for (const r of candidateRoutes(upstream)) {
          if (!capable(r, canonical, false)) continue;
          if (preference.verifiable && !trusted(r)) continue;
          if (!regionMatches(region, r.serviceRegion)) continue;
          if (clientServiceTier !== null && priorityRouteKind(r, clientServiceTier) !== "dedicated_tier") continue;
          preIgnoreAll.push(r);
        }
      }
      return ignoreNarrowedToSingleSupplier(preference, preIgnoreAll, refsOf);
    })();
  if (!(await heavyTurn(run, "translate"))) return { kind: "response", response: refuse(run, new ApiError(499, "client_cancelled"), "translation") };
  const selected = await selectTranslation<RouteRecord, { routes: Route[]; bound: RateBound; toolReserve: bigint; features: RequestedPricingFeatures; overflowExcluded: readonly RouteRecord[]; priceOverflowGuarded: boolean; priceGuard: PriceGuardContext | null; capacityFallback?: { readonly excludedRoutes: readonly Route[]; readonly floorCostByMeter: ReadonlyMap<PriceMeter, number> } }>({
    client: protocol,
    // The translation reads what the client's composed ids carry (and any entry TEE continuation expansion / `store: true` normalization).
    body: translationSourceForLane(run, protocol, run.facts.toolIds?.forTranslation(protocol, parsed.value) ?? parsed.value, canonical.model, parsed.strip),
    pathModel: run.facts.pathModel ?? undefined,
    model: canonical.model,
    stream: canonical.stream,
    upstreams,
    rule: targets.rule,
    maxBodyBytes: BigInt(cfg.bodyParseMaxBytes),
    routes: candidateRoutes,
    judge: async (t, candidates) => {
      const able = candidates.filter((r) => capable(r, t.contract, false));
      if (able.length === 0) return { kind: "skip" };
      // The customer's own filter applies to a translated route as it does to a native one, on the capable
      // routes only, as `retain_admitted` does on the native path: a target with no route that could serve
      // the request anyway is missing supply, not supply the filter excluded (`select_translation`).
      const preference = run.routing.preference;
      // Verifiable routes are the lane's, which never translates: a `verifiable` request they leave nothing is told
      // where they are served when one serves a model it lists on the API the client sent it to (`retainAdmitted`).
      const verifiable = preference.verifiable ? able.filter(trustedRoute({ atLane: run.lane !== null, nowMs: now }, preference.trustedHosts)) : able;
      if (verifiable.length === 0) {
        const code = unverifiable(run.lane !== null, run.admitting.laneServed);
        if (unadmitted(code, run.lane !== null).next) return { kind: "excluded" };
        return {
          kind: "failed",
          error:
            code === "verifiable_routes_unavailable"
              ? verifiableUnavailableError({
                  model: canonical.model,
                  sources: run.routing.preferenceSettingSources.trustedHosts,
                  standardAvailable: able.length > 0,
                  clientLimits: clientLimitsSentence(snapshot.routes, canonical.model),
                })
              : new ApiError(400, code),
        };
      }
      const admitted = preference.isDefault()
        ? verifiable
        : verifiable.filter((r) => {
            const [provider, supplier] = refsOf(r);
            return preference.admits(provider, supplier);
          });
      if (admitted.length === 0) return { kind: "excluded" };
      const inRegion = admitted.filter((r) => regionMatches(region, r.serviceRegion));
      if (inRegion.length === 0) return { kind: "failed", error: regionUnavailableError(canonical.model, region) };
      const tierMatched =
        clientServiceTier === null ? inRegion : inRegion.filter((r) => priorityRouteKind(r, clientServiceTier) === "dedicated_tier");
      if (clientServiceTier !== null && tierMatched.length === 0) {
        return {
          kind: "failed",
          error: pricingRefusalError({ ok: false, status: 400, code: "unsupported_service_tier", serviceTier: clientServiceTier }),
        };
      }
      const rawTFeatures = extractPricingFeatures(t.contract.protocol, t.body);
      const tFeatures =
        clientServiceTier !== null && rawTFeatures.serviceTier === null
          ? { ...rawTFeatures, serviceTier: clientServiceTier }
          : rawTFeatures;
      const tUnits = promptUnits(t.upstream, t.body, canonical.model);
      const tCompacts = tUnits?.compacts() ?? requestCompacts(t.upstream, t.body);
      const tEstimatedInput = estimatedTranslatedInputTokens(run, t.contract);
      const priced = priceRoutes(
        tierMatched,
        billedInputOf(t.contract, t.body),
        cfg.platformFeeBps,
        preference.maxPrice,
        pricingOptionsFor(run, snapshot, canonical.model, tierMatched, tUnits, tFeatures, tCompacts, t.upstream, tEstimatedInput),
      );
      const maxPriceContext = { model: canonical.model, maxPriceSources: run.routing.preferenceSettingSources.maxPrice };
      if (!priced.ok) return { kind: "failed", error: pricingRefusalError(priced, maxPriceContext) };
      let tRoutes = priced.routes;
      let tBound = priced.bound;
      let tToolReserve = priced.toolReserve;
      let overflowExcluded: readonly RouteRecord[] = [];
      let priceOverflowGuarded = false;
      let priceGuard: PriceGuardContext | null = null;
      let capacityFallback: { readonly excludedRoutes: readonly Route[]; readonly floorCostByMeter: ReadonlyMap<PriceMeter, number> } | undefined;
      if (run.routing.poolFallbackCap === null && run.facts.privatePoolId === null && !run.caller.modelCheck && !run.admitting.pinned) {
        const guardActive = preference.priceOverflowGuardActive(run.routing.routingParams.maxPriceMultiple !== null);
        const overflowAllowed = !guardActive && preference.priceOverflow === "allow";
        if (guardActive || overflowAllowed) {
          // On price-overflow fallback from native routes, keep the exact same floor anchor predicate as the native
          // pass (including single-cap-field Chat anchors that blocked native) and disallow Option C escalation so
          // translation only admits routes strictly within 1.5x of the cheapest floor.
          const anchorRecords = floorAnchorsFor(
            run,
            snapshot,
            t.contract,
            now,
            false,
            region,
            laneMode,
            trusted,
            (r) =>
              (r.protocol !== protocol || chatCapCompatible(r)) &&
              (priceOverflowFallback !== null || r.protocol !== t.upstream || !(laneMode && t.upstream === "open_ai_chat" && r.chatCapField !== undefined)),
          );
          if (guardActive) {
            priceOverflowGuarded = true;
            const guarded = await applyPriceOverflowGuard(
              run,
              snapshot,
              key.workspaceId,
              canonical.model,
              canonical.stream === true,
              tRoutes,
              anchorRecords,
              billedInputOf(t.contract, t.body),
              cfg.platformFeeBps,
              tUnits,
              tFeatures,
              tCompacts,
              t.upstream,
              { ...(priceOverflowFallback === null ? {} : { allowOfficialAnchor: false }), estimatedInputTokens: tEstimatedInput },
            );
            if (!guarded.ok) {
              if (priceOverflowFallback === null) {
                for (const r of guarded.excluded) run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: PRICE_OVERFLOW_SKIP });
              }
              return { kind: "failed", error: guarded.error };
            }
            if (guarded.changed) {
              overflowExcluded = guarded.excluded;
              tRoutes = guarded.routes;
              tBound = guarded.bound;
              tToolReserve = guarded.toolReserve;
              priceGuard = guarded.priceGuard ?? null;
              if (guarded.priceGuard === undefined && guarded.excludedRoutes !== undefined && guarded.excludedRoutes.length > 0 && guarded.floorCostByMeter !== undefined) {
                capacityFallback = { excludedRoutes: guarded.excludedRoutes, floorCostByMeter: guarded.floorCostByMeter };
              }
            }
          } else {
            priceGuard = priceOverflowAllowedContext(
              run,
              snapshot,
              canonical.model,
              tRoutes,
              anchorRecords,
              billedInputOf(t.contract, t.body),
              cfg.platformFeeBps,
              tUnits,
              tFeatures,
              tCompacts,
              t.upstream,
              tEstimatedInput,
            );
          }
        }
      }
      const value = { routes: tRoutes, bound: tBound, toolReserve: tToolReserve, features: tFeatures, overflowExcluded, priceOverflowGuarded, priceGuard, ...(capacityFallback === undefined ? {} : { capacityFallback }) };
      // A target whose every route the request's constraints and price cap exclude is tried after the later ones:
      // its ranking would refuse the model while another API's routes pass (docs/utility-routing.md "Constraints and
      // the price cap"; the server's `LiveSelection::constrained`).
      // Ranked as the request itself is (`rankedParams`): on a pool's fallback, under the pool's price cap too, so a
      // translated API within the cap is tried instead of refusing on one above it.
      // The routes admission ranks: those whose endpoint shard holds no rest (`rankUtility`).
      const at = run.deps.clock();
      const ask: UtilityAsk = {
        params: rankedParams(run),
        policy: snapshot.routing?.policy ?? DEFAULT_ROUTING_POLICY,
        seed: "",
        nowMs: at,
        sessionHit: false,
        reference: snapshot.routing?.referencePrices.get(canonical.model) ?? null,
        contextTokens: snapshot.models[canonical.model]?.window ?? null,
        generative: true,
        ...(run.routing.nitro ? { nitro: true } : {}),
      };
      const rests = await shardRestView(run.deps.shardRests, tRoutes, canonical.stream === true, at, cfg.endpointReportMs, snapshot.version, run.rankRegionOf);
      // The relaxed floor's pass (intake.ts): a target its preset's own floor alone excludes is served relaxed.
      const own = !run.routing.routingStated.minAvailability;
      const excludesAll = (relax: boolean) => constraintsExcludeAll(snapshot, tRoutes, ask, at, canonical.stream === true, rests, run.rankRegionOf, rankingFeedAt(run), relax);
      if (excludesAll(run.routing.relaxFloor && own)) {
        // The first pass: a target its preset's own floor alone excludes makes the model one the second pass tries.
        if (!run.routing.relaxFloor && own && !excludesAll(true)) noteRelaxable(run, true);
        return { kind: "constrained", value };
      }
      return { kind: "serve", value };
    },
    unrouted: () => noRouteError(rules),
  });
  if (!selected.ok) {
    return priceOverflowFallback === null ? unserved(run, selected.error, "translation") : failPriceOverflowClosed(selected.refusal);
  }
  const cap = admissionOutputCap(canonical.max_output_tokens, selected.translation.outputCap);
  if (!cap.ok) {
    return priceOverflowFallback === null ? unserved(run, cap.error, "translation") : failPriceOverflowClosed();
  }
  run.facts.translation = selected.translation;
  run.facts.translation.noteClientHeaders(run.request.headers);
  if (priceOverflowFallback !== null && !laneTranslatedContinuationEnabled(run)) run.zdr.laneZdrRequestBody = null;
  run.routing.routeClass = routeClassOfRoutes(selected.value.routes.map((r) => r.record));
  run.routing.peerSkippedAll = false;
  run.routing.priceOverflowGuarded = selected.value.priceOverflowGuarded;
  run.routing.priceGuard = selected.value.priceGuard;
  if (priceOverflowFallback === null) {
    run.routing.priceOverflowExcluded = selected.value.overflowExcluded.length;
    for (const r of selected.value.overflowExcluded) run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: PRICE_OVERFLOW_SKIP });
  } else {
    run.admitting.skippedRoutes.length = skippedBeforeFallback;
    const skippedIds = new Set<string>();
    for (const r of [...priceOverflowFallback.excluded, ...selected.value.overflowExcluded]) {
      if (skippedIds.has(r.endpointId)) continue;
      skippedIds.add(r.endpointId);
      run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: PRICE_OVERFLOW_SKIP });
    }
    run.routing.priceOverflowExcluded = skippedIds.size;
  }
  if (run.presence.gone) return { kind: "response", response: refuse(run, new ApiError(499, "client_cancelled"), "translation") };
  // A translation was priced with its target (`select_translation`), before the request key.
  return admit(
    run,
    snapshot,
    key,
    parsed,
    body,
    { ...canonical, max_output_tokens: cap.cap },
    candidates,
    {
      kind: "priced",
      routes: selected.value.routes,
      bound: selected.value.bound,
      toolReserve: selected.value.toolReserve,
      features: selected.value.features,
      ignoreSingleSupplier: translationIgnoreSingleSupplier,
      ...(selected.value.capacityFallback === undefined ? {} : { capacityFallback: selected.value.capacityFallback }),
    },
    billed,
    bodyRead,
  );
}

/**
 * Serves the request as the model `canonical` names (`serve_model`): routing, pricing, admission, dispatch and the answer.
 * `poolFallback` is set when a private pool covered the model, could not serve it and allowed public fallback: the model
 * is then served as plain public traffic (public routes, public price, no `privatePoolId`), and its record says so. On
 * a lane the public routes are the lane's own; a pool that asks for confidential delivery falls back to confidential
 * (TEE) routes alone (`verifiableRoute`), and is refused 503 `private_pool_unavailable` when none can serve.
 */
export async function serveModel(run: ServeModelRun, given: GatewaySnapshot, key: KeyRecord, parsed: ParsedRequest, body: Body, canonical: CanonicalRequest, candidates: number, bodyRead: number, poolFallback: PoolFallbackPass | null = null): Promise<ModelResult> {
  const { cfg, clock } = run.deps;
  const protocol = run.protocol;
  // The native routes that can carry the request. How many tools it declares is its provider's to decide
  // (main's 2dcdb334): Gray cannot know what a relay's route takes, so it forwards the request and passes
  // a refusal on as a direct call would get it.
  run.admitting.admission = "routes";
  run.routing.ignoreSingleSupplier = false;
  const now = clock();
  // Cold-boot isolation: load signed `"default"` release-list `attested_upstreams` anchors before
  // selecting translation targets or routing so the first request after boot never treats an attested
  // upstream as an unpinned endpoint route.
  if (run.lane?.attestedUpstreams?.ensureAnchorsLoaded !== undefined && !run.lane.attestedUpstreams.anchorsLoaded?.()) {
    await run.lane.attestedUpstreams.ensureAnchorsLoaded(Math.min(5_000, Math.max(0, cfg.requestPreBudgetMs)));
  }
  // A request that asked for confidential serving reads the view from here on, in every pass of the model list and in a
  // pool's public fallback. The permit is made and spent against `run.routing.snapshot`, so it is the same object.
  const snapshot = run.routing.preference.confidential ? confidentialView(given, run.lane?.fidesUpstreams) : given;
  run.routing.snapshot = snapshot;
  if (run.routing.preference.confidential) {
    const none = confidentialUnserved(given, snapshot, canonical.model);
    if (none !== null) return unserved(run, toldAfter(run.log.attempts, none), "routes");
  }
  // Resolve any private pool BEFORE tier filtering, session/affinity derivation, or public preference checks.
  // ModelTrace probes (`run.caller.modelCheck`) always verify public routes directly.
  // Uniform-tariff pools require a non-null `deps.privatePricing` extension (failing closed before dispatch when
  // absent), whereas Stage 1 rate-overlay pools (`kind === "overlay"`) run directly here even when `privatePricing` is null.
  // A pool that covers the model but cannot serve it may let it go public (its RFQ's `fallback_to_public`), on the main
  // entry and on a lane alike (design note item 8): a lane's fallback goes to the lane's own public routes.
  const hasPrivatePools = poolFallback === null && !run.caller.modelCheck && snapshot.privatePools !== undefined && snapshot.privatePools.length > 0;
  const resolved = hasPrivatePools
    ? resolvePrivatePoolEntry(snapshot.privatePools!, key.workspaceId, canonical.model, protocol, { allowPublicFallback: true })
    : { kind: "public" as const };
  // Fallback at resolution: the pool or the model's overlays are paused.
  const fallback: PoolFallbackPass | null =
    resolved.kind === "public_fallback" ? { record: { pool_id: resolved.poolId, reason: resolved.reason }, routes: resolved.routes, maxPriceBps: resolved.maxPriceBps } : poolFallback;
  run.routing.poolFallback = fallback === null ? null : fallback.record;
  // A fallback is ranked under the pool's price cap as well as the request's own (`rankedParams`).
  run.routing.poolFallbackCap = fallback === null ? null : { poolId: fallback.record.pool_id, multiple: fallback.maxPriceBps / 10_000 };
  run.routing.poolRefusal = null;
  // A pool that asked for confidential delivery falls back to confidential (TEE) routes alone.
  const confidentialOnly = fallback !== null && fallback.routes === "confidential";
  const poolEntry = resolved.kind === "public_fallback" ? { kind: "public" as const } : resolved;
  const isPrivatePool = poolEntry.kind !== "public";
  // What the pool branch changes, so a fallback after it serves the model as if no pool had matched (`publicInstead`).
  const unpooled = { deferRecord: run.log.deferRecord, preference: run.routing.preference, preferenceLevels: run.routing.preferenceLevels, skipped: run.admitting.skippedRoutes.length };
  /**
   * Fallback when the pool's candidate routes come out empty after filtering (`pool_no_active_supply`), or when its
   * reservation is refused at admission for its capacity (`pool_capacity_saturated`, `admit`): when the pool allows it
   * (`publicFallback`) and no continuation is pinned to a pool route, the model is served again as public traffic, once
   * (the second pass resolves no pool), on the routes the pool allows. Null otherwise: the caller refuses 503
   * `private_pool_unavailable`.
   */
  const publicInstead = (reason: RoutingPoolFallbackReason): Promise<ModelResult> | null => {
    if (poolEntry.kind === "public" || poolEntry.publicFallback === undefined || run.admitting.pinned) return null;
    const routes = poolEntry.publicFallback;
    run.facts.privatePoolId = null;
    run.facts.privatePoolFeeBps = null;
    run.facts.privatePricingSession = null;
    run.log.deferRecord = unpooled.deferRecord;
    run.routing.preference = unpooled.preference;
    run.routing.preferenceLevels = unpooled.preferenceLevels;
    // The pool's routes passed over are not the public request's.
    run.admitting.skippedRoutes.length = unpooled.skipped;
    run.routing.routeClass = "unrouted";
    run.routing.peerSkippedAll = false;
    run.routing.priceOverflowExcluded = 0;
    run.routing.priceOverflowGuarded = false;
    run.routing.crossBandFallback = false;
    run.routing.priceGuard = null;
    const maxPriceBps = poolEntry.fallbackMaxPriceBps ?? POOL_FALLBACK_PRICE_CAP_BPS.default;
    return serveModel(run, snapshot, key, parsed, body, canonical, candidates, bodyRead, { record: { pool_id: poolEntry.poolId, reason }, routes, maxPriceBps });
  };
  /**
   * 503 `private_pool_unavailable` from the pool that covers the model (or, on a confidential-only fallback, the pool that
   * let it go), and why (`pool_refusal`). Made before any of the pool's routes was compared, so the model's record is
   * the refusal's own (`poolRefusedFactsOf`), never the facts a model before it left.
   */
  const refusedByPool = (reason: RoutingPoolRefusalReason, step: Parameters<typeof refuse>[2]): ModelResult => {
    const poolId = poolEntry.kind !== "public" ? poolEntry.poolId : (fallback?.record.pool_id ?? null);
    if (poolId === null) return { kind: "response", response: refuse(run, poolUnavailable(), step) };
    run.routing.routingFacts = poolRefusedFactsOf(run, snapshot, canonical.model);
    return { kind: "response", response: refuse(run, poolRefused(run, poolId, reason), step) };
  };
  /**
   * Why a pool that resolved with no serving price refuses (`resolvePrivatePoolEntry` fails closed without saying why),
   * read from the pool as the snapshot carries it: a lane's stub of a pool it cannot price; a stub or a pool with no
   * valid price for the pair (`pool_unpriced`); the pool paused, or every overlay of the pair its `coverage` lists paused
   * (`pool_paused`). A label for operators alone: what is served was decided by the resolver.
   */
  const unservedPoolReason = (poolId: string): RoutingPoolRefusalReason => {
    const pool = snapshot.privatePools?.find((p) => p.id === poolId);
    if (pool?.laneUnpriceable === true) return "pool_lane_unpriceable";
    if (pool === undefined || pool.stub === true) return "pool_unpriced";
    if (pool.status !== "active") return "pool_paused";
    const pair = (k: { readonly model: string; readonly protocol: string }) => k.model === canonical.model && k.protocol === protocol;
    return Array.isArray(pool.coverage) && pool.coverage.some(pair) && !pool.routeOverlays.some(pair) ? "pool_paused" : "pool_unpriced";
  };
  if (poolEntry.kind === "uniform_tariff") {
    run.facts.privatePoolId = poolEntry.poolId;
    run.facts.privatePoolFeeBps = null;
    run.log.deferRecord = false;
    const ext = run.deps.privatePricing ?? null;
    if (ext === null) {
      return refusedByPool(unservedPoolReason(poolEntry.poolId), "routes");
    }
    const opened = ext.openUniformTariff({ entry: poolEntry, cfg, requestId: run.requestId });
    if (!opened.ok) {
      return refusedByPool(unservedPoolReason(poolEntry.poolId), "routes");
    }
    run.facts.privatePricingSession = opened.session;
    run.routing.preference = run.routing.preference.withoutSupplierSelectors(poolRelayChanges(run));
    run.routing.preferenceLevels = run.routing.preferenceLevels
      .filter((level) => level.maxPrice !== null)
      .map((level) => ({ source: level.source, only: [], ignore: [], order: [], allowFallbacks: true, maxPrice: level.maxPrice }));
  } else if (poolEntry.kind === "overlay") {
    run.facts.privatePoolId = poolEntry.poolId;
    // Once a private pool matches this model, the request is terminal for this model and must never fall through
    // to any later public model listed in `models: [...]`.
    run.log.deferRecord = false;
    if (poolEntry.status !== "active" || poolEntry.routeOverlays.length === 0) {
      return refusedByPool(unservedPoolReason(poolEntry.poolId), "routes");
    }
    run.facts.privatePoolFeeBps = poolEntry.feeBps;
    // Strip all supplier/provider-identifying selectors (`only`, `ignore`, `order`, `allow_fallbacks`, `model@ref` /
    // tag patterns) so an enrolled customer cannot probe which public catalog supplier backs their private pool,
    // while keeping non-identifying constraints (`verifiable`, `maxPrice`, `affinity`, `relayChanges`; the lane forces
    // `relayChanges: exclude`, `poolRelayChanges`).
    run.routing.preference = run.routing.preference.withoutSupplierSelectors(poolRelayChanges(run));
    run.routing.preferenceLevels = run.routing.preferenceLevels
      .filter((level) => level.maxPrice !== null)
      .map((level) => ({ source: level.source, only: [], ignore: [], order: [], allowFallbacks: true, maxPrice: level.maxPrice }));
  } else if (poolEntry.kind === "public") {
    // Public catalog routing.
  } else {
    const _exhaustive: never = poolEntry;
    void _exhaustive;
    return { kind: "response", response: refuse(run, poolUnavailable(), "routes") };
  }
  // The conversation's cache affinity key for this model (`affinity_key`): only a cache intent the request
  // states, and only while its preference allows affinity (no order, affinity not off). A body not read whole
  // (tier B, C) is keyed only by a key it states (`prompt_cache_key`, a Gemini `cachedContent`): Anthropic's
  // prefix key hashes every block of the prompt up to its breakpoints, which only a whole body has, and a key
  // made of the members read (the tools alone) named one entry for every large conversation sharing a tool set.
  const keyed = parsed.whole || (canonical.cache_hints !== null && canonical.cache_hints.key !== null);
  run.routing.affinityKey = run.routing.preference.affinityAllowed() && keyed ? affinityKey(key.workspaceId, canonical, parsed.value) : null;
  // The request's session for this model (docs/utility-routing.md "Sessions"): of the first that applies, the client's
  // session id, its cache key (`affinityKey`), its API key with the model; none while its preference keeps it from going
  // back to a provider.
  const sessionId = run.client.sessionId;
  const [kind, id]: readonly [SessionKind, string] = sessionId !== null && sessionId !== "" ? ["client", sessionId] : run.routing.affinityKey !== null ? ["cache", run.routing.affinityKey] : ["key", key.keyId];
  // Isolate sessions across tier modes so standard, `:nitro`, and `service_tier: "priority"` turns never steal each other's pinned route.
  const requestedTierForSession = extractPricingFeatures(protocol, parsed.value).serviceTier;
  const sessionModel =
    run.routing.nitro && requestedTierForSession !== null
      ? `${canonical.model}:nitro:tier=${requestedTierForSession}`
      : run.routing.nitro
        ? `${canonical.model}:nitro`
        : requestedTierForSession !== null
          ? `${canonical.model}:tier=${requestedTierForSession}`
          : canonical.model;
  // A confidential turn is a session of its own: the pin of one is exempt from the price guard, so an ordinary turn after
  // it would stay on the attested route at its price.
  const sessionName = run.routing.preference.confidential ? `${sessionModel}:confidential` : sessionModel;
  run.routing.session = run.routing.preference.affinityAllowed() ? { key: sessionKey(kind, key.workspaceId, sessionName, protocol, id), kind } : null;
  // Compute the UTC-hour-bucketed exploration seed once per model attempt from `now` so admission hold sizing
  // (`admission.ts`) and ranking (`ranking.ts`) share the exact same seed even when a request crosses an hour boundary.
  run.routing.exploreSeed = run.routing.session?.kind === "client" ? hourlyExploreSeed(run.routing.session.key, now) : null;
  // S22: a lane routes only what its VM is laid out for (`laneRoutes`), before anything weighs the routes.
  // A route with a tier is a candidate only for a request that opts in to it (`tierAdmitted`), except when
  // overlaid into a private pool (where the customer cannot see or target public route tiers).
  let peerSkipped = false;
  let otherLiveRouteExcluded = false;
  const excludedBeforeChatCap: RouteRecord[] = [];
  // A request resolved into a group is served by the public routes and the routes reserved for that group alone
  // (`nativeRoutesForPool`); the group's overlays below narrow both to the endpoints they price. Every other request
  // reads the public routes alone, which never carry a reserved route (`nativeRoutes`).
  // A model check pinned to a route reserved for a group (a relay stack or Direct API endpoint an RFQ award dedicated to a
  // pool) reads that group's routes too: its verification is this check, and without it the route never leaves
  // `verifying` (Brief 9 P0-A, 2026-12-14). Only the check's own pin is added to what its preference may name, so
  // retainAdmitted leaves it that one route; every other caller reads the public routes alone, as before.
  const checkPool = poolEntry.kind === "public" ? reservedPoolOfCheck(snapshot, run.caller.modelCheck ? run.caller.modelCheckPin : null) : null;
  const nativeCandidates =
    poolEntry.kind !== "public"
      ? nativeRoutesForPool(snapshot, poolEntry.poolId, canonical, protocol, now, !parsed.whole)
      : checkPool !== null
        ? nativeRoutesForPool(snapshot, checkPool, canonical, protocol, now, !parsed.whole)
        : nativeRoutes(snapshot, canonical, protocol, now, !parsed.whole);
  // Confidential-lane requests use declared ops (`gray-lane-rewrites-v1`) and cannot rename cap fields;
  // keep a single-cap-field Chat route eligible there only when the body already uses that field without rename.
  const laneChatCap = run.lane !== null && protocol === "open_ai_chat" ? chatCapPresenceOf(parsed.value) : undefined;
  const chatCapCompatible = (r: RouteRecord): boolean => laneChatCap === undefined || chatCapFieldMatches(r.chatCapField, laneChatCap);
  let records = nativeCandidates.filter((r) => {
    if (!isPrivatePool && !tierAdmitted(run.routing.preference, r)) {
      otherLiveRouteExcluded = true;
      return false;
    }
    if (laneRoutes(run, r)) {
      return true;
    }
    // An entry's stack route whose relay's VM has no usable peer now: left out, and the record names it.
    if (entryPeers(run) !== null && stackRoute(run, r)) {
      run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: RELAY_VM_UNAVAILABLE });
      peerSkipped = true;
      otherLiveRouteExcluded = true;
      excludedBeforeChatCap.push(r);
    }
    return false;
  });
  // The release traffic window and live route availability: a relay stack route published solely to name its relay
  // (`trafficUntil === STACK_UNCOVERED_TRAFFIC_UNTIL_MS`) is skipped as `stack_uncovered`, and a relay stack still on
  // an older release past its window is left out for every request (`release_outdated`); a route currently down by live
  // availability (`availabilityDown`) is skipped for customer traffic (`route_availability_down`), while pinned model
  // checks still reach it to probe recovery. A route its model check holds (`modelCheckHeld`, @gray/model-check
  // `modelCheckAdmission`) carries `availabilityDown` too and is skipped the same way (`model_check_held`): the model
  // check is exempt because only its next round can clear the hold.
  records = records.filter((r) => {
    const trafficSkip = trafficLimitSkipReason(r, now);
    if (trafficSkip !== null) {
      run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: trafficSkip });
      otherLiveRouteExcluded = true;
      excludedBeforeChatCap.push(r);
      return false;
    }
    if (r.availabilityDown === true && !run.caller.modelCheck) {
      run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: r.modelCheckHeld === true ? MODEL_CHECK_HELD : ROUTE_AVAILABILITY_DOWN });
      otherLiveRouteExcluded = true;
      excludedBeforeChatCap.push(r);
      return false;
    }
    return true;
  });
  // B4 (M13): count nativeRoutes BEFORE per-route `accepted_clients` filtering so emitted route counts
  // never reveal whether a lane request's client was excluded by client policy.
  run.facts.nativeRouteCount = records.length;
  const beforeClients = records;
  let clientExcludedCount = 0;
  let checkedRouteRefuses = false;
  records = records.filter((r) => {
    if (!clientMaySend(run.client.client, r, stackPeersOf(run, r))) {
      if (run.caller.modelCheck && refsOf(r)[0] === run.caller.modelCheckPin) checkedRouteRefuses = true;
      // A route that serves this client, but by no account or VM now, may again: the answer is the one for no route.
      if (clientServedByRoute(run.client.client, r)) otherLiveRouteExcluded = true;
      clientExcludedCount += 1;
      // B4 (M13): never record client-policy skips in lane records at all (not even as route_ineligible).
      if (run.lane === null) {
        run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: CLIENT_NOT_ACCEPTED });
      }
      return false;
    }
    return true;
  });
  // Gray's own check of a route that takes no unknown client now: told so whatever other routes there are, since the
  // console withdraws a check for that reason without counting it as a failure. The answer goes to the checker alone.
  if (checkedRouteRefuses) return unserved(run, new ApiError(400, CLIENT_NOT_ACCEPTED), "routes");
  const clientPolicyExcludedAll = records.length === 0 && clientExcludedCount > 0 && !otherLiveRouteExcluded;
  // A confidential-only fallback keeps the confidential (TEE) routes alone; with none left, the pool's own answer.
  if (confidentialOnly) {
    records = records.filter(verifiableRoute);
    if (records.length === 0) return refusedByPool("pool_no_live_route", "routes");
  }
  const activeRouteOverlays = poolEntry.kind !== "public" ? poolEntry.routeOverlays : null;
  if (activeRouteOverlays !== null) {
    const overlayByEndpoint = new Map(activeRouteOverlays.map((o) => [o.endpointId, o] as const));
    records = records.flatMap((r) => {
      const overlay = overlayByEndpoint.get(r.endpointId);
      if (overlay === undefined) return [];
      // Defense-in-depth (Condition 4): dark-pool routes must never carry time-of-day windows; fail closed.
      if (r.quote.timeWindows !== undefined && r.quote.timeWindows.length > 0) return [];
      // The overlay's long-context tier, so a request above its threshold is held and billed at the tier's rates
      // (money.ts `effectiveSupplierQuote`); without it the route is flat-priced (routes.ts) and a long request bills
      // the short rates. Only a rate-overlay pool's: a clearing pool's supplier envelope (gateway-edge
      // `prepareAdmit`) counts the short rates alone, so its suppliers stay paid at those.
      const lc = poolEntry.kind === "overlay" ? overlay.longContext : undefined;
      const overlaidQuote: SupplierQuote = {
        offerId: r.quote.offerId,
        version: r.quote.version,
        input: overlay.inputMicrousdPerMillion,
        output: overlay.outputMicrousdPerMillion,
        cacheRead: overlay.cacheReadMicrousdPerMillion,
        cacheWrite: overlay.cacheWriteMicrousdPerMillion,
        cacheWrite1h: overlay.cacheWrite1hMicrousdPerMillion,
        media: NO_MEDIA_TERMS,
        ...(lc == null
          ? {}
          : {
              longContext: {
                thresholdInputTokens: lc.thresholdInputTokens,
                input: lc.inputMicrousdPerMillion,
                output: lc.outputMicrousdPerMillion,
                cacheRead: lc.cacheReadMicrousdPerMillion,
                cacheWrite: lc.cacheWriteMicrousdPerMillion,
                cacheWrite1h: lc.cacheWrite1hMicrousdPerMillion,
              },
            }),
      };
      return [{ ...r, quote: overlaidQuote }];
    });
    if (records.length === 0) {
      const instead = publicInstead("pool_no_active_supply");
      if (instead !== null) return instead;
      // No endpoint the pool prices has a current route on this API able to carry the request (its check on the API has
      // not passed or did not prove what the request needs, or it does not map the model there; a pool request is never
      // translated onto another API), or its routes are there but none can take the request now.
      const onApi = nativeCandidates.some((r) => overlayByEndpoint.has(r.endpointId));
      return refusedByPool(onApi ? "pool_no_live_route" : "pool_no_verified_route_on_api", "routes");
    }
  }
  if (records.length > 0) {
    run.routing.routeClass = routeClassOfRoutes(records);
    run.routing.peerSkippedAll = false;
  } else if (peerSkipped) {
    run.routing.routeClass = "relay_stack";
    run.routing.peerSkippedAll = true;
  }
  // The preference narrows the native routes before anything else considers them (`retain_admitted`), so a
  // request whose filter excludes every native route is refused here rather than served by a translation.
  // Excluding every route is this model's lack of an eligible provider (a model listed next may serve);
  // a reference naming nothing registered is the request's, whatever the model. Verifiable routes are the lane's:
  // a `verifiable` request this gateway leaves nothing is told where they are served when one serves a model it
  // lists on its API there (`laneServed`), but in lane mode.
  const registered = checkPool === null || run.caller.modelCheckPin === null ? registeredOf(snapshot) : new Set([...registeredOf(snapshot), run.caller.modelCheckPin]);
  // The routes a request kept to trusted hosts may use: a lane relay's (`official`), or an eligible AWS Bedrock route
  // at the entry (`aws-bedrock`), narrowed to `run.routing.preference.trustedHosts` when specified (`trustedRoute`,
  // OD-208 / OD-299). A private pool's request keeps to lane relays alone (`verifiableRoute`) and still honors an
  // explicit host allowlist that excludes `official`.
  const trusted = isPrivatePool
    ? (r: RouteRecord) => verifiableRoute(r) && run.routing.preference.admitsTrustedHost("official")
    : trustedRoute({ atLane: run.lane !== null, nowMs: now }, run.routing.preference.trustedHosts);
  const prePreferenceNative = records;
  const admitted = retainAdmitted(run.routing.preference, registered, records, refsOf, trusted, unverifiable(run.lane !== null, run.admitting.laneServed));
  // The request's own conditions left this model none of `routes`: its routing record says what its lists left out (a
  // lane's `verifiable` request none of whose routes is verifiable is refused by no list, `verifiable_routes_unavailable`).
  const refusedByConditions = (code: Unadmitted, routes: readonly RouteRecord[]): ModelResult => {
    const listed = run.routing.preference.verifiable ? routes.filter(trusted) : routes;
    if (code === "routing_filter_excluded_all" && listed.length > 0) {
      const filtered = listed.map((record) => ({ key: rankKeyOf(record, canonical.stream === true, rankRegion(run, record)), record, by: listFilter(run.routing.preference, ...refsOf(record)) }));
      run.routing.routingFacts = preferenceRefusedFactsOf(run, snapshot, canonical.model, filtered);
    }
    const refused = unadmitted(code, run.lane !== null);
    const error =
      code === "verifiable_routes_unavailable"
        ? verifiableUnavailableError({
            model: canonical.model,
            sources: run.routing.preferenceSettingSources.trustedHosts,
            standardAvailable: routes.length > 0,
            clientLimits: clientLimitsSentence(snapshot.routes, canonical.model),
          })
        : code === "routing_filter_excluded_all"
          ? routingFilterExcludedError(canonical.model, run.routing.preferenceSettingSources.filters)
          : refused.error;
    return refused.next ? unserved(run, error, "routes") : { kind: "response", response: refuse(run, error, "routes") };
  };
  // In the lane a refusal must not tell whether the request's client is one that a limited route accepts
  // (docs/confidential-lane-stack-routing.md, route `accepted_clients` allowlists): its status, code and routing record
  // leave the VM. So the conditions are judged on the routes as they were before the client left some out as well, and
  // when those leave nothing, every client gets that answer wherever its request ends without a route (`refusedForAll`).
  const forEveryClient =
    run.lane !== null && clientExcludedCount > 0 && !isPrivatePool && !confidentialOnly
      ? retainAdmitted(run.routing.preference, registered, beforeClients, refsOf, trusted, unverifiable(true, run.admitting.laneServed))
      : null;
  const skippedBefore = run.admitting.skippedRoutes.length;
  const refusedForAll =
    forEveryClient === null || forEveryClient.ok
      ? null
      : (): ModelResult => {
          run.admitting.skippedRoutes.length = skippedBefore;
          run.routing.routeClass = routeClassOfRoutes(beforeClients);
          run.routing.peerSkippedAll = false;
          return refusedByConditions(forEveryClient.code, beforeClients);
        };
  if (!admitted.ok) {
    if (isPrivatePool) {
      return refusedByPool("pool_request_excluded", "routes");
    }
    return refusedForAll?.() ?? refusedByConditions(admitted.code, records);
  }
  records = [...admitted.routes];
  // Confidential-lane single-cap-field Chat filtering runs after `retainAdmitted` so `trusted_hosts` / preference
  // refusals (`verifiable_routes_unavailable`, `routing_filter_excluded_all`) take precedence when no admissible
  // route exists, and routes dropped here are attributed in `skippedRoutes` (`routing_skipped`) and surfaced as
  // 400 `unsupported_parameter` rather than 503 `no_available_provider`.
  const chatCapExcludedRoutes: RouteRecord[] = [];
  if (laneChatCap !== undefined && records.length > 0) {
    const kept: RouteRecord[] = [];
    for (const r of records) {
      if (chatCapFieldMatches(r.chatCapField, laneChatCap)) {
        kept.push(r);
      } else {
        run.admitting.skippedRoutes.push({ endpointId: r.endpointId, reason: CHAT_CAP_FIELD_MISMATCH });
        chatCapExcludedRoutes.push(r);
      }
    }
    records = kept;
  }
  const hasAdmissibleCompatibleExcluded =
    laneChatCap !== undefined &&
    excludedBeforeChatCap.some(
      (r) =>
        chatCapFieldMatches(r.chatCapField, laneChatCap) &&
        retainAdmitted(run.routing.preference, registered, [r], refsOf, trusted, unverifiable(run.lane !== null, run.admitting.laneServed)).ok,
    );
  const chatCapExcludedOnly = records.length === 0 && chatCapExcludedRoutes.length > 0 && !hasAdmissibleCompatibleExcluded;
  if (records.length > 0) run.routing.routeClass = routeClassOfRoutes(records);

  // A Responses request continuing an earlier reply is served only by the endpoint that made it. The
  // request's tool-call id handles are looked up beside it, both before any route is chosen; they depend
  // on the body alone, so a model tried after another reuses them (`serve_model`).
  //
  // The confidential lane resolves no handle (design v2 §A, §C.11, M25: a body holding one was refused, and the lane's
  // tool-call ids are off by construction). Its continuation is pinned the same way through its own record
  // (`lanePin`): one bridge call, made only for a request that names an earlier response.
  run.admitting.admission = "continuation";
  if (run.presence.gone) return { kind: "response", response: refuse(run, new ApiError(499, "client_cancelled"), "continuation") };
  const laneMode = run.lane !== null;
  const resolving = laneMode || run.facts.toolIds !== null ? null : resolveToolIds(run, snapshot, key, parsed, body, run.facts.mayHoldHandles);
  // A binding found in another region's store is copied to this region's after the answer, so the conversation's next
  // turn from here asks one store (docs/request-path-availability.md M10).
  const pinBody = continuationBody(protocol, parsed);
  const earlierBuckets = parseContinuationEarlierBuckets(run.deps.cfg.continuationEarlierBuckets, run.deps.cfg.continuationBuckets);
  const hasConversation = hasConversationReference(pinBody);
  const hasEntryTranslatedTargets = laneMode && entryMixedTranslationTargets(snapshot, canonical.model, protocol) !== undefined;
  // On the confidential entry, when a single/last model has zero native routes on this protocol and would be served
  // by translation, short-circuit unsupported continuation requests (`conversation`, or any continuation when the
  // entry has no sealed continuation store) to 400 `lane_continuation_unsupported` before calling `lanePin`.
  // `previous_response_id` and `item_reference` proceed to `lanePin` when TEE-sealed continuation is enabled.
  if (
    laneMode &&
    records.length === 0 &&
    !run.caller.modelCheck &&
    run.routing.lastOfPass &&
    continuesEarlierResponse(protocol, pinBody) &&
    continuationReferences(pinBody) !== undefined &&
    (hasConversation || !laneTranslatedContinuationEnabled(run))
  ) {
    const { targets } = resolveTranslationTargets(run, snapshot, canonical, protocol, now, parsed, pinBody, true);
    if (targets !== null) {
      return { kind: "response", response: refuse(run, laneContinuationTranslated(), "continuation") };
    }
  }
  const pin = laneMode
    ? await lanePin(run, key, parsed, records, hasEntryTranslatedTargets)
    : await pinContinuation({ locate: run.io.continuation, workspace: key.workspaceId, region: run.deps.region, timing: continuationStoreTiming(run, "pre"), earlierBuckets, protocol, body: pinBody, background: (work) => run.ctx.waitUntil(work) });
  const unresolved = resolving === null ? null : await resolving;
  if (run.presence.gone) return { kind: "response", response: refuse(run, new ApiError(499, "client_cancelled"), "continuation") };
  if (!pin.ok) {
    // The stores that did not answer, by region: a miss asks every region, so one slow region turns every unknown
    // reference into a 503 everywhere (@gray/continuation `PinResult`).
    if (pin.unanswered.length > 0) {
      emitStructuredLog({ level: "warn", event: "continuation_lookup_unanswered", request_id: run.requestId, stores: pin.unanswered.length, regions: [...new Set(pin.unanswered.map((a) => a.region))].sort() }, { stream: "warn" });
    }
    return refusedForAll?.() ?? { kind: "response", response: refuse(run, pin.error, "continuation") };
  }
  // A lookup that failed refuses the request whatever the model (`Unserved::Final`).
  if (unresolved !== null) return { kind: "response", response: refuse(run, unresolved, "tool_ids") };
  let sealedPinEndpoint: string | null = null;
  if (pin.pinned !== null) {
    let expandedAllSealed = false;
    let triedSealedDecrypt = false;
    if (
      laneMode &&
      protocol === "open_ai_responses" &&
      parsed.whole &&
      !hasConversation &&
      pin.sealed !== undefined &&
      pin.sealed.length > 0
    ) {
      triedSealedDecrypt = true;
      const maxExpandedBytes = Math.max(
        cfg.bodyParseMaxBytes,
        records.length > 0 ? Math.max(...records.map((r) => laneZdrBodyLimit(run, r))) : laneVmBodyLimit(run, protocol),
      );
      const decrypted = await tryDecryptSealedContinuation(run, key.workspaceId, pinBody, pin.sealed, maxExpandedBytes);
      if (decrypted.kind === "too_large" || decrypted.kind === "refused") {
        return refusedForAll?.() ?? { kind: "response", response: refuse(run, toldAfter(run.log.attempts, decrypted.error), "continuation") };
      }
      if (decrypted.kind === "all_resolved") {
        const translatedMax = Math.min(cfg.bodyParseMaxBytes, laneVmBodyLimit(run, protocol));
        try {
          const expanded = laneTranslatedExpansionFor(run, parsed.value, translatedMax);
          if (expanded !== null && expanded.changed) {
            run.zdr.laneTranslatedExpansion = expanded;
            const expandedForSizing = expandedValueForModel(run, expanded.expandedValue, canonical.model, parsed.strip);
            // Earlier turns may be ordinary ones, which took what a confidential request may not hold.
            if (run.routing.preference.confidential) {
              const refused = confidentialBodyRefusal(protocol, expandedForSizing);
              if (refused !== null) return { kind: "response", response: refuse(run, toldAfter(run.log.attempts, refused), "continuation") };
            }
            try {
              const expUnits = PromptUnits.measure("open_ai_responses", expandedForSizing, canonical.model);
              const expCanonical = parseRequest("open_ai_responses", canonical.model, expandedForSizing);
              const expBilled = billedInputOf(expCanonical, expandedForSizing);
              run.zdr.laneTranslatedCanonical = expCanonical;
              run.admitting.continuationSizing = {
                kind: "zdr_expanded",
                units: expUnits,
                billed: expBilled,
                estimatedInputTokens: estimateCanonicalRequestInputTokens(expCanonical),
              };
              run.admitting.continuationInputHasMedia = expBilled.media || pin.hasMedia === true;
            } catch {
              // Fall through safely to existing sizing if PromptUnits/parseRequest declines the expanded shape.
            }
          }
        } catch (error) {
          if (error instanceof ExpandedBodyTooLargeError) {
            if (records.length === 0) {
              return refusedForAll?.() ?? { kind: "response", response: refuse(run, bodyTooLarge(protocol, error.limitBytes, VM_BODY_LIMIT_SOURCE), "continuation") };
            }
          } else {
            throw error;
          }
        }
        expandedAllSealed = true;
        sealedPinEndpoint = pin.pinned;
      }
    }
    if (!expandedAllSealed) {
      const kept = restrictToPinned(records, (r) => r.endpointId, pin.pinned);
      // The endpoint that holds the continuation serves no route of this model: a later model the customer
      // listed may have one there (the model that served the turn before, when that turn fell back to it).
      // On a private-pool request, fail closed instead of falling back to any public model.
      if (!kept.ok) {
        if (isPrivatePool) {
          return refusedByPool("pool_no_live_route", "continuation");
        }
        if (refusedForAll !== null) return refusedForAll();
        if (
          laneMode &&
          protocol === "open_ai_responses" &&
          !hasConversation &&
          snapshot.routes.some((r) => r.endpointId === pin.pinned && r.protocol !== protocol)
        ) {
          return {
            kind: "response",
            response: refuse(
              run,
              CONTINUATION_ERRORS.notFound().withMessage(
                "The referenced continuation response state is unavailable or expired on this zero-retention route. Send the full conversation or set `store: false`.",
              ),
              "continuation",
            ),
          };
        }
        return kept.error.code === "continuation_endpoint_unavailable" ? unserved(run, kept.error, "continuation") : { kind: "response", response: refuse(run, kept.error, "continuation") };
      }
      records = kept.routes;
      if (records.length > 0) run.routing.routeClass = routeClassOfRoutes(records);
      run.admitting.pinned = true;
      if (laneMode && protocol === "open_ai_responses" && storesContinuation(protocol, pinBody) && records.some((r) => laneZeroRetentionRoute(run, r))) {
        const decrypted = await laneDecryptSealedContinuation(run, key.workspaceId, pinBody, pin.sealed, records, { recordCounters: !triedSealedDecrypt });
        if (!decrypted.ok) return { kind: "response", response: refuse(run, toldAfter(run.log.attempts, decrypted.error), "continuation") };
      }
    }
  }
  if (protocol === "open_ai_responses") {
    const ownMedia = !parsed.whole || ownBodyHasMedia(canonical, parsed.value);
    const inheritedMedia = pin.pinned !== null && pin.hasMedia !== false;
    run.admitting.continuationInputHasMedia = ownMedia || inheritedMedia;
  }
  if (laneMode && protocol === "open_ai_responses") run.zdr.laneZdrRequestBody = parsed.value;

  run.admitting.admission = "routes";
  const billed = () => {
    const t = run.facts.translation;
    if (t !== null) return billedInputOf(t.contract, t.body);
    if (parsed.whole) {
      if (run.admitting.continuationSizing?.kind === "zdr_expanded") return run.admitting.continuationSizing.billed;
      return billedInputOf(canonical, parsed.value, pin.pinned !== null ? { previousResponseHasMedia: pin.hasMedia } : undefined);
    }
    // A body not read whole (tier B, C) is billed at what the server reads of the whole body (`BilledInput::of`):
    // its cache breakpoints are read from the conversation's elements that may state one (parse.ts
    // `BreakpointScan`), which tell a ceiling or a hold what the whole conversation would; past what the scan
    // holds every write rate may apply. Its media is not read: a route must price it (`media`), but on Anthropic,
    // whose usage has no modality split.
    const marked = parsed.breakpoints;
    const read = billedInputOf(canonical, marked === null ? parsed.value : { ...(parsed.value as JsonObject), ...marked });
    const unread = marked === null ? { cacheWrite: protocol !== "gemini", cacheWrite1h: protocol === "anthropic_messages" } : {};
    return { ...read, ...unread, media: protocol !== "anthropic_messages" };
  };
  // N1: when every live route for the model is excluded solely by per-route `accepted_clients` (and no
  // translation target serves), return 400 `client_not_accepted` with no `Retry-After` rather than 503.
  // When every admissible confidential-entry Chat route is excluded solely by single-field output-cap mismatch,
  // return 400 `unsupported_parameter` naming the required cap field rather than 503 `no_available_provider`.
  const region = snapshot.workspaces[key.workspaceId]?.region ?? "any";
  // Whether an auto-paused route could serve this request once it is back. The entry's own rules name no API whose only
  // routes are paused, so its translation is asked here by what `entryRulesWithout` reads of a route.
  const entryTranslates =
    laneMode &&
    snapshot.entryTranslation !== "off" &&
    !run.routing.preference.verifiable &&
    parsed.whole &&
    ENTRY_TRANSLATED_APIS.includes(protocol) &&
    (!continuesEarlierResponse(protocol, pinBody) || run.zdr.laneTranslatedExpansion?.changed === true);
  // Priced as admission would price it (`priceRoutes`): above the request's `max_price`, or without a price for what the
  // request asks, the route's return changes nothing for this request.
  const pricedWithinCeiling = (r: RouteRecord): boolean => {
    const units = upstreamPromptUnits(run, parsed, canonical);
    const compacts = units?.compacts() ?? requestCompacts(protocol, parsed.value);
    const options = pricingOptionsFor(run, snapshot, canonical.model, [r], units, extractPricingFeatures(protocol, parsed.value), compacts, r.protocol, estimatedInputTokens(run, parsed, canonical));
    return priceRoutes([r], billed(), cfg.platformFeeBps, run.routing.preference.maxPrice, options).ok;
  };
  const pausedServes = (r: RouteRecord, reached: boolean): boolean => {
    const native = r.protocol === protocol;
    const translated = entryTranslates && ENTRY_TRANSLATED_APIS.includes(r.protocol) && r.auth !== "lane_relay" && (r.attestedUpstream !== true || isConfidentialView(snapshot));
    return (
      (reached || translated) &&
      (native ? chatCapCompatible(r) : !(laneMode && r.protocol === "open_ai_chat" && r.chatCapField !== undefined)) &&
      tierAdmitted(run.routing.preference, r) &&
      clientServedByRoute(run.client.client, r) &&
      regionMatches(region, r.serviceRegion) &&
      retainAdmitted(run.routing.preference, registered, [r], refsOf, trusted, unverifiable(laneMode, run.admitting.laneServed)).ok &&
      pricedWithinCeiling(r)
    );
  };
  const noRouteError = (rules?: Parameters<typeof unrouted>[5]) => {
    if (clientPolicyExcludedAll) return new ApiError(400, CLIENT_NOT_ACCEPTED);
    if (chatCapExcludedOnly && laneChatCap !== undefined) {
      const capError = incompatibleChatCapField(canonical.model, protocol, chatCapExcludedRoutes, laneChatCap);
      if (capError !== null) return capError;
    }
    const error = unrouted(snapshot, canonical, protocol, now, !parsed.whole, rules, run.routing.preference, cfg.laneVideoV25Wire, { scope: key.models, feeBps: cfg.platformFeeBps }, hasAdmissibleCompatibleExcluded ? undefined : laneChatCap, run.caller.modelCheck ? undefined : pausedServes);
    if (error.code === "all_endpoints_in_recovery" && error.retryAfter !== undefined) run.admitting.recoveryRetryAfterS = Number(error.retryAfter);
    return withClientLimits(error, clientLimitsSentence(snapshot.routes, canonical.model));
  };
  // A model check is served on its route's own protocol only: no translation is considered, and a route that cannot
  // carry it natively leaves it the answer for no route, as if no operator had opted in to any translation.
  if (records.length === 0 && run.caller.modelCheck) return unserved(run, noRouteError(), "routes");
  if (records.length === 0) {
    if (chatCapExcludedOnly && laneChatCap !== undefined) {
      const capError = incompatibleChatCapField(canonical.model, protocol, chatCapExcludedRoutes, laneChatCap);
      if (capError !== null) return unserved(run, capError, "routes");
    }
    // A confidential-only fallback is never translated onto another API's routes, which are not confidential.
    if (isPrivatePool || confidentialOnly) return refusedByPool("pool_no_live_route", "routes");
    // When multiple live translatable protocols exist with zero native routes, rank them in one unified utility pool
    // so the cheapest/best protocol serves directly (falling back to `serveTranslation` if every protocol refuses).
    const mixedZeroNative = resolveMixedCrossRecords({
      run,
      snapshot,
      canonical,
      protocol,
      parsed,
      pinBody,
      now,
      laneMode,
      region,
      hasNative: false,
      isPrivatePool,
      confidentialOnly,
    });
    const zeroNativeIgnoreSingleSupplier =
      mixedZeroNative === null
        ? undefined
        : ignoreNarrowedToSingleSupplier(run.routing.preference, mixedZeroNative.preIgnoreCrossRecords, refsOf);
    if (mixedZeroNative !== null && new Set(mixedZeroNative.crossRecords.map((r) => r.protocol)).size >= 2) {
      const skippedBefore = run.admitting.skippedRoutes.length;
      const routeClassBefore = run.routing.routeClass;
      const zeroAnchors = floorAnchorsFor(
        run,
        snapshot,
        canonical,
        now,
        false,
        region,
        laneMode,
        trusted,
        (r) => !(laneMode && r.protocol === "open_ai_chat" && r.chatCapField !== undefined) && (r.protocol !== protocol || chatCapCompatible(r)),
      );
      const mixedZeroResult = await admit(
        run,
        snapshot,
        key,
        parsed,
        body,
        canonical,
        candidates,
        {
          kind: "mixed",
          nativeRecords: [],
          crossRecords: mixedZeroNative.crossRecords,
          targetOrder: mixedZeroNative.targetOrder,
          ignoreSingleSupplier: zeroNativeIgnoreSingleSupplier!,
          ...(zeroAnchors.length > 0 ? { priceFloorAnchors: zeroAnchors } : {}),
        },
        billed,
        bodyRead,
        null,
        false,
      );
      if (mixedZeroResult.kind !== "mixed_exhausted" && mixedZeroResult.kind !== "price_overflow_fallback") {
        return mixedZeroResult;
      }
      run.admitting.skippedRoutes.length = skippedBefore;
      run.routing.routeClass = routeClassBefore;
      run.routing.priceOverflowExcluded = 0;
      run.routing.priceOverflowGuarded = false;
      run.routing.crossBandFallback = false;
      run.routing.priceGuard = null;
      run.facts.translation = null;
      run.facts.translationCap = null;
      run.facts.mixedPool?.releaseAll();
      run.facts.mixedPool = null;
    }
    return serveTranslation(
      {
        run,
        snapshot,
        key,
        parsed,
        body,
        canonical,
        candidates,
        bodyRead,
        now,
        laneMode,
        region,
        pinBody,
        trusted,
        chatCapCompatible,
        billed,
        noRouteError,
        refusedForAll,
        ...(zeroNativeIgnoreSingleSupplier === undefined ? {} : { ignoreSingleSupplier: zeroNativeIgnoreSingleSupplier }),
      },
      null,
    );
  }
  records = records.filter((r) => regionMatches(region, r.serviceRegion));
  if (records.length === 0) {
    if (confidentialOnly) return refusedByPool("pool_no_live_route", "region");
    if (!isPrivatePool) return unserved(run, regionUnavailableError(canonical.model, region), "region");
    const instead = publicInstead("pool_no_active_supply");
    if (instead !== null) return instead;
    return refusedByPool("pool_no_live_route", "region");
  }
  run.routing.routeClass = routeClassOfRoutes(records);
  if (run.presence.gone) return { kind: "response", response: refuse(run, new ApiError(499, "client_cancelled"), "routes") };
  // Continuation hold sizing (Z24):
  // (a) All-ZDR sealed continuations: expand once and measure PromptUnits + BilledInput directly on the expanded body.
  // (b) General `previous_response_id`-only continuations (no `conversation`, `prompt`, or `item_reference`) with
  //     known positive parent settled `parentTokens` on the SAME model as `canonical.model`: upper-bound input as
  //     `parentTokens + ownInput` (+ extra/reserve/overhead). Missing/zero `parentTokens` or any model mismatch
  //     (including an older bridge omitting `parentModel`) falls back to the full window bound.
  if (protocol === "open_ai_responses" && parsed.whole && pin.pinned !== null && run.admitting.continuationSizing === null) {
    const zdrSizing = laneMode ? laneZdrSizingFor(run, parsed, canonical, records) : null;
    // A-28: the hidden context's floor, for an early disconnect's input; an expanded zero-retention body sends it.
    if (zdrSizing === null) run.admitting.continuationFloor = continuationFloorOf(pin.contextFloor, parsed.value);
    if (zdrSizing !== null) {
      run.admitting.continuationSizing = { kind: "zdr_expanded", ...zdrSizing };
      run.admitting.continuationInputHasMedia = zdrSizing.billed.media || pin.hasMedia === true;
    } else if (
      typeof pin.parentTokens === "number" &&
      Number.isSafeInteger(pin.parentTokens) &&
      pin.parentTokens > 0 &&
      typeof pin.parentModel === "string" &&
      pin.parentModel.length > 0 &&
      pin.parentModel === canonical.model
    ) {
      const withoutPrev = bodyWithoutPreviousResponseId(protocol, parsed.value);
      if (withoutPrev !== null) {
        const ownInputTokens = promptUnits(protocol, withoutPrev, canonical.model)?.bodyBound();
        if (ownInputTokens !== undefined) {
          run.admitting.continuationSizing = {
            kind: "parent_bound",
            parentTokens: BigInt(pin.parentTokens),
            ownInputTokens,
          };
        }
      }
    }
  }
  // A clearing pool that allows fallback: a reservation its loss budget refuses serves the model as public traffic.
  let fellBack = false;
  const saturated =
    poolEntry.kind === "uniform_tariff" && poolEntry.publicFallback !== undefined && !run.admitting.pinned
      ? () => {
          fellBack = true;
          // Refused after ranking: the record keeps this model's ranked facts and adds why.
          return publicInstead("pool_capacity_saturated") ?? Promise.resolve({ kind: "response" as const, response: refuse(run, poolRefused(run, poolEntry.poolId, "pool_capacity_saturated"), "reservation") });
        }
      : null;
  const sealedFromNative = sealedPinEndpoint !== null && records.some((r) => r.endpointId === sealedPinEndpoint);
  const mixedCross = resolveMixedCrossRecords({
    run,
    snapshot,
    canonical,
    protocol,
    parsed,
    pinBody,
    now,
    laneMode,
    region,
    hasNative: true,
    sealedFromNative,
    isPrivatePool,
    confidentialOnly,
  });
  const hasMixedCross = mixedCross !== null && mixedCross.crossRecords.length > 0;
  // Preserve native issuer affinity when Turn 1 was served on a live native ZDR route:
  // - If no eligible cross-protocol routes exist (or verifiable-only / opaque encrypted_content), keep native strictly pinned to `sealedPinEndpoint`.
  // - If eligible cross-protocol routes exist, keep `sealedPinEndpoint` as the native side of the unified mixed pool so
  //   native stays on the issuer within 3% while allowing >3% cheaper translated routes to win cleanly.
  // - If `sealedPinEndpoint` is not in native `records` (e.g., Turn 1 was translated or Turn 1's endpoint went down),
  //   all live native and cross-protocol routes compete freely in the unified pool.
  if (sealedPinEndpoint !== null) {
    const pinnedInNative = records.filter((r) => r.endpointId === sealedPinEndpoint);
    if (pinnedInNative.length > 0) {
      records = pinnedInNative;
      run.routing.routeClass = routeClassOfRoutes(records);
      if (!hasMixedCross) run.admitting.pinned = true;
    }
  }
  const priceFloorAnchors =
    isPrivatePool || run.caller.modelCheck || run.admitting.pinned || confidentialOnly
      ? []
      : floorAnchorsFor(run, snapshot, canonical, now, !parsed.whole, region, laneMode, trusted, (r) => r.protocol !== protocol || chatCapCompatible(r));
  const hasExpandedTranslatedContinuation = run.zdr.laneTranslatedExpansion?.changed === true && !hasConversationReference(pinBody);
  const allowPriceOverflowFallback =
    !isPrivatePool &&
    !confidentialOnly &&
    !run.caller.modelCheck &&
    !run.admitting.pinned &&
    !run.routing.preference.verifiable &&
    parsed.whole &&
    (!continuesEarlierResponse(protocol, pinBody) || hasExpandedTranslatedContinuation);
  const preIgnoreNative = prePreferenceNative.filter(
    (r) =>
      (!run.routing.preference.verifiable || trusted(r)) &&
      chatCapCompatible(r) &&
      regionMatches(region, r.serviceRegion) &&
      (requestedTierForSession === null || priorityRouteKind(r, requestedTierForSession) !== "none"),
  );
  // Decide `ignoreSingleSupplier` once over native + eligible cross-protocol routes (keeping pre-ignore cross routes
  // even when `ignore` emptied `crossRecords`, and keeping native-only when a guard says translation cannot serve)
  // for the native, mixed, and price-overflow translation paths (2026-12-23 anti-griefing).
  const ignoreSingleSupplier = ignoreNarrowedToSingleSupplier(
    run.routing.preference,
    mixedCross === null ? preIgnoreNative : [...preIgnoreNative, ...mixedCross.preIgnoreCrossRecords],
    refsOf,
  );
  const translationIgnoreCtx = mixedCross === null ? { preIgnoreNative } : { ignoreSingleSupplier };
  let result: ModelResult;
  if (hasMixedCross) {
    const skippedBefore = run.admitting.skippedRoutes.length;
    const routeClassBefore = run.routing.routeClass;
    const mixedResult = await admit(
      run,
      snapshot,
      key,
      parsed,
      body,
      canonical,
      candidates,
      {
        kind: "mixed",
        nativeRecords: records,
        crossRecords: mixedCross.crossRecords,
        targetOrder: mixedCross.targetOrder,
        ignoreSingleSupplier,
        ...(priceFloorAnchors.length > 0 ? { priceFloorAnchors } : {}),
      },
      billed,
      bodyRead,
      saturated,
      false,
    );
    if (mixedResult.kind === "mixed_exhausted" || mixedResult.kind === "price_overflow_fallback") {
      // Every translated route was rejected (untranslatable or lossy) or every mixed route exceeded the 1.5x guard:
      // fall back cleanly to native-only admission so Option C (<= official), exact native 503 skip parity, or
      // last-resort price-overflow translation (which also says what the translation refuses) runs with zero mixed-pool leftovers.
      run.admitting.skippedRoutes.length = skippedBefore;
      run.routing.routeClass = routeClassBefore;
      run.routing.priceOverflowExcluded = 0;
      run.routing.priceOverflowGuarded = false;
      run.routing.crossBandFallback = false;
      run.routing.priceGuard = null;
      run.facts.translation = null;
      run.facts.translationCap = null;
      run.facts.mixedPool?.releaseAll();
      run.facts.mixedPool = null;
      const nativeResult = await admit(
        run,
        snapshot,
        key,
        parsed,
        body,
        canonical,
        candidates,
        { kind: "native", records, ignoreSingleSupplier, ...(priceFloorAnchors.length > 0 ? { priceFloorAnchors } : {}) },
        billed,
        bodyRead,
        saturated,
        allowPriceOverflowFallback,
      );
      result =
        nativeResult.kind === "price_overflow_fallback"
          ? await serveTranslation(
              { run, snapshot, key, parsed, body, canonical, candidates, bodyRead, now, laneMode, region, pinBody, trusted, chatCapCompatible, billed, noRouteError, ...translationIgnoreCtx },
              nativeResult,
            )
          : nativeResult;
    } else {
      result = mixedResult;
    }
  } else {
    const admittedResult = await admit(
      run,
      snapshot,
      key,
      parsed,
      body,
      canonical,
      candidates,
      { kind: "native", records, ignoreSingleSupplier, ...(priceFloorAnchors.length > 0 ? { priceFloorAnchors } : {}) },
      billed,
      bodyRead,
      saturated,
      allowPriceOverflowFallback,
    );
    result =
      admittedResult.kind === "price_overflow_fallback"
        ? await serveTranslation(
            { run, snapshot, key, parsed, body, canonical, candidates, bodyRead, now, laneMode, region, pinBody, trusted, chatCapCompatible, billed, noRouteError, ...translationIgnoreCtx },
            admittedResult,
          )
        : admittedResult;
  }
  // The public pass a fallback served is plain public traffic: its answer is its own, as `publicInstead`'s elsewhere.
  if (isPrivatePool && !fellBack && result.kind === "next") {
    return { kind: "response", response: result.response };
  }
  return result;
}

/** A model served again as public traffic because its pool let it (`serveModel`): what the record says, and on which routes. */
export interface PoolFallbackPass {
  readonly record: RoutingPoolFallback;
  readonly routes: PrivatePoolFallbackRoutes;
  /** The pool's fallback price cap, in basis points of the model's reference price. */
  readonly maxPriceBps: number;
}

/**
 * The `relayChanges` a request resolved into a group is routed with: on the confidential lane, `exclude` whatever it
 * asked (a group's lane relay serves the client's bytes as sent, relay standard Tier 0 only); elsewhere its own.
 */
export function poolRelayChanges(run: Pick<ServeModelRun, "lane">): "exclude" | undefined {
  return run.lane !== null ? "exclude" : undefined;
}

/**
 * The group a model check's pin (`ServeModelRun.caller.modelCheckPin`) is reserved for: the pool of the reserved route
 * (`poolRoutes`) the pin names as its provider reference (`refsOf`), or null when the request is no model check or the pin
 * names no reserved route. A supplier reference never matches: a model check pins one route (`modelCheckPinned`).
 */
export function reservedPoolOfCheck(snapshot: Pick<GatewaySnapshot, "poolRoutes">, pin: string | null): string | null {
  if (pin === null) return null;
  const route = (snapshot.poolRoutes ?? []).find((r) => refsOf(r)[0] === pin);
  return route?.reservedFor ?? null;
}
