/**
 * A count request from its arrival to its answer (`CountTokensRun`, count-tokens.ts): authentication, the body, the
 * checks before routing, the forward to the entry, the eligible routes and the failover loop.
 */
import { admitCounts, countable, stillLive } from "../route-admission.ts";
import { emitStructuredLog } from "@gray/config/wide-log";
import { ApiError } from "@gray/errors";
import { BodyScanTrapError, type FusedBodyScan, type JsonObject, setMember } from "@gray/json";
import { API_FORWARD_HEADER } from "@gray/lane-wire";
import { ProtocolError, countTarget, inspectedCountRequest, type CanonicalRequest } from "@gray/protocol";
import { DEFAULT_ROUTING_POLICY, type Preference, resolveRoutingParams, takeRequestRouting } from "@gray/routing";
import { providerRef, supplierRef } from "@gray/snapshot";
import { HandleWatch } from "@gray/tool-ids";
import { modelScopeRefusal } from "../auth.ts";
import { billedInputOf } from "../billed.ts";
import { readBody } from "../body.ts";
import { authClockTimers } from "../clock.ts";
import { authenticateCustomerEdge } from "../customer-edge-auth.ts";
import { entryAnswerUsable, entryServesNative, entryUnreachable, forwardedAnswer, forwardedRequestHeaders, viaEntryOf, type EntryChatForward } from "../entry-forward.ts";
import { GateCapacity, type GateVerdict } from "../gate.ts";
import { verifiableViaApi } from "../lane/api-arrival.ts";
import {
  LARGE_BODY_RETRY_AFTER_SECONDS,
  VM_BODY_LIMIT_SOURCE,
  cfCountTokensBodyCap,
  intakeBodyBudget,
  laneRawBodyCap,
  gatewayMemoryCapacityError,
} from "../lane/body-limits.ts";
import { logBodyScanTrapped, noteLargeBodyWaited, warnJsonBodyRejected, warnLargeBodyConcurrencyRejected } from "../lane/bridge-budgets.ts";
import { laneDuplicateKey, laneRoutingInBody, laneRoutingParamsInBody, laneSafeLog, laneToolHandlesUnsupported } from "../lane/hooks.ts";
import { routeClassOfRoutes } from "../lane/observability.ts";
import { failureNames } from "../lane/run-common.ts";
import { generationPriceOf } from "../money.ts";
import { parseCountBodyHeld } from "../parse.ts";
import { confidentialCountRefusal } from "../confidential.ts";
import { laneModel, laneServes, layeredOver, preferenceFacts, refsOf, registeredOf, retainAdmitted, routingFilterExcludedError, routingMaxPriceExcludedError, routingRefused, takeTags, tierAdmitted, unadmitted, unreadableDefault, unreadablePreference, unverifiable, verifiableUnavailableError, verifiableUpFront, trustedRoute } from "../preference.ts";
import { noProvider, resolveAnthropicBareModel, unrouted } from "../resolution.ts";
import { shardRestView } from "../rests.ts";
import { clientMaySend, clientServedByRoute } from "../route-clients.ts";
import { CLIENT_NOT_ACCEPTED, rankDetailed, regionMatches, releaseOutdated, withinMaxPrice, type Route } from "../routes.ts";
import { routeServes, takesTraffic, snapshotTiming, type GatewaySnapshot, type KeyRecord, type RouteRecord } from "../snapshot.ts";
import { handlesInBody, handlesInSpan, siteMember } from "../tool-ids.ts";
import { NO_TRANSLATION, translationRules } from "../translate.ts";
import { runRoute } from "./attempts.ts";
import { laneRoutes, stackPeersOf } from "./lane.ts";
import { COUNT_REPEAT_WAIT_MS, countUnavailable, countedValue, summarizeCountTokenSkips } from "./pure.ts";
import { renderSuccess, renderError, atEntry, closeRate, checkKeyRate, skipRoute, sleepMs } from "./record.ts";
import { type CountRunCore, COUNT_MAX_ATTEMPTS, COUNT_MAX_DEADLINE_MS } from "./state.ts";
import { takeWorkspaceCount } from "./workspace-limit.ts";
import { resolveToolIds, issuerRoutes } from "./tool-ids.ts";

export async function serveRequest(run: CountRunCore): Promise<Response> {
  const { cfg, clock } = run.deps;
  const url = new URL(run.request.url);
  const timing = snapshotTiming(cfg, { lane: run.lane !== null });
  const snapshotLeft = () => run.budget.preWait(timing.checkMaxMs ?? timing.waitMs);

  // 1. Canonical customer edge authentication (query creds, presented key, snapshot, keyRefusal, stack-VM check,
  // and unconditional stale-snapshot revocation check).
  run.admission = "auth";
  const edgeClockTimers = authClockTimers(clock, run.deps.waitTimers);
  const auth = await authenticateCustomerEdge({
    url,
    headers: run.request.headers,
    cfg,
    snapshots: run.deps.snapshots,
    source: run.deps.source,
    background: (p) => run.ctx.waitUntil(p),
    outbound: run.outbound,
    ...(edgeClockTimers === undefined ? {} : { clockTimers: edgeClockTimers }),
    startedAt: run.started,
    waitBudgetMs: snapshotLeft,
    stackRelayId: run.lane?.stackConfig?.relayId ?? null,
    stalePolicy: { kind: "root_verified", keyRevoked: run.deps.keyRevoked, timeoutMs: cfg.internalCallTimeoutMs, event: "count_tokens_key_check_failed" },
    ...(run.lane === null ? {} : { lane: true }),
  });

  if (auth.kind === "refused") {
    if (auth.scheme !== null) run.authScheme = auth.scheme;
    if (auth.authResult !== null) run.authResult = auth.authResult;
    if (auth.gapMs !== undefined) run.isolateGapMs = auth.gapMs;
    if (auth.tokenHash !== null) run.laneOwner = auth.tokenHash;
    if (auth.snapshot !== null) run.snapshot = auth.snapshot;
    if (auth.refusedKey !== null && auth.authResult !== "lane_entry_required") run.refusedKey = auth.refusedKey;
    return renderError(run, auth.error, auth.stage);
  }

  const { snapshot, key } = auth;
  run.authScheme = auth.scheme;
  run.isolateGapMs = auth.gapMs ?? null;
  run.laneOwner = auth.tokenHash;
  run.snapshot = snapshot;
  run.authResult = "ok";
  run.key = key;
  run.rateOpen = true;

  return closeRate(run, await receive(run, snapshot, key));
}

export async function receive(run: CountRunCore, snapshot: GatewaySnapshot, key: KeyRecord): Promise<Response> {
  const { cfg, clock } = run.deps;
  run.admission = "body";
  const cap =
    run.lane === null
      ? cfCountTokensBodyCap(run.protocol, cfg.bodyParseMaxBytes, run.deps.cfCountTokensMaxBytes)
      : laneRawBodyCap(run.protocol, run.lane.timing.bodyMaxBytes);
  const parseMax = Math.min(cfg.bodyParseMaxBytes, cap);
  // The same budget as the generation APIs' (lane/body-limits.ts `intakeBodyBudget`).
  const budget = intakeBodyBudget(run.answerShare, {
    lane: run.lane,
    owner: key.workspaceId,
    waitMs: cfg.requestBodyMs,
    ...(run.deps.largeBodyMaxConcurrent === undefined ? {} : { workerLargeBodyMaxConcurrent: run.deps.largeBodyMaxConcurrent }),
    onLargeBodyRejected: (reason) => warnLargeBodyConcurrencyRejected(LARGE_BODY_RETRY_AFTER_SECONDS, run.requestId, reason),
    onJsonBodyRejected: (reason) => warnJsonBodyRejected(LARGE_BODY_RETRY_AFTER_SECONDS, run.requestId, reason),
    layoutMaxBytes: 0,
    onBodyScanTrapped: (stage) => logBodyScanTrapped(stage, run.requestId),
    wait: {
      now: run.deps.waitTimers === undefined ? clock : () => run.deps.waitTimers!.now(),
      ...(run.deps.waitTimers === undefined ? {} : { timers: run.deps.waitTimers }),
      signal: run.request.signal,
      onWaited: (end, waitedMs, block) => noteLargeBodyWaited(run.requestId, end, waitedMs, block),
    },
  });
  const jsonReserve = budget.json;
  const handles = jsonReserve.finishScan === undefined ? new HandleWatch() : null;
  run.budget.pause();
  const read = await readBody(
    run.request,
    {
      protocol: run.protocol,
      limit: cap,
      parseMax,
      rawMax: cap,
      waitMs: cfg.requestBodyMs,
      ...budget.limits,
      ...(run.lane === null ? {} : { limitSource: VM_BODY_LIMIT_SOURCE }),
      ...(run.deps.waitTimers === undefined ? {} : { timers: run.deps.waitTimers }),
    },
    undefined,
    undefined,
    handles === null ? undefined : (chunk) => handles.push(chunk),
  );
  run.budget.resume();
  if (!read.ok) {
    jsonReserve.release();
    return renderError(run, read.error, "body");
  }
  const body = read.body;
  if (body.tier === "C") {
    jsonReserve.release();
    return renderError(run, new ApiError(413, "request_body_limit"), "body");
  }
  if (!jsonReserve.settle(body.length)) {
    jsonReserve.release();
    return renderError(run, gatewayMemoryCapacityError(), "body");
  }
  const received = body.bytes;
  let preScan: FusedBodyScan | undefined;
  if (jsonReserve.finishScan !== undefined) {
    try {
      preScan = jsonReserve.finishScan(received);
    } catch (error) {
      jsonReserve.release();
      if (error instanceof BodyScanTrapError) return renderError(run, new ApiError(500, "internal_error"), "body");
      throw error;
    }
  }
  const mayHoldHandles = preScan !== undefined ? preScan.mayHoldHandles : (handles?.found ?? false);
  run.requestComplete = true;
  run.bodyReadMs = clock() - run.started;
  run.bodyTier = body.tier;
  run.requestBytes = body.length;
  if (run.lane !== null) run.laneReceived = received;

  // 2. Strict JSON parse (Tier A whole parse <= BODY_PARSE_MAX_BYTES; Tier B streaming layout > BODY_PARSE_MAX_BYTES).
  run.admission = "parse";
  const parsedCount = parseCountBodyHeld(run.protocol, received, parseMax, run.lane !== null, preScan);
  if (!parsedCount.ok) {
    return renderError(run, parsedCount.error, "parse");
  }
  if (run.lane !== null && parsedCount.duplicateKeys) {
    return renderError(run, laneDuplicateKey(), "parse");
  }
  const value: JsonObject = parsedCount.value;

  // 3. Routing preference, routing parameters & model target.
  run.admission = "preference";
  const statedProvider = Object.hasOwn(value, "provider");
  const statedRouting = Object.hasOwn(value, "routing");
  if (run.lane !== null && ((statedProvider && run.protocol === "gemini") || statedRouting)) {
    return renderError(run, statedProvider && run.protocol === "gemini" ? laneRoutingInBody() : laneRoutingParamsInBody(), "preference");
  }
  const routed = takeRequestRouting(value, run.request.headers);
  if (!routed.ok) {
    return renderError(run, routingRefused(routed.code, routed.message), "preference");
  }
  // The request's own parameters alone: an API key's stored default names no mode (r21), whatever r20 stored in it.
  const routingParams = resolveRoutingParams(routed.request, snapshot.routing?.policy ?? DEFAULT_ROUTING_POLICY);
  const basePreference = routed.preference;

  run.admission = "parse";
  const geminiPath = run.protocol === "gemini" && run.pathModel !== null ? `/v1beta/models/${run.pathModel}:countTokens` : "";
  const rawTarget = countTarget(run.protocol, geminiPath, value);
  if (rawTarget === undefined) {
    return renderError(run, new ApiError(400, "invalid_protocol_request"), "parse");
  }
  const tagged = takeTags(snapshot, rawTarget, []);
  if (!tagged.ok) {
    return renderError(run, unreadablePreference(tagged.code, tagged.message), "preference");
  }
  const isNitro = tagged.nitro?.[0] === true;
  const model = resolveAnthropicBareModel(snapshot, run.protocol, tagged.model);
  const tag = tagged.tags[0] ?? null;
  run.model = model;
  if (run.protocol !== "gemini" && model !== rawTarget) {
    setMember(value, "model", model);
  }

  // 4. Model scope.
  run.admission = "model_scope";
  const scopeRefused = modelScopeRefusal(key, model);
  if (scopeRefused !== null) {
    return renderError(run, scopeRefused, "model_scope");
  }

  // 5. Lane tool-call handles refusal (including inside Gemini generateContentRequest and Tier B spans).
  const counted = countedValue(run.protocol, value);
  if (run.lane !== null && mayHoldHandles) {
    const holds = parsedCount.whole
      ? handlesInBody(run.protocol, counted).length > 0
      : (() => {
          const member = siteMember(run.protocol);
          const span = member === null ? undefined : parsedCount.layout?.members.find((m) => m.key === member);
          if (member === null || span === undefined) return false;
          return handlesInSpan(run.protocol, member, received, span.valueStart, span.valueEnd).sites.length > 0;
        })();
    if (holds) return renderError(run, laneToolHandlesUnsupported(), "parse");
  }

  // 6. Inspected canonical request & trust gate.
  run.admission = "parse";
  let canonical: CanonicalRequest;
  try {
    canonical = inspectedCountRequest(run.protocol, model, value);
  } catch (error) {
    const apiErr =
      error instanceof ProtocolError
        ? new ApiError(400, "invalid_protocol_request").withMessage(error.message)
        : new ApiError(400, "invalid_protocol_request");
    return renderError(run, apiErr, "parse");
  }
  run.toolCount = canonical.tools.length;

  run.admission = "trust_request";
  let verdict: GateVerdict;
  try {
    verdict = run.deps.gate.inspectRequest({ request: canonical, body: counted }, false);
  } catch (error) {
    if (error instanceof GateCapacity) {
      return renderError(run, gatewayMemoryCapacityError(), "trust_request");
    }
    throw error;
  }
  if (!verdict.ok) {
    run.trustRequestViolations = [verdict.violation];
    run.trustRejected = true;
    return renderError(run, new ApiError(400, "request_trust_policy_rejected"), "trust_request");
  }
  run.trustRequestViolations = [...verdict.violations];

  // 7. Layer preferences & verifiable checks.
  run.admission = "preference";
  const layered = layeredOver(snapshot, key.routing ?? null, key.workspaceId, (tagged.confidential === undefined ? basePreference : basePreference.asConfidential()).withTierOptIn(isNitro ? "nitro" : "none"), model, tag);
  if (!layered.ok) {
    return renderError(run, unreadableDefault(layered.code), "preference");
  }
  const preference = layered.preference;
  run.preferenceFacts = preferenceFacts(preference, layered.sources);
  // No attested upstream counts tokens, and a count holds the whole prompt: it goes to no other provider.
  if (preference.confidential) return renderError(run, confidentialCountRefusal(), "preference");

  if (run.lane?.arrival === "gray_api" && preference.verifiable) {
    return renderError(run, verifiableViaApi(new URL(run.request.url).origin, layered.settingSources.trustedHosts), "preference");
  }
  const upFront = verifiableUpFront(run.lane !== null, snapshot, registeredOf(snapshot), preference, [model], run.protocol, true, clock());
  if (upFront !== null) {
    const upFrontError =
      upFront === "verifiable_routes_unavailable"
        ? verifiableUnavailableError({ model, sources: layered.settingSources.trustedHosts, standardAvailable: false })
        : atEntry(run, unadmitted(upFront).error, layered.settingSources.trustedHosts);
    return renderError(run, upFrontError, "preference");
  }

  // 8. Main Gateway -> Entry native forwarding (count_tokens is never translated).
  const entry = run.deps.entryChat;
  if (run.lane === null && entry !== undefined && !statedProvider && !statedRouting && entryServesNative(snapshot, model, run.protocol)) {
    return forwardToEntry(run, entry, received);
  }

  // 9. The workspace's token-count limit (workspace-limit.ts), then the key rate limit + shard revocation check before
  // routing/policy/upstream (fail-closed). A refused count reaches neither the account shard nor a provider.
  const workspaceRefused = takeWorkspaceCount(key.workspaceId, clock());
  if (workspaceRefused !== null) {
    // Not counted against the key's minute at its end either: a flood refused here makes no account shard call.
    run.rateOpen = false;
    return renderError(run, workspaceRefused, "key_rate");
  }
  run.rateOpen = false;
  const rateRefused = await checkKeyRate(run, snapshot, key, true);
  if (rateRefused !== null) {
    return renderError(run, rateRefused.error, rateRefused.stage);
  }

  // 10. Eligible native routes (no capability filter, no translation).
  run.admission = "routes";
  const now = clock();
  let peerSkipped = false;
  let otherLiveRouteExcluded = false;
  const liveBeforeClient = snapshot.routes.filter((r) => {
    if (!(routeServes(r.expiresAt, now) && r.model === model && r.protocol === run.protocol)) return false;
    if (!tierAdmitted(preference, r) || releaseOutdated(r, now) || !takesTraffic(r, now)) {
      if (laneRoutes(run, r)) otherLiveRouteExcluded = true;
      return false;
    }
    if (laneRoutes(run, r)) return true;
    if (run.lane !== null && r.auth === "lane_relay" && r.lane?.mode === "stack") {
      peerSkipped = true;
      otherLiveRouteExcluded = true;
    }
    return false;
  });
  // B4 (M13): count nativeRoutes BEFORE per-route `accepted_clients` filtering.
  run.nativeRoutesCount = liveBeforeClient.length;
  let clientExcludedCount = 0;
  const live = liveBeforeClient.filter((r) => {
    if (!clientMaySend(run.client.client, r, stackPeersOf(run, r))) {
      if (clientServedByRoute(run.client.client, r)) otherLiveRouteExcluded = true;
      clientExcludedCount += 1;
      // B4 (M13): never record client-policy skips in lane records at all.
      if (run.lane === null) {
        run.skippedRoutes.push({ endpointId: r.endpointId, reason: CLIENT_NOT_ACCEPTED });
      }
      return false;
    }
    return true;
  });
  const clientPolicyExcludedAll = live.length === 0 && clientExcludedCount > 0 && !otherLiveRouteExcluded;
  const admittedOf = (routes: readonly RouteRecord[]) =>
    retainAdmitted(
      preference,
      registeredOf(snapshot),
      routes,
      refsOf,
      trustedRoute({ atLane: run.lane !== null, nowMs: now }, preference.trustedHosts),
      unverifiable(run.lane !== null, laneServes(snapshot, [model], run.protocol, now)),
    );
  // In the lane a refusal must not tell whether a limited route accepts the request's client: conditions that leave none
  // of the routes there were before the client left some out are refused as they are for every client (serve-model.ts
  // `refusedForAll`).
  const judged = run.lane !== null && clientExcludedCount > 0 && !admittedOf(liveBeforeClient).ok ? liveBeforeClient : live;
  if (judged.length > 0) {
    run.routeClass = routeClassOfRoutes(judged);
    run.peerSkippedAll = false;
  } else if (peerSkipped) {
    run.routeClass = "relay_stack";
    run.peerSkippedAll = true;
  }
  const admitted = admittedOf(judged);
  if (!admitted.ok) {
    const admittedError =
      admitted.code === "verifiable_routes_unavailable"
        ? verifiableUnavailableError({ model, sources: layered.settingSources.trustedHosts, standardAvailable: judged.length > 0 })
        : admitted.code === "routing_filter_excluded_all"
          ? routingFilterExcludedError(model, layered.settingSources.filters)
          : atEntry(run, unadmitted(admitted.code, run.lane !== null).error, layered.settingSources.trustedHosts);
    return renderError(run, admittedError, "preference");
  }
  if (admitted.routes.length > 0) run.routeClass = routeClassOfRoutes(admitted.routes);

  const workspaceRegion = snapshot.workspaces[key.workspaceId]?.region ?? "any";
  const inRegion = admitted.routes.filter((r) => regionMatches(workspaceRegion, r.serviceRegion));
  if (inRegion.length > 0) run.routeClass = routeClassOfRoutes(inRegion);
  const billed = billedInputOf(canonical, counted);
  let pricedOut = false;
  const routes: Route[] = [];
  for (const record of inRegion) {
    const priced = generationPriceOf(record.quote, cfg.platformFeeBps, now);
    if (priced === undefined) continue;
    if (!withinMaxPrice(preference.maxPrice, priced.rate, billed)) {
      pricedOut = true;
      continue;
    }
    routes.push({ record, rate: priced.rate });
  }

  if (routes.length === 0) {
    if (pricedOut) {
      return renderError(run, routingMaxPriceExcludedError(model, layered.settingSources.maxPrice), "pricing");
    }
    if (inRegion.length > 0) {
      return renderError(run, new ApiError(503, "supplier_quote_unavailable"), "pricing");
    }
    if (admitted.routes.length > 0) {
      return renderError(run, noProvider(model, laneModel(snapshot, model, run.protocol, true, now)), "region");
    }
    const routed = snapshot.routes.some(
      (r) => takesTraffic(r, now) && !releaseOutdated(r, now) && r.model === model && r.protocol === run.protocol && laneRoutes(run, r),
    );
    const viaEntry = viaEntryOf(run.request.headers) !== null;
    const rules = run.lane !== null && preference.verifiable ? NO_TRANSLATION : translationRules(snapshot, run.lane !== null, viaEntry);
    const upstreams = rules.upstreams(model, run.protocol);
    if (!routed && upstreams !== undefined && upstreams.length > 0) {
      return renderError(run, new ApiError(400, "count_tokens_translation_unsupported"), "routes");
    }
    if (clientPolicyExcludedAll) {
      return renderError(run, new ApiError(400, CLIENT_NOT_ACCEPTED), "routes");
    }
    const withinCeiling = (r: RouteRecord) => {
      const priced = generationPriceOf(r.quote, cfg.platformFeeBps, now);
      return priced !== undefined && withinMaxPrice(preference.maxPrice, priced.rate, billed);
    };
    const pausedServes = (r: RouteRecord, reached: boolean) =>
      reached &&
      tierAdmitted(preference, r) &&
      clientServedByRoute(run.client.client, r) &&
      regionMatches(workspaceRegion, r.serviceRegion) &&
      retainAdmitted(preference, registeredOf(snapshot), [r], refsOf, trustedRoute({ atLane: run.lane !== null, nowMs: now }, preference.trustedHosts), unverifiable(run.lane !== null, false)).ok &&
      withinCeiling(r);
    return renderError(run, unrouted(snapshot, canonical, run.protocol, now, false, NO_TRANSLATION, preference, cfg.laneVideoV25Wire, { scope: key.models, feeBps: cfg.platformFeeBps }, undefined, pausedServes), "routes");
  }

  // 11. Main Gateway tool-call ID resolution.
  let issuedRoutes: ReadonlySet<string> | null = null;
  if (run.lane === null && mayHoldHandles && run.io.toolCallIds !== null) {
    run.admission = "tool_ids";
    const toolRefused = await resolveToolIds(run, snapshot, key, counted, canonical, body, received, {
      whole: parsedCount.whole,
      layout: parsedCount.layout,
      collapsed: parsedCount.collapsed,
    });
    if (toolRefused !== null) {
      return renderError(run, toolRefused, "tool_ids");
    }
    if (preference.affinityAllowed()) {
      issuedRoutes = await issuerRoutes(run, routes);
    }
  }

  // 12. Failover loop (count_tokens.rs:259-364). `index` numbers the attempts sent; `spent` counts those the attempt cap
  // bounds: an API without a token count is no failed count. Each route is asked once; when none is left, one whose
  // failure may not come twice (`countAgain`) is asked again after a short wait, the one that failed longest ago first.
  // Often only one of a model's routes counts: on 2026-12-12 and 13 it answered a retry within a second, and the count
  // had ended 502 with nothing else to ask.
  const deadline = clock() + Math.min(cfg.nonStreamTotalMs, COUNT_MAX_DEADLINE_MS);
  const maxAttempts = Math.min(COUNT_MAX_ATTEMPTS, Math.max(1, cfg.retryMaxAttempts));
  const attempted = new Set<string>();
  const repeatedConnect = new Set<string>();
  let failedOwner: string | null = null;
  let onlyOperator: string | null = null;
  admitCounts(run, snapshot, routes);
  let repeat: Route | null = null;
  const again: Route[] = [];
  let index = 0;
  let spent = 0;
  let oversized: ApiError | null = null;
  let uncounted = 0;
  let failed = false;

  while (spent < maxAttempts) {
    if (run.presence.gone) {
      return renderError(run, new ApiError(499, "client_cancelled"), "routes");
    }
    if (clock() >= deadline) break;
    let route: Route | null;
    if (repeat !== null) {
      route = repeat;
      repeat = null;
    } else {
      route = await nextRoute(run, snapshot, routes, preference, issuedRoutes, attempted, failedOwner, preference.allowsOtherOperators() ? null : onlyOperator);
      if (run.presence.gone) {
        return renderError(run, new ApiError(499, "client_cancelled"), "routes");
      }
      if (route === null) {
        const failedRoute = again.shift();
        if (failedRoute === undefined) break;
        await sleepMs(run, Math.min(COUNT_REPEAT_WAIT_MS, Math.max(0, deadline - clock())));
        if (run.presence.gone) {
          return renderError(run, new ApiError(499, "client_cancelled"), "routes");
        }
        if (clock() >= deadline) break;
        route = failedRoute;
      }
    }
    attempted.add(route.record.endpointId);
    if (!countable(run, snapshot, route) || !stillLive(route, clock())) continue;

    const result = await runRoute(run, {
      route,
      model,
      value,
      received,
      whole: parsedCount.whole,
      layout: parsedCount.layout,
      collapsed: parsedCount.collapsed,
      statedProvider,
      statedRouting,
      preference,
      deadline,
      attemptIndex: index,
      repeatedConnect: repeatedConnect.has(route.record.endpointId),
    });

    if (result.kind === "pass") continue;
    if (result.kind === "oversized") {
      oversized ??= result.error;
      continue;
    }
    if (result.kind === "stop") {
      return renderError(run, result.error, result.stage);
    }
    onlyOperator ??= route.record.operator;
    index += 1;
    if (result.kind === "uncounted") {
      uncounted += 1;
      continue;
    }
    spent += 1;

    if (result.kind === "answered") {
      return renderSuccess(run, result.counts);
    }
    if (result.kind === "rejected") {
      return renderError(run, new ApiError(400, "count_tokens_request_rejected"), "routes");
    }
    failed = true;
    if (result.kind === "connect" && !repeatedConnect.has(route.record.endpointId)) {
      repeatedConnect.add(route.record.endpointId);
      repeat = route;
    } else {
      failedOwner = route.record.operator;
      if (result.kind === "connect" || result.again) again.push(route);
    }
  }

  if (run.presence.gone) {
    return renderError(run, new ApiError(499, "client_cancelled"), "routes");
  }
  if (index === 0 && oversized !== null) return renderError(run, oversized, "routes");
  // Every route asked has no token count, which the provider standard leaves optional: the model cannot be counted, and
  // asking again changes nothing. A route that counts and failed makes it the 503 that says when to retry.
  if (uncounted > 0 && !failed) {
    return renderError(run, new ApiError(400, "count_tokens_unsupported"), "routes");
  }
  if (run.attempts.length === 0) {
    const deadlineHit = clock() >= deadline;
    if (deadlineHit) {
      for (const r of routes) {
        if (!attempted.has(r.record.endpointId)) {
          skipRoute(run, r, "deadline_exceeded");
        }
      }
    }
    // Filter with `omitClientNotAccepted: true` so `reason` and the `laneSafeLog`-filtered `skipped` payload agree.
    const skipped = summarizeCountTokenSkips(run.skippedRoutes, true);
    const skipKeys = Object.keys(skipped);
    const reason =
      deadlineHit && skipKeys.every((k) => k === "deadline_exceeded")
        ? "deadline_exceeded"
        : skipKeys.length > 0
          ? "routes_skipped"
          : "no_route";
    emitStructuredLog(
        laneSafeLog({
          level: "warn",
          event: "count_tokens_no_attempt_refusal",
          request_id: run.requestId,
          code: "count_tokens_unavailable",
          reason,
          candidates: routes.length,
          skipped,
        }), { stream: "warn" });
  }
  return renderError(run, countUnavailable(), "routes");
}

function closedFromRanking(ranking: Awaited<ReturnType<typeof rankDetailed>>): Route[] {
  const closedIds = new Set(
    ranking.result.evidence
      .filter((e) => e.stage === "normal" && e.reasons.length === 0)
      .map((e) => e.endpointId),
  );
  return ranking.ordered.filter((r) => closedIds.has(r.record.endpointId));
}

function dueFromRanking(remaining: readonly Route[], ranking: Awaited<ReturnType<typeof rankDetailed>>): Route[] {
  const dueIds = new Set(
    ranking.result.evidence
      .filter((e) => e.reasons.includes("recovery_probe_due"))
      .map((e) => e.endpointId),
  );
  return remaining.filter((r) => dueIds.has(r.record.endpointId));
}

export async function nextRoute(
  run: CountRunCore,
  snapshot: GatewaySnapshot,
  routes: readonly Route[],
  preference: Preference,
  issuedRoutes: ReadonlySet<string> | null,
  attempted: ReadonlySet<string>,
  avoidOwner: string | null,
  onlyOperator: string | null,
): Promise<Route | null> {
  const now = run.deps.clock();
  const remaining = routes.filter((r) => countable(run, snapshot, r) && stillLive(r, now) && !attempted.has(r.record.endpointId) && (onlyOperator === null || r.record.operator === onlyOperator));
  if (remaining.length === 0) return null;
  const rests = await shardRestView(run.deps.shardRests, remaining, false, now, run.deps.cfg.endpointReportMs, snapshot.version, run.rankRegionOf);
  // Prefer routes whose `stream: false` circuit is closed and not resting without leasing probes (`probe = false`).
  // Because `count_tokens` never mutates circuits or acquires endpoint permits, and mainstream `stream: true`
  // completions never clear a separate `stream: false` circuit, fall back cleanly when no `stream: false` route is
  // closed: prefer `stream: true`-closed routes first, then due/trial routes, then all `remaining` routes so
  // `nextRoute` never returns `null` while eligible routes remain.
  const ranking = await rankDetailed(snapshot, remaining, run.requestId, now, rests, false, false, run.rankRegionOf);
  let pool: readonly Route[] = closedFromRanking(ranking);
  if (pool.length === 0) {
    const streamRests = await shardRestView(run.deps.shardRests, remaining, true, now, run.deps.cfg.endpointReportMs, snapshot.version, run.rankRegionOf);
    const streamRanking = await rankDetailed(snapshot, remaining, run.requestId, now, streamRests, true, false, run.rankRegionOf);
    pool = closedFromRanking(streamRanking);
    if (pool.length === 0) {
      const due = dueFromRanking(remaining, ranking);
      if (due.length > 0) pool = due;
      else if (ranking.ordered.length > 0) pool = ranking.ordered;
      else {
        const streamDue = dueFromRanking(remaining, streamRanking);
        if (streamDue.length > 0) pool = streamDue;
        else if (streamRanking.ordered.length > 0) pool = streamRanking.ordered;
        else pool = remaining;
      }
    }
  }
  if (preference.order.length > 0) {
    const sorted = [...pool].sort((a, b) => {
      const pa = preference.position(providerRef(a.record.operator, a.record.endpointId), supplierRef(a.record.operator)) ?? Number.MAX_SAFE_INTEGER;
      const pb = preference.position(providerRef(b.record.operator, b.record.endpointId), supplierRef(b.record.operator)) ?? Number.MAX_SAFE_INTEGER;
      return pa - pb;
    });
    return sorted[0] ?? null;
  }
  if (issuedRoutes !== null) {
    // The tool-call issuer takes the head among the selected pool, as admission's plan gives it (plan-order.ts
    // `issuerTarget`; r17 removed the reliability pin, `pinHolds`).
    const pinned = pool.find((r) => issuedRoutes.has(r.record.endpointId));
    if (pinned !== undefined) return pinned;
  }
  if (avoidOwner !== null) {
    const other = pool.find((r) => r.record.operator !== avoidOwner);
    if (other !== undefined) return other;
  }
  return pool[0] ?? null;
}

export async function forwardToEntry(run: CountRunCore, entry: EntryChatForward, received: Uint8Array): Promise<Response> {
  const url = new URL(run.request.url);
  const target = new URL(`${url.pathname}${url.search}`, entry.origin);
  const headers = forwardedRequestHeaders(run.request.headers);
  let answer: Response;
  try {
    headers.set(
      API_FORWARD_HEADER,
      await entry.mark({ method: run.request.method, host: target.host, pathAndQuery: `${target.pathname}${target.search}` }, run.deps.clock()),
    );
    // Not followed (`redirect: "manual"`), and ended with the client's request (docs/cloudflare-native.md 5.6).
    answer = await entry.fetch(new Request(target, { method: run.request.method, headers, body: received, redirect: "manual", signal: run.request.signal }));
  } catch (error) {
    emitStructuredLog({ level: "error", event: "lane_entry_unreachable", request_id: run.requestId, ...failureNames(error) }, { stream: "error" });
    return renderError(run, entryUnreachable(), "preference");
  }
  if (!entryAnswerUsable(answer)) {
    await answer.body?.cancel().catch(() => undefined);
    emitStructuredLog({ level: "error", event: "lane_entry_unreachable", request_id: run.requestId, status: answer.status }, { stream: "error" });
    return renderError(run, entryUnreachable(), "preference");
  }
  run.forwarded = true;
  run.rateOpen = false;
  if (answer.status < 200 || answer.status >= 300) {
    emitStructuredLog({ level: "warn", event: "count_tokens_forwarded_to_entry", request_id: run.requestId, status: answer.status }, { stream: "warn" });
  }
  return forwardedAnswer(answer, () => run.releaseLoad());
}
