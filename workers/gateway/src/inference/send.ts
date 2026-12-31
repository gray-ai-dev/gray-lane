/**
 * Opening and sending an attempt (`InferenceRun`, inference.ts): its permit, plan and body checks, the lane relay's or
 * the stack's part, the upstream body it is sent and the request to the upstream, egress or the peer.
 */
import { AttemptTiming } from "../timing.ts";
import type { BlockLease } from "@gray/endpoint";
import { ApiError, ERROR_BODY_WAIT_MS, type Next, bareOutcome, classify, headerReader, stopOfSkip, upstreamUnavailable } from "@gray/errors";
import { Overlay, geminiOperationUrl } from "@gray/protocol";
import { bodyTooLarge, egressBodyTooLarge } from "../body.ts";
import { openCredential } from "../crypto.ts";
import { Dispatcher } from "../dispatcher.ts";
import { probeSent, releasePermit } from "../endpoints.ts";
import { STACK_BODY_MAX_BYTES, VM_BODY_LIMIT_SOURCE, gatewayMemoryCapacityError } from "../lane/body-limits.ts";
import { warnSlowBridgePreWork } from "../lane/bridge-budgets.ts";
import {
  decideAttestedUpstream,
  type AttestedPinState,
  type AttestedProtocolMode,
  type AttestedUpstreamState,
  type AttestedVerificationMode,
} from "@gray/lane-wire";
import { ATTESTED_LEAF_HEADER, EGRESS_HEADER, EGRESS_OWN_HEADER, type EgressOwnAnswer, LANE_CODES, bodyHashOf, egressHeader, egressOwnAnswer, egressRefused, egressSentNothing, forwardedStream, isAttestedRequiredRoute, laneDuplicateKey, laneSafeLog, laneUpstreamOf, officialUpstream, receiptDraft, stripAttestedResponseHeaders } from "../lane/hooks.ts";
import { attestedMode, confidentialAnswerRefused, confidentialSendRefusal, confidentialUnavailable, toldAfter } from "../confidential.ts";
import { CACHE_SCOPE_ECHO_MISMATCH, CACHE_SCOPE_HEADER, deriveCacheScope, stripCacheScopeHeaders, verifyCacheScopeEcho } from "../lane/cache-scope.ts";
import { type ExpandZeroRetentionResult, ExpandedBodyTooLargeError } from "../lane/responses-continuation.ts";
import type { LaneReceiptDraft } from "../lane/types.ts";
import { newLaneReceiptId } from "../lane/run-common.ts";
import { consumePermit } from "../route-admission.ts";
import type { Route } from "../routes.ts";
import type { Selection } from "../sinks.ts";
import { type BodyEdits, UPSTREAM_BODY_CHUNK_BYTES, type UpstreamBody, heldBody, releasedAtEnd, sendable, storedBody, upstreamHeaders } from "../upstream.ts";
import { abandonLease, attemptBound, classifyContext, endAttempt, endLeft, failAttempt, gates, inSessionNow, issuerOf, laneCompositionRefused, noteAgentRefusal, noteFollowed, noteUnanswered, overlayFor, passRoute, startEvidence } from "./attempt.ts";
import { type BodyLimitsRun, bodyEdits, laneForwardedFor, overVmLimit } from "./body-limits.ts";
import { laneAttempt, laneCodexBuffered, laneOutcomeFor, lanePolicyStep, reportLaneNotSent } from "./lane-attempt.ts";
import { peerReportsStream } from "../lane/peer-model.ts";
import { errorBody, unsentOutcome } from "./settle-pure.ts";
import { peerCall, peerFailed, sendPeer, stackAttemptPlan, stackPlan, stackTap } from "./stack-peer.ts";
import { laneEndpointKey, laneEndpointRoute, stackRoute } from "./stack-routes.ts";
import { BEDROCK_COMMITMENT_UNAVAILABLE, BEDROCK_LANE_ONLY, BEDROCK_RECEIPT_NAMES_MODEL, BEDROCK_REQUEST_UNSUPPORTED, bedrockAnswer, bedrockError, bedrockForwarded, bedrockHeaders, bedrockRoute, bedrockUrl, receiptNames } from "../lane/bedrock/route.ts";
import { answerLimit } from "./answer.ts";
import { emitStructuredLog } from "@gray/config/wide-log";
import type { Acquired, Answered, Attempt, AttemptAttested, AttemptFides, Dispatch, Prepared, SendResult, Stopped } from "./types.ts";
import { FIDES_ANSWER_OUTCOME, FIDES_PREPARE_SKIP, FIDES_SPKI_HEADER, type FidesPrepared } from "../lane/fides-upstream.ts";
import type { LaneFidesUpstreams } from "../lane/types.ts";
import { activateZdrFallback, laneVmBodyLimit, laneZdrExpansionFor } from "./zdr.ts";
import { openLaneSent, resetLaneSent } from "./lane-receipt.ts";
import { spoolOpener } from "./request-body.ts";

/** What send.ts needs of the run beyond its state: the steps of other sections it calls. */
export interface SendRun extends BodyLimitsRun {}

/**
 * Opens the attempt on what it acquired, sends it, and closes it if it failed: `continue` for the next
 * attempt, or the answer, or why the request stops.
 */
export async function openAttempt(run: SendRun, d: Dispatcher, o: Dispatch, prepared: Prepared, acquired: Acquired, next: Next, selection: Selection, backoffMs: number | null, answerDeadline: number, retest: BlockLease | null): Promise<Answered | Stopped | { readonly kind: "continue" }> {
  const { clock } = run.deps;
  const { route, permit, group, ranked, estimate } = acquired;
  if (!consumePermit(run, run.routing.snapshot, route, permit, clock())) {
    if (retest !== null) gates(run).drop(retest);
    run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
    passRoute(run, d, route, "route_inactive");
    if (selection === "same_route") d.stallRepeat(route, stopOfSkip("route_inactive"));
    return { kind: "continue" };
  }
  let activePrepared = prepared;
  if (run.facts.mixedPool !== null) {
    const state = run.facts.mixedPool.stateFor(route.record.protocol);
    if (state !== null) {
      run.facts.mixedPool.activateForAttempt(run, state);
      activePrepared = state.prepared;
    }
  }
  // The second gate of confidential serving (confidential.ts), for every kind of route and before a peer, a relay's
  // account or a key is used: the view already left the others out, and this holds without it.
  if (run.routing.preference.confidential) {
    const takesFides = takesFidesPath({ lane: run.lane !== null, relayPicked: false, stackPlan: stackRoute(run, route.record), auth: route.record.auth, endpointId: route.record.endpointId, fides: run.lane?.fidesUpstreams });
    const refused = confidentialSendRefusal({ takesFides, route: route.record, protocolMode: run.facts.translation !== null ? "translated" : "native" });
    if (refused !== null) {
      if (retest !== null) gates(run).drop(retest);
      run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
      passRoute(run, d, route, refused);
      if (selection === "same_route") d.stallRepeat(route, stopOfSkip(refused));
      return { kind: "continue" };
    }
  }
  // Compute zero-retention continuation expansion up front so stable affinity IDs are ready
  // before scheduler picks (`laneAttempt`) and peer/stack dispatch.
  let directZdrExpansion: ExpandZeroRetentionResult | null = null;
  if (run.facts.translation !== null) {
    directZdrExpansion = run.zdr.laneTranslatedExpansion;
  } else if (!stackRoute(run, route.record)) {
    try {
      directZdrExpansion = laneZdrExpansionFor(run, route.record, o.parsed.value);
    } catch (error) {
      if (error instanceof ExpandedBodyTooLargeError) {
        if (retest !== null) gates(run).drop(retest);
        run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
        const label = overVmLimit(run, activePrepared.protocol, error.limitBytes);
        passRoute(run, d, route, label);
        if (selection === "same_route") d.stallRepeat(route, stopOfSkip(label));
        return { kind: "continue" };
      }
      throw error;
    }
  }
  // S23: a stack relay's route has no scheduler pick and no sealed credential: the relay's container
  // picks its own account, and an entry's attempt is one call to it over the peer hop. A route it cannot
  // be made for (no usable peer, a body the hop cannot carry) is passed over unsent.
  const stackPlan = stackRoute(run, route.record) ? stackAttemptPlan(run, route, o) : null;
  if (stackPlan !== null && !stackPlan.ok) {
    if (retest !== null) gates(run).drop(retest);
    run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
    // A body too large for the stack is the request's to change, as at admission (`overRequestLimit`), not a route
    // that cannot be made now: its pass weighs as any other route's too small for the body (`Tried.skipped`).
    const label =
      stackPlan.code === "body_over_stack_limit"
        ? overVmLimit(run, activePrepared.protocol, stackPlan.limitBytes ?? STACK_BODY_MAX_BYTES, stackPlan.actualBytes)
        : `lane_stack_unavailable:${stackPlan.code}`;
    passRoute(run, d, route, label);
    // The repeat of a route that failed, which cannot be made now (an entry's peer left usable only by a re-pin in
    // the background, L5), keeps only itself from the attempt, as a repeat the dispatcher could not acquire does: a
    // stack route has no account pool, so its pass alone would leave it the repeat chosen again, after a backoff and a
    // permit each time, until the request's deadline (F14).
    if (selection === "same_route") d.stallRepeat(route, stopOfSkip(label));
    return { kind: "continue" };
  }
  // A lane relay has no Gray-sealed credential to open: its account and its auth headers come from
  // the relay itself (design v2 §C.6, B2). The main lane's `master`/`openCredential` is skipped for
  // it, because `master: () => null` in the lane would otherwise pass every lane route over as
  // `route_inactive` before anything was sent.
  const needsLanePick = run.lane !== null && route.record.auth === "lane_relay" && stackPlan === null;
  if (needsLanePick && run.presence.gone) {
    if (retest !== null) gates(run).drop(retest);
    run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
    return { kind: "stopped", stop: "client_left" };
  }
  const pickStart = needsLanePick ? clock() : 0;
  const lanePick = needsLanePick ? await laneAttempt(run, route, o, activePrepared, d.tried.attempts) : null;
  if (lanePick !== null && run.log.attempts.length === 0) {
    const pickMs = Math.max(0, clock() - pickStart);
    run.admitting.bridgePickMs += pickMs;
    run.admitting.bridgePreExtraMs += pickMs;
  }
  if (lanePick !== null && !lanePick.ok) {
    // No account: the relay's scheduler said so, its pool answered with a wait, or its credential
    // store refused the account. The route is passed over like one that cannot serve; when every
    // route is, the request ends 503 (the body is unchanged). D111(d): the cause stays on the
    // skipped-route record, which the request's wide event carries (`routing_skipped`).
    // A re-test lease it took goes back: nothing reached the vendor.
    if (retest !== null) gates(run).drop(retest);
    run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
    if (run.presence.gone) return { kind: "stopped", stop: "client_left" };
    passRoute(run, d, route, `lane_account_unavailable:${lanePick.code}`);
    return { kind: "continue" };
  }
  const lanePicked = lanePick?.attempt ?? null;
  if (lanePicked !== null && run.presence.gone) {
    reportLaneNotSent(run, lanePicked.relayId, lanePicked.accountId, lanePicked.requestRef);
    if (retest !== null) gates(run).drop(retest);
    run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
    return { kind: "stopped", stop: "client_left" };
  }
  const attestedUpstreams = run.lane?.attestedUpstreams;
  if (run.lane === null && route.record.attestedUpstream === true) {
    if (retest !== null) gates(run).drop(retest);
    run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
    passRoute(run, d, route, "route_anchors_unverified");
    if (selection === "same_route") d.stallRepeat(route, stopOfSkip("route_anchors_unverified"));
    return { kind: "continue" };
  }
  if (
    run.lane !== null &&
    lanePicked === null &&
    stackPlan === null &&
    !(route.record.attestedUpstream === true && run.facts.translation !== null) &&
    attestedUpstreams?.ensureAnchorsLoaded !== undefined &&
    !attestedUpstreams.anchorsLoaded?.()
  ) {
    await attestedUpstreams.ensureAnchorsLoaded(Math.min(5_000, Math.max(0, answerDeadline - clock())));
    if (run.presence.gone) {
      if (retest !== null) gates(run).drop(retest);
      run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
      return { kind: "stopped", stop: "client_left" };
    }
  }
  // A route on a fides anchor's host goes only through the fides path (fides-forward.ts), never through a peer or a
  // relay; without the fides side on this entry it falls to the c8s check below, which passes such a host over.
  const fidesUpstreams = run.lane?.fidesUpstreams;
  const isFidesRoute = takesFidesPath({ lane: run.lane !== null, relayPicked: lanePicked !== null, stackPlan: stackPlan !== null, auth: route.record.auth, endpointId: route.record.endpointId, fides: fidesUpstreams });
  let fidesAttempt: AttemptFides | undefined;
  let fidesFetch: ((input: string, init: RequestInit) => Promise<Response>) | undefined;
  if (isFidesRoute && fidesUpstreams !== undefined) {
    const mode = attestedMode(run.routing.preference);
    if (run.facts.translation !== null && decideAttestedUpstream(mode, "attested", "translated", "verified_fresh", "matched").outcome !== "allow_verified_receipt") {
      if (retest !== null) gates(run).drop(retest);
      run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
      return {
        kind: "stopped",
        stop: null,
        error: new ApiError(400, "wrong_api_for_model").withMessage(
          "Attested upstream routes require the model's native API and cannot be reached through protocol translation.",
        ),
      };
    }
    // A route that cannot carry this request is passed over, so another route can serve it: a fides upstream speaks
    // Chat alone, and its salt needs the entry's k_scope and the caller's workspace.
    const fidesUnfit =
      activePrepared.protocol !== "open_ai_chat"
        ? "attested_refuse_translation_unsupported"
        : run.lane!.state.cacheScopeKey?.length !== 32 || typeof run.caller.key?.workspaceId !== "string" || run.caller.key.workspaceId.length === 0
          ? "attested_cache_scope_unavailable"
          : null;
    if (fidesUnfit !== null) {
      if (retest !== null) gates(run).drop(retest);
      run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
      passRoute(run, d, route, fidesUnfit);
      if (selection === "same_route") d.stallRepeat(route, stopOfSkip(fidesUnfit));
      return { kind: "continue" };
    }
    // The window is judged at the send (ruled 2026-12-24T16:38Z): with no machine pinned now, nothing goes.
    const fidesPrepared = fidesUpstreams.prepareFides(route.record.endpointId, route.record.upstreamModel);
    if (!fidesPrepared.ok) {
      if (retest !== null) gates(run).drop(retest);
      run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
      const label = FIDES_PREPARE_SKIP[fidesPrepared.reason];
      passRoute(run, d, route, label);
      if (selection === "same_route") d.stallRepeat(route, stopOfSkip(label));
      return { kind: "continue" };
    }
    const opened = fidesAttemptOf(fidesUpstreams, mode, fidesPrepared.prepared, clock);
    fidesAttempt = opened.attempt;
    fidesFetch = opened.fetch;
  }
  const isAttestedRoute =
    run.lane !== null &&
    lanePicked === null &&
    stackPlan === null &&
    !isFidesRoute &&
    isAttestedRequiredRoute(route.record, attestedUpstreams);
  let attestedAttempt: AttemptAttested | undefined;
  let attestedFetch: ((input: string, init: RequestInit) => Promise<Response>) | undefined;
  if (isAttestedRoute) {
    const mode: AttestedVerificationMode = attestedMode(run.routing.preference);
    const protocolMode: AttestedProtocolMode = run.facts.translation !== null ? "translated" : "native";
    if (protocolMode === "translated") {
      const translatedDecision = decideAttestedUpstream(mode, "attested", "translated", "verified_fresh", "matched");
      if (translatedDecision.outcome !== "allow_verified_receipt") {
        if (retest !== null) gates(run).drop(retest);
        run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
        return {
          kind: "stopped",
          stop: null,
          error: new ApiError(400, "wrong_api_for_model").withMessage(
            "Attested upstream routes require the model's native API and cannot be reached through protocol translation.",
          ),
        };
      }
    }
    if (attestedUpstreams === undefined || !attestedUpstreams.isAttestedRoute(route.record)) {
      if (retest !== null) gates(run).drop(retest);
      run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
      passRoute(run, d, route, "route_anchors_unverified");
      if (selection === "same_route") d.stallRepeat(route, stopOfSkip("route_anchors_unverified"));
      return { kind: "continue" };
    }
    if (run.presence.gone) {
      if (retest !== null) gates(run).drop(retest);
      run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
      return { kind: "stopped", stop: "client_left" };
    }
    const prepareStart = clock();
    const preparedAttested = await attestedUpstreams.prepareAttempt(
      route.record,
      route.record.upstreamModel,
      Math.max(0, answerDeadline - clock()),
    );
    if (run.log.attempts.length === 0) run.admitting.bridgePreExtraMs += Math.max(0, clock() - prepareStart);
    if (run.presence.gone) {
      if (retest !== null) gates(run).drop(retest);
      run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
      return { kind: "stopped", stop: "client_left" };
    }
    const preDecision = decideAttestedUpstream(
      mode,
      "attested",
      protocolMode,
      preparedAttested.state,
      preparedAttested.pinState,
    );
    if (preDecision.outcome !== "allow_verified_receipt" || preparedAttested.pinState !== "matched") {
      if (retest !== null) gates(run).drop(retest);
      run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
      const label = `attested_${preDecision.outcome}`;
      passRoute(run, d, route, label);
      if (selection === "same_route") d.stallRepeat(route, stopOfSkip(label));
      return { kind: "continue" };
    }
    const cacheScopeKey = run.lane!.state.cacheScopeKey;
    const workspaceId = run.caller.key?.workspaceId;
    if (
      cacheScopeKey === undefined ||
      cacheScopeKey.length !== 32 ||
      typeof workspaceId !== "string" ||
      workspaceId.length === 0 ||
      preparedAttested.upstreamId.length === 0
    ) {
      if (retest !== null) gates(run).drop(retest);
      run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
      const label = "attested_cache_scope_unavailable";
      passRoute(run, d, route, label);
      if (selection === "same_route") d.stallRepeat(route, stopOfSkip(label));
      return { kind: "continue" };
    }
    const cacheScope = deriveCacheScope(cacheScopeKey, preparedAttested.upstreamId, workspaceId);
    attestedFetch = preparedAttested.fetch;
    attestedAttempt = {
      mode,
      upstreamId: preparedAttested.upstreamId,
      pinnedLeaf: preparedAttested.pinnedLeaf,
      sessionId: preparedAttested.sessionId,
      validFromMs: preparedAttested.validFromMs,
      validUntilMs: preparedAttested.validUntilMs,
      withdrawn: preparedAttested.withdrawn,
      cacheScope,
    };
  }
  // An entry's endpoint route (docs/design/lane-provider-routes.md section 5): the provider's key from the entry's
  // memory, or one `endpoint.credential` call within the attempt's budget; none in time passes the route over below.
  // A lane without the entry's table (a relay stack VM) opens no key: its `master` is null, so the route is passed over.
  const laneEndpoint = laneEndpointRoute(run, route.record) ? run.lane!.endpointFetch : undefined;
  // An Amazon Bedrock route is the entry's alone (the Bedrock design adjustments, section 3 item 9; F21): only the entry
  // runs its Converse adapter, and on main the API Worker serves no client's model request (410 `served_at_lane`).
  // Met anywhere else (the API Worker's own run of the console's model check, a relay stack VM), it is passed over here,
  // before its key is opened, so the key is never opened outside the entry for a request.
  if (bedrockRoute(route.record) && (laneEndpoint === undefined || lanePicked !== null || stackPlan !== null)) {
    if (retest !== null) gates(run).drop(retest);
    run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
    if (run.presence.gone) return { kind: "stopped", stop: "client_left" };
    passRoute(run, d, route, BEDROCK_LANE_ONLY);
    return { kind: "continue" };
  }
  // The lane's attempt carries no supplier credential at all (`upstreamHeaders` refuses a lane route
  // rather than send one); the empty string keeps the attempt's shape and is never read for it.
  let credential: string | null;
  if (lanePicked !== null || stackPlan !== null) {
    credential = "";
  } else if (attestedFetch !== undefined || fidesFetch !== undefined || laneEndpoint !== undefined) {
    if (run.presence.gone) {
      if (retest !== null) gates(run).drop(retest);
      run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
      return { kind: "stopped", stop: "client_left" };
    }
    const keyStart = clock();
    credential = await laneEndpointKey(run, route.record, answerDeadline);
    if (run.log.attempts.length === 0) run.admitting.bridgePreExtraMs += Math.max(0, clock() - keyStart);
    if (run.presence.gone) {
      if (retest !== null) gates(run).drop(retest);
      run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
      return { kind: "stopped", stop: "client_left" };
    }
  } else {
    const master = await run.deps.master();
    credential = master === null ? null : await openCredential(master, route.record.endpointId, route.record.credential);
  }
  if (credential === null) {
    // A credential the gateway cannot open is the gateway's fault: no upstream is asked, and the route
    // is passed over like one that cannot serve. A re-test lease it took goes back.
    if (retest !== null) gates(run).drop(retest);
    run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, permit, unsentOutcome(permit), false));
    passRoute(run, d, route, "route_inactive");
    return { kind: "continue" };
  }
  // The attempt is about to go: whether it follows a refusal is what its bound reads (`going`, then `attempt_bound`).
  d.going(next);
  const bound = attemptBound(run, d, route, answerDeadline, retest);
  const index = d.tried.attempts;
  if (index === 0 && run.admitting.planProbe === null) {
    // Without a probe the plan leased for its head (docs/utility-routing.md "Evidence"): a probe permit the shard grants
    // the first attempt names the probe endpoint, and when every candidate was open and the plan put no probe first, the
    // shard's permit says why the head went first. Never a failover's attempt.
    const probePermit = permit.probeId !== null && permit.trial !== true;
    if (probePermit) run.admitting.recoveryProbeEndpoint = route.record.endpointId;
    if (run.admitting.planAllOpen && permit.probeId !== null) run.admitting.headReason = probePermit ? "recovery_probe" : "recovery_trial";
  }
  d.sent(route, next);
  if (next !== "none") noteFollowed(run, next, backoffMs);
  const attemptZdrExpansion = stackPlan !== null && stackPlan.ok ? (stackPlan.expansion ?? undefined) : (directZdrExpansion ?? undefined);
  const startedAt = clock();
  const attempt: Attempt = {
    route,
    index,
    permit,
    startedAt,
    timing: new AttemptTiming(startedAt),
    controller: new AbortController(),
    credential,
    issuer: null,
    status: null,
    ended: false,
    next,
    selection,
    // A recovery probe's or trial's permit is in no session: its root counts its measure outside every one.
    inSession: permit.probeId === null && inSessionNow(run, route),
    committed: false,
    backoffMs,
    retest,
    ...(lanePicked === null ? {} : { lane: lanePicked }),
    group,
    ranked,
    ...(estimate === undefined ? {} : { estimate }),
    ...(fidesFetch !== undefined
      ? { endpoint: { fetch: fidesFetch } }
      : attestedFetch !== undefined
        ? { endpoint: { fetch: attestedFetch } }
        : laneEndpoint === undefined
          ? {}
          : { endpoint: { fetch: laneEndpoint(route.record) } }),
    ...(attestedAttempt === undefined ? {} : { attested: attestedAttempt }),
    ...(fidesAttempt === undefined ? {} : { fides: fidesAttempt }),
    ...(attemptZdrExpansion === undefined ? {} : { zdrExpansion: attemptZdrExpansion }),
  };
  // F2 D72: the receipt id, forwarded draft, receipt kind and `laneSent` state this attempt may replace, kept
  // so a pre-connect egress failure (or an unsent peer attempt with no envelope) can restore them cleanly.
  const laneBefore = { receiptId: run.receipt.laneReceiptId, forwardedDraft: run.receipt.laneForwardedDraft, forwardedReceipt: run.receipt.lastForwardedReceipt, laneSentOpen: run.receipt.laneSentOpen };
  if (stackPlan !== null && stackPlan.ok) attempt.peer = peerCall(run, stackPlan, attempt, o);
  attempt.evidence = startEvidence(run, route, o.canonical);
  run.admitting.current = attempt;
  run.facts.toolIds?.startAttempt();
  // A later attempt's record never says what an earlier one's answer carried or which model it named.
  run.facts.responseReasoning = null;
  run.facts.responseModel = null;
  attempt.issuer = await issuerOf(run, route.record, credential);
  if (run.lane !== null && !run.admitting.bridgePreWarned) {
    warnSlowBridgePreWork(run.requestId, run.budget.preSpent() + run.admitting.bridgePreExtraMs, "admitted", {
      acquireMs: run.admitting.bridgeAcquireMs,
      pickMs: run.admitting.bridgePickMs,
    });
    run.admitting.bridgePreWarned = true;
  }
  const attemptUntil = attempt.peer !== undefined ? answerDeadline : (bound ?? answerDeadline);
  const peerBound = attempt.peer !== undefined ? bound : null;
  let result = await send(run, o, activePrepared, attempt, attemptUntil, peerBound, answerDeadline);
  /** The attempt's bound as it moved with its start (`send`). */
  const moved = (at: number): number => Math.min(answerDeadline, at + (attempt.composedMs ?? 0));
  let prefetchedStatusBody: Uint8Array | null = null;
  if (!run.zdr.zdrFallbackUsed && !run.answer.headersSent && !run.presence.gone && attempt.zdrExpansion !== undefined) {
    let fallbackStatus: number | null = null;
    let fallbackBody: Uint8Array | null = null;
    if (result.kind === "peer" && result.outcome.kind === "vendor_error") {
      fallbackStatus = result.outcome.status;
      fallbackBody = result.outcome.body;
    } else if (
      result.kind === "status" &&
      attempt.lane !== undefined &&
      result.response.status === 400 &&
      (attempt.zdrExpansion.includeEncryptedReasoningAdded || attempt.zdrExpansion.replayedEncryptedReasoning)
    ) {
      fallbackStatus = result.response.status;
      prefetchedStatusBody = await errorBody(result.response, Math.min(answerDeadline, clock() + ERROR_BODY_WAIT_MS), clock);
      fallbackBody = prefetchedStatusBody;
    }
    if (
      fallbackStatus !== null &&
      fallbackBody !== null &&
      clock() < moved(attemptUntil) &&
      activateZdrFallback(run, attempt, fallbackStatus, fallbackBody)
    ) {
      const retried = await retryZdrFallback(run, attempt, route, o, activePrepared, moved(attemptUntil), laneBefore);
      if (retried !== null) {
        result = retried;
        prefetchedStatusBody = null;
      }
    }
  }
  if (attempt.peer !== undefined && attempt.peer.envelopeSha256 === null && !run.answer.headersSent) {
    run.receipt.laneReceiptId = laneBefore.receiptId;
    run.receipt.lastForwardedReceipt = laneBefore.forwardedReceipt;
    if (!laneBefore.laneSentOpen) resetLaneSent(run);
  }
  switch (result.kind) {
    case "answered":
      return {
        kind: "answered",
        attempt,
        response: result.response,
        // A peer hop answers 200 only after its stack VM dialed the vendor and committed (`head`), so the
        // undialed attempt bound never cuts it after `head`.
        firstBytesBy: attempt.peer !== undefined || bound === null ? null : moved(bound),
        ...(run.facts.mixedPool === null ? {} : { prepared: activePrepared }),
      };
    case "status": {
      const status = result.response.status;
      // Bounded by the deadline and a small byte budget; its end also ends the attempt's transport.
      const body = prefetchedStatusBody ?? (await errorBody(result.response, Math.min(answerDeadline, clock() + ERROR_BODY_WAIT_MS), clock));
      // A lane attempt and an entry's endpoint attempt (egress's `/route/` kind) go through egress, which marks every
      // answer it gives itself: read before any classification, such an answer is never the provider's.
      const own = lanePicked !== null || attempt.endpoint !== undefined ? egressOwnAnswer(result.response.headers, body) : null;
      if (own !== null) {
        return egressAnswered(run, d, attempt, own, status, () => {
          run.receipt.laneForwardedDraft = laneBefore.forwardedDraft;
          run.receipt.lastForwardedReceipt = laneBefore.forwardedReceipt;
          run.receipt.attemptLaneDrafts.delete(attempt.index);
          // Headers that went named the id: a later attempt that serves signs under it, and with none it answers 404.
          if (run.answer.headersSent) return;
          run.receipt.laneReceiptId = laneBefore.receiptId;
          if (!laneBefore.laneSentOpen) resetLaneSent(run);
        });
      }
      attempt.status = status;
      if (attempt.evidence !== undefined) attempt.evidence.upstreamStatus = status;
      const classified = classify(status, headerReader(result.response.headers), body, classifyContext(run, o.canonical.model, route), clock() - attempt.startedAt, clock());
      noteAgentRefusal(run, attempt, classified.outcome, { status, body });
      failAttempt(run, d, attempt, classified.outcome, classified.error, "upstream_attempt_failed", false, false, body);
      return { kind: "continue" };
    }
    case "connect":
      // Nothing of the body was taken: no request reached the upstream, which did no work for it.
      failAttempt(run, d, attempt, bareOutcome("connect", clock() - attempt.startedAt), upstreamUnavailable(), "upstream_unavailable", false);
      return { kind: "continue" };
    case "transport":
      // The connection broke after the request was sent: whether the upstream did work is unknown, so its
      // permit stays taken as for a timeout.
      failAttempt(run, d, attempt, bareOutcome("transport", clock() - attempt.startedAt), upstreamUnavailable(), "upstream_unavailable", true);
      return { kind: "continue" };
    case "timeout":
      // The attempt bound or the time for an answer ran out while the upstream may still be working.
      failAttempt(run, d, attempt, bareOutcome("timeout", clock() - attempt.startedAt), upstreamUnavailable(), "upstream_unavailable", true);
      return { kind: "continue" };
    case "unsent":
      // The bound ran out while the request still waited in the gateway (its connection, its body's): the
      // route never got it, so it is not the route's timeout, and its permit goes back as unused.
      failAttempt(run, d, attempt, bareOutcome("timeout", clock() - attempt.startedAt), upstreamUnavailable(), "upstream_unavailable", false, false, undefined, true);
      return { kind: "continue" };
    case "left":
      if (result.silent) noteUnanswered(run, attempt);
      endLeft(run, attempt, "client_left", result.silent, result.peerFollowUp);
      return { kind: "stopped", stop: "client_left" };
    case "mapping":
      // A route whose mapping has no Gemini method cannot be asked: the route's fault, not the supplier's.
      endAttempt(run, attempt, unsentOutcome(attempt.permit), false, "invalid_native_mapping", { rejected: true });
      return { kind: "stopped", stop: null, error: new ApiError(502, "invalid_native_mapping") };
    case "not_official":
      // A lane route whose URL is not an official vendor origin is never sent: the route is passed
      // over without an attempt, and the request ends with Gray's own refusal when none is left.
      endAttempt(run, attempt, unsentOutcome(attempt.permit), false, "lane_upstream_not_official", { rejected: true });
      passRoute(run, d, route, "lane_upstream_not_official");
      return { kind: "continue" };
    case "dialect_refused":
      // A Bedrock route that cannot take the request (a field its Converse encoder refuses, or a lane that is not the
      // entry's): nothing was sent and the supplier did nothing wrong. Undo `sent` so another route (even on the same
      // operator or under maxAttempts=1) can still serve and zero-attempt predicates remain accurate; when every route
      // was refused by the Bedrock encoder (`bedrock_request_unsupported`), `noRouteError` returns 400
      // `unsupported_parameter` naming the field instead of a retryable 503.
      emitStructuredLog({ level: "info", event: "bedrock_route_passed", reason: result.reason, param: result.param.slice(0, 128), endpoint_id: route.record.endpointId });
      endAttempt(run, attempt, unsentOutcome(attempt.permit), false, result.reason, { rejected: true });
      d.unsend(route, next);
      passRoute(
        run,
        d,
        route,
        result.reason,
        result.reason === BEDROCK_REQUEST_UNSUPPORTED ? { borrowing: false, shard: null, param: result.param } : undefined,
      );
      return { kind: "continue" };
    case "lane_refused": {
      // The lane's body could not be composed: `send` carries the composed refusal itself (F2
      // hooks-10). A failed append composition is the lane's fixed 403 `relay_policy_refused`, the
      // same answer a policy refusal gets (F2 D3), never a bare 400 `invalid_json`; a body Gray
      // cannot rewrite is its own fixed 400. No upstream was asked.
      // When `policyRefused` is true, `lanePolicyStep` already wrote the signed refusal receipt draft
      // carrying the module's real `reasonCode`, so do not overwrite it with `policy_unavailable`.
      const refused = result.error;
      if (refused.code === LANE_CODES.policyRefused && result.policyRefused !== true) laneCompositionRefused(run, attempt.route);
      endAttempt(run, attempt, unsentOutcome(attempt.permit), false, refused.code, { rejected: true });
      return { kind: "stopped", stop: null, error: refused };
    }
    case "peer":
      return peerFailed(run, d, attempt, o.canonical.model, result.outcome);
    case "attested_refused":
      failAttempt(run, d, attempt, bareOutcome("transport", clock() - attempt.startedAt), upstreamUnavailable(), `attested_${result.outcome}`, true);
      // A confidential request goes to no second machine once a first one had it (confidential.ts `confidentialAnswerRefused`).
      if (run.routing.preference.confidential) return { kind: "stopped", stop: null, error: confidentialAnswerRefused() };
      return { kind: "continue" };
  }
}

/** Re-dispatches the same attempt once after a zero-retention fallback stripped an unsupported transform. */
export async function retryZdrFallback(
  run: SendRun,
  attempt: Attempt,
  route: Route,
  o: Dispatch,
  prepared: Prepared,
  until: number,
  laneBefore: { readonly receiptId: string | null; readonly forwardedDraft: LaneReceiptDraft | null },
): Promise<SendResult | null> {
  // The retry is planned before the first call is let go: a plan that fails leaves that call, its answer, inner
  // receipt and trace as they were, and the attempt is settled on its own answer.
  if (attempt.peer !== undefined) {
    const retryPlan = stackAttemptPlan(run, route, o);
    if (!retryPlan.ok) return null;
    const previous = attempt.peer;
    // A first call its stack VM reported as a stream it asked of its vendor keeps the attempt measured as one, whatever
    // the retry's end (a retry not dialed reports nothing).
    if (peerReportsStream(previous, run.facts.stream === true)) attempt.upstreamTransfer = "streamed";
    previous.close();
    const idx = run.stackPeer.peerCalls.indexOf(previous);
    if (idx >= 0) run.stackPeer.peerCalls.splice(idx, 1);
    run.stackPeer.lanePeerExpansions.delete(previous);
    run.stackPeer.peerHopEvents.delete(previous);
    run.stackPeer.peerRid = null;
    run.stackPeer.peerHops.clear();
    attempt.zdrExpansion = retryPlan.expansion ?? undefined;
    attempt.peer = peerCall(run, retryPlan, attempt, o);
    return await send(run, o, prepared, attempt, until);
  }
  if (attempt.lane !== undefined) {
    let nextExpansion: Attempt["zdrExpansion"];
    try {
      nextExpansion = laneZdrExpansionFor(run, route.record, o.parsed.value) ?? undefined;
    } catch (error) {
      if (error instanceof ExpandedBodyTooLargeError) return null;
      throw error;
    }
    // TEE-08: re-evaluate the relay policy on the ZDR fallback body before clearing the first
    // upstream call's receipt state, so returning null preserves the first call's receipt (D53).
    const policy = await lanePolicyStep(run, o, prepared, route, until);
    if (policy.kind === "stop") {
      if (policy.stop === "client_left") return { kind: "left", silent: false };
      return policy.error === undefined
        ? null
        : { kind: "lane_refused", error: policy.error, policyRefused: policy.error.code === LANE_CODES.policyRefused };
    }
    if (policy.kind !== "go") return null;
    run.laneRelays.laneForwarded.clear();
    attempt.laneDraft = undefined;
    run.receipt.laneReceiptId = laneBefore.receiptId;
    run.receipt.laneForwardedDraft = laneBefore.forwardedDraft;
    attempt.zdrExpansion = nextExpansion;
    // Its first call went to its upstream, which answered it (the refusal the fallback read).
    attempt.retriedInPlace = true;
    return await send(run, o, prepared, attempt, until);
  }
  return null;
}

/**
 * Whether an attempt goes through the fides path: on an entry's own lane, at an endpoint route (never a relay's, never a
 * stack VM's through a peer), on a fides anchor's host. The salt's value is in clear in the receipt because only the
 * entry sends such an attempt (fides-forward.ts); a peer never does.
 */
export function takesFidesPath(input: {
  readonly lane: boolean;
  readonly relayPicked: boolean;
  readonly stackPlan: boolean;
  readonly auth: string;
  readonly endpointId: string;
  readonly fides: Pick<LaneFidesUpstreams, "isFidesRoute"> | undefined;
}): boolean {
  return input.lane && !input.relayPicked && !input.stackPlan && input.auth !== "lane_relay" && input.fides !== undefined && input.fides.isFidesRoute(input.endpointId);
}

/**
 * A fides attempt's answer of any status, at its headers (ruled 2026-12-24T16:38Z): only what can have changed since the send is
 * checked (the key that answered, a quarantine, a revocation for cause), never the session's window, which was held to
 * the send. Refused, the body is cancelled and the draft stays unverified; accepted, the draft names the machine's
 * session and the send's second, and the attested headers are stripped.
 */
async function fidesAnswered(
  run: SendRun,
  attempt: Attempt,
  fides: AttemptFides,
  sent: Response,
  response: Response,
  fidesSentAtMs: number,
  done: () => void,
): Promise<{ readonly kind: "attested_refused"; readonly outcome: (typeof FIDES_ANSWER_OUTCOME)[keyof typeof FIDES_ANSWER_OUTCOME] } | { readonly kind: "checked"; readonly response: Response }> {
  const answer = await run.lane!.fidesUpstreams!.checkAnswer({
    prepared: fides.prepared,
    spkiSha256: sent.headers.get(FIDES_SPKI_HEADER),
    sentAtMs: fidesSentAtMs,
    required: fides.mode === "required",
  });
  if (!answer.ok) {
    sent.body?.cancel().catch(() => {});
    done();
    emitStructuredLog(
      laneSafeLog({
        level: "warn",
        event: "attested_response_refused",
        reason: answer.reason,
        endpoint_id: attempt.route.record.endpointId,
        ...(answer.code === undefined ? {} : { code: answer.code }),
      }),
      { stream: "warn" },
    );
    return { kind: "attested_refused", outcome: FIDES_ANSWER_OUTCOME[answer.reason] };
  }
  const fidesDraft: LaneReceiptDraft = {
    ...attempt.laneDraft!,
    upstream: {
      kind: "verified",
      required: fides.mode === "required",
      sessionId: answer.machine.sessionId,
      sentAtSec: Math.floor(fidesSentAtMs / 1000),
    },
  };
  attempt.laneDraft = fidesDraft;
  run.receipt.laneForwardedDraft = fidesDraft;
  run.receipt.attemptLaneDrafts.set(attempt.index, fidesDraft);
  return { kind: "checked", response: stripAttestedResponseHeaders(response) };
}

/** How often one attempt is sent while egress refuses every machine its gateway picks as not pinned, and for how long. */
export const FIDES_UNPINNED_SENDS = 4;
export const FIDES_UNPINNED_SENDS_MS = 3_000;

/** Whether `response` is egress's own word that no machine it reached is pinned: nothing of the body left. `answer` stands for it once read. */
async function unpinned(response: Response): Promise<{ readonly refused: boolean; readonly answer: Response }> {
  if (response.status !== 502 || !response.headers.has(EGRESS_OWN_HEADER)) return { refused: false, answer: response };
  const body = new Uint8Array(await response.arrayBuffer());
  const own = egressOwnAnswer(response.headers, body);
  return { refused: own !== null && own.kind === "before_vendor" && own.code === "attested_unpinned", answer: new Response(body, response) };
}

/**
 * A fides attempt's state and its one fetch: it sends to the path its body was composed for (`AttemptFides.path`, set
 * from `fidesForward`), through `LaneFidesUpstreams.send`, and nowhere else.
 *
 * The provider's gateway picks the machine of each new tunnel, and an entry that started a moment ago has not pinned them
 * all. Egress refuses a machine it has no pin for before a byte of the body goes to it, so the same attempt, under the
 * same hold, asks for another tunnel, `FIDES_UNPINNED_SENDS` times at most and within `FIDES_UNPINNED_SENDS_MS`.
 */
export function fidesAttemptOf(fides: LaneFidesUpstreams, mode: AttemptFides["mode"], prepared: FidesPrepared, clock: () => number = Date.now): { readonly attempt: AttemptFides; readonly fetch: (input: string, init: RequestInit) => Promise<Response> } {
  const attempt: AttemptFides = { mode, prepared };
  return {
    attempt,
    fetch: async (_input, init) => {
      if (attempt.path === undefined) throw new Error("fides_path_missing");
      const startedAt = clock();
      let { refused, answer } = await unpinned(await fides.send(attempt.path, init));
      for (let sends = 1; refused && attempt.again !== undefined && sends < FIDES_UNPINNED_SENDS && clock() - startedAt < FIDES_UNPINNED_SENDS_MS && init.signal?.aborted !== true; sends++) {
        ({ refused, answer } = await unpinned(await fides.send(attempt.path, { ...init, body: attempt.again() })));
      }
      return answer;
    },
  };
}

/** Egress has no pin for the machine its gateway picked, or for the route (`attested_unpinned`): the registry pushes its pins again. */
export function noteFidesUnpinned(fides: LaneFidesUpstreams | undefined, attempt: Pick<Attempt, "fides">, own: EgressOwnAnswer): void {
  if (own.kind === "before_vendor" && own.code === "attested_unpinned" && attempt.fides !== undefined) fides?.onUnpinned(attempt.fides.prepared.pinId);
}

/**
 * An answer egress gave itself on an attempt's call (`egressOwnAnswer`, by its mark), which says nothing of the provider.
 *
 * D72: when no byte of the request reached the vendor or provider, `sendable`'s marks are rolled back (`rollBack`)
 * before any response headers can promise a receipt: the account is reported as not reaching the vendor, and the
 * response names no id. If early stream headers already went (the narrow race), the id they named stays and the
 * receipt is finalised from this attempt's draft (`request.forwarded` then means handed to the attested egress). A
 * request that must go to a verified machine is rolled back in that race too: its receipt would say that an unverified
 * upstream had the text, which nobody had. Without an earlier attempt that sent, no receipt is signed for the id.
 *
 * - A connection that failed (D18/E1) is a failure of the egress path, not of the account, so a dead proxy cannot
 *   look like a banned credential to the relay: a `connect` failure before the vendor, else `transport`, and the next
 *   route may go. Its status stays the attempt's, as before.
 * - Egress's body budget full (`capacity`) is Gray's capacity: 429 `gateway_capacity` with the `retry-after` of the
 *   503 large-body refusal (`gatewayMemoryCapacityError`), the attempt Gray's own (not counted, no `providerFailure`, no rest).
 *   No other route is tried: every route of this entry leaves through the same egress and its one budget, so the
 *   next would wait on the same bytes, and the entry's own capacity (the forms it holds, the answers it keeps) ends
 *   the request the same way.
 * - Egress refusing the request as handed to it, or failing itself (`refused`), is Gray's error: 500
 *   `internal_error`, the attempt Gray's own. No other route is tried either: the next attempt is built by the same
 *   code and handed to the same egress.
 */
export function egressAnswered(run: SendRun, d: Dispatcher, attempt: Attempt, own: EgressOwnAnswer, status: number, rollBack: () => void): { readonly kind: "continue" } | Stopped {
  const { clock } = run.deps;
  const unsent = egressSentNothing(own) && (!run.answer.headersSent || attempt.fides?.mode === "required");
  if (unsent) {
    rollBack();
    attempt.sentToVendor = false;
    if (attempt.lane !== undefined) attempt.laneNotSentReport = true;
    // No stream was asked of its upstream by this call: the request's own form stands for its measures, unless an earlier
    // call of the attempt went (`retriedInPlace`).
    if (laneCodexBuffered(run, attempt) && attempt.retriedInPlace !== true) delete attempt.upstreamTransfer;
  }
  noteFidesUnpinned(run.lane?.fidesUpstreams, attempt, own);
  switch (own.kind) {
    case "before_vendor":
    case "after_vendor":
      attempt.status = status;
      if (attempt.evidence !== undefined) attempt.evidence.upstreamStatus = status;
      failAttempt(
        run,
        d,
        attempt,
        bareOutcome(unsent ? "connect" : "transport", clock() - attempt.startedAt),
        // The machines are there and this entry cannot vouch for them yet, or any more: 503 to try again, never a 502.
        unsent && attempt.fides !== undefined && own.kind === "before_vendor" && own.code === "attested_unpinned" ? toldAfter(run.log.attempts, confidentialUnavailable()) : upstreamUnavailable(),
        "upstream_unavailable",
        false,
      );
      return { kind: "continue" };
    case "capacity": {
      const error = gatewayMemoryCapacityError();
      endAttempt(run, attempt, unsentOutcome(attempt.permit), false, error.code, { rejected: true });
      return { kind: "stopped", stop: null, error };
    }
    case "body_too_large": {
      const cap = laneVmBodyLimit(run, run.protocol);
      const error = egressBodyTooLarge(run.protocol, cap, run.facts.requestBytes, VM_BODY_LIMIT_SOURCE);
      endAttempt(run, attempt, unsentOutcome(attempt.permit), false, error.code, { rejected: true });
      return { kind: "stopped", stop: null, error };
    }
    case "refused": {
      const error = egressRefused();
      endAttempt(run, attempt, unsentOutcome(attempt.permit), own.sent, error.code, { rejected: true });
      return { kind: "stopped", stop: null, error };
    }
  }
}

/**
 * The body of one attempt at `route`, streamed as the upstream reads it (upstream.ts). A tier C
 * body is read from R2 under one connection the attempt took before sending (`Outbound.hold`),
 * released when the stream ends: its reads never wait behind the upstream request they feed.
 */
export async function attemptBody(run: SendRun, o: Dispatch, prepared: Prepared, overlay: Overlay, signal: AbortSignal, change?: BodyEdits, forwardedBytes?: Uint8Array): Promise<{ readonly body: UpstreamBody; readonly done: () => void }> {
  // A lane attempt sends the bytes `applyDeclaredChanges` composed (design v2 §C.7, M2, M4): the
  // client's body with Gray's declared ops and the relay's appends, cached per `(relayId, appends)`
  // so every retry at the relay sends the same object. The overlay is never spliced: it is the main
  // lane's way of writing a body the lane may not write.
  if (forwardedBytes !== undefined) return { body: forwardedStream(forwardedBytes, UPSTREAM_BODY_CHUNK_BYTES), done: () => {} };
  if (run.facts.translation === null && o.body.tier === "C") {
    // Waiting for the connection ends when the attempt does (the client left, its deadline passed).
    const taken = await run.outbound.hold(signal);
    run.facts.bodyHeld++;
    run.deps.meter?.bodyHeld?.();
    let given = false;
    const release = (): void => {
      if (given) return;
      given = true;
      run.facts.bodyHeld--;
      taken();
    };
    run.facts.holds.push(release);
    // Read under the connection just taken, not through `run` (outbound.ts `hold`).
    const stored = storedBody(spoolOpener(run, o.body, run.deps.env.CONTENT), o.body.length, o.parsed.layout!, overlay, change);
    return { body: releasedAtEnd(stored, release), done: release };
  }
  return { body: heldBody(prepared.body!, prepared.layout, overlay, run.deps.meter?.heldBody, change), done: () => {} };
}

/** The response hash's tap, or none on the main lane: every byte the client's stream queues is hashed. */
export function laneTap(run: SendRun): ((bytes: Uint8Array) => void) | undefined {
  if (run.lane === null) return undefined;
  return (bytes: Uint8Array): void => {
    run.receipt.laneResponse?.update(bytes);
    stackTap(run, bytes);
  };
}

/**
 * One upstream call, until its response headers (the attempt's bound or the time for an answer, the
 * client's leaving). A fetch that fails before the upstream took any of the body is a refused connection:
 * a request whose body was never read reached no upstream whole (`connect`); one that fails after is a
 * broken connection, whose work is unknown (`transport`).
 */
export async function send(run: SendRun, o: Dispatch, prepared: Prepared, attempt: Attempt, until: number, peerBound: number | null = null, latest = until): Promise<SendResult> {
  const { clock } = run.deps;
  const route = attempt.route.record;
  const protocol = prepared.protocol;
  const overlay = overlayFor(run, o, prepared, route);
  // The client's tool-call handles as this route is sent them: the originals only where it issued them.
  const change = bodyEdits(prepared.removals, run.facts.toolIds?.forAttempt(attempt.issuer, protocol));
  // An Amazon Bedrock route (`upstreamDialect(baseUrl)`, read from its base URL each time): its attempt is the entry's
  // endpoint attempt of a Responses route, sent as Converse (lane/bedrock/route.ts).
  const bedrock = bedrockRoute(route);
  if (bedrock && (attempt.endpoint === undefined || attempt.peer !== undefined || attempt.lane !== undefined)) return { kind: "dialect_refused", reason: BEDROCK_LANE_ONLY, param: "" };
  if (bedrock && protocol !== "open_ai_responses") return { kind: "mapping" };
  // A Gemini route names the model and the method in its URL (`gemini_operation_url`); a Bedrock route the upstream
  // model and the Converse operation (`bedrockUrl`).
  const url = bedrock ? bedrockUrl(route, o.canonical.stream) ?? undefined : protocol === "gemini" ? geminiOperationUrl(route.url, o.canonical.stream) : route.url;
  if (url === undefined) return { kind: "mapping" };
  // A confidential-lane request may only reach an official vendor origin, and the check runs before
  // every send (design v2 §B, m8): the route's URL is used exactly as the control plane built it,
  // never rebuilt, and a URL that names any other origin is refused rather than sent.
  const lane = attempt.lane;
  if (lane !== undefined && !officialUpstream(url)) return { kind: "not_official" };
  // An entry's endpoint attempt (docs/design/lane-provider-routes.md section 5): its own fetch checks the URL against the
  // endpoint's row in egress's table, and egress checks it again.
  const endpoint = attempt.endpoint;
  // A recovery probe goes out from here: its spell's clock runs whatever becomes of its lease (the server's
  // `probe_sent`, called as it dispatches). The dispatch's point records when it went (`mark_dispatched`).
  if (attempt.permit.probeId !== null && attempt.permit.trial !== true) run.ctx.waitUntil(probeSent(run.io.endpoints, run.deps.region, attempt.permit));
  attempt.dispatchedAtMs = run.deps.clock();
  // From here the attempt owns the recovery lease the plan's head took for its route (the server's `ProbeLease::sent`);
  // one held for another route, which this attempt does not probe, goes back.
  await run.routing.heldProbe.sent(attempt.route.record.endpointId);
  // S23: a stack relay's attempt is one call over the peer hop to its stack VM, whose egress checks it; nothing below
  // (the overlay, the composed body, the account's headers) applies to it.
  if (attempt.peer !== undefined) return sendPeer(run, attempt, attempt.peer, until, peerBound);
  // A translated request forwards none of the client's protocol headers. A lane route's headers are
  // the account's merged with the client's, built once in `openAttempt` (§C.6, M1), and never
  // `upstreamHeaders`' (a lane relay has no credential of that kind).
  // A Bedrock attempt sends none of the client's headers, which are OpenAI's: its key, JSON and the answer's type only.
  const headers =
    lane !== undefined
      ? new Headers(lane.headers)
      : bedrock
        ? bedrockHeaders(attempt.credential, o.canonical.stream)
        : upstreamHeaders(protocol, route, attempt.credential, run.facts.translation === null ? run.request.headers : new Headers());
  // E1/E2: the attempt's egress proxy travels in the one sidecar header, never in the vendor's
  // header set. Delete first, so no account or client header can ever supply this control value;
  // a direct account sends nothing and the sidecar dials directly. An endpoint route has no proxy.
  if (lane !== undefined || endpoint !== undefined) {
    headers.delete(EGRESS_HEADER);
    if (lane?.egress !== undefined) headers.set(EGRESS_HEADER, egressHeader(lane.egress));
  }
  // Always strip any caller-supplied X-Gray-Cache-Scope* header (including underscore/case variants)
  // before stamping the single per-attempt derived token exclusively on attested external upstreams.
  stripCacheScopeHeaders(headers);
  if (attempt.attested !== undefined) {
    headers.set(CACHE_SCOPE_HEADER, attempt.attested.cacheScope.token);
  }
  // The attempt's bound and the client's leaving abort it from here on, also while its calls wait for a
  // connection (outbound.ts): a tier C body's R2 connection, then the upstream's.
  let timedOut = false;
  const deadlined = () => {
    timedOut = true;
    attempt.controller.abort("attempt_deadline");
  };
  // The attempt's deadline is the request path's timer; `deps.timers` (client.ts `StreamTimers`) lets
  // a test drive it exactly instead of racing a loaded machine (F2 D43, as stream-timeouts.test.ts
  // does for the stream bounds). Production has no timers and keeps the platform's `setTimeout`.
  const timers = run.deps.timers;
  const armAt = (at: number): unknown => (timers === undefined ? setTimeout(deadlined, Math.max(0, at - clock())) : timers.setTimeout(deadlined, Math.max(0, at - clock())));
  const disarm = (): void => (timers === undefined ? clearTimeout(timer as ReturnType<typeof setTimeout>) : timers.clearTimeout(timer));
  let timer = armAt(until);
  // A client that leaves before its answer began ends the attempt at once, and nothing is charged (the owner's rule of
  // 2026-12-24); from the answer's first byte on it is read on (relay.ts `UpstreamReader`). One that has no connection
  // yet never left the gateway (`started`): no upstream works for it.
  /** The outbound gate made the call (a connection): before that the request never left the gateway. */
  let started = false;
  let left = false;
  const unsubscribe = run.presence.onLeave(() => {
    left = true;
    attempt.controller.abort("client_left");
  });
  let made: { readonly body: UpstreamBody; readonly done: () => void } | null = null;
  let body: ReadableStream<Uint8Array> | null = null;
  let taken = false;
  try {
    // The lane's bytes are composed before the body is built: the same object goes to `sendable`
    // (one Content-Length, design v2 §C.7 M4) and its hash and events are the attempt's receipt
    // draft (§C.8 M6). A failed attempt's draft is dropped with it; the committed one is adopted.
    let forwarded: Uint8Array | undefined;
    if (lane !== undefined || endpoint !== undefined) {
      const fidesTarget =
        attempt.fides === undefined
          ? undefined
          : {
              routeId: attempt.fides.prepared.pinId,
              scope: { key: run.lane?.state.cacheScopeKey, upstreamId: attempt.fides.prepared.anchorId, workspaceId: run.caller.key?.workspaceId },
            };
      const asked = clock();
      const composed = await laneForwardedFor(run, attempt.route, prepared, o, fidesTarget, attempt.controller.signal);
      // The attempt ended while its body waited to be composed: as one whose call was never made, below.
      if (attempt.controller.signal.aborted) throw new Error("the attempt ended before its body was composed");
      // A body composed only now (a fides route's own) took Gray's time: the supplier's, which its speed and its bound are
      // read from, begins here. Not for the second call of one attempt, whose first the supplier had.
      const spent = clock() - asked;
      if (spent > 0 && attempt.retriedInPlace !== true) {
        attempt.composedMs = spent;
        attempt.startedAt += spent;
        attempt.timing = new AttemptTiming(attempt.startedAt);
        disarm();
        timer = armAt(Math.min(latest, until + spent));
      }
      // F2 hooks-10: the composition's own refusal is the answer (a 403 for the relay's appends, a
      // fixed 400 for a body Gray cannot rewrite), never a bare `invalid_json`. Nothing left the
      // gateway: the recovery lease the attempt took over goes back, as below.
      if (composed === null || !composed.ok) {
        abandonLease(run, attempt.route);
        return { kind: "lane_refused", error: composed === null ? laneDuplicateKey() : composed.error };
      }
      forwarded = composed.bytes;
      if (attempt.fides !== undefined) {
        // fidesForward named the path for these bytes; without it nothing is sent.
        if (composed.fidesPath === undefined) {
          abandonLease(run, attempt.route);
          return { kind: "lane_refused", error: new ApiError(503, "attested_upstream_unavailable").withMessage("The attested upstream could not be prepared for this request. Try again.") };
        }
        attempt.fides.path = composed.fidesPath;
      }
      // A Bedrock attempt sends the Converse encoding of the Responses body every other route would be sent: the
      // receipt hashes the bytes that went (`E(F)`), names the encoder after Gray's ops (`request.dialect`), and names
      // Gray's model id, the upstream model by its commitment only (option (a) of the design adjustments, section 7).
      let dialect: Readonly<Record<string, unknown>> | null = null;
      let events = composed.events;
      if (bedrock) {
        // Gray's ops that write the route's upstream model into the Responses body (`set_member` or `insert_member`
        // `/model`) would name the profile ARN in the receipt. The encoder never sends `model` (the path carries it), so
        // they change no forwarded byte: they are left out of the receipt, whose replay without them encodes to the same
        // bytes. Should any other event still carry the upstream model, nothing is sent (`bedrock_receipt_names_model`).
        events = composed.events.filter((event) => !((event.op === "set_member" || event.op === "insert_member") && event.path === "/model"));
        if (receiptNames(events, route.upstreamModel)) {
          abandonLease(run, attempt.route);
          return { kind: "dialect_refused", reason: BEDROCK_RECEIPT_NAMES_MODEL, param: "" };
        }
        // The endpoint's commitment salt came with its key (`endpoint.credential`); without it (a console or bridge from
        // before it) the receipt could not commit to the model as the owner ruled, so the route is passed over.
        const salt = run.lane?.endpointCredentials?.commitmentSalt?.(route.endpointId, route.credentialGeneration) ?? null;
        if (salt === null) {
          abandonLease(run, attempt.route);
          return { kind: "dialect_refused", reason: BEDROCK_COMMITMENT_UNAVAILABLE, param: "" };
        }
        const encoded = bedrockForwarded(composed.bytes, route, salt);
        if (!encoded.ok) {
          abandonLease(run, attempt.route);
          return { kind: "dialect_refused", reason: BEDROCK_REQUEST_UNSUPPORTED, param: encoded.param };
        }
        forwarded = encoded.bytes;
        dialect = encoded.event;
      }
      attempt.laneDraft = receiptDraft({
        continuationExpanded: composed.continuationExpanded,
        modifiedEvents: dialect === null ? events : [...events, dialect],
        policy: lane === undefined ? null : (laneOutcomeFor(run, lane.relayId, protocol, o, composed.continuationExpanded?.expandedBodySha256 ?? "") ?? null),
        forwardedHash: bodyHashOf(forwarded),
        accountId: lane?.accountId ?? null,
        upstreamModel: bedrock ? route.model : route.upstreamModel,
        // The host the bytes went to (`upstream_name`): the vendor's for a relay, the provider's for an endpoint route.
        // An attested upstream attempt starts unverified and is upgraded only after the response's leaf header verifies.
        upstream:
          attempt.attested !== undefined || attempt.fides !== undefined
            ? {
                kind: "failed",
                required: (attempt.attested?.mode ?? attempt.fides?.mode) === "required",
                name: laneUpstreamOf(route)?.name ?? "",
                reason: "attested_leaf_unverified",
              }
            : laneUpstreamOf(route),
      });
    }
    made = await attemptBody(run, o, prepared, overlay, attempt.controller.signal, change, forwarded);
    // F2 D29: the fetch taking the body's first chunk is what "handed to a vendor fetch" means (a
    // connect that never takes it sent nothing). Only then is the attempt marked sent, the receipt id
    // allocated, the forwarded draft kept and the early-header gate opened; `started` below is the
    // outbound gate's connection callback, which can run before the fetch is invoked. D72: for the
    // lane this is not yet "reached the vendor": gray-egress reads the body before it dials, and an
    // egress 502 with a pre-connect code rolls these marks back in `openAttempt` when no response
    // headers have gone out (a stream whose early headers already named the id keeps the receipt).
    // An attested attempt's receipt names the second the fetch took the body as `sent_at`: a reader holds it, not
    // `served_at`, to the session's window, so an answer that outlasts the window still verifies.
    let sentAtMs: number | null = null;
    body = sendable(made.body, () => {
      taken = true;
      attempt.sentToVendor = true;
      sentAtMs ??= clock();
      // A buffered Responses request at a Codex route went to its upstream as a stream (D129): measured as one from here,
      // its failures among them (docs/live-speed.md "The upstream's form"), unless egress proves nothing went.
      if (laneCodexBuffered(run, attempt)) attempt.upstreamTransfer = "streamed";
      if (lane !== undefined || endpoint !== undefined) {
        // F2 hooks-4/D3: the body is handed to the vendor's fetch now, so a stream may follow with its
        // headers at once: the response must name the id its receipt will use, and the last body that
        // really went is the receipt of a request nothing commits or refuses.
        run.receipt.laneReceiptId ??= newLaneReceiptId();
        run.receipt.laneForwardedDraft = attempt.laneDraft ?? null;
        if (attempt.laneDraft !== undefined) run.receipt.attemptLaneDrafts.set(attempt.index, attempt.laneDraft);
        run.receipt.lastForwardedReceipt = "lane";
        openLaneSent(run);
      }
    });
    if (attempt.fides !== undefined && forwarded !== undefined) {
      const bytes = forwarded;
      // The answer is judged by when the body it answers went: a machine pinned since the first try may take this one.
      attempt.fides.again = () => sendable(forwardedStream(bytes, UPSTREAM_BODY_CHUNK_BYTES), () => void (sentAtMs = clock()));
    }
    // An endpoint attempt's own fetch, through the request's outbound gate as every upstream fetch.
    const upstream = endpoint === undefined ? run.io.fetch : run.outbound.fetch(endpoint.fetch);
    const sent = await upstream(url, { method: "POST", headers, body, signal: attempt.controller.signal, redirect: "manual" }, () => {
      started = true;
    });
    // A Bedrock answer is read as a Responses answer from here on: the trust gate, the relay and the settlement see the
    // adapter's bytes. The adapter is a transform of the answer's body and takes no signal: the attempt's controller,
    // which the relay drives, stays the only cancel (F3).
    let response = !bedrock
      ? sent
      : sent.status >= 200 && sent.status <= 299
        ? bedrockAnswer(sent, o.canonical.stream, {
            model: o.canonical.model,
            responseId: `resp_${crypto.randomUUID().replaceAll("-", "")}`,
            createdAt: Math.floor(clock() / 1000),
            maxBytes: answerLimit(run, o),
            onNote: (note) => emitStructuredLog({ level: "warn", ...note, endpoint_id: route.endpointId }),
            onRefused: (code) => emitStructuredLog({ level: "warn", event: "bedrock_answer_refused", code, endpoint_id: route.endpointId }),
          })
        : bedrockError(sent);
    if (attempt.attested !== undefined && sent.status >= 200 && sent.status <= 299) {
      const observedLeaf = sent.headers.get(ATTESTED_LEAF_HEADER)?.trim().toLowerCase() ?? null;
      // This attempt's send moment. A fetch that answered without taking the body has none of its own: the headers'
      // time, the later one.
      const sentMs = sentAtMs ?? clock();
      const quarantined = run.lane?.attestedUpstreams?.isQuarantined(route.endpointId) === true;
      // The window is judged at the send, as a receipt's reader judges it: the machine that took the text had its proof
      // then, and an ordinary end of a certificate or of the anchor during the work changes nothing. Read again now is
      // only what can have been taken back since: a quarantine, or what the proof rests on.
      const upstreamState: AttestedUpstreamState = quarantined
        ? "equivocated_quarantined"
        : attempt.attested.withdrawn()
          ? "unverified"
          : sentMs >= attempt.attested.validFromMs && sentMs < attempt.attested.validUntilMs
            ? "verified_fresh"
            : "stale";
      const pinState: AttestedPinState =
        observedLeaf !== null && observedLeaf === attempt.attested.pinnedLeaf ? "matched" : "mismatched";
      const protocolMode: AttestedProtocolMode = run.facts.translation !== null ? "translated" : "native";
      const postDecision = decideAttestedUpstream(
        attempt.attested.mode,
        "attested",
        protocolMode,
        upstreamState,
        pinState,
      );
      if (postDecision.outcome !== "allow_verified_receipt") {
        sent.body?.cancel().catch(() => {});
        made.done();
        if (pinState === "mismatched") run.lane?.attestedUpstreams?.onLeafMismatch(route.endpointId);
        emitStructuredLog(
          laneSafeLog({
            level: "warn",
            event: "attested_response_refused",
            reason: postDecision.outcome,
            endpoint_id: route.endpointId,
            code: quarantined ? "equivocated_quarantined" : upstreamState === "verified_fresh" ? pinState : upstreamState,
          }),
          { stream: "warn" },
        );
        return { kind: "attested_refused", outcome: postDecision.outcome };
      }
      const echo = verifyCacheScopeEcho(sent.headers, attempt.attested.cacheScope.sha256);
      if (!echo.ok) {
        sent.body?.cancel().catch(() => {});
        made.done();
        if (attempt.laneDraft !== undefined) {
          const failedDraft: LaneReceiptDraft = {
            ...attempt.laneDraft,
            upstream: {
              kind: "failed",
              required: attempt.attested.mode === "required",
              name: laneUpstreamOf(route)?.name ?? "",
              reason: CACHE_SCOPE_ECHO_MISMATCH,
            },
          };
          attempt.laneDraft = failedDraft;
          run.receipt.laneForwardedDraft = failedDraft;
          run.receipt.attemptLaneDrafts.set(attempt.index, failedDraft);
        }
        emitStructuredLog(
          laneSafeLog({
            level: "warn",
            event: "attested_response_refused",
            reason: CACHE_SCOPE_ECHO_MISMATCH,
            endpoint_id: route.endpointId,
            code: echo.reason,
          }),
          { stream: "warn" },
        );
        const shouldAlert = run.lane?.attestedUpstreams?.onCacheScopeEchoMismatch?.(
          route.endpointId,
          attempt.attested.upstreamId,
          echo.reason,
        ) ?? true;
        if (shouldAlert) {
          const alertLine = {
            level: "alert",
            event: "cache_scope_echo_mismatch",
            upstream_id: attempt.attested.upstreamId,
            endpoint_id: route.endpointId,
            code: echo.reason,
          };
          emitStructuredLog(laneSafeLog(alertLine), { stream: "error" });
          run.lane?.alerts?.(alertLine);
        }
        return { kind: "attested_refused", outcome: CACHE_SCOPE_ECHO_MISMATCH };
      }
      const sentAtSec = Math.floor(sentMs / 1000);
      const verifiedDraft: LaneReceiptDraft = {
        ...attempt.laneDraft!,
        upstream: {
          kind: "verified",
          required: attempt.attested.mode === "required",
          sessionId: attempt.attested.sessionId,
          cacheScopeSha256: attempt.attested.cacheScope.sha256,
          sentAtSec,
        },
      };
      attempt.laneDraft = verifiedDraft;
      run.receipt.laneForwardedDraft = verifiedDraft;
      run.receipt.attemptLaneDrafts.set(attempt.index, verifiedDraft);
      response = stripAttestedResponseHeaders(response);
    }
    // Whatever the machine answered, an error too, it had the text: the receipt names it. Egress's own answer is no machine's.
    if (attempt.fides !== undefined && !sent.headers.has(EGRESS_OWN_HEADER)) {
      const checked = await fidesAnswered(run, attempt, attempt.fides, sent, response, sentAtMs ?? clock(), made.done);
      // A client that left while the answer's headers were checked ends the attempt as left, before any byte and so
      // free: a refusal that comes after it is not counted against the route (ruled 2026-12-25).
      if (checked.kind === "attested_refused") return left ? { kind: "left", silent: true } : checked;
      response = checked.response;
    }
    if (response.status >= 200 && response.status <= 299) return { kind: "answered", response };
    if (attempt.attested !== undefined || attempt.fides !== undefined) {
      response = stripAttestedResponseHeaders(response);
    }
    // Not answered: a tier C body's R2 connection goes back now, before the next attempt asks for one.
    made.done();
    return { kind: "status", response };
  } catch {
    body?.cancel().catch(() => {});
    made?.done();
    // An attempt that ended before the outbound gate made its call never left the gateway (its body unbuilt, its bound
    // or its client gone while it waited): the recovery lease it took over from the plan's head goes back, as the
    // server's `close_attempt` gives back that of an attempt neither observed nor sent. One that reached a connection
    // keeps it: its probe went, whatever came of it.
    if (!started) abandonLease(run, attempt.route);
    if (left) return { kind: "left", silent: started };
    if (timedOut) return { kind: started ? "timeout" : "unsent" };
    return { kind: taken ? "transport" : "connect" };
  } finally {
    if (timers === undefined) clearTimeout(timer as ReturnType<typeof setTimeout>);
    else timers.clearTimeout(timer);
    // From the answer on, its reader bounds the read after the client left (relay.ts `UpstreamReader`).
    unsubscribe();
  }
}
