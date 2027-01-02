/**
 * An attempt's life (`InferenceRun`, inference.ts): its evidence, its end and its permit back, the rest its failure
 * files, its failure and refusal, its commit, the routes passed over, and the overlay and tool-call id issuer it is
 * sent with.
 */
import { emitStructuredLog } from "@gray/config/wide-log";
import type { FreeDisconnectClass } from "@gray/account";
import { type AccountBlockGates, type BlockLease, type Outcome as EndpointOutcome, FREE_DELIVERY, type OutcomeMeasure } from "@gray/endpoint";
import { ApiError, type AttemptFailure, type ClassifyContext, ERROR_BODY_LIMIT, type Next, type RefusedWith, type RestReading, type Outcome as RetryOutcome, agentRefusal, decideRest, signatureReference } from "@gray/errors";
import type { Json } from "@gray/json";
import type { RouteAttemptCode } from "@gray/lane-wire";
import type { PeerFollowUpOutcome } from "@gray/request-index";
import { type AnswerChecks, type CanonicalRequest, Overlay, UNCOUNTED_CHECKS, attemptOverlay, openAiFamily } from "@gray/protocol";
import { type AccountFaultVerdict, DEFAULT_ROUTING_POLICY, ROUTING_DISPATCH_SKIP_REASON_PATTERN, type RoutingDispatchSkip, type RoutingDispatchSkipStep } from "@gray/routing";
import { accountBlockIsolate } from "../account-blocks.ts";
import { type AttemptEnd, Dispatcher, type HeldRefusal, type PassFacts, attemptCode, failureEnd, servedLater } from "../dispatcher.ts";
import { type ReleaseFacts, notePermit, probeAnswered, releasePermit } from "../endpoints.ts";
import { peerTookBody } from "../lane/full-peers.ts";
import { emitUpstreamEdgeBlockedLog, laneOutcomeWord, laneSafeLog, laneUpstreamOf, laneUsage, latencyBand, receiptDraft } from "../lane/hooks.ts";
import { planOverlay, planRewrites } from "../lane/plan.ts";
import { newLaneReceiptId } from "../lane/run-common.ts";
import { RELAY_CHANGE_REFUSED } from "../lane/stack.ts";
import { clearSessionDeclined, isSessionDeclined, isolateSessions, markSessionDeclined, markSessionUnguarded, pauseWarmCarry } from "../preference.ts";
import { isolateAccountFaults } from "../account-faults.ts";
import { leftCounts } from "../client.ts";
import { isolateHangs } from "../client-hangs.ts";
import { isolateDeclines, isolateSoftCapacity, resolveCongestionMode, softCapacityOutcomeOf } from "../declines.ts";
import { fileRest, restConfigOf, restInForce, restRoots, restScopeId, restUntil } from "../rests.ts";
import { BEDROCK_ACCOUNT_REST_SAID, bedrockAccount, bedrockAccountPeers, isolateAccountRefusals, keyDigest } from "../lane/bedrock/route.ts";
import { priorityRouteKind } from "../money.ts";
import { type Route, probeLeases, rankKeyOf } from "../routes.ts";
import { attemptMeasures, attemptRouteCode, countedChecks, dispatchRecord, unbudgeted } from "../sinks.ts";
import type { RouteRecord } from "../snapshot.ts";
import { TOOL_ID_CODES, toolIdIsolate } from "../tool-ids.ts";
import { AttemptEvidence, type FailedEnd, wantsJson } from "../traffic-evidence.ts";
import { hostOf, laneProviderFailure, laneRouteFilesNoRest, permitKey, provesImageOutput, relayOf } from "./attempt-pure.ts";
import { type LaneAttemptRun, laneCodexRoute, laneStoreOffRoute, reportLaneNotSent, reportLanePick } from "./lane-attempt.ts";
import { peerAttemptChecks, peerStreamTiming } from "./peer-end.ts";
import { estimationPoint, pinnedByCustomer, speedSampled, throughputTokens } from "./settle-pure.ts";
import { rankRegion } from "./stack-routes.ts";
import { type AdmissionState, type RecordedDispatchSkip, rankingFeedAt } from "./state.ts";
import type { Attempt, Dispatch, Prepared, Release, Uncommitted } from "./types.ts";
import { releaseRequestBody } from "./request-body.ts";
import { type ToolCallIdsRun, attemptIds } from "./tool-call-ids.ts";

/** Lossy UTF-8, as the server keeps an upstream error body (capture.rs `from_utf8_lossy`). */
const lenient = new TextDecoder();

/** What attempt.ts needs of the run beyond its state: the steps of other sections it calls. */
export interface AttemptRun extends ToolCallIdsRun, LaneAttemptRun {
  readonly blocksClock: () => number;
}

/**
 * Hands an attempt's permit back, once, with how the attempt ended; in the background. The release says
 * what the retries need (`ReleaseFacts`): a committed attempt is served (a repeat's budget take comes
 * back, its gate opens, a first attempt that succeeded credits its workspace), a repeat stays out of the
 * breaker's counts, a refusal feeds the route's refused share. `defer`: the permit is a refusing recovery
 * probe's, released when the failover settles (`settleHeld`). `errorBody`: the upstream's error body, as read
 * (content.md 3.1 step 5), for the attempt's record in the content. `answered`: the upstream answered as its own API
 * allows and Gray failed the answer (`answeredFailure`): released as its route's success, as the server closes it
 * (`Some((true, 0))`: its circuit and samples, the rests on its key, the retry credit, the conversation's cache
 * affinity), but no answer was delivered: no account-block gate hears it (the server's `answer_delivered`), and its
 * record says Gray failed it.
 */
export function endAttempt(
  run: AttemptRun,
  attempt: Attempt,
  outcome: EndpointOutcome,
  upstreamMayStillWork: boolean,
  code: string | null,
  facts: ReleaseFacts & {
    readonly defer?: boolean;
    readonly errorBody?: Uint8Array;
    readonly rejected?: boolean;
    readonly answered?: boolean;
    readonly failure?: AttemptFailure;
    readonly routeAttemptCode?: RouteAttemptCode;
    readonly routeAttemptRelayStatus?: number;
    readonly routeAttemptDeclineStatus?: number;
    /** An account fault (`peerFailed`): the account faults in its route's window, this one included (`AccountFaultVerdict.faults`). */
    readonly routeAttemptAccountFaults?: number;
    /** Outcome of the entry's `GET /v1/peer/attempts/<rid>` follow-up (`PEER_FOLLOW_UP_OUTCOMES`). */
    readonly peerFollowUp?: PeerFollowUpOutcome;
  } = {},
): void {
  if (attempt.ended) return;
  attempt.ended = true;
  // What becomes of a ModelTrace fingerprint probe says nothing of its route's health (`CallerState.fingerprintCheck`)
  // and suppresses early rechecks (`noRecheck`). Customer-pinned requests (`pinnedByCustomer`, 2026-12-23
  // anti-griefing) stay out of hourly availability/uptime (`healthExempt` on successes and failures alike), route
  // circuits, measured ranking samples, and isolate congestion/decline pressure, while a pinned success still closes
  // circuits/ends rests, supplier account/rate-limit rests still file (`restRoute`), and permanent 401/402/403/404
  // refusals still trigger early rechecks (no `noRecheck`).
  const noRecheck = run.caller.fingerprintCheck;
  const pinned = pinnedByCustomer(run.caller, run.routing.preference, run.routing.ignoreSingleSupplier);
  const freed = attempt.freeNoUsage === true ? FREE_DELIVERY : null;
  const released = freed?.outcome ?? outcome;
  const pinnedFailure = pinned && released.kind === "supplier_failure";
  const pinnedDecline = pinned && outcome.kind === "not_counted" && (outcome.reason === "relay_declined" || outcome.reason === "relay_pacing_declined");
  // Every other end of a stack route's attempt fills its route's window of the account-fault guard (`peerFailed` says
  // an account fault itself), so the guard reads the route's latest attempts, not its latest faults alone.
  // Nothing is read or written while the isolate holds no route with an account fault in its window.
  if (attempt.peer !== undefined && facts.routeAttemptAccountFaults === undefined && !noRecheck && !pinned) {
    const faults = run.deps.accountFaults ?? isolateAccountFaults();
    if (faults.size > 0) faults.other(rankKeyOf(attempt.route.record, run.facts.stream === true, rankRegion(run, attempt.route.record)));
  }
  // A stack VM's report of the stream it read for a buffered hop is the attempt's own timing from here, before its end
  // is taken and either record is built (peer-end.ts).
  peerStreamTiming(attempt, run.facts.stream === true);
  // An attempt ends when its answer's read ended, before its settlement: a buffered one's body (r24), a stream's upstream
  // end (relay.ts `onUpstreamEnd`). Its measure's latency and its record's duration leave the charge's round trip out,
  // as its first token never waited for it. One that failed or was left before then ends now. Either end is never before
  // its first content (as `upstreamEnded`): a clock that stepped back since must not leave its time to first token past
  // its end, a stack hop's body read on the entry's clock after a first content its VM reported included.
  const { elapsedMs } = attempt.timing.end(() => run.deps.clock());
  const ttft = attempt.timing.ttftMs;
  if (run.admitting.current === attempt) run.admitting.current = null;
  const record = attempt.route.record;
  const answered = facts.answered === true;
  if (attempt.peer !== undefined && outcome.kind === "success") peerTookBody(attempt.peer.peer, run.facts.requestBytes);
  // Single decline signal per draw (2026-12-19):
  // - `"off"`: legacy `DeclineMemory` only; never touches `SoftCapacityMemory`.
  // - `"redraw_only"`: updates `DeclineMemory` (for fresh draws) AND `SoftCapacityMemory` (for declined redraws).
  // - `"all"`: updates `SoftCapacityMemory` only (`DeclineMemory` unused).
  const congestionMode = resolveCongestionMode(run.deps.cfg.routingCongestionMode);
  if (congestionMode !== "all" && outcome.kind === "not_counted" && (outcome.reason === "relay_declined" || outcome.reason === "relay_pacing_declined") && !run.caller.modelCheck && !pinned) {
    (run.deps.declines ?? isolateDeclines()).declined(record.endpointId, record.model, run.deps.clock());
  }
  if (congestionMode !== "off" && !pinned) {
    const softOutcome = softCapacityOutcomeOf({
      modelCheck: run.caller.modelCheck,
      rejected: facts.rejected === true,
      outcome,
      ...(facts.routeAttemptCode === undefined ? {} : { routeAttemptCode: facts.routeAttemptCode }),
    });
    (run.deps.softCapacity ?? isolateSoftCapacity()).recordOutcome(record.endpointId, record.model, softOutcome, run.deps.clock());
  }
  // An attempt at the session's provider that did not succeed: the session's route failed this request
  // (docs/utility-routing.md "Sessions", `failed`). A pre-dial `relay_declined` / `relay_pacing_declined`
  // invalidates the pin on this isolate so the next turn redraws instead of staying glued to the declining route.
  if (outcome.kind !== "success" && run.routing.sessionProvider !== null && run.routing.sessionProvider === record.endpointId) {
    run.routing.sessionRouteFailed = true;
    if (
      outcome.kind === "not_counted" &&
      (outcome.reason === "relay_declined" || outcome.reason === "relay_pacing_declined") &&
      run.routing.session !== null &&
      run.caller.key !== null &&
      run.routing.sessionEstablishedAt !== null
    ) {
      markSessionDeclined(run.deps.sessions ?? isolateSessions(run.deps.cfg), run.caller.key.workspaceId, run.routing.session.key, record.endpointId, run.routing.sessionEstablishedAt);
    }
  }
  // A warm session's request, or one bound to the operator it dials, carried this route's overdue probe and the relay
  // declined it: one ceiling passes before another such request does (preference.ts `pauseWarmCarry`). Any other `key`
  // session and a request without one go as before.
  if (
    outcome.kind === "not_counted" &&
    (outcome.reason === "relay_declined" || outcome.reason === "relay_pacing_declined") &&
    (run.routing.operatorLocked || (run.routing.sessionHit && run.routing.session?.kind !== "key" && run.routing.sessionProvider !== record.endpointId)) &&
    run.admitting.planProbe === record.endpointId
  ) {
    pauseWarmCarry(run.deps.sessions ?? isolateSessions(run.deps.cfg), rankKeyOf(record, run.facts.stream === true, rankRegion(run, record)), run.deps.clock() + run.deps.cfg.endpointProbeCeilingSeconds * 1000);
  }
  // The serving supplier answered this client and tool shape: a block its gate remembered has lifted. A
  // re-test lease its answer or refusal did not settle goes back, for the next attempt of its shape to carry.
  if (outcome.kind === "success" && !answered) gates(run).served(record.operator, record.model, run.routing.pattern, run.blocksClock());
  // An answer at the attempt's rank key ends the rests on it that began no later than it was sent (the server's
  // `served_rest`, as its ranker records the answer): this isolate's ranking stops reading them at once, as the
  // shard tells the roots (rests.ts `ShardRests.answered`).
  if (outcome.kind === "success" && !noRecheck) restsAnswered(run, attempt);
  // A delivered answer establishes the request's session at its route, or refreshes the session it hit there
  // (docs/utility-routing.md "Sessions", `SessionStore.answered`): at the route's customer prices, judged against the
  // records as they were when the attempt started, so a late answer never replaces a newer provider.
  if (outcome.kind === "success" && run.routing.session !== null && run.caller.key !== null && run.routing.snapshot !== null) {
    const rate = attempt.route.rate;
    const prices = { input: rate.input, output: rate.output, cacheRead: rate.cacheRead ?? null };
    const idle = (run.routing.snapshot.routing?.policy ?? DEFAULT_ROUTING_POLICY).sessionIdleMs;
    const establish = !(run.routing.sessionHit && run.routing.sessionProvider === record.endpointId);
    // The session's route failed this request and another route answered: the record says the session re-drew for that
    // failure (review r17-gateway-5 finding 37; the server's `session_redrawn`).
    if (run.routing.sessionHit && run.routing.sessionRouteFailed && establish && run.routing.routingEvidence !== null) run.routing.routingEvidence = { ...run.routing.routingEvidence, session: { kind: "redraw", reason: "failed" } };
    const sessions = run.deps.sessions ?? isolateSessions(run.deps.cfg);
    clearSessionDeclined(sessions, run.caller.key.workspaceId, run.routing.session.key);
    const answeredAt = run.deps.clock();
    const hadPin = !establish && run.routing.sessionEstablishedAt !== null && sessions.get(run.caller.key.workspaceId, run.routing.session.key, answeredAt, idle)?.endpointId === record.endpointId;
    sessions.answered(run.caller.key.workspaceId, run.routing.session.key, record.endpointId, prices, attempt.startedAt, answeredAt, idle, establish);
    if (!run.routing.priceOverflowGuarded && !hadPin) {
      markSessionUnguarded(sessions, run.caller.key.workspaceId, run.routing.session.key, record.endpointId, answeredAt);
    }
  }
  if (attempt.retest !== undefined && attempt.retest !== null) {
    gates(run).drop(attempt.retest);
    attempt.retest = null;
  }
  const dropped = run.log.droppedNulls.get(attempt);
  const ids = attemptIds(run, attempt);
  // An answered failure's record says Gray failed it (the server's `EventStatus::Error`, no failure kind).
  const ended = answered ? "gray_error" : outcome.kind === "success" ? "success" : outcome.reason;
  // Its answer's checks where the answer was the provider's (docs/error-rates.md): a peer attempt's are the stack VM's,
  // which classified the vendor's answer, a refused one too, whose bytes the entry never saw (none without them).
  const later = attempt.checksLater;
  attempt.checksLater = undefined;
  const rejected = facts.rejected === true;
  // A peer attempt's are read again from its `end` as the record is written (`withPeerTrace`): an attempt that ended
  // before the hop's `end` was in has them only then (review r14 whole-pr blocker 1).
  const checks =
    attempt.peer !== undefined
      ? peerAttemptChecks(attempt, ended, code, rejected)
      : countedChecks(attempt.checks ?? later?.() ?? UNCOUNTED_CHECKS, { outcome: ended, code, rejected, deadlineCut: attempt.deadlineCut === true });
  const recordAt = run.log.attempts.length;
  if (attempt.peer !== undefined) run.log.peerEnded.set(recordAt, { attempt, ended, code, rejected });
  run.log.attemptAt.set(permitKey(attempt.permit), recordAt);
  const streamed = upstreamStreamed(run, attempt);
  run.log.measuredAs.set(permitKey(attempt.permit), { inSession: attempt.inSession, streamed });
  run.log.attempts.push({
    endpointId: record.endpointId,
    operator: record.operator,
    startedAt: attempt.startedAt,
    durationMs: elapsedMs,
    status: attempt.status,
    outcome: ended,
    code,
    model: record.model,
    protocol: record.protocol,
    upstreamModel: record.upstreamModel,
    upstreamHost: hostOf(record.url),
    selection: attempt.selection,
    ...(attempt.retry?.cls === undefined ? {} : { retryClass: attempt.retry.cls }),
    ...(attempt.retry?.inBandStatus === undefined ? {} : { inBandStatus: attempt.retry.inBandStatus }),
    ...(attempt.retry?.signature === undefined ? {} : { retrySignature: signatureReference(attempt.retry.signature) }),
    ...(attempt.retry?.disposition === undefined ? {} : { disposition: attempt.retry.disposition }),
    ...(attempt.retry?.legacyText === true ? { legacyText: true } : {}),
    // A served attempt that followed a failure is where retries stopped (`retry_stop` `served`).
    ...(attempt.committed && run.admitting.retryStop === "served" ? { retryStop: "served" } : {}),
    ...(attempt.errorDetail === undefined ? {} : { errorDetail: attempt.errorDetail }),
    // Each attempt's own, whatever its end (capture.rs `attempt_finished`).
    ...(ttft === null ? {} : { ttftMs: ttft }),
    ...(facts.errorBody === undefined || facts.errorBody.length === 0 ? {} : { errorBody: lenient.decode(facts.errorBody), errorBodyTruncated: facts.errorBody.length >= ERROR_BODY_LIMIT }),
    ...(dropped === undefined ? {} : { droppedNulls: dropped }),
    ...(ids === null ? {} : { toolCallIds: ids }),
    ...(attempt.usageNote === undefined ? {} : { usageNote: attempt.usageNote }),
    ...(attempt.usageRefusal === undefined ? {} : { usageRefusal: attempt.usageRefusal }),
    ...(attempt.rest === undefined ? {} : { restCause: attempt.rest.cause, restUntilMs: attempt.rest.untilMs }),
    ...(facts.rejected === true ? { rejected: true } : {}),
    ...(attempt.group === undefined || attempt.dispatchedAtMs === undefined ? {} : { dispatch: dispatchRecord(unbudgeted(attempt.group), attempt.ranked, attempt.dispatchedAtMs) }),
    ...(checks.toolCallCheck === null ? {} : { toolCallCheck: checks.toolCallCheck }),
    ...(checks.outputCheck === null ? {} : { outputCheck: checks.outputCheck }),
    // The lane's every attempt says whether it failed on its provider's answer (`laneFailures`): false where nothing
    // said so, which tells gray-jobs this entry sends it (2026-11-23).
    ...(run.lane === null ? {} : { providerFailure: attempt.providerFailure === true }),
    ...(noRecheck || pinned ? { healthExempt: true as const } : {}),
    ...(noRecheck ? { noRecheck: true as const } : {}),
    // Its route's estimate as its ranking read it (r29), apart from the measures a held refusal replaces.
    ...(attempt.estimate === undefined ? {} : { rankedEstimate: attempt.estimate }),
    // Closed-list stack `not_dialed` code (`@gray/lane-wire` `ROUTE_ATTEMPT_CODES`), never free text.
    ...(facts.routeAttemptCode === undefined ? {} : { routeAttemptCode: facts.routeAttemptCode }),
    ...(facts.routeAttemptRelayStatus === undefined ? {} : { routeAttemptRelayStatus: facts.routeAttemptRelayStatus }),
    ...(facts.routeAttemptDeclineStatus === undefined ? {} : { routeAttemptDeclineStatus: facts.routeAttemptDeclineStatus }),
    ...(facts.routeAttemptAccountFaults === undefined ? {} : { routeAttemptAccountFaults: facts.routeAttemptAccountFaults }),
    ...(facts.peerFollowUp === undefined ? {} : { peerFollowUp: facts.peerFollowUp }),
  });
  // F2 D9/D111: every pick the TEE made is reported. A lane attempt whose fetch took the body is
  // reported as what the vendor did with it; one that ended before the body was taken (connect,
  // unsent, client left, composition refusal, mapping) is still reported, as the release-only
  // `not_sent` that frees the relay's lease without cooling or disabling the account (D29, D72,
  // D120 F3). The account is pushed onto `lanePrevious` only when the vendor saw it.
  if (run.lane !== null && attempt.lane !== undefined && attempt.sentToVendor !== true) attempt.laneNotSentReport = true;
  if (run.lane !== null && attempt.lane !== undefined && (attempt.sentToVendor === true || attempt.laneNotSentReport === true)) {
    laneAttemptEnded(run, attempt, outcome, code, attempt.sentToVendor === true);
  }
  const {
    defer,
    errorBody: _errorBody,
    rejected: _rejected,
    answered: _answered,
    failure,
    routeAttemptCode: _routeAttemptCode,
    routeAttemptRelayStatus: _routeAttemptRelayStatus,
    routeAttemptDeclineStatus: _routeAttemptDeclineStatus,
    routeAttemptAccountFaults: _routeAttemptAccountFaults,
    peerFollowUp: _peerFollowUp,
    ...rest
  } = facts;
  // An answer its client got free goes back as @gray/endpoint's FREE_DELIVERY says (the server's
  // `FreeDelivery::attempt_end`; area circuit, op `delivered_free`): its route's success, saying so, never a
  // supplier failure of its circuit.
  // Its ranking sample's measures (the server's `Observation`): its latency, its own time to first token, the output
  // tokens a charged answer's throughput counts (none for a free one, one Gray failed, or one whose output speed cannot
  // be told from it: `throughputTokens`, docs/live-speed.md "Output speed"), a counted failure's kind.
  const charged = released.kind === "success" && !answered && freed === null;
  // A model check, or a request that chose its routes, is no speed sample (`speedSampled`): its measure keeps latency,
  // failure and session for availability and the circuit, with no time to first token and no throughput, so its
  // record's route attempt shows no speed either ("what the page shows and what routing samples are one measurement").
  // The attempt's own `ttftMs` in the record stays as measured.
  const sampled = speedSampled(run.caller, run.routing.preference);
  const tokens =
    charged && sampled
      ? throughputTokens({ protocol: record.protocol, billed: attempt.outputTokens ?? 0, textOnly: attempt.textOnly === true, multiCandidate: attempt.multiCandidate === true, timed: ttft !== null, reasoning: attempt.gateReasoning, start: attempt.timing.contentStart ?? undefined, observedBytes: attempt.observedOutputBytes })
      : null;
  const measure: OutcomeMeasure = [
    elapsedMs,
    sampled ? ttft : null,
    tokens ?? 0,
    released.kind === "supplier_failure" ? (failure ?? "protocol") : null,
    // In session (r17, docs/utility-routing.md "The long record"): its route was the session's provider on this isolate
    // when it opened (`inSession`); a rate limit outside a session counts against no availability.
    attempt.inSession ? 1 : 0,
  ];
  // Its record's route attempt carries the same measures (r15, docs/live-speed.md), in its upstream's form,
  // plus the closed-list attempt code for failures/rate-limits (N3 soak enforcement); output tokens only where its
  // throughput counts them.
  const measures = attemptMeasures(released, measure, tokens !== null, streamed);
  const derivedCode = attemptRouteCode({
    routeAttemptCode: facts.routeAttemptCode,
    retryClass: attempt.retry?.cls,
    measures,
    outcome: ended,
    rejected,
  });
  run.log.attempts[recordAt] = {
    ...run.log.attempts[recordAt]!,
    measures,
    ...(derivedCode === undefined ? {} : { routeAttemptCode: derivedCode }),
  };
  const est = estimationPoint(attempt, charged, tokens);
  // Anti-griefing (2026-12-23): a customer-pinned `supplier_failure` or relay decline releases its permit
  // health-neutrally (never tripping the circuit, incrementing failure/decline/pacing counts, or extending a recovery
  // cooldown) while keeping concurrency hold (`unobserved`), token accounting, and the attempt's own log record truthful.
  // Pinned successes also omit `measure` on release (`est` is already null whenever `pinned` is true because
  // `pinnedByCustomer` implies `!speedSampled`) so pinned traffic stays symmetric and never feeds measured ranking
  // samples (`circuit.ts` `rankingState`/`rankingKey`), while still closing open circuits and clearing rests.
  const pinnedNeutral = pinnedFailure || pinnedDecline;
  const permitOutcome: EndpointOutcome = pinnedNeutral ? { kind: "not_counted", reason: "gray_error" } : released;
  const { refusal: _pinnedRefusal, ...neutralRest } = rest;
  const release: ReleaseFacts = {
    ...(pinnedNeutral ? neutralRest : rest),
    stream: run.facts.stream === true,
    ...(pinned ? {} : { measure }),
    ...(pinned || !sampled || run.facts.requestBytes <= 0 ? {} : { requestBytes: run.facts.requestBytes }),
    ...(est === null ? {} : { est }),
    ...(attempt.totalTokens !== undefined && attempt.totalTokens > 0 ? { tokens: attempt.totalTokens } : {}),
    // The shard's view of the account-block gates hears the answer too (a refusal's block comes in `facts`).
    ...(outcome.kind === "success" && !answered ? { accountBlock: { kind: "served" as const, model: record.model, pattern: run.routing.pattern } } : {}),
    ...(attempt.committed ? { served: true } : {}),
    ...(attempt.next === "same_operator" || attempt.next === "same_route" || attempt.next === "second_opinion" ? { repeat: true } : {}),
    ...(pinnedNeutral || freed === null ? {} : { freeNoUsage: freed.freeNoUsage }),
  };
  // The upstream may still be working on what it took only when the attempt did not end as its route's success (the
  // server's close_attempt `unknown_upstream`: consumed, not transport-complete, and not a success observation): a
  // success, an answered failure cut mid-stream among them, gives its permit back at once (review r31 finding 4).
  const unobserved = upstreamMayStillWork && released.kind !== "success";
  if (defer === true) {
    run.admitting.deferred.set(permitKey(attempt.permit), { upstreamMayStillWork: unobserved, facts: release });
    return;
  }
  run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, attempt.permit, permitOutcome, unobserved, release));
}

/**
 * Whether the client of `attempt` waited UPSTREAM_ATTEMPT_SECONDS for its stream before it left: the wait after which
 * Gray itself gives a stream to another operator when it can. Unset (0), nothing says how long is too long. A buffered
 * answer is silent until it is whole, so its silence says nothing. A model check tells its own story.
 */
export function leftOverdue(run: Pick<AttemptRun, "deps" | "presence" | "caller" | "facts">, attempt: Attempt): boolean {
  const boundMs = run.deps.cfg.upstreamAttemptSeconds * 1000;
  const leftAt = run.presence.at;
  return boundMs > 0 && run.facts.stream === true && !run.caller.modelCheck && run.presence.reason === "client_left" && leftAt !== null && leftAt - attempt.startedAt >= boundMs;
}

/**
 * Notes that the client left `attempt`, whose upstream had the request, before a byte of an answer came. Nothing is
 * charged for that, so the leaving counts toward its key's free-disconnect limit (@gray/account
 * `UNANSWERED_DISCONNECT_CLASSES`), on the request's record and on its hold's release (answer.ts `fail`). A stack VM
 * sends its headers with the first event it releases, so a client that left before that is told apart here alone.
 */
export function noteUnanswered(run: AttemptRun, attempt: Attempt): void {
  if (run.caller.modelCheck || run.settlement.token === null || run.settlement.holdDecided) return;
  if (leftCounts(run.presence, attempt.startedAt, run.deps.cfg.upstreamAttemptSeconds * 1000, run.facts.stream === true)) run.settlement.freeDisconnectClass = attempt.peer === undefined ? "model_api_unanswered" : "stack_peer_unanswered";
}

/**
 * Ends `attempt`, whose client left before its answer committed, with `code`. `silent`: the upstream had the request and
 * sent nothing but keep-alives.
 *
 * The client's leaving counts against no route, save when the stream was silent all of that wait (`leftOverdue`). Its
 * route hung, so the attempt is its timeout (once per workspace in the breaker's window, client-hangs.ts `HangMemory`),
 * and the request's session tries its other routes first for as long.
 */
export function endLeft(run: AttemptRun, attempt: Attempt, code: string, silent: boolean, peerFollowUp?: PeerFollowUpOutcome): void {
  const leftAt = run.presence.at;
  const key = run.caller.key;
  const followUpFact = peerFollowUp === undefined ? {} : { peerFollowUp };
  if (!silent || key === null || leftAt === null || !leftOverdue(run, attempt)) {
    endAttempt(run, attempt, { kind: "not_counted", reason: "client_left" }, true, code, followUpFact);
    return;
  }
  const record = attempt.route.record;
  const hangs = run.deps.hangs ?? isolateHangs();
  const windowMs = run.deps.cfg.endpointBreakerStaleSeconds * 1000;
  if (run.routing.session !== null) hangs.avoid(key.workspaceId, run.routing.session.key, record.endpointId, leftAt + windowMs);
  if (!hangs.counts(rankKeyOf(record, true, rankRegion(run, record)), key.workspaceId, leftAt, windowMs)) {
    endAttempt(run, attempt, { kind: "not_counted", reason: "client_left" }, true, code, followUpFact);
    return;
  }
  // Its record names it as any timeout's (sinks.ts `attemptRouteCode`).
  attempt.retry = { cls: "timeout" };
  endAttempt(run, attempt, { kind: "supplier_failure", reason: "timeout" }, true, code, { failure: "timeout", ...followUpFact });
}

/**
 * Whether `attempt` is measured as a stream (docs/live-speed.md "The upstream's form"): its upstream's form where it is
 * established (`Attempt.upstreamTransfer`: a buffered Codex request's stream, a buffered read, a stack VM's report),
 * else the request's own. Its route attempt's `streamed` and the generation statistics read it; the rank key, the
 * breaker, rests, billing and the request's record keep the request's form.
 */
function upstreamStreamed(run: AttemptRun, attempt: Attempt): boolean {
  return attempt.upstreamTransfer === undefined ? run.facts.stream === true : attempt.upstreamTransfer === "streamed";
}

/**
 * One lane attempt's end, as its relay's scheduler hears it (F2 D9): the coarse outcome word, the
 * four usage counters and a latency band — metadata only, and never the request's content, its id,
 * or a credential. A sent attempt's account is pushed onto its relay's `lanePrevious` list first,
 * so a retry at that relay asks its scheduler for a different one (`pickFor`'s `previous`); the
 * committed attempt is reported by {@link reportLaneOutcome} at the request's end with the request's
 * final usage, so it is not reported twice here. D72/D111: a `reached` false attempt (the egress
 * sidecar failed before the vendor connection, or the attempt ended before its body was taken) is not
 * put on the list, because no vendor saw the account, and is reported as not sent
 * (`reportLaneNotSent`). D120 F3: that report is the release-only `not_sent` with the account and the
 * pick's lease key, never an outcome word (`upstream_error`, `timeout`, `client_left`): a scheduler
 * that cools an account on those words would otherwise cool a healthy account for the lane's own
 * egress or for a client that left.
 */
export function laneAttemptEnded(run: AttemptRun, attempt: Attempt, outcome: EndpointOutcome, code: string | null, reached: boolean): void {
  const lane = run.lane;
  const serving = attempt.lane;
  if (lane === null || serving === undefined) return;
  if (!reached) {
    if (!attempt.committed) reportLaneNotSent(run, serving.relayId, serving.accountId, serving.requestRef);
    return;
  }
  const word = laneOutcomeWord({
    ok: attempt.committed && (code === null || code === ""),
    status: attempt.status,
    // A stream its client gave up on is its route's timeout (`endLeft`), but the client ended it: no account is cooled for it.
    clientLeft: code === "client_left" || code === "client_left_unread" || (outcome.kind === "not_counted" && outcome.reason === "client_left"),
    timedOut: outcome.kind === "supplier_failure" && outcome.reason === "timeout",
    rateLimited: attempt.status === 429 || (outcome.kind === "supplier_failure" && outcome.reason === "rate_limited"),
    authFailed: attempt.status === 401 || attempt.status === 403,
    quotaExhausted: attempt.status === 402,
    overloaded: attempt.status === 503 || attempt.status === 529,
    // A 4xx the classifier read as the supplier's (its own credit or key refused in the body, a route fault) still
    // cools the account; one it read as the customer's request refused does not (AF-19).
    supplierFailure: outcome.kind === "supplier_failure",
  });
  const previous = run.laneRelays.lanePrevious.get(serving.relayId);
  if (previous === undefined) run.laneRelays.lanePrevious.set(serving.relayId, [{ account_id: serving.accountId, outcome: word }]);
  else previous.push({ account_id: serving.accountId, outcome: word });
  if (attempt.committed) return;
  // D116(a): the report names the pick's lease, so it can never free another pick's slot.
  reportLanePick(run, lane, serving.relayId, {
    account_id: serving.accountId,
    request_ref: serving.requestRef,
    outcome: word,
    usage: laneUsage(run.settlement.usage),
    latency_bucket: latencyBand(run.deps.clock() - attempt.startedAt),
  });
}

/**
 * The receipt of a 403 the lane answered because it could not carry out the appends its relay's
 * policy allowed (F2 hooks-10, D3): the customer reads the same fixed refusal a policy block gives,
 * so the event log records the refusal too — the module that ran, and `policy_unavailable` (it was
 * carried out neither way). Nothing was forwarded, so there is no `request.forwarded`.
 */
export function laneCompositionRefused(run: AttemptRun, route: Route): void {
  const lane = run.lane;
  const relayId = relayOf(route);
  if (lane === null || relayId === null) return;
  const record = lane.policies.get(relayId);
  run.receipt.laneDraft = receiptDraft({
    modifiedEvents: [],
    policy: { type: "relay_policy.refused", moduleSha256: record?.moduleSha256 ?? "0".repeat(64), policyVersion: record?.policyVersion ?? 0n, reasonCode: "policy_unavailable" },
    forwardedHash: null,
    accountId: null,
    upstreamModel: route.record.upstreamModel,
    upstream: laneUpstreamOf(route.record),
  });
  run.receipt.winningReceipt = "lane";
  run.receipt.laneReceiptId ??= newLaneReceiptId();
}

/**
 * What followed the attempt that failed last, on its record, where the server's request log notes it
 * (record.rs `retry_next`, `backoff_ms`, `retry_stop`): the next attempt's tier and the wait before it, or
 * `none` and why no further attempt went.
 */
export function noteFollowed(run: AttemptRun, next: Next, backoffMs: number | null, stop?: string): void {
  const at = run.log.attempts.length - 1;
  const last = run.log.attempts[at];
  if (last === undefined || last.outcome === "success") return;
  run.log.attempts[at] = { ...last, retryNext: next, ...(backoffMs === null ? {} : { backoffMs: Math.round(backoffMs) }), ...(stop === undefined ? {} : { retryStop: stop }) };
}

export function leftDetail(
  run: AttemptRun,
  attempt: Attempt | null,
  received: number,
  delivered = 0,
  freeDisconnectClass?: FreeDisconnectClass,
): Release["detail"] {
  const at = run.presence.at ?? run.deps.clock();
  return {
    ms_read: attempt === null ? 0 : at - attempt.startedAt,
    bytes_received: received,
    bytes_delivered: delivered,
    ...(freeDisconnectClass === undefined ? {} : { free_disconnect_class: freeDisconnectClass }),
    endpoint: attempt?.route.record.endpointId ?? null,
    provider: attempt?.route.record.operator ?? null,
    attempt: attempt?.index ?? null,
    key: run.caller.key?.keyId ?? null,
  };
}

/** The attempt answered: the rests its rank key was in that began no later than it was sent end in this isolate's ranking. */
export function restsAnswered(run: AttemptRun, attempt: Attempt): void {
  const known = run.admitting.permitRests.get(permitKey(attempt.permit));
  if (known === undefined) return;
  run.deps.shardRests?.answered(attempt.route.record.capacityKey, known.key, attempt.startedAt, known.rests);
}

/**
 * The current attempt at `attempt`'s route failed in a way that rests it (`rest_route`): the rest `reading`'s cause
 * says is filed, in the background, at the roots of the routes of the request's snapshot its scope covers, under the
 * route's current credential and configuration only (a rotated key or a changed configuration serves at once); the
 * request log's attempt names the rest in force on its route, this one or one already running longer there. It
 * begins on the gateway's clock, as the shard's permits, whose answers end it, are timed. The request's next acquire
 * at a covered route waits for the filing (`acquire`, `restFilings`).
 *
 * A lane relay's route rests on no failure (`laneRouteFilesNoRest`): each is one of the relay's accounts', which the relay
 * and egress cool themselves. Its circuit and samples count it as before, and the request goes on
 * as it would without a rest (the relay's next pick, or `lane_account_unavailable` when it has no account left).
 */
export function restRoute(run: AttemptRun, attempt: Attempt, reading: RestReading, status: number | undefined): void {
  if (laneRouteFilesNoRest(run.lane, attempt.route.record)) return;
  const decided = decideRest(reading, restConfigOf(run.deps.cfg));
  const known = run.admitting.permitRests.get(permitKey(attempt.permit));
  if (decided === undefined || known === undefined) return;
  const sinceMs = run.deps.clock();
  const until = restUntil(BigInt(sinceMs), decided.lengthMs);
  const untilMs = until > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(until);
  const r = attempt.route.record;
  // The failing key's egress region: an entry's endpoint route rests its own keys (`lane-<env>`), not the `api` address's.
  const region = rankRegion(run, r);
  const scopeId = restScopeId(decided.scope, r.endpointId, r.model, r.configFingerprint, r.credentialGeneration, known.key, region);
  const inForce = restInForce({ scopeId, cause: decided.cause, untilMs }, known.rests, sinceMs);
  if (inForce !== undefined) attempt.rest = inForce;
  const roots = run.io.endpointRoots;
  if (roots === null || untilMs <= sinceMs) return;
  const all = run.routing.snapshot?.routes ?? [];
  const routes = all.filter((route) => route.endpointId === r.endpointId);
  const window = { sinceMs, untilMs, status: status ?? null, said: reading.said ?? null };
  const filing = fileRest(roots, routes, r, known.key, decided, window, region, run.deps.cfg.endpointRootFileRestTimeoutMs);
  run.admitting.restFilings.add(restRoots(routes, r, decided.scope), filing);
  run.ctx.waitUntil(filing);
  // One AWS account is one failure domain (the Bedrock design adjustments, section 2 item 6; review F20, ruled
  // 2026-12-15): an account-level rest of the whole endpoint at a Bedrock route rests every other endpoint whose profile
  // ARN names the same account, whichever supplier workspace registered it. Each is filed under that endpoint's own
  // scope, so its own answer ends it; the request's next acquire waits for these filings too, so its failover does not go
  // to the same account. A route-wide or model-wide rest (a rate limit, one model's quota) says nothing about the account.
  // A refused key (`auth`) spreads only once a second, different key of the account is refused while the first still
  // rests (option (c) of the F20a review, ruled 2026-12-15): one dead key is that key's, and spreading it kept every peer
  // rested for as long as the dead key stayed in Gray, re-filed at each of its refusals. Bedrock answers produce no
  // account-wide `restricted`, `credit` or `quota` rest today; those spread at once when they appear.
  if (decided.scope !== "endpoint") return;
  const account = bedrockAccount(r);
  if (account === null) return;
  if (decided.cause === "auth") {
    const refusals = run.deps.bedrockRefusals ?? isolateAccountRefusals;
    if (!refusals.noteRefusedKey(account, keyDigest(attempt.credential), sinceMs, untilMs)) return;
  }
  const peers = bedrockAccountPeers(all, r);
  if (peers.size === 0) return;
  // Counts only: the account number names the supplier's AWS account and stays out of logs.
  emitStructuredLog({ level: "warn", event: "bedrock_account_rest", endpoint_id: r.endpointId, cause: decided.cause, peer_endpoints: peers.size });
  // A peer's rest says it rests with its account, not that its own key was refused (`said`; N1 of the F20a review).
  const peerWindow = { ...window, said: BEDROCK_ACCOUNT_REST_SAID };
  for (const peerRoutes of peers.values()) {
    // The rest covers the peer's routes under its first route's credential generation and configuration (rests.ts
    // `covers`); a snapshot holds one generation per endpoint, so that is every route of the peer.
    const peer = peerRoutes[0]!;
    const peerFiling = fileRest(roots, peerRoutes, peer, known.key, decided, peerWindow, rankRegion(run, peer), run.deps.cfg.endpointRootFileRestTimeoutMs);
    run.admitting.restFilings.add(restRoots(peerRoutes, peer, decided.scope), peerFiling);
    run.ctx.waitUntil(peerFiling);
  }
}

/** Whether `route` is its request's session's established provider on this isolate now (`SessionStore.get`). */
export function inSessionNow(run: AttemptRun, route: Route): boolean {
  if (run.routing.session === null || run.caller.key === null) return false;
  const idle = (run.routing.snapshot?.routing?.policy ?? DEFAULT_ROUTING_POLICY).sessionIdleMs;
  const sessions = run.deps.sessions ?? isolateSessions(run.deps.cfg);
  const record = sessions.get(run.caller.key.workspaceId, run.routing.session.key, run.deps.clock(), idle);
  return record !== null && record.endpointId === route.record.endpointId && !isSessionDeclined(sessions, run.caller.key.workspaceId, run.routing.session.key, record);
}

/** What classification words a refusal with, and whether the attempt asked its route for an image. */
export function classifyContext(run: AttemptRun, model: string, route: Route): ClassifyContext {
  return {
    model,
    upstreamModel: route.record.upstreamModel,
    endpoint: { name: route.record.name, baseUrl: route.record.baseUrl },
    // A provider's message that quotes an original the attempt sent names the handle the client sent.
    restored: run.facts.toolIds?.restoredPairs ?? [],
    // An image route's answer that it drew no image is read as such only where the attempt asked for one:
    // a route that proved image output, for a request it may answer with one (`asks_for_image`).
    image: run.admitting.dispatcher !== null && run.admitting.dispatcher.plan.scope !== "generation" && provesImageOutput(route),
    textFallback: run.deps.cfg.errorTextFallback === "on",
  };
}

/**
 * The bound of an attempt about to go to `route` until its first bytes after the response headers
 * (`Dispatcher.attemptBound`), when UPSTREAM_ATTEMPT_SECONDS is set. The server also skips a route whose measured
 * time to first token is longer; this gateway measures none per route yet (no ranking samples, gateway.md 13.2),
 * so none is skipped.
 */
export function attemptBound(run: AttemptRun, d: Dispatcher, route: Route, answerDeadline: number, retest: BlockLease | null): number | null {
  const seconds = run.deps.cfg.upstreamAttemptSeconds;
  return d.attemptBound(route, retest, run.deps.clock(), seconds > 0 ? seconds : null, answerDeadline);
}

/** The isolate's account-block gates. */
export function gates(run: AttemptRun): AccountBlockGates {
  return run.deps.accountBlocks ?? accountBlockIsolate;
}

/**
 * A recovery lease the request took for `route` goes back (the server's `abandon_recovery`: `skipped`, and
 * `close_attempt` of an attempt that never left the gateway): the one its plan's head holds, and any its ranking took
 * at the route's rank key in the request's mode.
 */
export function abandonLease(run: AttemptRun, route: Route): void {
  run.ctx.waitUntil(run.routing.heldProbe.passed(route.record.endpointId));
  const snapshot = run.routing.snapshot;
  const requestKey = run.caller.requestKey;
  if (snapshot !== null && requestKey !== null) run.ctx.waitUntil(probeLeases(snapshot, run.deps.clock(), rankingFeedAt(run)).abandonRecovery(rankKeyOf(route.record, run.facts.stream === true, rankRegion(run, route.record)), requestKey));
}

/**
 * `route` is passed over without an attempt, for `label` (`pass`, with what its permit's acquire said); the record lists
 * it, and a recovery lease the request took for it goes back at once, as the dispatch's own skips give it back.
 */
export function passRoute(run: AttemptRun, d: Dispatcher, route: Route, label: string, facts?: PassFacts): void {
  d.pass(route, label, facts);
  recordPass(run, route, label);
  abandonLease(run, route);
}

/** Maps a post-choice skip label to its closed `RoutingDispatchSkipStep`. */
export function dispatchSkipStepOf(label: string): RoutingDispatchSkipStep {
  if (label === "lane_policy_unavailable") return "policy";
  if (label.startsWith("lane_stack_unavailable:")) return "stack_plan";
  if (label.startsWith("lane_account_unavailable:")) return "lane_pick";
  if (label === "price_above_bound" || label === "hold_raise_refused") return "bound";
  if (label === "request_body_limit") return "body_limit";
  return "other";
}

/** Precedence matching `Tried.skipped` / `leaveOut` (0=leftOut/circuit, 1=account_block, 2=request_body_limit, 3=other). */
export function dispatchSkipPriorityOf(label: string, leftOut = false): 0 | 1 | 2 | 3 {
  if (leftOut) return 0;
  if (label === "account_block") return 1;
  if (label === "request_body_limit") return 2;
  return 3;
}

/** Records the terminal post-choice dispatch skip on `run.admitting.dispatchSkip` according to `Tried.skipped` precedence. */
export function noteDispatchSkip(run: { readonly admitting: Pick<AdmissionState, "dispatchSkip"> }, next: RecordedDispatchSkip): void {
  const safeReason = ROUTING_DISPATCH_SKIP_REASON_PATTERN.test(next.reason) ? next.reason : "other";
  const candidate: RecordedDispatchSkip = safeReason === next.reason ? next : { ...next, reason: safeReason };
  const current = run.admitting.dispatchSkip;
  if (current === null || candidate.priority >= current.priority) {
    run.admitting.dispatchSkip = candidate;
  }
}

/** Projects internal `RecordedDispatchSkip` to the wire-safe `RoutingDispatchSkip` stored on `request_logs.routing.dispatch_skip`. */
export function toRoutingDispatchSkip(skip: RecordedDispatchSkip): RoutingDispatchSkip {
  return {
    step: skip.step,
    reason: skip.reason,
    ...(skip.step === "permit" && skip.permit_reason !== undefined ? { permit_reason: skip.permit_reason } : {}),
    ...(skip.step === "permit" && skip.borrowing !== undefined ? { borrowing: skip.borrowing } : {}),
    ...(skip.step === "permit" && skip.shard !== undefined ? { shard: skip.shard } : {}),
  };
}

/** The record lists `route` as passed over for `label` (the dispatcher's `skipped`). */
export function recordPass(run: AttemptRun, route: Route, label: string, explicitSkip?: RecordedDispatchSkip): void {
  run.admitting.skippedRoutes.push({
    endpointId: route.record.endpointId,
    reason: label,
    ...(label === "resting" || label === "breaker_open" || label === "breaker_recovering" ? { protocol: route.record.protocol } : {}),
  });
  run.admitting.modelPasses += 1;
  if (label !== "circuit" && label !== "relay_decline_rest") run.admitting.recoveryOnly = false;
  noteDispatchSkip(
    run,
    explicitSkip ?? {
      endpointId: route.record.endpointId,
      step: dispatchSkipStepOf(label),
      reason: label,
      priority: dispatchSkipPriorityOf(label),
    },
  );
}

/**
 * `AttemptEvidence::start` for an attempt at `route` (the request's own API sends OpenCode's agent turn as the client
 * wrote it). In the confidential lane, which keeps no evidence, only what `laneFailures` reads: no answer text, no
 * thinking.
 */
export function startEvidence(run: AttemptRun, route: Route, contract: CanonicalRequest): AttemptEvidence {
  const r = route.record;
  const kept = run.traffic !== null;
  const evidence = new AttemptEvidence({ endpointId: r.endpointId, credentialGeneration: r.credentialGeneration, configFingerprint: r.configFingerprint, model: r.model, protocol: r.protocol }, kept && wantsJson(contract), kept ? run.facts.turnThinking : null);
  if (run.facts.opencodeTurn && r.protocol === contract.protocol) evidence.opencodeAgent();
  return evidence;
}

/**
 * The upstream refused `attempt` with `refused` (an error status and its body, or an error a 2xx answer
 * carried), classified as `outcome` (`note_agent_refusal`): when the request is OpenCode's own agent turn and the
 * refusal is a relay's refusal of third-party coding agents (the block `third_party_apps`), that is a result of
 * the coding-agent check for the route, with the API's words read as a check's refusal is (`agentRefusal`).
 */
export function noteAgentRefusal(run: AttemptRun, attempt: Attempt, outcome: RetryOutcome, refused: RefusedWith): void {
  const evidence = attempt.evidence;
  if (run.traffic === null || evidence === undefined) return;
  const noted = agentRefusal(evidence.agentTurn() !== null, outcome, refused);
  if (noted !== undefined) run.traffic.codingAgentRefused(evidence, noted.message ?? null, run.deps.clock());
}

/**
 * What a failed attempt shows of its route's mapping (traffic-evidence.ts `attemptFailed`); a refusal held keeps
 * its evidence for `settleHeld`, which counts it once another operator served the request. The lane's record says
 * whether it implicated its provider (`laneProviderFailure`).
 */
export function failureEvidence(run: AttemptRun, d: Dispatcher, attempt: Attempt, outcome: RetryOutcome, end: AttemptEnd, code: string): void {
  const evidence = attempt.evidence;
  if (evidence === undefined) return;
  if (d.refused) run.routing.heldEvidence.set(permitKey(attempt.permit), evidence);
  // Counted against its route: a supplier failure (an answered failure is its route's success, never evidence).
  const failed: FailedEnd = { refused: d.refused, noImageAgain: end.noImageAgain === true, counted: end.outcome.kind === "supplier_failure", blamesRoute: end.blamesRoute === true };
  if (run.traffic !== null) run.traffic.attemptFailed(evidence, failed, outcome.class, code, run.deps.clock());
  else if (run.laneFailures !== null) laneProviderFailure(attempt, run.laneFailures.attemptFailed(evidence, failed, outcome.class, code));
}

/** A failure after `attempt`'s answer committed, with `code`, counted against its route. */
export function committedFailureEvidence(run: AttemptRun, attempt: Attempt, code: string): void {
  const evidence = attempt.evidence;
  if (evidence === undefined) return;
  if (run.traffic !== null) run.traffic.committedFailed(evidence, code, run.deps.clock());
  else if (run.laneFailures !== null) laneProviderFailure(attempt, run.laneFailures.committedFailed(evidence, code));
}

/**
 * `attempt`'s buffered answer passed the bytes its request's output limit allows (`limit_source:
 * request_output_limit`), and the code the request ends with. An answer of the cap fits that limit whatever its
 * provider writes around the tokens (docs/limits.md section 4), so its route did not honour the cap, the failure the
 * output-cap checks look for: `upstream_answer_exceeds_limit`, and evidence against the route's mapping that brings
 * its next check forward, as `upstream_usage_exceeds_limit` is (traffic-evidence.ts `pastOutputLimit`). Its circuit
 * still counts nothing, the cut being Gray's limit. The confidential entry, where no evidence is kept, marks the
 * attempt's route attempt (`laneProviderFailure`), and its record carries the code out of the TEE as well, which
 * gray-jobs reads the defect from for an entry before the mark (jobs/src/traffic-evidence.ts `rowDefect`).
 * A request that declares a tool its upstream runs itself (`side_effect`) ends with `upstream_body_limit` and is no
 * evidence: its answer carries the tool's results (search results, fetched pages, a generated image), which no
 * output token pays for.
 */
/**
 * Records traffic evidence (`pastOutputLimit`) when an attempt's answer exceeded the bytes allowed by
 * its request's output limit (`limit_source: request_output_limit`), whether buffered or streamed.
 * Returns `false` and records nothing for requests declaring upstream-executed tools (`side_effect`),
 * whose answers carry tool results that no output token pays for.
 *
 * Callers on the confidential entry must call this before `endAttempt` so `laneProviderFailure` marks
 * `attempt.providerFailure = true` before the route attempt record is written.
 */
export function recordPastOutputLimit(run: AttemptRun, attempt: Attempt): boolean {
  if (run.admitting.dispatcher?.plan.scope === "side_effect") return false;
  const evidence = attempt.evidence;
  if (evidence !== undefined && run.traffic !== null) run.traffic.pastOutputLimit(evidence, run.deps.clock());
  else if (evidence !== undefined && run.laneFailures !== null) laneProviderFailure(attempt, run.laneFailures.pastOutputLimit(evidence));
  return true;
}

export function bodyPastOutputLimit(run: AttemptRun, attempt: Attempt): "upstream_answer_exceeds_limit" | "upstream_body_limit" {
  return recordPastOutputLimit(run, attempt) ? "upstream_answer_exceeds_limit" : "upstream_body_limit";
}

/**
 * Closes the attempt that failed before its answer committed (`fail`): the dispatcher notes it and says
 * how its permit goes back, and the record keeps the class, the refusal's signature and the disposition.
 * A refusal held before it and replaced by this one is dropped. `errorBody`: the upstream's error body as
 * read, for the attempt's record in the content.
 */
export function failAttempt(
  run: AttemptRun,
  d: Dispatcher,
  attempt: Attempt,
  outcome: RetryOutcome,
  error: ApiError,
  code: string,
  upstreamMayStillWork: boolean,
  answered = false,
  errorBody?: Uint8Array,
  unsent = false,
  declined = false,
  pacingRetryAfterMs?: number,
  availabilityOnly = false,
  routeAttemptCode?: RouteAttemptCode,
  keepActivity = false,
  routeAttemptRelayStatus?: number,
  refusedPreDial = false,
  skipSameRoute = false,
  heldAnswer?: ApiError,
  declineAnswer?: ApiError,
  routeAttemptDeclineStatus?: number,
  accountFault?: AccountFaultVerdict,
  peerFollowUp?: PeerFollowUpOutcome,
): void {
  // A later attempt that reached an upstream is the request's last answer in place of a stack relay's vendor error
  // passed over (`stackVendorPassedOver`); one that reached none (a connection, a relay's decline, Gray's own wait)
  // leaves it the answer.
  if (run.stackPeer.stackVendorAnswer !== null && run.stackPeer.stackVendorAnswer.attempt !== attempt && outcome.class !== "connect" && !unsent) run.stackPeer.stackVendorAnswer = null;
  const previous = d.held;
  // A block on the supplier's account pauses its gate for this request's client and tool shape: later
  // requests of the shape go to other suppliers first (`admit`).
  if (outcome.accountBlock !== undefined) gates(run).refused(attempt.route.record.operator, attempt.route.record.model, run.routing.pattern, outcome.accountBlock, run.blocksClock());
  const end: AttemptEnd = d.fail(attempt.route, outcome, error, {
    unvouched: run.facts.toolIds?.sentUnvouched === true,
    code,
    answered,
    unsent,
    declined,
    ...(pacingRetryAfterMs === undefined ? {} : { pacingRetryAfterMs }),
    ...(refusedPreDial ? { refusedPreDial: true } : {}),
    ...(skipSameRoute ? { skipSameRoute: true } : {}),
    ...(heldAnswer === undefined ? {} : { heldAnswer }),
    ...(declineAnswer === undefined ? {} : { declineAnswer }),
    // An account fault the guard let pass (`peerFailed`): not counted against the route.
    ...(accountFault !== undefined && !accountFault.counted ? { accountFault: true } : {}),
    attempt: attempt.index,
    permit: attempt.permit,
    retry: attempt.next === "same_operator" || attempt.next === "same_route" || attempt.next === "second_opinion",
  });
  attempt.retry = {
    cls: outcome.class,
    ...(outcome.inBandStatus === undefined ? {} : { inBandStatus: outcome.inBandStatus }),
    ...(outcome.signature === undefined ? {} : { signature: outcome.signature }),
    ...(end.disposition === undefined ? {} : { disposition: end.disposition }),
    // The words of the failure, not a code, decided how it is handled (@gray/errors `Outcome.legacyText`).
    ...(outcome.legacyText ? { legacyText: true as const } : {}),
  };
  run.admitting.lastFailureReason = error.code;
  // A rate limit or a refused account rests its route for as long as its cause says, beside its circuit, whether
  // the failure counts or is held as a refusal (Anthropic's own account words in a 413 rest it too); one excused
  // for the tool-call ids it sent, for the length their originals added, for drawing no image, or never sent
  // rests nothing (`Dispatcher::fail`).
  const excusedEnd = end.outcome.kind === "not_counted" ? end.outcome.reason : null;
  if (outcome.rest !== undefined && !unsent && excusedEnd !== "unvouched_tool_ids" && excusedEnd !== "restored_too_large" && excusedEnd !== "no_image") restRoute(run, attempt, outcome.rest, outcome.status);
  if (attempt.next !== "none") run.admitting.retryEvents.push({ kind: "retry_outcome", next: attempt.next, outcome: d.refused ? "refused" : "failed" });
  if (d.refused) run.admitting.retryEvents.push({ kind: "refusal", cls: outcome.class });
  if (previous !== null && d.held !== previous) dropHeld(run, previous);
  const pinned = pinnedByCustomer(run.caller, run.routing.preference, run.routing.ignoreSingleSupplier);
  const noRecheck = run.caller.fingerprintCheck;
  if (outcome.edgeBlocked === true && outcome.edgeBlockCode !== undefined) {
    emitUpstreamEdgeBlockedLog({
      requestId: run.requestId,
      endpointId: attempt.route.record.endpointId,
      cfCode: outcome.edgeBlockCode,
      workspaceId: run.caller.key?.workspaceId ?? null,
      attempt: attempt.index,
      lane:
        run.lane === null
          ? null
          : { affinityKey: run.lane.state?.affinityKey, affinityKeySource: run.lane.state?.affinityKeySource, nowMs: run.deps.clock() },
    });
  }
  if (end.corroboratedForbidden === true && outcome.ambiguousForbiddenSignature !== undefined) {
    dropAmbiguousForbiddens(run, d, outcome.ambiguousForbiddenSignature);
    emitStructuredLog(
      laneSafeLog({
        level: "info",
        event: "provider_request_forbidden_stop",
        request_id: run.requestId,
        endpoint: attempt.route.record.endpointId,
        code: "provider_request_forbidden",
      }),
      { stream: "log" },
    );
  }
  // Stack `not_dialed` route failures count in availability/ranking/uptime only, not as vendor-blaming `provider_failure`.
  // Held or corroborated ambiguous 403s defer/drop route failure evidence here; uncorroborated ones record it in `settleAmbiguousForbiddens`.
  if (!availabilityOnly && end.ambiguousForbiddenHeld !== true && end.corroboratedForbidden !== true) {
    failureEvidence(run, d, attempt, outcome, end, code);
  }
  // The code the attempt's close names (`Dispatcher::fail`): an attempt the dispatcher did not hold against its
  // route for the ids it sent says so (`unvouched`); one excused only for the length the originals added is
  // recorded as the size it is (inference.rs `failed_attempt_unblamed(Stop::RequestBodyLimit)`); no image drawn
  // as `upstream_no_image`; a refusal held by its own code (`hold_refusal`); a corroborated ambiguous 403 as
  // `provider_request_forbidden`; any other failure by `code`.
  if (end.ambiguousForbiddenHeld === true) {
    run.admitting.heldAmbiguous?.set(permitKey(attempt.permit), { evidence: attempt.evidence, pinned });
  }
  const recorded = attemptCode(failureEnd(end), error, code, TOOL_ID_CODES.unvouched);
  endAttempt(run, attempt, end.outcome, upstreamMayStillWork, recorded, {
    ...(outcome.accountBlock === undefined ? {} : { accountBlock: { kind: "refused" as const, block: outcome.accountBlock, model: attempt.route.record.model, pattern: run.routing.pattern } }),
    ...(errorBody === undefined ? {} : { errorBody }),
    ...(end.refusal === undefined ? {} : { refusal: end.refusal }),
    ...(end.refusedAgain === true ? { refusedAgain: true } : {}),
    ...(end.deferred === true ? { defer: true } : {}),
    ...(unsent && !keepActivity ? { rejected: true } : {}),
    ...(end.answered === true ? { answered: true } : {}),
    ...(end.failure === undefined ? {} : { failure: end.failure }),
    ...(routeAttemptCode === undefined ? {} : { routeAttemptCode }),
    ...(routeAttemptRelayStatus === undefined ? {} : { routeAttemptRelayStatus }),
    ...(routeAttemptDeclineStatus === undefined ? {} : { routeAttemptDeclineStatus }),
    ...(accountFault === undefined ? {} : { routeAttemptAccountFaults: accountFault.faults }),
    ...(peerFollowUp === undefined ? {} : { peerFollowUp }),
  });
}

/**
 * An attempt answered 2xx and then failed before its answer committed (`reject`): an error event before
 * the first frame outside the preamble, a stream of the wrong content type, or an answer that did not
 * pass its checks. The upstream may have done work for it, whatever its class.
 */
export function reject(run: AttemptRun, d: Dispatcher, attempt: Attempt, failure: Uncommitted): void {
  if (failure.upstreamMayStillWork) attempt.controller.abort(failure.code);
  run.answerShare.hold(0, run.deps.cfg.answerHeldMaxBytes);
  failAttempt(run, d, attempt, { ...failure.outcome, answered: true }, failure.error, failure.code, failure.upstreamMayStillWork, failure.answered === true);
  if (failure.reason !== undefined) run.admitting.lastFailureReason = failure.reason;
}

/**
 * The answer of the attempt in flight committed (`commit`): it is served, and no other attempt follows.
 * Its permit goes back as served (a repeat's budget take comes back, its gate opens), a recovery probe's
 * waiters go on as trials, and the request's record is no longer kept for a later model. A refusal held
 * for it is settled when the answer reaches the client (`settleHeld`).
 */
export function commit(run: AttemptRun, d: Dispatcher, attempt: Attempt): void {
  // Another attempt succeeded, so any earlier held ambiguous 403 was its route's own credential failure.
  settleAmbiguousForbiddens(run);
  d.commit();
  attempt.committed = true;
  // Refresh the session's idle TTL once the pinned route actually commits a stream (never before dial or on decline).
  if (run.routing.sessionHit && run.routing.session !== null && run.caller.key !== null && run.routing.snapshot !== null && run.routing.sessionProvider === attempt.route.record.endpointId) {
    const idle = (run.routing.snapshot.routing?.policy ?? DEFAULT_ROUTING_POLICY).sessionIdleMs;
    (run.deps.sessions ?? isolateSessions(run.deps.cfg)).touch(run.caller.key.workspaceId, run.routing.session.key, run.deps.clock(), idle);
  }
  // A vendor's 400 of a relay's change held for this attempt is settled with the answer (`settleHeld`), not told.
  run.stackPeer.relayChangeHeld = null;
  run.log.deferRecord = false;
  if (attempt.next !== "none") run.admitting.retryEvents.push({ kind: "retry_outcome", next: attempt.next, outcome: "served" });
  if (d.last !== null) {
    run.admitting.retryEvents.push({ kind: "retry_stop", stop: "served" });
    run.admitting.retryStop = "served";
  }
  if (attempt.permit.probeId !== null && attempt.permit.trial !== true) run.ctx.waitUntil(probeAnswered(run.io.endpoints, run.deps.region, attempt.permit));
  // The committed attempt's receipt draft is adopted (design v2 §C.8, M6): a failed attempt's was
  // dropped with it, and this one is signed once the response body closes. The receipt id was
  // allocated when a fetch took a body (F2 hooks-4, D29); the `??=` stays as a safety net for a
  // commit that somehow never sent. Only a relay's attempt has a receipt to adopt: a non-lane route
  // served beside the lane (the harness's main-lane case, design v2 §C.2 m15) advertises none.
  if (run.lane !== null && attempt.peer !== undefined) {
    run.receipt.winningReceipt = "peer";
  } else if (run.lane !== null && (attempt.lane !== undefined || attempt.endpoint !== undefined)) {
    run.receipt.laneDraft = attempt.laneDraft ?? null;
    run.receipt.winningReceipt = "lane";
    // Only a relay's account has a scheduler to tell (`reportLaneOutcome`).
    if (attempt.lane !== undefined) run.laneRelays.laneServing = attempt.lane;
    run.receipt.laneReceiptId ??= newLaneReceiptId();
  }
  // The attempt that answered is the last: the request path lets go of the body.
  releaseRequestBody(run, attempt);
}

/**
 * An attempt's answer checks read after its record was written: a non-streaming answer's and a settled stream's, once
 * the answer went out (review r14 output-class finding 7). Its record takes them as `endAttempt` would have, through
 * `countedChecks` with the record's own end; a peer attempt's record keeps its stack VM's (`end.checks`).
 */
export function lateChecks(run: AttemptRun, attempt: Attempt, checks: AnswerChecks): void {
  attempt.checks = checks;
  if (attempt.peer !== undefined) return;
  const at = run.log.attemptAt.get(permitKey(attempt.permit));
  const record = at === undefined ? undefined : run.log.attempts[at];
  if (at === undefined || record === undefined) return;
  const counted = countedChecks(checks, { outcome: record.outcome, code: record.code, rejected: record.rejected === true, deadlineCut: attempt.deadlineCut === true });
  const { toolCallCheck: _tool, outputCheck: _output, ...rest } = record;
  run.log.attempts[at] = {
    ...rest,
    ...(counted.toolCallCheck === null ? {} : { toolCallCheck: counted.toolCallCheck }),
    ...(counted.outputCheck === null ? {} : { outputCheck: counted.outputCheck }),
  };
}

/** Drops held ambiguous 403s whose signature was corroborated by a second independent supplier: zero blame on either route. */
function dropAmbiguousForbiddens(run: AttemptRun, d: Dispatcher, signature: string): void {
  for (const held of d.takeAmbiguousForbiddens(signature)) {
    const key = permitKey(held.permit);
    run.admitting.heldAmbiguous?.delete(key);
    const deferred = run.admitting.deferred.get(key);
    if (deferred !== undefined) {
      run.admitting.deferred.delete(key);
      run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, held.permit, { kind: "not_counted", reason: "request_refused" }, deferred.upstreamMayStillWork, deferred.facts));
    }
    const at = run.log.attemptAt.get(key);
    if (at !== undefined && run.log.attempts[at] !== undefined) {
      run.log.attempts[at] = { ...run.log.attempts[at]!, code: "provider_request_forbidden" };
    }
  }
}

/**
 * Settles any uncorroborated held ambiguous 403 attempts as real supplier credential failures (`supplier_failure` +
 * `failureEvidence` / `providerFailure: true`), restoring exact single-403 accountability whenever no second
 * independent supplier corroborated the refusal.
 */
export function settleAmbiguousForbiddens(run: AttemptRun): void {
  const heldList = run.admitting.dispatcher?.takeAmbiguousForbiddens() ?? [];
  if (heldList.length === 0) return;
  const failure: EndpointOutcome = { kind: "supplier_failure", reason: "upstream_error" };
  for (const held of heldList) {
    const key = permitKey(held.permit);
    const info = run.admitting.heldAmbiguous?.get(key);
    run.admitting.heldAmbiguous?.delete(key);
    const deferred = run.admitting.deferred.get(key);
    run.admitting.deferred.delete(key);
    const pinned = info?.pinned ?? pinnedByCustomer(run.caller, run.routing.preference, run.routing.ignoreSingleSupplier);
    const at = run.log.attemptAt.get(key);
    const measuredAs = run.log.measuredAs.get(key);
    const durationMs = at === undefined ? 0 : (run.log.attempts[at]?.durationMs ?? 0);
    const measure: OutcomeMeasure = [durationMs, null, 0, "rejected", measuredAs?.inSession === true ? 1 : 0];
    const evidence = info?.evidence;
    if (evidence !== undefined) {
      const failedEnd: FailedEnd = { refused: false, noImageAgain: false, counted: true, blamesRoute: true };
      if (run.traffic !== null) run.traffic.attemptFailed(evidence, failedEnd, held.outcome.class, held.code, run.deps.clock());
      else if (run.laneFailures !== null && run.laneFailures.attemptFailed(evidence, failedEnd, held.outcome.class, held.code) && at !== undefined && run.log.attempts[at] !== undefined) {
        run.log.attempts[at] = { ...run.log.attempts[at]!, providerFailure: true };
      }
    }
    if (at !== undefined && run.log.attempts[at] !== undefined) {
      const prevAttempt = run.log.attempts[at]!;
      const settledMeasures = attemptMeasures(failure, measure, false, measuredAs?.streamed ?? run.facts.stream === true);
      const settledCode = attemptRouteCode({
        routeAttemptCode: prevAttempt.routeAttemptCode,
        retryClass: prevAttempt.retryClass,
        measures: settledMeasures,
        outcome: failure.reason,
        rejected: prevAttempt.rejected,
      });
      run.log.attempts[at] = {
        ...prevAttempt,
        outcome: failure.reason,
        measures: settledMeasures,
        ...(settledCode === undefined ? {} : { routeAttemptCode: settledCode }),
      };
    }
    if (deferred !== undefined) {
      const permitOutcome: EndpointOutcome = pinned ? { kind: "not_counted", reason: "gray_error" } : failure;
      const facts: ReleaseFacts = pinned ? deferred.facts : { ...deferred.facts, measure };
      run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, held.permit, permitOutcome, deferred.upstreamMayStillWork, facts));
    } else if (!pinned) {
      // Ordinary permit was already released immediately as `not_counted` to keep concurrency free during failover;
      // record the late failure on the shard's breaker and ranking now (same pattern as `settleHeld`).
      run.ctx.waitUntil(notePermit(run.io.endpoints, run.deps.region, held.permit, failure, held.retry, measure, measuredAs?.streamed ?? run.facts.stream === true));
    }
  }
}

/** A refusal dropped (refused twice, or the request ended without a later attempt serving it): a probe's deferred permit goes back as nothing. */
export function dropHeld(run: AttemptRun, held: HeldRefusal): void {
  const key = permitKey(held.permit);
  const deferred = run.admitting.deferred.get(key);
  if (deferred === undefined) return;
  run.admitting.deferred.delete(key);
  run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, held.permit, { kind: "not_counted", reason: "request_refused" }, deferred.upstreamMayStillWork, deferred.facts));
}

/**
 * Settles the refusal held for the attempt that ended the request (`answer_delivered`,
 * `refusal_served_later`): `served` when that attempt's answer reached the client, so the refusal was its
 * route's own. It counts against the route as one failure: a refusing probe's permit goes back as a
 * failure, which ends its spell and starts the next cooldown; another permit's shard counts it in the
 * breaker when another operator served the request (`note`). Served at the same operator, it counts in
 * no trip. Not served (the client left, Gray failed, the request ended otherwise), it is dropped.
 */
export function settleHeld(run: AttemptRun, served: boolean): void {
  const held = run.admitting.dispatcher?.settleHeld() ?? null;
  if (held === null) return;
  // A vendor's block on the supplier's account served elsewhere is recorded in neither the route's ranking
  // nor its breaker (owner decision 3 of 2026-10-15: refusals do not trip circuits or disable routes): its
  // gate is how it counts against the route, for the client and tool shape it refused. A probe's deferred
  // permit goes back as a refusal that says nothing about the route.
  const evidence = run.routing.heldEvidence.get(permitKey(held.permit));
  run.routing.heldEvidence.clear();
  const later = servedLater(held.block, held.retry, held.sameOperator);
  if (!served || later.failure === null || pinnedByCustomer(run.caller, run.routing.preference, run.routing.ignoreSingleSupplier)) {
    dropHeld(run, held);
    return;
  }
  const failure: EndpointOutcome = { kind: "supplier_failure", reason: "upstream_error" };
  const key = permitKey(held.permit);
  // Its attempt's record names the failure it counts as, served at its own operator too (capture.rs
  // `refusal_served_elsewhere`): the request log says what the refusal was held against.
  const at = run.log.attemptAt.get(key);
  // Served by another operator, the refusal was its route's own failure (`refusal_served_later`): evidence, or in the
  // lane its record's `providerFailure`.
  if (later.evidence && evidence !== undefined && run.traffic !== null) run.traffic.heldServedElsewhere(evidence, held.refusal.code, run.deps.clock());
  else if (later.evidence && evidence !== undefined && run.laneFailures !== null && run.laneFailures.heldServedElsewhere(evidence, held.refusal.code) && at !== undefined) {
    run.log.attempts[at] = { ...run.log.attempts[at]!, providerFailure: true };
  }
  // A vendor's 400 of the body a relay's software changed, served by another operator's route: the change was refused
  // (`relayChangeRefused`), and the record says so.
  const code = key === run.stackPeer.relayChangePermit ? { code: RELAY_CHANGE_REFUSED } : {};
  if (at !== undefined) run.log.attempts[at] = { ...run.log.attempts[at]!, failure: failure.reason, ...code };
  // Its sample's measures: the refusing attempt's latency, no first token, no tokens, the failure it counts as
  // (`refusal_served_later`); its record's route attempt takes them (r15, docs/live-speed.md).
  // It is counted in the mode its attempt was measured in (`upstreamStreamed`).
  const measuredAs = run.log.measuredAs.get(key);
  const measure: OutcomeMeasure = [at === undefined ? 0 : run.log.attempts[at]!.durationMs, null, 0, later.failure, measuredAs?.inSession === true ? 1 : 0];
  if (at !== undefined) {
    const heldMeasures = attemptMeasures(failure, measure, false, measuredAs?.streamed ?? run.facts.stream === true);
    const prevAttempt = run.log.attempts[at]!;
    const heldCode = attemptRouteCode({
      routeAttemptCode: prevAttempt.routeAttemptCode,
      retryClass: prevAttempt.retryClass,
      measures: heldMeasures,
      outcome: prevAttempt.outcome,
      rejected: prevAttempt.rejected,
    });
    run.log.attempts[at] = {
      ...prevAttempt,
      measures: heldMeasures,
      ...(heldCode === undefined ? {} : { routeAttemptCode: heldCode }),
    };
  }
  const deferred = run.admitting.deferred.get(key);
  if (deferred !== undefined) {
    run.admitting.deferred.delete(key);
    run.ctx.waitUntil(releasePermit(run.io.endpoints, run.deps.region, held.permit, failure, deferred.upstreamMayStillWork, { ...deferred.facts, measure }));
  } else {
    // One sample of its route's key, as the server's ranking observes it (`observe_attempt_with_reason`): a repeat's,
    // or one served at its own operator, as a repeat (`later.repeat`), which its circuit's samples and the route's
    // refused share count and its streak and trip do not.
    run.ctx.waitUntil(notePermit(run.io.endpoints, run.deps.region, held.permit, failure, later.repeat, measure, run.facts.stream === true));
  }
  emitStructuredLog({ level: "info", event: "refusal_served_elsewhere", request_id: run.requestId, endpoint: held.route.record.endpointId, attempt: held.attempt, same_operator: held.sameOperator }, { stream: "log" });
}

/**
 * Rewrites a direct Chat Completions request's output-cap member into `target` (`max_tokens` or
 * `max_completion_tokens`) when a route proved only that cap field (Clause 2.4). Handles clients sending
 * either field, both fields (`max_completion_tokens` takes precedence per OpenAI spec), explicit `null`,
 * or a Gray-injected default cap. Never called for confidential/TEE lane routes (`run.lane !== null`).
 */
export function adaptChatCapOverlay(overlay: Overlay, body: Json, target: "max_tokens" | "max_completion_tokens"): void {
  const other = target === "max_tokens" ? "max_completion_tokens" : "max_tokens";
  const targetVal = overlay.field(body, target);
  const otherVal = overlay.field(body, other);
  if (otherVal === undefined) return;
  const chosen =
    target === "max_tokens"
      ? otherVal !== null ? otherVal : targetVal
      : targetVal !== undefined && targetVal !== null ? targetVal : otherVal;
  if (chosen !== undefined && chosen !== null) overlay.set(target, chosen);
  overlay.remove(other);
}

/**
 * The overlay of one attempt at `route` (`request_overlaid`): its model, the end-user ids left out.
 *
 * It is derived from the request's `RewriteDecisions` (design v2 §C.7, M2) when the request is a
 * native one of the three APIs the plan covers; a Gemini request and a translated one keep the
 * main lane's own derivation, because the plan's cap is a top-level member and neither has one
 * there (Gemini's cap sits inside `generationConfig`, a translation's inside its contract).
 */
export function overlayFor(run: AttemptRun, o: Dispatch, prepared: Prepared, route: RouteRecord): Overlay {
  const decisions = run.laneRelays.laneDecisions;
  const requestedTier = run.settlement.pricingFeatures.serviceTier;
  const stripServiceTier = requestedTier !== null && priorityRouteKind(route, requestedTier) === "dedicated_tier";
  if (decisions !== null && run.facts.translation === null && prepared.protocol !== "gemini") {
    const overlay = planOverlay(
      planRewrites(decisions, route.upstreamModel, laneCodexRoute(run, route), laneStoreOffRoute(run, route), stripServiceTier),
      prepared.protocol,
      o.canonical.stream,
      prepared.value,
      prepared.overlay,
    );
    if (run.lane === null && prepared.protocol === "open_ai_chat" && route.chatCapField !== undefined) {
      adaptChatCapOverlay(overlay, prepared.value, route.chatCapField);
    }
    return overlay;
  }
  const overlay = attemptOverlay(prepared.protocol, o.canonical.stream, prepared.value, prepared.overlay, route.upstreamModel);
  // Checked once before the first attempt (`nextAttempt`); the route's model does not change it.
  if (typeof overlay === "string") throw new Error(overlay);
  overlay.withoutEndUserIds(prepared.protocol, prepared.value);
  if (stripServiceTier && openAiFamily(prepared.protocol)) overlay.remove("service_tier");
  if (run.lane === null && prepared.protocol === "open_ai_chat" && route.chatCapField !== undefined) {
    adaptChatCapOverlay(overlay, prepared.value, route.chatCapField);
  }
  return overlay;
}

/** The issuer of `route`'s tool-call ids, its credential opened (tool-ids.ts); null when the request needs none. */
export async function issuerOf(run: AttemptRun, route: RouteRecord, credential: string): Promise<string | null> {
  const ids = run.facts.toolIds;
  if (ids === null || ids.keys === null || !ids.needsIssuer) return null;
  return (run.deps.toolIds ?? toolIdIsolate).issuerWith(ids.keys, route, credential);
}
