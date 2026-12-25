/**
 * The answer of a model API other than video creation (`ModelApiRun`, apis.ts): read, checked and metered, charged or
 * released, and handed to the client.
 */
import { ApiError, CLIENT_LEFT_PARTIAL_CODE, completeDisconnectCode } from "@gray/errors";
import type { ApiRequest } from "@gray/media";
import { afterClientLeftDrainMs } from "../client.ts";
import { countedFailure } from "../dispatcher.ts";
import { responseHash } from "../lane/hooks.ts";
import { answerReader, type MediaAnswer } from "../media-answer.ts";
import { MODEL_REFUSED, type Attempt, type ApiRunCore } from "./state.ts";
import { errorResponse, leftDetail, unansweredClass } from "./io.ts";
import { releaseHold, endAttempt, abandon } from "./hold.ts";
import { refuse, record } from "./record.ts";
import { settle } from "./settle.ts";
import { classifySettlementResult, deliveryStageOf, resolveRecordErrorCode, settlementDeliveryAction } from "../inference/settlement-delivery.ts";
import { dropEntryBody } from "./send.ts";
import { permitKey } from "./pure.ts";

/**
 * 8. The answer of a model API other than video creation: read, checked and metered (media-answer.ts),
 * then charged or released, and the response handed over: as it started (a streamed answer), or
 * whole at its end.
 */
export function answer(run: ApiRunCore, api: ApiRequest, attempt: Attempt, response: Response, deadline: number): Promise<Response> {
  const { cfg, clock } = run.deps;
  let handOver!: (response: Response) => void;
  const handed = new Promise<Response>((resolve) => (handOver = resolve));
  let reader: MediaAnswer | null = null;
  // An answer committed: no other attempt follows, so the client's bytes are let go; what the client is sent is hashed
  // from here.
  dropEntryBody(run);
  run.laneResponse = responseHash();
  const relay = (async () => {
    reader = answerReader({
      tap: (bytes: Uint8Array) => run.laneResponse?.update(bytes),
      protocol: run.protocol,
      api,
      route: attempt.candidate.media,
      response,
      presence: run.presence,
      clock,
      // F2 D54/D74: the media answer's `ClientStream` takes the request path's timers, so a stall
      // or keep-alive bound is the test's clock and not the machine's.
      timers: run.deps.timers,
      deadline,
      silenceMs: cfg.upstreamSilenceMs,
      cfg,
      retained: run.retained,
      isolate: run.answerShare,
      drainMs: afterClientLeftDrainMs(cfg.accountAdmitBudgetMs, cfg.contentTailReserveMs),
      endpoint: { name: attempt.candidate.record.name, baseUrl: attempt.candidate.record.baseUrl },
      start: (stream, headers) => {
        run.ttfbMs = clock() - run.started;
        headers.set("x-request-id", run.requestId);
        headers.set("x-gray-attempt", String(attempt.index + 1));
        handOver(new Response(stream, { status: 200, headers }));
      },
    });
    const current = reader;
    const read = await current.read();
    // The upstream read is over, whatever its outcome: the attempt's time ends here, not after the settlement below.
    attempt.timing.readEnded(clock());
    run.heldBytes = Math.max(run.heldBytes, current.heldMost);
    if (read.kind === "client_left") {
      attempt.controller.abort("client_left");
      run.leftBeforeFinal = true;
      endAttempt(run, attempt, { kind: "not_counted", reason: "client_left" }, true, read.why);
      // The drain ran out with the upstream still producing: what it produced is billed (owner's ruling 2026-12-07,
      // output the upstream produced is billed after a disconnect), here speech's characters or the completed images
      // and transcript. A stalled upstream (`upstreamAlive` false) is an upstream failure and stays free, as does an
      // answer with nothing countable yet. Settled as streamed, so a shard that does not answer is retried in the
      // background rather than released for $0.
      const produced = read.why === "client_left_unread" && read.upstreamAlive === true ? current.produced() : null;
      let charged = false;
      if (produced !== null && run.token !== null && !run.holdDecided) {
        const settled = await settle(run, api, attempt, produced, true);
        charged = settled.ok || settled.billingUnavailable === true;
        if (!settled.ok && !charged) {
          // A settlement Gray refused (above the bound, evidence the ledger would not take) is Gray's refusal, not a
          // free ride: released with its own reason and no `free_disconnect_class`, so the free-disconnect throttle
          // does not count it.
          releaseHold(run, settled.reason, { code: settled.code, why: settled.why.slice(0, 200), endpoint: attempt.candidate.record.endpointId, provider: attempt.candidate.record.operator, attempt: attempt.index });
        }
      }
      const freeClass =
        !charged && read.why === "client_left_unread" && current.started && read.upstreamAlive === true
          ? ("model_api_stream" as const)
          : // Once the answer began the leaving is no unanswered one; a stream's pings, passed on or not, begin none.
            !charged && read.why === "client_left_unread" && !read.began
            ? unansweredClass(run, attempt)
            : undefined;
      if (run.token !== null && !run.holdDecided) run.freeDisconnectClass = freeClass ?? null;
      if (!charged) releaseHold(run, read.why, leftDetail(run, attempt, read.received, current.written, freeClass));
      // As on the text path: `client_left_partial` only once the shard charged; a charge still retrying in the
      // background keeps `client_left_unread`, so no request-log row says partial without a charge.
      const leftCode = run.billing === "charged" ? CLIENT_LEFT_PARTIAL_CODE : read.why;
      if (leftCode === CLIENT_LEFT_PARTIAL_CODE) {
        const at = run.attemptAt.get(permitKey(attempt.permit));
        if (at !== undefined && run.attempts[at]!.code === read.why) run.attempts[at] = { ...run.attempts[at]!, code: leftCode };
      }
      if (current.started) {
        current.abort(read.why);
        run.responseBytes = current.written;
        record(run, 200, "cancelled", leftCode);
        return;
      }
      handOver(errorResponse(run, new ApiError(499, "client_cancelled")));
      record(run, 499, "cancelled", leftCode === CLIENT_LEFT_PARTIAL_CODE ? leftCode : "client_left");
      return;
    }
    if (read.kind === "refused") {
      // The model's refusal of the request (apis/mod.rs `refused_upstream`): the request's own outcome, not
      // charged, and neither for nor against the route.
      endAttempt(run, attempt, { kind: "not_counted", reason: "request_refused" }, false, read.error.code);
      releaseHold(run, read.error.code, { code: read.error.code, reason: String(read.error.metadata.reason ?? ""), endpoint: attempt.candidate.record.endpointId, provider: attempt.candidate.record.operator, attempt: attempt.index });
      handOver(errorResponse(run, read.error));
      record(run, read.error.status, "rejected", read.error.code);
      return;
    }
    if (read.kind === "failed") {
      answerFailed(run, attempt, current, handOver, read.error, read.reason, read.why, read.supplierFailure, read.upstreamMayStillWork);
      return;
    }
    // r25: the images an image answer delivered, kept here until its client has them (`recordImages`).
    let images: number | undefined;
    let delayedErrorCode: string | null = null;
    if (read.billed.kind === "refused") {
      // The model's refusal of the request in an answer of its own (inference.rs `refused_answer` on main):
      // delivered as it came, charged nothing, and neither for nor against the route.
      const routeRecord = attempt.candidate.record;
      endAttempt(run, attempt, { kind: "not_counted", reason: "request_refused" }, false, MODEL_REFUSED, { rejected: true });
      releaseHold(run, MODEL_REFUSED, { refusal: read.billed.reason, endpoint: routeRecord.endpointId, provider: routeRecord.operator, attempt: attempt.index });
    } else {
      const deliveryStage = deliveryStageOf(current.started, current.written);
      const settled = await settle(run, api, attempt, read.billed, deliveryStage === "bytes_released");
      const delivery = settlementDeliveryAction("media_answer", deliveryStage, classifySettlementResult(settled));
      if (!settled.ok) {
        const recordCode = resolveRecordErrorCode(delivery, settled.code) ?? settled.code;
        if (delivery.bodyAction === "deliver_complete" && delivery.holdAction === "background_settle") {
          delayedErrorCode = recordCode;
          endAttempt(run, attempt, { kind: "not_counted", reason: "gray_error" }, false, delayedErrorCode, { failure: countedFailure(null, delayedErrorCode) });
          images = read.deliveredImages;
        } else {
          answerFailed(
            run,
            attempt,
            current,
            handOver,
            settled.error,
            settled.reason,
            settled.why,
            delivery.supplierFault ? "invalid_response" : null,
            false,
            recordCode,
            delivery.holdAction === "release",
          );
          return;
        }
      } else {
        endAttempt(run, attempt, { kind: "success" }, false, null);
        images = read.deliveredImages;
      }
    }
    const out = await current.deliver();
    if (out.kind === "whole") {
      run.laneResponse?.update(out.bytes);
      run.responseBytes = out.bytes.length;
      run.responseComplete = true;
      const headers = new Headers(out.headers);
      headers.set("content-length", String(out.bytes.length));
      headers.set("x-request-id", run.requestId);
      headers.set("x-gray-attempt", String(attempt.index + 1));
      run.ttfbMs = clock() - run.started;
      handOver(new Response(out.bytes, { status: 200, headers }));
      // Handed over to a client already gone (it left during the settlement) is not delivered (review r25 finding 2).
      if (!run.presence.gone) recordImages(run, attempt, images);
      try {
        record(run, 200, "completed", delayedErrorCode);
      } catch (error) {
        abandon(run, error, "record_failed");
      }
      return;
    }
    const disconnectCode = completeDisconnectCode({
      presenceReason: run.presence.reason,
      charged: run.billing === "charged",
      started: current.started,
    });
    if (!current.started) {
      handOver(errorResponse(run, new ApiError(499, delayedErrorCode ?? disconnectCode)));
    }
    run.responseBytes = current.written;
    run.responseComplete = out.delivered;
    if (out.delivered) recordImages(run, attempt, images);
    try {
      if (out.delivered || !run.presence.gone) {
        record(run, 200, "completed", delayedErrorCode);
      } else {
        const code = delayedErrorCode ?? disconnectCode;
        record(run, current.started ? 200 : 499, "cancelled", code);
      }
    } catch (error) {
      abandon(run, error, "record_failed");
    }
  })();
  const relayed = relay.catch((error: unknown) => {
    const started = reader?.started === true;
    const wasCharged = !started && run.billing === "charged";
    if (wasCharged) {
      // Charged at the shard before `handOver`: mark unsettled with `billing_finalize_failed` so gray-jobs refunds the undelivered answer.
      run.billing = "unsettled";
      run.charged = null;
      run.chargedSides = null;
      run.chargeSeq = null;
    }
    abandon(run, error, started ? "relay_failed" : "request_failed");
    if (started) {
      reader!.abort("internal_error");
      run.responseBytes = reader!.written;
      record(run, 200, "failed", "internal_error");
      return;
    }
    handOver(refuse(run, wasCharged ? new ApiError(503, "billing_finalize_failed") : new ApiError(500, "internal_error"), run.admission));
  });
  run.ctx.waitUntil(relayed);
  return handed;
}

/**
 * r25 (docs/live-speed.md): the images `attempt`, the one that served, delivered (`MediaRead.deliveredImages`), on its
 * record once its client has the whole answer: handed over whole to a client still there, or streamed to its last
 * byte. Not through `endAttempt`, whose facts go to its release: its duration, outcome and release stay as they were.
 * Nothing for an answer that counts no images.
 */
function recordImages(run: ApiRunCore, attempt: Attempt, images: number | undefined): void {
  if (images === undefined) return;
  const at = run.attemptAt.get(permitKey(attempt.permit));
  if (at !== undefined) run.attempts[at] = { ...run.attempts[at]!, deliveredImages: images };
}

/** An answer's failure before or after its response started: the endpoint's outcome, the hold released, the client told. */
export function answerFailed(run: ApiRunCore, attempt: Attempt, reader: MediaAnswer, handOver: (response: Response) => void, error: ApiError, reason: string, why: string, supplier: "timeout" | "upstream_error" | "invalid_response" | null, upstreamMayStillWork: boolean, errorCode?: string, shouldReleaseHold = true): void {
  const code = errorCode ?? error.code;
  run.answerShare.hold(0, run.deps.cfg.answerHeldMaxBytes);
  if (upstreamMayStillWork) attempt.controller.abort(code);
  if (supplier !== null && run.traffic.committedFailed(attempt.evidence, code, run.deps.clock())) attempt.providerFailure = true;
  endAttempt(run, attempt, supplier === null ? { kind: "not_counted", reason: "gray_error" } : { kind: "supplier_failure", reason: supplier }, upstreamMayStillWork, code, { failure: countedFailure(null, code) });
  if (shouldReleaseHold) releaseHold(run, reason, { code, why: why.slice(0, 200), endpoint: attempt.candidate.record.endpointId, provider: attempt.candidate.record.operator, attempt: attempt.index });
  run.heldBytes = Math.max(run.heldBytes, reader.heldMost);
  if (reader.started) {
    reader.abort(code);
    run.responseBytes = reader.written;
    record(run, 200, run.presence.gone ? "cancelled" : "interrupted", code);
    return;
  }
  handOver(errorResponse(run, error));
  record(run, error.status, run.presence.gone ? "cancelled" : "failed", code);
}
