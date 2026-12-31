/**
 * Video creation at the confidential entry (`ModelApiRun`, apis.ts): a create answered from the job its Idempotency-Key
 * names, the job's record behind the lane bridge, and the hold handed to the job.
 */
import { emitStructuredLog } from "@gray/config/wide-log";
import { ApiError } from "@gray/errors";
import { get } from "@gray/json";
import { isVideoProviderId, readVideoObject } from "@gray/lane";
import { videoJobClosed, type LaneVideoInputMediaCounts, type LaneVideoJob, type LaneVideoJobCreate } from "@gray/lane-wire";
import { customerRates, EVIDENCE_INPUT_MEDIA_KINDS, storedEvidence, usageCost } from "@gray/ledger-keys";
import { type ApiRequest, DEFAULT_RESERVED_SECONDS, VIDEO_CREATE_RESPONSE_BYTES, videoJobId } from "@gray/media";
import { ZERO_COUNTERS } from "@gray/protocol";
import { workspaceHome } from "../account.ts";
import { authClockTimers } from "../clock.ts";
import { verifyStaleKey } from "../customer-edge-auth.ts";
import { countedFailure } from "../dispatcher.ts";
import { judgeEvidence, mediaEvidence } from "../evidence.ts";
import { countLiveKeyRate } from "../key-rate.ts";
import { pauseMs } from "../lane/bridge-budgets.ts";
import { laneSafeLog, responseHash } from "../lane/hooks.ts";
import { type VideoJobIo, advanceVideoJob, pollVideoJob, readWhole, videoJobRoute, videoJobVisible } from "../lane/video-jobs.ts";
import { inputMediaTermsOf } from "../money.ts";
import { isVideoOfferRoutable, type GatewaySnapshot, type KeyRecord } from "../snapshot.ts";
import {
  VIDEO_GET_ATTEMPT_MS,
  VIDEO_GET_BUDGET_MS,
  VIDEO_GET_PAUSE_MS,
  VIDEO_GET_TRIES,
  VIDEO_PROBE_MS,
  VIDEO_PUT_ATTEMPT_MS,
  VIDEO_PUT_BUDGET_MS,
  VIDEO_PUT_PAUSE_MS,
  VIDEO_PUT_TRIES,
  type Attempt,
  type ApiRunCore,
} from "./state.ts";
import { accounts, deadline as runDeadline, requestColumns, videoIo } from "./io.ts";
import { endAttempt } from "./hold.ts";
import { refuse, record as runRecord } from "./record.ts";
import { dropEntryBody } from "./send.ts";
import { fail } from "./failure.ts";

/**
 * A video create repeated under its `Idempotency-Key` (docs/design/standard-media-at-entry.md section 2.7, create
 * step 1): the job the key made, when the store holds it and the key may see it, answers as a retrieve does, with no
 * new hold and no second job at the provider. Its body is not read, so nothing of it is forwarded and no receipt
 * is signed for it. Null when the store holds no such job: the request goes on as a new one. A store that cannot be
 * read is `503 video_store_unavailable`: going on would ask a provider for a second video.
 */
export async function replayEntryVideo(run: ApiRunCore, snapshot: GatewaySnapshot, key: KeyRecord, snapshotStale = false): Promise<Response | null> {
  const io = videoIo(run);
  if (io === null) return null;
  if (snapshotStale) {
    const staleClockTimers = authClockTimers(run.deps.clock, run.deps.waitTimers);
    const staleErr = await verifyStaleKey({
      key,
      snapshot,
      stale: true,
      keyRevoked: run.deps.keyRevoked,
      timeoutMs: Math.min(run.deps.cfg.internalCallTimeoutMs, run.budget.preWait(run.deps.cfg.internalCallTimeoutMs)),
      event: "video_replay_key_check_failed",
      outbound: run.outbound,
      ...(staleClockTimers === undefined ? {} : { clockTimers: staleClockTimers }),
      lane: true,
    });
    if (staleErr !== null) {
      run.rateOpen = false;
      run.authResult = staleErr.code === "api_key_revoked" ? "revoked" : "unavailable";
      return refuse(run, staleErr, "auth");
    }
  }
  run.admission = "idempotency";
  const jobId = videoJobId(key.workspaceId, run.requestKey!);
  const job = await getVideoJobForReplay(run, io, jobId);
  if (job === "cancelled") {
    return refuse(run, new ApiError(499, "client_cancelled"), "idempotency");
  }
  if (job === "unavailable") {
    return refuse(run, new ApiError(503, "video_store_unavailable").withRetryAfter(1n), "idempotency");
  }
  if (job === null || job.requestId !== run.requestKey || !videoJobVisible(job, key)) return null;
  run.model = job.model;
  // Count against the key's minute and enforce live revocation before polling upstream (`NEW-05`; stale-snapshot check
  // ran above via `verifyStaleKey` before touching the video store).
  const waitMs = run.budget.preWait(run.deps.cfg.accountAdmitAttemptMs);
  const over =
    waitMs <= 0
      ? new ApiError(503, "billing_admission_unavailable").withRetryAfter(1n)
      : await countLiveKeyRate({
          locate: accounts(run),
          counts: run.deps.shardCounts,
          workspace: key.workspaceId,
          region: run.deps.region,
          home: workspaceHome(snapshot, key.workspaceId),
          keyId: key.keyId,
          requestId: run.requestId,
          waitMs,
          clock: run.deps.clock,
          ...(run.deps.admissionTimers === undefined ? {} : { timers: run.deps.admissionTimers }),
          lane: true,
        });
  if (over !== null) {
    run.rateOpen = false;
    return refuse(run, over, over.code === "api_key_revoked" ? "auth" : "key_rate");
  }
  run.rateOpen = false;
  const route = videoJobRoute(snapshot, job);
  if (route === undefined) return refuse(run, new ApiError(503, "video_source_unavailable").withRetryAfter(2n), "idempotency");
  const observed = await pollVideoJob(io, route, job, undefined, run.request.headers);
  const after = await advanceVideoJob(io, job, observed, false, route, run.request.headers);
  if (observed.kind !== "object") {
    const unreadable = observed.kind === "unknown" && (observed.why === "unreadable" || observed.why === "other_job");
    return refuse(run, unreadable ? new ApiError(502, "invalid_upstream_response") : new ApiError(503, "video_source_unavailable").withRetryAfter(2n), "idempotency");
  }
  const body = observed.object.forClient(after.id, after.state);
  run.responseBytes = body.length;
  run.responseComplete = true;
  run.ttfbMs = run.deps.clock() - run.started;
  runRecord(run, 200, "completed", null);
  return new Response(body, { status: 200, headers: { "content-type": "application/json", "content-length": String(body.length), "x-request-id": run.requestKey! } });
}

/** An alert line of a create: in the VM's log, and on to the alert router, which does not read that log (`LaneDeps.alerts`). */
function sayAlert(run: ApiRunCore, line: Readonly<Record<string, unknown>>): void {
  emitStructuredLog(laneSafeLog(line), { stream: "error" });
  run.lane?.alerts?.(line);
}

/** Whether two hold tokens refer to the same shard hold. */
function sameHold(a: LaneVideoJobCreate["hold"], b: LaneVideoJobCreate["hold"]): boolean {
  return a.epoch === b.epoch && a.seq === b.seq && a.shard.workspace === b.shard.workspace && a.shard.region === b.shard.region && a.shard.index === b.shard.index;
}

/**
 * Looks up a video create's idempotency record (`video.get`) under its own bounded budget (`VIDEO_GET_ATTEMPT_MS` =
 * 6,000 ms, up to `VIDEO_GET_TRIES` = 2 attempts, total <= `VIDEO_GET_BUDGET_MS`, capped by request deadline),
 * decoupled from `REQUEST_PRE_BUDGET_MS` so a slow `video.get` neither cancels at 3 s nor starves `account.admit` /
 * `endpoint.acquire` afterwards. Stops promptly if the client disconnects (`request.signal`), and records elapsed time
 * in `run.bridgePreExtraMs` so slow pre-work still logs `lane_bridge_pre_work_slow`.
 */
async function getVideoJobForReplay(run: ApiRunCore, io: VideoJobIo, id: string): Promise<LaneVideoJob | null | "unavailable" | "cancelled"> {
  const { clock } = run.deps;
  const signal = run.request?.signal;
  if (run.presence?.gone || signal?.aborted) return "cancelled";
  const startedAt = clock();
  const budgetDeadline = Math.min(startedAt + VIDEO_GET_BUDGET_MS, runDeadline(run));
  const wasRunning = !run.budget.paused;
  if (wasRunning) run.budget.pause();
  try {
    for (let tries = 1; tries <= VIDEO_GET_TRIES; tries += 1) {
      if (run.presence?.gone || signal?.aborted) return "cancelled";
      const leftMs = budgetDeadline - clock();
      if (leftMs <= 0) return "unavailable";
      const waitMs = Math.max(1, Math.min(VIDEO_GET_ATTEMPT_MS, leftMs));
      try {
        return await run.outbound.run(() => io.store.get(id, waitMs, signal), true, signal);
      } catch {
        if (run.presence?.gone || signal?.aborted) return "cancelled";
        emitStructuredLog({ level: "warn", event: "lane_video_store_unanswered", request_id: run.requestId, job: id, op: "get", tries }, { stream: "warn" });
      }
      const retryPauseMs = Math.min(VIDEO_GET_PAUSE_MS, Math.max(0, budgetDeadline - clock()));
      if (tries === VIDEO_GET_TRIES || retryPauseMs <= 0) return "unavailable";
      if (!(await pauseMs(run.deps.waitTimers ?? run.deps.timers, retryPauseMs, signal))) return "cancelled";
    }
    return "unavailable";
  } finally {
    run.bridgePreExtraMs += Math.max(0, clock() - startedAt);
    if (wasRunning) run.budget.resume();
  }
}

/**
 * Writes the job's record (create step 3) under its own dedicated budget (`VIDEO_PUT_ATTEMPT_MS` = 5,000 ms,
 * `VIDEO_PUT_BUDGET_MS` = 16,000 ms, up to `VIDEO_PUT_TRIES` = 4 tries), decoupled from `REQUEST_POST_BUDGET_MS`:
 * a put repeated after a lost answer finds the record it wrote (`same`, idempotent by `videoJobId`). Null when the
 * store did not take it.
 */
export async function putVideoJob(run: ApiRunCore, io: VideoJobIo, job: LaneVideoJobCreate): Promise<Awaited<ReturnType<VideoJobIo["store"]["put"]>> | null> {
  const { cfg, clock } = run.deps;
  const putDeadline = clock() + VIDEO_PUT_BUDGET_MS;
  for (let tries = 1; tries <= VIDEO_PUT_TRIES; tries += 1) {
    const leftMs = putDeadline - clock();
    if (leftMs <= 0) return null;
    const waitMs = Math.max(1, Math.min(VIDEO_PUT_ATTEMPT_MS, leftMs));
    try {
      return await run.outbound.run(() => io.store.put(job, clock() + cfg.videoPollIntervalMs, waitMs));
    } catch {
      emitStructuredLog({ level: "warn", event: "lane_video_store_unanswered", request_id: run.requestId, job: job.id, op: "put", tries }, { stream: "warn" });
    }
    const retryPauseMs = Math.min(VIDEO_PUT_PAUSE_MS, Math.max(0, putDeadline - clock()));
    if (tries === VIDEO_PUT_TRIES || retryPauseMs <= 0) return null;
    await pauseMs(run.deps.waitTimers ?? run.deps.timers, retryPauseMs);
  }
  return null;
}

/**
 * Persists a newly created video job (`putVideoJob`) and, if every put attempt went unanswered, probes `video.get`
 * once under its own dedicated bound (`VIDEO_PROBE_MS`) so a committed-but-unanswered write is adopted instead of
 * releasing the hold and orphaning the upstream video job.
 */
export async function persistVideoJobOrProbe(run: ApiRunCore, io: VideoJobIo, create: LaneVideoJobCreate): Promise<Awaited<ReturnType<VideoJobIo["store"]["put"]>> | null> {
  const put = await putVideoJob(run, io, create);
  if (put !== null) return put;
  const probeDeadline = run.deps.clock() + VIDEO_PROBE_MS;
  try {
    const stored = await run.outbound.run(() => io.store.get(create.id, VIDEO_PROBE_MS));
    if (stored !== null) {
      const outcome = sameHold(stored.hold, create.hold) ? "same" : "conflict";
      if (outcome === "same" && !videoJobClosed(stored)) {
        const leftMs = Math.max(0, probeDeadline - run.deps.clock());
        if (leftMs > 0) {
          try {
            // Re-run idempotent put so adopted timed-out writes also guarantee due-index membership (GW-24).
            await run.outbound.run(() => io.store.put(create, run.deps.clock() + run.deps.cfg.videoPollIntervalMs, leftMs));
          } catch {
            // Best-effort: bridge video.put registers due-index before writing the job record.
          }
        }
      }
      return { outcome, job: stored };
    }
  } catch {
    emitStructuredLog({ level: "warn", event: "lane_video_store_unanswered", request_id: run.requestId, job: create.id, op: "get", tries: 1 }, { stream: "warn" });
  }
  return null;
}

/**
 * 9. A video create a provider answered, at the confidential entry (docs/design/standard-media-at-entry.md section
 * 2.7, create steps 2 to 4). The answer must be a `video` object (the standard's clause 11.10): a string `id` in the
 * clause's grammar and a `status` in OpenAI's words or new-api's; anything else releases the hold. The job's evidence
 * is frozen now, priced for the held seconds; then the record is written behind the bridge (`video.put`), and the
 * hold is the job's: any replica polls it, and the first read of a terminal state settles it. A record that cannot
 * be written releases the hold and answers `503 video_store_unavailable`, since no replica could find the job again.
 * The client gets the provider's object with Gray's job id, Gray's job state and no URL member, and a receipt whose
 * `response.returned` is those bytes. An object that is terminal already settles before the answer goes.
 *
 * The record holds the job's ids, the hold token, the frozen evidence, the ledger columns, the held seconds and the
 * `size`: nothing of the prompt, of `metadata`, of the provider's answer, and no URL.
 */
export async function createEntryVideo(run: ApiRunCore, api: ApiRequest, attempt: Attempt, response: Response, deadline: number): Promise<Response> {
  const { cfg, clock } = run.deps;
  const candidate = attempt.candidate;
  const record = candidate.record;
  // An answer committed: no other attempt follows, so the client's bytes are let go.
  dropEntryBody(run);
  const io = videoIo(run);
  if (io === null) throw new Error("a video create at an entry without a job store");
  const answered = await readWhole(response, VIDEO_CREATE_RESPONSE_BYTES, deadline, clock);
  const object = answered === null ? null : readVideoObject(answered);
  if (object === null || object.state === null || !isVideoProviderId(object.id)) {
    const error = new ApiError(502, object === null && answered !== null ? "invalid_upstream_json" : "invalid_upstream_response");
    if (run.traffic.committedFailed(attempt.evidence, error.code, clock())) attempt.providerFailure = true;
    endAttempt(run, attempt, { kind: "supplier_failure", reason: "invalid_response" }, false, error.code, { failure: countedFailure(null, error.code) });
    return fail(run, error, error.code, attempt, 0);
  }
  // Defense-in-depth flag-disagreement guard (F2): never freeze/commit a v2.5 video offer when LANE_VIDEO_V25_WIRE is off.
  if (!isVideoOfferRoutable(record, cfg)) {
    sayAlert(run, { level: "alert", event: "video_evidence_invalid", request_id: run.requestId, endpoint: record.endpointId, why: "v25_offer_wire_disabled" });
    endAttempt(run, attempt, { kind: "not_counted", reason: "gray_error" }, true, "billing_usage_invalid");
    return fail(run, new ApiError(502, "billing_usage_invalid"), "video_evidence_invalid", attempt, 0);
  }
  // The evidence the job settles with, priced for the seconds held (the request's, or the default it names none of)
  // plus any composite input-media surcharges declared on the serving offer.
  const seconds = api.bound.units ?? DEFAULT_RESERVED_SECONDS;
  const terms = api.videoPricing === undefined ? null : inputMediaTermsOf(record.quote, cfg.platformFeeBps, api.videoPricing);
  if (terms === undefined || (terms !== null && "unpriced" in terms)) {
    sayAlert(run, { level: "alert", event: "video_evidence_invalid", request_id: run.requestId, endpoint: record.endpointId, why: "invalid input_unit_prices on offer" });
    endAttempt(run, attempt, { kind: "not_counted", reason: "gray_error" }, true, "billing_usage_invalid");
    return fail(run, new ApiError(502, "billing_usage_invalid"), "video_evidence_invalid", attempt, 0);
  }
  const heldInputMedia = terms?.counts;
  const frozenUsage = { ...ZERO_COUNTERS, units: seconds, ...(heldInputMedia === undefined ? {} : { input_media: heldInputMedia }) };
  const frozenRawUsage = { seconds, ...(heldInputMedia === undefined ? {} : { input_media: heldInputMedia }) };
  const evidence = await mediaEvidence({
    model: api.model,
    protocol: run.protocol,
    record,
    priced: candidate.priced,
    platformFeeBps: cfg.platformFeeBps,
    ceiling: run.ceiling,
    usage: frozenUsage,
    unit: "seconds",
    rawUsage: frozenRawUsage,
    ...(terms === null ? {} : { supplierInputMediaPrices: terms.supplier, customerInputMediaPrices: terms.customer }),
  });
  const cost = usageCost(evidence.usage, customerRates(evidence), undefined, evidence.customer_input_media_prices);
  const verdict = cost === "amount" || cost > run.ceiling ? { ok: false as const, why: "the held seconds cannot be priced within the request's ceiling" } : judgeEvidence(evidence, cost);
  if (!verdict.ok) {
    sayAlert(run, { level: "alert", event: "video_evidence_invalid", request_id: run.requestId, endpoint: record.endpointId, why: verdict.why });
    endAttempt(run, attempt, { kind: "not_counted", reason: "gray_error" }, true, "billing_usage_invalid");
    return fail(run, new ApiError(502, "billing_usage_invalid"), "video_evidence_invalid", attempt, 0);
  }
  const workspace = run.key!.workspaceId;
  const size = api.body.kind === "json" ? get(api.body.value, "size") : undefined;
  const secondsRequested = api.videoPricing?.secondsRequested != null ? Number(api.videoPricing.secondsRequested) : null;
  let inputMediaHeld: LaneVideoInputMediaCounts | undefined;
  if (heldInputMedia !== undefined) {
    const counts: Record<string, number> = {};
    for (const kind of EVIDENCE_INPUT_MEDIA_KINDS) {
      const v = heldInputMedia[kind];
      if (v !== undefined && v > 0n) counts[kind] = Number(v);
    }
    if (Object.keys(counts).length > 0) inputMediaHeld = counts as LaneVideoInputMediaCounts;
  }
  const emitV25Wire = cfg.laneVideoV25Wire !== "off";
  const createdAt = clock();
  const create: LaneVideoJobCreate = {
    id: videoJobId(workspace, run.requestKey!),
    tenant: workspace,
    keyId: run.key!.keyId,
    model: api.model,
    requestId: run.requestKey!,
    requestKey: run.accountKey!,
    hold: run.token!,
    evidence: storedEvidence(evidence),
    // The settlement's projection columns (the lane's allow-list keeps what it names; `request_id`, `kind` and the
    // evidence are the record's own).
    ledgerColumns: {
      ...requestColumns(run),
      workspace,
      public_request_id: run.requestId,
      endpoint: record.endpointId,
      attempt: attempt.index,
      offer_id: record.quote.offerId,
      offer_version: record.quote.version,
      platform_fee_bps: cfg.platformFeeBps,
    },
    endpointId: record.endpointId,
    credentialGeneration: record.credentialGeneration,
    providerJobId: object.id,
    secondsHeld: Number(seconds),
    ...(emitV25Wire && secondsRequested !== null ? { secondsRequested } : {}),
    ...(emitV25Wire && inputMediaHeld !== undefined ? { inputMediaHeld } : {}),
    ...(terms?.imagesUploaded === undefined ? {} : { inputImagesUploaded: terms.imagesUploaded }),
    size: typeof size === "string" ? size : null,
    state: object.state,
    failure: object.state === "failed" ? "provider_failed" : null,
    // The job's wait runs from when the create was sent, not from its answer (r25): a provider that finishes within
    // the create would otherwise read as no wait. The deadline runs from now, as before.
    createdAtMs: attempt.sentAtMs ?? createdAt,
    deadlineMs: createdAt + cfg.videoJobTtlSeconds * 1000,
  };
  // The provider's answer is read: the record and a terminal object's settlement wait what the post phase leaves.
  run.budget.startPost();
  const put = await persistVideoJobOrProbe(run, io, create);
  if (put === null || put.outcome === "conflict") {
    const code = put === null ? "video_store_unavailable" : "video_job_unrecorded";
    // Two calls: the alert catalogue's scan reads each literal line.
    if (put === null) sayAlert(run, { level: "alert", event: "video_job_unrecorded", request_id: run.requestId, job: create.id });
    else sayAlert(run, { level: "alert", event: "video_job_conflict", request_id: run.requestId, job: create.id });
    endAttempt(run, attempt, { kind: "not_counted", reason: "gray_error" }, true, code);
    // A hold the record under this id already owns stays that record's; any other is released.
    const recorded = put?.job.hold;
    if (recorded !== undefined && sameHold(recorded, create.hold)) run.holdDecided = true;
    return fail(run, put === null ? new ApiError(503, "video_store_unavailable").withRetryAfter(1n) : new ApiError(502, "video_job_unrecorded"), code, attempt, 0);
  }
  // The hold is the job's from here: the first read of a terminal state settles it, on any replica.
  run.holdDecided = true;
  endAttempt(run, attempt, { kind: "success" }, false, null);
  // A terminal object settles at once; an open one changes nothing of the record just written.
  const job = await advanceVideoJob(io, put.job, { kind: "object", object }, false, record, run.request.headers);
  const body = object.forClient(job.id, job.state);
  run.laneResponse = responseHash();
  run.laneResponse.update(body);
  run.responseBytes = body.length;
  run.responseComplete = true;
  run.ttfbMs = clock() - run.started;
  runRecord(run, 200, "completed", null);
  // `x-request-id` is the ledger request the job settles under, as a repeat of this create answers.
  return new Response(body, { status: 200, headers: { "content-type": "application/json", "content-length": String(body.length), "x-request-id": run.requestKey!, "x-gray-attempt": String(attempt.index + 1) } });
}
