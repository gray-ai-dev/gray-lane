import { releaseWithRetry, settleWithRetry, type ReleaseResult, type RetryTiming, type ScalarRecord, type SettleInput, type ShardLocator } from "@gray/account";
import { overloadedBackgroundTiming, waitOverloadedDelay, withheldTiming } from "../withheld.ts";
import type { GatewayConfig } from "@gray/config/gateway";
import { emitStructuredLog } from "@gray/config/wide-log";
import { readVideoObject, type VideoInputMediaUsage, type VideoObject } from "@gray/lane";
import {
  VIDEO_CREDENTIAL_TIMEOUT_MS,
  VIDEO_LEASE_MS,
  VIDEO_PROBE_MIN_REMAINING_MS,
  VIDEO_PROBE_TIMEOUT_MS,
  VIDEO_ROUND_BUDGET_MS,
  VIDEO_ROUND_POLL_TIMEOUT_MS,
  VIDEO_SETTLE_BUDGET_MS,
  passedClientHeaders,
  videoJobClosed,
  type LaneVideoInputMediaCounts,
  type LaneVideoJob,
  type LaneVideoJobChange,
  type VideoBillingReason,
  type VideoJobFailure,
  type VideoLeaseAction,
} from "@gray/lane-wire";
import { accrualId, checkEvidence, customerRates, EVIDENCE_INPUT_MEDIA_KINDS, evidenceHash, parseEvidence, storedEvidence, usageCost, type InputMediaCounts } from "@gray/ledger-keys";
import {
  VIDEO_POLL_RESPONSE_BYTES,
  jobUrl,
  measureVideoDurationSeconds,
  parseVideoDurationFromTailSlice,
  type MediaRoute,
} from "@gray/media";

export {
  VIDEO_CREDENTIAL_TIMEOUT_MS,
  VIDEO_LEASE_MS,
  VIDEO_PROBE_MIN_REMAINING_MS,
  VIDEO_PROBE_TIMEOUT_MS,
  VIDEO_ROUND_BUDGET_MS,
  VIDEO_ROUND_POLL_TIMEOUT_MS,
  VIDEO_SETTLE_BUDGET_MS,
};
import { withDefaultAccept } from "@gray/protocol";
import type { GatewayDeps } from "../inference/types.ts";
import type { GatewaySnapshot, KeyRecord, RouteRecord } from "../snapshot.ts";
import { EGRESS_HEADER, egressOwnAnswer } from "./hooks.ts";
import type { LaneVideoStore } from "./remote/video.ts";
import type { LaneDeps, LaneEndpointCredentials } from "./types.ts";

/**
 * A video job at the confidential entry after its create (docs/design/standard-media-at-entry.md section 2.7): how any
 * replica finds the job's route, what one poll of the provider says, how the record moves on it, and how the job's hold
 * is decided, once.
 *
 * - **The route.** The record names the endpoint and the model. The route is the lane view's endpoint route of that
 *   endpoint, API and model: its URL is the create path, and the job's retrieve and content paths
 *   append `/<provider id>` and `/<provider id>/content`. The request goes through egress's `/route/` kind under the
 *   endpoint's row, so every replica reaches the host and path prefix the create used, with the provider's key at the
 *   route's current generation.
 * - **A poll.** `GET <create path>/<provider id>`, read whole within VIDEO_POLL_RESPONSE_BYTES and
 *   VIDEO_POLL_TIMEOUT_MS. Only the provider's own word about the job decides anything: an object carrying the id asked
 *   for, in either status vocabulary, or "no such job" (404 or 410). Anything else is `unknown` and leaves the state.
 * - **The state** moves `queued` -> `in_progress` -> `completed` | `failed` and never back. A job past its deadline
 *   (VIDEO_JOB_TTL_SECONDS after the create) that one last poll still finds open fails as `expired`; one the provider
 *   keeps answering "no such job" for (VIDEO_MISSING_POLLS answers over VIDEO_MISSING_GRACE_SECONDS) fails as
 *   `provider_job_missing`. A result the provider reports counts even past the deadline: the work was done.
 * - **The hold** is decided at the first read of a terminal state, by whichever replica reads it, under the job's
 *   lease:
 *   - `completed` with `seconds`: the billed seconds are the object's, rounded up, at most the held seconds. One
 *     update writes the state, `settling` and the billed seconds and takes the lease; then `account.settle` charges
 *     with the evidence frozen at the create, its usage set to the billed seconds; then an update writes `settled`
 *     and the charge. A replica that stops in between leaves `settling` with the seconds fixed: the next reader settles
 *     again with the same input, which the shard answers as a replay, so nothing is charged twice.
 *   - `completed` without `seconds`: free (`usage_missing`). `seconds` malformed: released (`invalid_usage`).
 *   - `failed`: released (`video_failed`, or `video_expired` for a job past its deadline).
 *   A release writes the terminal state first, releases the hold at the shard, then writes the billing. The shard
 *   answers a repeated release with how the hold ended, so a replica that stopped in between is finished by the next
 *   reader. A hold the shard already let lapse is `external` (`hold_lapsed`), logged as `video_hold_lapsed`, which
 *   pages; a release the shard refuses outright is `video_release_refused`, as the API Worker's job logs it.
 *
 * A job's settlement and its release name the ledger's usage kind `video`, as the API Worker's job records its own
 * (@gray/lane-wire allow.ts carries the word since this change: the bridge must run it before an entry sends it). The
 * lane's allow-list has no column for the job id or the billed seconds: the seconds are in the settlement's `usage`
 * and evidence.
 *
 * Nothing here logs or records a prompt, a `metadata` value, a provider's answer or a URL: a log line carries Gray's
 * job id, closed words and counts.
 */

/** What the job logic needs: the store, this replica's lease index, the account shards and the entry's endpoint routes. */
export interface VideoJobIo {
  readonly cfg: GatewayConfig;
  readonly store: LaneVideoStore;
  /** This replica's index in a job's lease (1 for an entry without one). */
  readonly replica: number;
  readonly clock: () => number;
  readonly accounts: ShardLocator;
  /** How long a settlement or a release may take, with its retries. */
  readonly timing: RetryTiming;
  readonly credentials: LaneEndpointCredentials;
  readonly fetchFor: (route: Pick<RouteRecord, "endpointId" | "baseUrl">) => (input: string, init: RequestInit) => Promise<Response>;
  readonly log: (line: Record<string, unknown>) => void;
  /** Request `waitUntil` hook for handing off slow foreground hold releases to background `withheldTiming` retries. */
  readonly background?: (work: Promise<unknown>) => void;
}

/** A log line of the job logic, at its own level. It carries Gray's job id, closed words and counts, never content. */
export function videoLog(line: Record<string, unknown>): void {
  emitStructuredLog(line);
}

/**
 * The job logic's dependencies from a request's (or the entry's background) dependency set; null when this lane serves
 * no video job (no job store, or no endpoint routes: a relay stack VM, a test's fake deps). `accounts`: the shards as
 * the caller reaches them (a request's outbound gate), the dependency set's own by default.
 */
export function videoJobIo(
  deps: Pick<GatewayDeps, "cfg" | "clock" | "accounts"> & Partial<Pick<GatewayDeps, "admissionTimers" | "waitTimers">>,
  lane: Pick<LaneDeps, "videos" | "endpointCredentials" | "endpointFetch" | "alerts">,
  accounts: ShardLocator = deps.accounts,
  background?: (work: Promise<unknown>) => void,
): VideoJobIo | null {
  if (lane.videos === undefined || lane.endpointCredentials === undefined || lane.endpointFetch === undefined) return null;
  const { alerts } = lane;
  return {
    cfg: deps.cfg,
    store: lane.videos.store,
    replica: lane.videos.replica,
    clock: deps.clock,
    accounts,
    timing: {
      attemptMs: deps.cfg.accountAdmitAttemptMs,
      budgetMs: deps.cfg.accountAdmitBudgetMs,
      clock: deps.clock,
      ...(deps.admissionTimers === undefined ? {} : { timers: deps.admissionTimers }),
      ...(deps.waitTimers === undefined ? {} : { retryTimers: deps.waitTimers }),
    },
    credentials: lane.endpointCredentials,
    fetchFor: lane.endpointFetch,
    log: (line) => {
      videoLog(line);
      alerts?.(line);
    },
    ...(background === undefined ? {} : { background }),
  };
}

/** Whether the key's workspace owns the job and the key may use the job's model: all models when the key names none (@gray/media `visible`). */
export function videoJobVisible(job: Pick<LaneVideoJob, "tenant" | "model">, key: Pick<KeyRecord, "workspaceId" | "models">): boolean {
  return job.tenant === key.workspaceId && (key.models.length === 0 || key.models.includes(job.model));
}

/** Whether a job is finished: its state is `completed` or `failed`. */
export function videoJobTerminal(job: Pick<LaneVideoJob, "state">): boolean {
  return job.state === "completed" || job.state === "failed";
}

/**
 * The route a job runs on, from the lane view: the endpoint route of the job's endpoint and model on the video API.
 * Whether the route serves new requests now is not asked: a job already running is followed to its
 * end. Undefined when the view holds no such route (the endpoint left, or its mapping changed).
 */
export function videoJobRoute(snapshot: GatewaySnapshot, job: Pick<LaneVideoJob, "endpointId" | "model">): RouteRecord | undefined {
  return snapshot.routes.find((r) => r.endpointId === job.endpointId && r.protocol === "open_ai_videos" && r.model === job.model && r.auth !== "lane_relay");
}

/** `<create path>/<provider id>` and `<create path>/<provider id>/content` of a job on its route. */
export function videoJobUrl(route: Pick<RouteRecord, "url">, job: Pick<LaneVideoJob, "providerJobId">, content: boolean): string | undefined {
  return jobUrl({ url: route.url } as MediaRoute, content ? [job.providerJobId, "content"] : [job.providerJobId]);
}

/**
 * The headers of a job's GET: allowlisted client SDK headers when initiated by a client (omitted on background
 * polls), the provider's bearer credential, no `content-type`, no `x-gray-egress`, and default `accept`
 * (`DEFAULT_ACCEPT`) when absent/blank.
 */
export function videoJobHeaders(credential: string, client?: Headers): Headers {
  const headers = new Headers();
  if (client !== undefined) {
    for (const [name, value] of Object.entries(passedClientHeaders("open_ai_videos", client))) headers.set(name, value);
  }
  headers.set("authorization", `Bearer ${credential}`);
  headers.delete("content-type");
  headers.delete(EGRESS_HEADER);
  return withDefaultAccept(headers);
}

/** What one poll of the provider said. */
export type VideoObserved =
  /** The provider's object for this job, read; `state` null for a status word Gray does not read. */
  | { readonly kind: "object"; readonly object: VideoObject }
  /** "No such job": 404 or 410. */
  | { readonly kind: "missing" }
  /** Nothing that decides anything: no route or key, no answer, an error status, an object Gray does not read, another job's. */
  | { readonly kind: "unknown"; readonly why: "route" | "credential" | "transport" | "status" | "unreadable" | "other_job" };

type ReadWholeResult =
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly why: "oversize" | "timeout" | "transport" };

/**
 * Reads `response` whole within `limit` bytes before `deadlineMs`. With `prefix`, a longer body is no failure: its first
 * `limit` bytes are kept and the rest is cancelled unread (a `/content` that ignored `Range` and answered 200 with the
 * whole file, whose head is what the duration probe parses).
 */
async function readWholeClassified(response: Response, limit: number, deadlineMs: number, clock: () => number, prefix = false): Promise<ReadWholeResult> {
  const declared = response.headers.get("content-length");
  if (!prefix && declared !== null && /^[0-9]+$/.test(declared) && Number(declared) > limit) {
    await response.body?.cancel().catch(() => {});
    return { ok: false, why: "oversize" };
  }
  if (response.body === null) return { ok: true, bytes: new Uint8Array(0) };
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const leftMs = deadlineMs - clock();
      if (leftMs <= 0) return { ok: false, why: "timeout" };
      let timer: ReturnType<typeof setTimeout> | null = null;
      const late = new Promise<"late">((resolve) => (timer = setTimeout(() => resolve("late"), leftMs)));
      const next = await Promise.race([reader.read(), late]);
      if (timer !== null) clearTimeout(timer);
      if (next === "late") return { ok: false, why: "timeout" };
      if (next.done) break;
      if (prefix && total + next.value.length >= limit) {
        chunks.push(next.value.subarray(0, limit - total));
        total = limit;
        break;
      }
      total += next.value.length;
      if (total > limit) return { ok: false, why: "oversize" };
      chunks.push(next.value);
    }
  } catch {
    return { ok: false, why: clock() >= deadlineMs ? "timeout" : "transport" };
  } finally {
    reader.cancel().catch(() => {});
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.length;
  }
  return { ok: true, bytes: out };
}

/** A body read whole within `limit` bytes before `deadlineMs`; null when it is longer, late or broken. */
export async function readWhole(response: Response, limit: number, deadlineMs: number, clock: () => number): Promise<Uint8Array | null> {
  const result = await readWholeClassified(response, limit, deadlineMs, clock);
  return result.ok ? result.bytes : null;
}

/**
 * One poll of `job` on `route`: `GET <create path>/<provider id>` through the route's own fetch with the provider's
 * key, no redirect followed. Never throws. `budgetMs` bounds the wait for the key (`VIDEO_CREDENTIAL_TIMEOUT_MS`);
 * the HTTP exchange has `opts.pollTimeoutMs` (`VIDEO_ROUND_POLL_TIMEOUT_MS`), both dynamically clamped by
 * `opts.deadlineMs` when running inside a background round.
 */
export async function pollVideoJob(
  io: VideoJobIo,
  route: RouteRecord | undefined,
  job: LaneVideoJob,
  budgetMs: number = VIDEO_CREDENTIAL_TIMEOUT_MS,
  client?: Headers,
  opts?: { readonly pollTimeoutMs?: number; readonly deadlineMs?: number },
): Promise<VideoObserved> {
  if (route === undefined) return { kind: "unknown", why: "route" };
  const url = videoJobUrl(route, job, false);
  if (url === undefined) return { kind: "unknown", why: "route" };
  const credBudgetMs =
    opts?.deadlineMs === undefined ? budgetMs : Math.min(budgetMs, Math.max(0, opts.deadlineMs - io.clock()));
  if (opts?.deadlineMs !== undefined && credBudgetMs <= 0) return { kind: "unknown", why: "transport" };
  let credential: string | null;
  try {
    credential = await io.credentials.credential(route.endpointId, route.credentialGeneration, Math.max(0, credBudgetMs));
  } catch {
    credential = null;
  }
  if (credential === null) return { kind: "unknown", why: "credential" };
  const pollMaxMs = opts?.pollTimeoutMs ?? VIDEO_ROUND_POLL_TIMEOUT_MS;
  const pollTimeoutMs =
    opts?.deadlineMs === undefined ? pollMaxMs : Math.min(pollMaxMs, Math.max(0, opts.deadlineMs - io.clock()));
  if (pollTimeoutMs <= 0) return { kind: "unknown", why: "transport" };
  const deadline = io.clock() + pollTimeoutMs;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort("video_poll_timeout"), pollTimeoutMs);
  try {
    const response = await io.fetchFor(route)(url, { method: "GET", headers: videoJobHeaders(credential, client), signal: controller.signal, redirect: "manual" });
    const body = await readWhole(response, VIDEO_POLL_RESPONSE_BYTES, deadline, io.clock);
    if (body === null) return { kind: "unknown", why: "transport" };
    // An answer egress gave itself (its mark) is not the provider's word about the job.
    if (egressOwnAnswer(response.headers, body) !== null) return { kind: "unknown", why: "transport" };
    if (response.status === 404 || response.status === 410) return { kind: "missing" };
    if (response.status < 200 || response.status > 299) return { kind: "unknown", why: "status" };
    const object = readVideoObject(body);
    if (object === null) return { kind: "unknown", why: "unreadable" };
    // Gray reads a poll's answer only when it carries the id asked for.
    if (object.id !== job.providerJobId) return { kind: "unknown", why: "other_job" };
    return { kind: "object", object };
  } catch {
    return { kind: "unknown", why: "transport" };
  } finally {
    clearTimeout(timer);
  }
}

/** Head Range read size (256 KiB) for faststart MP4/MOV `moov`/`mvhd` or WebM EBML duration measurement on absent-`seconds` completion. */
export const VIDEO_CONTENT_HEAD_PROBE_BYTES = 256 * 1024;
/** Tail Range read size (1 MiB) and non-Range 200 cap for non-faststart MP4/MOV `moov` at EOF. */
export const VIDEO_CONTENT_TAIL_PROBE_BYTES = 1024 * 1024;

/** Parses total byte length from an HTTP `Content-Range: bytes <start>-<end>/<total>` header, or null. */
export function parseContentRangeTotal(header: string | null): number | null {
  if (header === null) return null;
  const match = /^bytes\s+[0-9]+-[0-9]+\/([0-9]+)$/i.exec(header.trim());
  if (match === null) return null;
  const total = Number(match[1]);
  return Number.isSafeInteger(total) && total > 0 ? total : null;
}

/**
 * Outcome of one bounded `/content` duration probe (F3): cleanly separates measurable video duration,
 * transient/transport failures (which MUST retry before `job.deadlineMs` instead of settling free),
 * and permanent/unmeasurable content (which immediately honors `usageMissing`).
 */
export type VideoContentProbeResult =
  | { readonly kind: "measured"; readonly seconds: number }
  | {
      readonly kind: "transient_error";
      readonly why: "route" | "credential" | "timeout" | "transport" | "status_retryable" | "budget_exhausted" | "egress_error";
    }
  | {
      readonly kind: "unmeasurable_content";
      readonly why: "route" | "status_permanent" | "redirect" | "oversize" | "empty" | "unparseable";
    };

/**
 * Pure remaining probe budget for a background round: capped at `VIDEO_PROBE_TIMEOUT_MS` and clamped
 * to leave the full `VIDEO_SETTLE_BUDGET_MS` before `roundDeadlineMs` (which itself sits strictly
 * below `VIDEO_LEASE_MS`).
 */
export function videoProbeBudgetMs(roundDeadlineMs: number | undefined, nowMs: number): number {
  if (roundDeadlineMs === undefined) return VIDEO_PROBE_TIMEOUT_MS;
  const preSettleRemaining = Math.max(0, roundDeadlineMs - VIDEO_SETTLE_BUDGET_MS - nowMs);
  return Math.min(VIDEO_PROBE_TIMEOUT_MS, preSettleRemaining);
}

/**
 * Bounded HTTP `Range` duration probe of `<create path>/<provider id>/content`, invoked from the background
 * maintenance loop (`maintainVideoJobs`) and from a client's `/content` read when a completed video job omits
 * `seconds` (Video Protocol v2.5 lower-bound rule; never invoked on `GET /v1/videos/:id` or `POST /v1/videos`).
 *
 * 1. Computes remaining round probe budget (`videoProbeBudgetMs`); if below `VIDEO_PROBE_MIN_REMAINING_MS`,
 *    returns `{ kind: "transient_error", why: "budget_exhausted" }` so the probe defers to the next round
 *    without overrunning `VIDEO_LEASE_MS`.
 * 2. Requests `Range: bytes=0-262143` (256 KiB cap on 206; the first 1 MiB if upstream ignores `Range` and answers 200)
 *    with `redirect: "manual"` and parses MP4/MOV `moov`/`mvhd` (Pass 1) or WebM EBML `Segment`/`Info`.
 * 3. If the response is `206` with `Content-Range` total length > 256 KiB and `moov` was not in the head, issues
 *    ONE bounded tail `Range` read of the last 1 MiB (`bytes=<total-1048576>-<total-1>`) and parses `moov`/`mvhd`
 *    via `parseVideoDurationFromTailSlice` (Pass 2 bounded strictly to the tail slice).
 * 4. Returns a discriminated `VideoContentProbeResult` separating `measured`, `transient_error` (timeout,
 *    network error, 408/429/5xx, credential/route unavailable, egress error, or round budget exhausted),
 *    and `unmeasurable_content` (3xx redirect, permanent 4xx, empty/unparseable container, or a non-Range 200 whose
 *    first MiB holds no duration).
 */
export async function measureCompletedVideoDuration(
  io: VideoJobIo,
  route: RouteRecord | undefined,
  job: LaneVideoJob,
  opts?: { readonly roundDeadlineMs?: number; readonly probeTimeoutMs?: number },
): Promise<VideoContentProbeResult> {
  if (route === undefined) return { kind: "transient_error", why: "route" };
  const url = videoJobUrl(route, job, true);
  if (url === undefined) return { kind: "unmeasurable_content", why: "route" };
  const roundBudgetMs = videoProbeBudgetMs(opts?.roundDeadlineMs, io.clock());
  const probeBudgetMs =
    opts?.probeTimeoutMs === undefined ? roundBudgetMs : Math.min(Math.max(0, opts.probeTimeoutMs), roundBudgetMs);
  if (opts?.roundDeadlineMs !== undefined && probeBudgetMs < VIDEO_PROBE_MIN_REMAINING_MS) {
    return { kind: "transient_error", why: "budget_exhausted" };
  }
  if (probeBudgetMs <= 0) return { kind: "transient_error", why: "budget_exhausted" };

  const deadline = io.clock() + probeBudgetMs;
  const credBudgetMs = Math.min(VIDEO_CREDENTIAL_TIMEOUT_MS, Math.max(0, deadline - io.clock()));
  let credential: string | null;
  try {
    credential = await io.credentials.credential(route.endpointId, route.credentialGeneration, credBudgetMs);
  } catch {
    credential = null;
  }
  if (credential === null) return { kind: "transient_error", why: "credential" };

  type RangeFetchResult =
    | { readonly ok: true; readonly status: number; readonly headers: Headers; readonly body: Uint8Array }
    | { readonly ok: false; readonly result: Extract<VideoContentProbeResult, { readonly kind: "transient_error" | "unmeasurable_content" }> };

  const fetchRange = async (rangeHeader: string, limit206: number): Promise<RangeFetchResult> => {
    const leftMs = deadline - io.clock();
    if (leftMs <= 0) return { ok: false, result: { kind: "transient_error", why: "timeout" } };
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort("video_content_probe_timeout");
    }, leftMs);
    try {
      const headers = videoJobHeaders(credential);
      headers.set("range", rangeHeader);
      const response = await io.fetchFor(route)(url, {
        method: "GET",
        headers,
        signal: controller.signal,
        redirect: "manual",
      });
      if (response.status === 408 || response.status === 429 || response.status >= 500) {
        await response.body?.cancel().catch(() => {});
        return { ok: false, result: { kind: "transient_error", why: "status_retryable" } };
      }
      if (response.status >= 300 && response.status <= 399) {
        await response.body?.cancel().catch(() => {});
        return { ok: false, result: { kind: "unmeasurable_content", why: "redirect" } };
      }
      if (response.status !== 200 && response.status !== 206) {
        await response.body?.cancel().catch(() => {});
        return { ok: false, result: { kind: "unmeasurable_content", why: "status_permanent" } };
      }
      // A 200 is the whole file from byte 0 (the provider ignored `Range`): its first MiB is the head to parse, so a long
      // body is read as a prefix, not refused as oversize. Refusing it made a faststart video unmeasurable and, under
      // usageMissing, free while /content still delivered it whole (audit 2026-12-15).
      const body =
        response.status === 206
          ? await readWholeClassified(response, limit206, deadline, io.clock)
          : await readWholeClassified(response, VIDEO_CONTENT_TAIL_PROBE_BYTES, deadline, io.clock, true);
      if (!body.ok) {
        if (body.why === "oversize") return { ok: false, result: { kind: "unmeasurable_content", why: "oversize" } };
        if (body.why === "timeout" || timedOut) return { ok: false, result: { kind: "transient_error", why: "timeout" } };
        return { ok: false, result: { kind: "transient_error", why: "transport" } };
      }
      if (body.bytes.length === 0) return { ok: false, result: { kind: "unmeasurable_content", why: "empty" } };
      if (egressOwnAnswer(response.headers, body.bytes) !== null) {
        return { ok: false, result: { kind: "transient_error", why: "egress_error" } };
      }
      return { ok: true, status: response.status, headers: response.headers, body: body.bytes };
    } catch {
      return { ok: false, result: { kind: "transient_error", why: timedOut || io.clock() >= deadline ? "timeout" : "transport" } };
    } finally {
      clearTimeout(timer);
    }
  };

  const head = await fetchRange(`bytes=0-${VIDEO_CONTENT_HEAD_PROBE_BYTES - 1}`, VIDEO_CONTENT_HEAD_PROBE_BYTES);
  if (!head.ok) return head.result;
  const headDuration = measureVideoDurationSeconds(head.body);
  if (headDuration !== null) return { kind: "measured", seconds: headDuration };

  if (head.status !== 206) return { kind: "unmeasurable_content", why: "unparseable" };
  const total = parseContentRangeTotal(head.headers.get("content-range"));
  if (total === null || total <= VIDEO_CONTENT_HEAD_PROBE_BYTES) return { kind: "unmeasurable_content", why: "unparseable" };
  // Only issue a tail Range read for ISO BMFF containers (`ftyp`) where `moov` can live at EOF.
  if (
    head.body.length < 12 ||
    head.body[4] !== 0x66 ||
    head.body[5] !== 0x74 ||
    head.body[6] !== 0x79 ||
    head.body[7] !== 0x70
  ) {
    return { kind: "unmeasurable_content", why: "unparseable" };
  }

  const tailStart = Math.max(0, total - VIDEO_CONTENT_TAIL_PROBE_BYTES);
  const tailEnd = total - 1;
  const tail = await fetchRange(`bytes=${tailStart}-${tailEnd}`, VIDEO_CONTENT_TAIL_PROBE_BYTES);
  if (!tail.ok) return tail.result;
  const tailDuration = parseVideoDurationFromTailSlice(tail.body);
  return tailDuration !== null ? { kind: "measured", seconds: tailDuration } : { kind: "unmeasurable_content", why: "unparseable" };
}

/** How a terminal job's hold is to be decided. */
export type VideoVerdict =
  | { readonly kind: "charge"; readonly seconds: number; readonly inputMedia?: LaneVideoInputMediaCounts }
  | { readonly kind: "free" }
  | { readonly kind: "release"; readonly reason: Extract<VideoBillingReason, "video_failed" | "video_expired" | "invalid_usage">; readonly state: "completed" | "failed"; readonly failure: VideoJobFailure | null };

/**
 * Resolves billed composite input-media counts for a completed video job against the held bounds:
 * - `input_images`: deterministic from request upload, clamped to `held.input_images` (defaults to `held.input_images` if omitted)
 *   With `imagesFixed` (the job states `inputImagesUploaded`) the count held is what is charged: free images are off it
 *   already, and a provider's count may or may not include them.
 * - `input_video_seconds` / `input_audio_seconds`: read from `usage` (falling back to `usage.input_seconds` when only one duration meter is held), clamped to held bounds, 0 when unreported.
 */
function resolveInputMediaBilled(
  reported: VideoInputMediaUsage | undefined,
  held: LaneVideoInputMediaCounts | undefined,
  imagesFixed: boolean,
): LaneVideoInputMediaCounts | undefined {
  if (held === undefined) return undefined;
  const out: { input_images?: number; input_video_seconds?: number; input_audio_seconds?: number } = {};
  if (held.input_images !== undefined && held.input_images > 0) {
    const raw = imagesFixed ? held.input_images : (reported?.input_images ?? held.input_images);
    const clamped = Math.min(Math.max(0, raw), held.input_images);
    if (clamped > 0) out.input_images = clamped;
  }
  if (held.input_video_seconds !== undefined && held.input_video_seconds > 0) {
    const raw = reported?.input_video_seconds ?? (held.input_audio_seconds === undefined ? reported?.input_seconds : undefined) ?? 0;
    const clamped = Math.min(Math.max(0, raw), held.input_video_seconds);
    if (clamped > 0) out.input_video_seconds = clamped;
  }
  if (held.input_audio_seconds !== undefined && held.input_audio_seconds > 0) {
    const raw = reported?.input_audio_seconds ?? (held.input_video_seconds === undefined ? reported?.input_seconds : undefined) ?? 0;
    const clamped = Math.min(Math.max(0, raw), held.input_audio_seconds);
    if (clamped > 0) out.input_audio_seconds = clamped;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * The verdict of a finished object's `seconds` (Video Protocol v2.5 lower-bound rule & composite billing):
 * - When the provider reports `seconds`, round up and clamp to `secondsHeld` (strictly positive).
 * - When the provider omits `seconds` and bounded `/content` Range probing measured a positive duration,
 *   bill `min(secondsHeld, secondsRequested ?? secondsHeld, ceil(measuredSeconds))` so model duration snaps
 *   (e.g. requested 10 s -> delivered 5 s) never overcharge.
 * - When `seconds` is omitted and `/content` duration is unmeasurable, follow `usageMissing`: deliver free
 *   (`"free"`) or release as `invalid_usage` (`"refuse"`).
 * - When `seconds` is malformed or non-positive (`<= 0`), release as `invalid_usage`.
 */
export function completedVerdict(
  object: Pick<VideoObject, "seconds"> & { readonly inputMedia?: VideoInputMediaUsage },
  secondsHeld: number,
  usageMissing: GatewayConfig["usageMissing"] = "free",
  secondsRequested: number | null = null,
  inputMediaHeld?: LaneVideoInputMediaCounts,
  measuredSeconds: number | null = null,
  imagesFixed = false,
): VideoVerdict {
  const read = object.seconds;
  if (read.kind === "absent") {
    if (measuredSeconds !== null && Number.isFinite(measuredSeconds) && measuredSeconds > 0) {
      const requestCap =
        secondsRequested !== null && Number.isSafeInteger(secondsRequested) && secondsRequested > 0
          ? Math.min(secondsHeld, secondsRequested)
          : secondsHeld;
      const billed = Math.min(requestCap, Math.ceil(measuredSeconds));
      if (billed <= 0) return { kind: "release", reason: "invalid_usage", state: "completed", failure: null };
      const inputMedia = resolveInputMediaBilled(object.inputMedia, inputMediaHeld, imagesFixed);
      return { kind: "charge", seconds: billed, ...(inputMedia === undefined ? {} : { inputMedia }) };
    }
    return usageMissing === "refuse" ? { kind: "release", reason: "invalid_usage", state: "completed", failure: null } : { kind: "free" };
  }
  if (read.kind === "malformed" || !Number.isFinite(read.seconds) || read.seconds <= 0) {
    return { kind: "release", reason: "invalid_usage", state: "completed", failure: null };
  }
  const billed = Math.min(Math.ceil(read.seconds), secondsHeld);
  if (billed <= 0) return { kind: "release", reason: "invalid_usage", state: "completed", failure: null };
  const inputMedia = resolveInputMediaBilled(object.inputMedia, inputMediaHeld, imagesFixed);
  return { kind: "charge", seconds: billed, ...(inputMedia === undefined ? {} : { inputMedia }) };
}

const FAILURE_REASON: Readonly<Record<VideoJobFailure, "video_failed" | "video_expired">> = { provider_failed: "video_failed", expired: "video_expired", provider_job_missing: "video_failed" };

function failedVerdict(failure: VideoJobFailure): VideoVerdict {
  return { kind: "release", reason: FAILURE_REASON[failure], state: "failed", failure };
}

/**
 * What `observed` means for `job` at `nowMs`: a verdict when the job ends (the provider's result, the deadline, a
 * provider that no longer knows the job), else what the record notes of the poll (the state moved forward, a run of
 * "no such job" answers counted or ended), else nothing. Only a job whose hold is `pending` is asked.
 */
export function videoStep(
  cfg: Pick<GatewayConfig, "videoMissingPolls" | "videoMissingGraceSeconds"> & { readonly usageMissing?: GatewayConfig["usageMissing"] },
  job: LaneVideoJob,
  observed: VideoObserved,
  nowMs: number,
  probe?: VideoContentProbeResult,
): { readonly verdict: VideoVerdict } | { readonly progress: LaneVideoJobChange | null } {
  // A failure the record already names decides without the provider.
  if (job.state === "failed") return { verdict: failedVerdict(job.failure ?? "provider_failed") };
  const past = nowMs >= job.deadlineMs;
  if (observed.kind === "object") {
    const state = observed.object.state;
    if (state === "completed") {
      if (observed.object.seconds.kind === "absent") {
        // Customer-facing paths pass `probe === undefined` (never probe `/content` on GET/create) and leave
        // settlement to background maintenance; background transient errors retry before `job.deadlineMs`.
        if (probe === undefined || (probe.kind === "transient_error" && !past)) {
          const moved = job.state !== "completed";
          const cleared = job.missingPolls > 0 || job.missingSinceMs !== null;
          if (!moved && !cleared) return { progress: null };
          return {
            progress: {
              ...(moved ? { state: "completed" as const } : {}),
              ...(cleared ? { missingPolls: 0, missingSinceMs: null } : {}),
              polledAtMs: nowMs,
            },
          };
        }
        const measuredSeconds = probe.kind === "measured" ? probe.seconds : null;
        return {
          verdict: completedVerdict(
            observed.object,
            job.secondsHeld,
            cfg.usageMissing,
            job.secondsRequested ?? null,
            job.inputMediaHeld,
            measuredSeconds,
            job.inputImagesUploaded !== undefined,
          ),
        };
      }
      return {
        verdict: completedVerdict(
          observed.object,
          job.secondsHeld,
          cfg.usageMissing,
          job.secondsRequested ?? null,
          job.inputMediaHeld,
          null,
          job.inputImagesUploaded !== undefined,
        ),
      };
    }
    // A record that says completed is not undone by a later answer: its hold waits for an object that says so again.
    if (job.state === "completed") return past ? { verdict: { kind: "release", reason: "video_expired", state: "completed", failure: null } } : { progress: null };
    if (state === "failed") return { verdict: failedVerdict("provider_failed") };
    if (past) return { verdict: failedVerdict("expired") };
    if (state === null) return { progress: null };
    const moved = state === "in_progress" && job.state === "queued";
    const cleared = job.missingPolls > 0 || job.missingSinceMs !== null;
    if (!moved && !cleared) return { progress: null };
    return { progress: { ...(moved ? { state: "in_progress" as const } : {}), ...(cleared ? { missingPolls: 0, missingSinceMs: null } : {}), polledAtMs: nowMs } };
  }
  if (job.state === "completed") return past ? { verdict: { kind: "release", reason: "video_expired", state: "completed", failure: null } } : { progress: null };
  if (observed.kind === "missing") {
    const polls = job.missingPolls + 1;
    const since = job.missingSinceMs ?? nowMs;
    if (polls >= cfg.videoMissingPolls && nowMs - since >= cfg.videoMissingGraceSeconds * 1000) return { verdict: failedVerdict("provider_job_missing") };
    if (past) return { verdict: failedVerdict("expired") };
    return { progress: { missingPolls: polls, missingSinceMs: since, polledAtMs: nowMs } };
  }
  return past ? { verdict: failedVerdict("expired") } : { progress: null };
}

/** The settlement of `seconds` (and optional composite input-media counts) of a job, from its frozen evidence; or why the ledger would not take it. */
export function videoSettlement(
  job: LaneVideoJob,
  seconds: number,
  inputMediaOverride?: LaneVideoInputMediaCounts | null,
): { readonly ok: true; readonly input: SettleInput } | { readonly ok: false; readonly why: string } {
  if (!Number.isSafeInteger(seconds) || seconds <= 0) return { ok: false, why: "invalid_seconds" };
  const frozen = parseEvidence(job.evidence);
  if (frozen === null) return { ok: false, why: "evidence_unreadable" };
  const units = BigInt(seconds);
  const chosenInputMedia = inputMediaOverride !== undefined ? inputMediaOverride : (job.inputMediaBilled ?? null);
  let inputMediaCounters: InputMediaCounts | undefined;
  if (chosenInputMedia !== null && frozen.customer_input_media_prices !== undefined) {
    const built: Partial<Record<(typeof EVIDENCE_INPUT_MEDIA_KINDS)[number], bigint>> = {};
    for (const kind of EVIDENCE_INPUT_MEDIA_KINDS) {
      const count = chosenInputMedia[kind];
      if (count === undefined || count === 0) continue;
      if (!Number.isSafeInteger(count) || count < 0) return { ok: false, why: "invalid_input_media" };
      if (frozen.customer_input_media_prices[kind] === undefined) return { ok: false, why: "unpriced_input_media" };
      built[kind] = BigInt(count);
    }
    if (Object.keys(built).length > 0) inputMediaCounters = built;
  }
  const { input_media: _dropped, ...baseUsage } = frozen.usage;
  const usage = { ...baseUsage, units, ...(inputMediaCounters === undefined ? {} : { input_media: inputMediaCounters }) };
  const raw_usage = { seconds: units, ...(inputMediaCounters === undefined ? {} : { input_media: inputMediaCounters }) };
  const evidence = { ...frozen, usage, raw_usage };
  const amount = usageCost(evidence.usage, customerRates(evidence), undefined, evidence.customer_input_media_prices);
  if (amount === "amount") return { ok: false, why: "amount" };
  if (amount > BigInt(job.hold.held)) return { ok: false, why: "above_hold" };
  const text = storedEvidence(evidence);
  const check = checkEvidence(text, amount);
  if (!check.parsed || check.refused !== null) return { ok: false, why: "evidence_refused" };
  const payable = check.payable ?? 0n;
  if (!Number.isSafeInteger(Number(amount)) || !Number.isSafeInteger(Number(payable))) return { ok: false, why: "amount" };
  return {
    ok: true,
    input: {
      token: job.hold,
      amount: Number(amount),
      evidenceHash: evidenceHash(text),
      provider: check.provider,
      payable: Number(payable),
      accrualId: accrualId(job.requestKey),
      // A video's evidence bills seconds: its token counters are zero.
      usage: { input_tokens: 0, output_tokens: 0, units: seconds, seconds },
      admissionSignature: null,
      // The ledger columns frozen at the create, the ledger request the charge is for, its usage kind, and the
      // evidence it hashes.
      meta: { ...job.ledgerColumns, request_id: job.requestId, kind: VIDEO_USAGE_KIND, evidence: text },
    },
  };
}

/** The ledger's usage kind of a video job's hold (@gray/ledger-keys `USAGE_KINDS`), on its settlement and its release. */
export const VIDEO_USAGE_KIND = "video";

/** The columns a release of the job's hold carries for the projection. */
function releaseDetail(job: LaneVideoJob, code: string): ScalarRecord {
  return { ...job.ledgerColumns, request_id: job.requestId, kind: VIDEO_USAGE_KIND, code };
}

/** One `video.update`; null when the store did not answer. */
async function update(io: VideoJobIo, job: LaneVideoJob, lease: VideoLeaseAction, change: LaneVideoJobChange, nextPollAtMs: number | null): Promise<{ readonly moved: boolean; readonly job: LaneVideoJob } | null> {
  try {
    const answer = await io.store.update({ id: job.id, version: job.version, replica: io.replica, lease, change, nextPollAtMs });
    if (answer.job === null) return null;
    if (answer.outcome !== "updated") io.log({ level: "info", event: "lane_video_update_passed", job: job.id, outcome: answer.outcome });
    return { moved: answer.outcome === "updated", job: answer.job };
  } catch {
    io.log({ level: "warn", event: "lane_video_store_unanswered", job: job.id, op: "update" });
    return null;
  }
}

/** Whether another replica's lease on `job` is live at `nowMs`. */
function leasedElsewhere(io: VideoJobIo, job: LaneVideoJob, nowMs: number): boolean {
  return job.lease !== null && job.lease.untilMs > nowMs && job.lease.replica !== io.replica;
}

/**
 * Charges a job whose record says `settling` and writes `settled`, under this replica's lease (`held`: the caller's
 * last update took it). The settlement's input comes from the record alone, so every replica that takes it over sends
 * the shard the same charge.
 */
async function finishSettling(io: VideoJobIo, job: LaneVideoJob, held: boolean, background: boolean): Promise<LaneVideoJob> {
  let current = job;
  if (!held) {
    if (leasedElsewhere(io, current, io.clock())) return current;
    const taken = await update(io, current, "take", {}, null);
    if (taken === null || !taken.moved) return taken?.job ?? current;
    current = taken.job;
    if (current.billing !== "settling") return current;
  }
  const seconds = current.secondsBilled ?? 0;
  const settlement = videoSettlement(current, seconds);
  if (!settlement.ok) {
    io.log({ level: "alert", event: "video_settlement_rejected", job: current.id, seconds, code: settlement.why });
    return releaseHold(io, current, "video_settlement_rejected", "settlement_rejected", "released", background);
  }
  const settleTiming = background ? { ...io.timing, budgetMs: Math.min(io.timing.budgetMs, VIDEO_SETTLE_BUDGET_MS) } : io.timing;
  const settled = await settleWithRetry(io.accounts, settlement.input, settleTiming);
  if (settled.ok) {
    const written = await update(io, current, "drop", { billing: "settled", chargedMicrousd: settled.amount }, null);
    io.log({ level: "info", event: "lane_video_settled", job: current.id, seconds, charged_microusd: settled.amount, replay: settled.replay, recorded: written?.moved === true });
    return written?.job ?? current;
  }
  // No shard answered: the record stays `settling`, and the next reader settles again with the same input.
  if (settled.code === "unavailable") {
    io.log({ level: "warn", event: "lane_video_settle_unanswered", job: current.id });
    return current;
  }
  io.log({ level: "alert", event: "video_settlement_rejected", job: current.id, seconds, code: settled.code });
  return releaseHold(io, current, "video_settlement_rejected", "settlement_rejected", "released", background);
}

async function finalizeVideoRelease(
  io: VideoJobIo,
  job: LaneVideoJob,
  reason: string,
  written: Extract<VideoBillingReason, "video_failed" | "video_expired" | "invalid_usage" | "settlement_rejected" | "usage_missing">,
  billing: "released" | "free",
  released: ReleaseResult,
): Promise<LaneVideoJob> {
  if (!released.ok && released.code === "unavailable") {
    io.log({ level: "warn", event: "lane_video_release_unanswered", job: job.id });
    return job;
  }
  let change: LaneVideoJobChange;
  if (released.ok && (released.released || (released.prior !== undefined && released.prior.outcome !== "charged" && released.prior.reason === reason))) {
    change = { billing, billingReason: written };
  } else if (released.ok && released.prior?.outcome === "released" && released.prior.reason === "hold_expired") {
    // No replica read the job before its token's lifetime ended, and the shard released the hold itself: the customer
    // paid nothing and the provider is paid nothing (account rules 5.5). It pages.
    change = { billing: "external", billingReason: "hold_lapsed" };
    io.log({ level: "alert", event: "video_hold_lapsed", job: job.id });
  } else if (released.ok) {
    // The hold had ended another way: the request was decided elsewhere.
    change = { billing: "external", billingReason: "already_decided" };
    io.log({ level: "warn", event: "lane_video_hold_decided_elsewhere", job: job.id, outcome: released.prior?.outcome ?? null });
  } else {
    // The shard refuses the release itself (its token, its shard): the hold is the shard's to end, as for the API
    // Worker's job (`video_release_refused`).
    change = { billing: "external", billingReason: "hold_lapsed" };
    io.log({ level: "alert", event: "video_release_refused", job: job.id, code: released.code });
  }
  const after = await update(io, job, "drop", change, null);
  if (after?.moved === true) io.log({ level: "info", event: "lane_video_released", job: job.id, billing: change.billing, reason: change.billingReason });
  return after?.job ?? job;
}

/**
 * Releases the job's hold at its shard with `reason` and writes how the hold stands: `billing` when this call or an
 * earlier one of this job released it, `external` when the shard says it ended otherwise (it lapsed, or was decided
 * elsewhere). Background maintenance (`background = true`) uses `withheldTiming`; foreground reads keep `io.timing`
 * in the foreground and hand any remaining `withheldTiming` retries and store update to `io.background` so a client
 * never waits 15 s on release retries.
 */
async function releaseHold(
  io: VideoJobIo,
  job: LaneVideoJob,
  reason: string,
  written: Extract<VideoBillingReason, "video_failed" | "video_expired" | "invalid_usage" | "settlement_rejected" | "usage_missing">,
  billing: "released" | "free",
  background: boolean,
): Promise<LaneVideoJob> {
  const input = { token: job.hold, reason, detail: releaseDetail(job, written) };
  if (background) {
    const released = await releaseWithRetry(io.accounts, input, withheldTiming(io.timing));
    return finalizeVideoRelease(io, job, reason, written, billing, released);
  }
  const clock = io.timing.clock ?? io.clock;
  const startedAt = clock();
  const released = await releaseWithRetry(io.accounts, input, io.timing);
  if (!released.ok && released.code === "unavailable" && io.background !== undefined) {
    if (released.overloaded === true) {
      // Sleep one jittered delay (2-4 s) before running a delayed background release bounded to one 5 s `retrySame`
      // window (`overloadedBackgroundTiming`, worst-case <= 10 s) so an overloaded shard is never piled onto
      // immediately while the hold is still freed promptly once overload clears.
      const bg = overloadedBackgroundTiming(io.timing);
      io.background(
        waitOverloadedDelay(io.timing)
          .then(() => releaseWithRetry(io.accounts, input, bg))
          .then((later) => finalizeVideoRelease(io, job, reason, written, billing, later))
          .catch(() => {}),
      );
      return job;
    }
    const bg = withheldTiming(io.timing);
    const leftMs = bg.budgetMs - Math.max(0, clock() - startedAt);
    if (leftMs > 0) {
      io.background(
        releaseWithRetry(io.accounts, input, { ...bg, budgetMs: leftMs })
          .then((later) => finalizeVideoRelease(io, job, reason, written, billing, later))
          .catch(() => {}),
      );
      return job;
    }
  }
  return finalizeVideoRelease(io, job, reason, written, billing, released);
}

/**
 * Decides the hold of `job` by `verdict`, under the job's lease, and answers the record as it stands afterwards. A
 * record another replica moved meanwhile, or holds the lease of, is left to that replica: its answer is the record as
 * the store gave it.
 */
export async function concludeVideoJob(io: VideoJobIo, job: LaneVideoJob, verdict: VideoVerdict, background = false): Promise<LaneVideoJob> {
  if (job.billing !== "pending") return job.billing === "settling" ? finishSettling(io, job, false, background) : job;
  const nowMs = io.clock();
  if (leasedElsewhere(io, job, nowMs)) return job;
  if (verdict.kind === "charge") {
    const settlement = videoSettlement(job, verdict.seconds, verdict.inputMedia ?? null);
    if (!settlement.ok) {
      io.log({ level: "alert", event: "video_settlement_rejected", job: job.id, seconds: verdict.seconds, code: settlement.why });
      const noted = await update(io, job, "take", { ...(job.state === "completed" ? {} : { state: "completed" as const }), polledAtMs: nowMs }, null);
      if (noted === null || !noted.moved) return noted?.job ?? job;
      return releaseHold(io, noted.job, "video_settlement_rejected", "settlement_rejected", "released", background);
    }
    // Persist `inputMediaBilled` when the v2.5 wire flag is on OR when the job already carries `inputMediaHeld`
    // (a v2.5 job created by an `"on"` replica during a mixed-fleet rollout/rollback; omitting it on an `"off"`
    // replica would make `finishSettling` drop the input-media surcharge and under-bill the job).
    const emitV25Wire = io.cfg.laneVideoV25Wire !== "off" || job.inputMediaHeld !== undefined;
    const fixed = await update(
      io,
      job,
      "take",
      {
        ...(job.state === "completed" ? {} : { state: "completed" as const }),
        billing: "settling",
        secondsBilled: verdict.seconds,
        ...(emitV25Wire && verdict.inputMedia !== undefined ? { inputMediaBilled: verdict.inputMedia } : {}),
        polledAtMs: nowMs,
      },
      null,
    );
    if (fixed === null || !fixed.moved) return fixed?.job ?? job;
    return finishSettling(io, fixed.job, true, background);
  }
  const state = verdict.kind === "free" ? "completed" : verdict.state;
  const failure = verdict.kind === "release" && verdict.state === "failed" ? verdict.failure : null;
  const noted = await update(io, job, "take", { ...(job.state === state ? {} : { state }), ...(failure !== null && job.failure === null ? { failure } : {}), polledAtMs: nowMs }, null);
  if (noted === null || !noted.moved) return noted?.job ?? job;
  return verdict.kind === "free" ? releaseHold(io, noted.job, "usage_missing", "usage_missing", "free", background) : releaseHold(io, noted.job, verdict.reason, verdict.reason, "released", background);
}

/**
 * Applies one poll's observation to `job`: ends it and decides its hold when the observation (or the deadline) ends it,
 * else notes what the record keeps of the poll. `background`: the poll is a due lease's, which is given back with the
 * job's next poll time; a client's read schedules nothing and takes no lease unless it decides the hold. Answers the
 * record as it stands afterwards.
 */
export async function advanceVideoJob(
  io: VideoJobIo,
  job: LaneVideoJob,
  observed: VideoObserved,
  background: boolean,
  route?: RouteRecord,
  _client?: Headers,
  opts?: { readonly roundDeadlineMs?: number; readonly probe?: boolean },
): Promise<LaneVideoJob> {
  if (videoJobClosed(job)) return job;
  if (job.billing === "settling") return finishSettling(io, job, false, background);
  const nowMs = io.clock();
  let probe: VideoContentProbeResult | undefined;
  // The `/content` duration probe runs from the background settle loop (`background === true`) and from a client's
  // `/content` read (`opts.probe`), which is about to fetch those bytes anyway and would otherwise answer 503 until a
  // background round settled the job. `GET /v1/videos/:id` and `POST /v1/videos` never probe, so they stay fast.
  if (
    (background || opts?.probe === true) &&
    job.billing === "pending" &&
    job.state !== "failed" &&
    observed.kind === "object" &&
    observed.object.state === "completed" &&
    observed.object.seconds.kind === "absent" &&
    !leasedElsewhere(io, job, nowMs)
  ) {
    probe = await measureCompletedVideoDuration(io, route, job, opts);
    if (probe.kind !== "measured") {
      io.log({ level: probe.kind === "transient_error" ? "warn" : "info", event: "lane_video_content_probe", job: job.id, kind: probe.kind, why: probe.why });
    }
  }
  const afterMs = io.clock();
  const step = videoStep(io.cfg, job, observed, afterMs, probe);
  if ("verdict" in step) return concludeVideoJob(io, job, step.verdict, background);
  const next = afterMs + io.cfg.videoPollIntervalMs;
  if (background) {
    // The lease the due index gave goes back with the next poll's time, whether or not the poll said anything.
    const noted = await update(io, job, "drop", step.progress ?? { polledAtMs: afterMs }, next);
    return noted?.job ?? job;
  }
  if (step.progress === null) return job;
  const noted = await update(io, job, "none", step.progress, null);
  return noted?.job ?? job;
}

/** What `maintainVideoJobs` did, for a test and the log. */
export interface VideoMaintained {
  readonly leased: number;
  readonly closed: number;
}

/**
 * The background polls of one fetch (section 2.7): up to VIDEO_DUE_MAX_JOBS due jobs leased to this replica, each
 * polled as a retrieve polls it and advanced within a single round deadline (`VIDEO_ROUND_BUDGET_MS < VIDEO_LEASE_MS`).
 * A job whose route or key the view does not hold is `unknown`, which decides nothing until its deadline. Never throws.
 */
export async function maintainVideoJobs(io: VideoJobIo, snapshot: GatewaySnapshot): Promise<VideoMaintained> {
  const roundStartedAt = io.clock();
  const roundDeadlineMs = roundStartedAt + VIDEO_ROUND_BUDGET_MS;
  const preSettleDeadlineMs = roundDeadlineMs - VIDEO_SETTLE_BUDGET_MS;
  let jobs: LaneVideoJob[];
  try {
    jobs = await io.store.due(io.replica);
  } catch {
    io.log({ level: "warn", event: "lane_video_store_unanswered", op: "due" });
    return { leased: 0, closed: 0 };
  }
  const ended = await Promise.all(
    jobs.map(async (job) => {
      try {
        // A hold already being charged needs no word from the provider.
        const route = videoJobRoute(snapshot, job);
        const observed: VideoObserved =
          job.billing === "settling" || job.state === "failed"
            ? { kind: "unknown", why: "route" }
            : await pollVideoJob(io, route, job, VIDEO_CREDENTIAL_TIMEOUT_MS, undefined, {
                pollTimeoutMs: VIDEO_ROUND_POLL_TIMEOUT_MS,
                deadlineMs: preSettleDeadlineMs,
              });
        return videoJobClosed(await advanceVideoJob(io, job, observed, true, route, undefined, { roundDeadlineMs }));
      } catch (thrown) {
        io.log({ level: "error", event: "lane_video_poll_failed", job: job.id, name: thrown instanceof Error ? thrown.name : "error" });
        return false;
      }
    }),
  );
  return { leased: jobs.length, closed: ended.filter(Boolean).length };
}

/**
 * The entry's background polls behind its fetches: `video.due` asked at most once every VIDEO_POLL_MIN_MS, one round
 * at a time. One per boot state.
 */
export class VideoJobPolls {
  #askedAt = Number.NEGATIVE_INFINITY;
  #running: { readonly done: Promise<VideoMaintained | null>; readonly until: number } | null = null;

  /** Whether a round is due at `nowMs`: none out within its bound, and the last one asked long enough ago. */
  due(nowMs: number, minMs: number): boolean {
    if (this.#running !== null && nowMs < this.#running.until) return false;
    return nowMs - this.#askedAt >= minMs;
  }

  /**
   * One round when due, from the fetch that calls it; null when none was due. `boundMs` is how long a round may hold
   * the next one back: a round the fetch that started it left unfinished is let go after it (endpoint-routes.ts, D116
   * (c)), and its jobs' leases lapse on their own.
   */
  run(io: VideoJobIo, snapshot: GatewaySnapshot, boundMs: number): Promise<VideoMaintained | null> {
    const nowMs = io.clock();
    if (!this.due(nowMs, io.cfg.videoPollMinMs)) return Promise.resolve(null);
    this.#askedAt = nowMs;
    const running = { done: maintainVideoJobs(io, snapshot).catch(() => null), until: nowMs + boundMs };
    this.#running = running;
    void running.done.finally(() => {
      if (this.#running === running) this.#running = null;
    });
    return running.done;
  }
}
