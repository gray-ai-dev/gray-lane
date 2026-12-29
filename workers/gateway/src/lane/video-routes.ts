import { emitStructuredLog } from "@gray/config/wide-log";
import { ApiError, shapeOf, type Origins } from "@gray/errors";
import { VIDEO_JOB_ID_PATTERN, videoJobClosed, type LaneVideoJob } from "@gray/lane-wire";
import { type ContentLimits, streamMedia } from "@gray/media";
import { newRequestId } from "@gray/ledger-keys";
import { workspaceHome } from "../account.ts";
import { hasQueryCredentials } from "../auth.ts";
import { authClockTimers } from "../clock.ts";
import { authenticateCustomerEdge } from "../customer-edge-auth.ts";
import { originsOf } from "../hosts.ts";
import type { GatewayDeps } from "../inference/types.ts";
import { countLiveKeyRate } from "../key-rate.ts";
import { KeyStatusBurstLimiter } from "../listings.ts";
import { Outbound } from "../outbound.ts";
import type { GatewaySnapshot, RouteRecord } from "../snapshot.ts";
import { bodyHashOf, egressOwnAnswer, egressSentNothing, laneUpstreamOf, receiptDraft, responseHash, type ResponseHash } from "./hooks.ts";
import { signEntryReceipt } from "./standard-api.ts";
import type { LaneDeps, LaneReceiptDraft } from "./types.ts";
import { type VideoJobIo, advanceVideoJob, pollVideoJob, readWhole, videoJobHeaders, videoJobIo, videoJobRoute, videoJobTerminal, videoJobUrl, videoJobVisible } from "./video-jobs.ts";

/** What the entry reads of an answer that is not the video, to tell egress's own refusal from the provider's. */
const CONTENT_ERROR_BYTES = 64 * 1024;

/**
 * A video job's retrieve and content requests at the confidential entry (docs/design/standard-media-at-entry.md section
 * 2.7), at any replica:
 *
 *  1. the key, as the request path finds it, after strict canonical `video_<32 lower hex>` id validation;
 *  2. the request counts against the key's requests per minute and live shard revocation (`countLiveKeyRate`) BEFORE
 *     touching the video job store (`VideoJobDO`), so unknown or unauthorized id probes are rate-limited and cannot
 *     flood the store;
 *  3. the job's record (`video.get`), after any `variant` check. A job the store does not hold is `404 video_not_found`:
 *     the entry asks no other service for it. A job the key cannot see (another workspace's, a model outside the key's
 *     list) is the same 404;
 *  4. the job's route, from the lane view (`videoJobRoute`); none, `503 video_source_unavailable`;
 *  5. retrieve: one poll of the provider. Its object, with Gray's job id, Gray's job state and no URL member, is the
 *     answer; a terminal state it shows is recorded and the job's hold decided before the answer goes;
 *  6. content: a job not yet terminal is polled once first, which settles a job it finds finished. A job that is not
 *     `completed` is `409` (`video_not_ready`, or `video_failed`), and the provider is not asked. A completed job's
 *     bytes go out only once its hold is decided; until then `503 video_store_unavailable` with `Retry-After`. Then
 *     `GET <create path>/<provider id>/content` with `variant` as sent, no redirect followed, streamed to the client
 *     one chunk at a time within VIDEO_CONTENT_*: the entry holds the chunk in hand and nothing else, whatever the
 *     video's size.
 *
 * Neither request writes a request record or holds anything. Each one that the provider answered has a receipt, as a
 * standard API's request has: the client's bytes (none: a GET), no declared change, the bytes sent (none), the honest
 * `upstream.verified` failure naming the provider's host, and the bytes the client got, hashed as they pass.
 *
 * The codes are the catalog's: the design's first text named `video_route_unavailable`, `video_not_completed` and
 * `video_settlement_pending`, which no catalog has.
 */

export type EntryVideoRoute = { readonly kind: "get" | "content"; readonly id: string };

/**
 * The job route `method` and `path` name at the entry, or null: a GET of a job id in the store's form, or a HEAD, which
 * is the GET without its body (as `public-routes.ts` and the server's router take it).
 */
export function entryVideoRoute(method: string, path: string): EntryVideoRoute | null {
  if (method !== "GET" && method !== "HEAD") return null;
  const match = /^\/v1\/videos\/([^/]+)(\/content)?$/.exec(path);
  if (match === null || !VIDEO_JOB_ID_PATTERN.test(match[1]!)) return null;
  return { kind: match[2] === undefined ? "get" : "content", id: match[1]! };
}

/**
 * Least time between two provider polls of one job for its readers on this replica. A read inside it, or any read of a
 * job whose state and hold are closed, gets the answer the last poll gave, while the job's record is unchanged: the
 * provider is not asked, and no receipt is made, since nothing was forwarded. Every retrieve answer says so in
 * `openai-poll-after-ms`, which the OpenAI Python SDK's `videos.poll` waits instead of its default 1 s.
 */
export const VIDEO_POLL_MIN_MS = 2_000;
/** The header the OpenAI SDKs read for how long to wait before the next poll. */
const POLL_AFTER_HEADER = "openai-poll-after-ms";
/** Answers kept, one per job; a full map forgets the oldest. */
const VIDEO_ANSWERS_MAX = 1024;

interface KeptAnswer {
  readonly atMs: number;
  /** The job record's version the answer was given at: another replica's change to the job asks the provider again. */
  readonly version: number;
  readonly closed: boolean;
  readonly body: Uint8Array;
}

const keptAnswers = new Map<string, KeptAnswer>();

/** The answer kept for `job` that may be given again at `nowMs`, or null. */
function keptAnswer(job: LaneVideoJob, nowMs: number, minMs: number): Uint8Array | null {
  const kept = keptAnswers.get(job.id);
  if (kept === undefined || kept.version !== job.version) return null;
  // A copy: a Response may take its body's buffer.
  return kept.closed || nowMs - kept.atMs < minMs ? kept.body.slice() : null;
}

function keepAnswer(job: LaneVideoJob, nowMs: number, body: Uint8Array): void {
  keptAnswers.delete(job.id);
  if (keptAnswers.size >= VIDEO_ANSWERS_MAX) {
    const oldest = keptAnswers.keys().next().value;
    if (oldest !== undefined) keptAnswers.delete(oldest);
  }
  keptAnswers.set(job.id, { atMs: nowMs, version: job.version, closed: videoJobClosed(job), body: body.slice() });
}

/**
 * Reads of a workspace's video jobs (retrieve and content) per replica: 240 at once, refilled four a second. Production
 * recorded 3 reads of 22 jobs in the week to 2026-12-14 (read-only aggregate), too few to size from. Sized for the
 * fastest normal client: the OpenAI Python SDK's `create_and_poll` polls every 1 s when an answer names no
 * `openai-poll-after-ms`, so four jobs polled that way pass (eight at the 2 s the answers now name), and a flood is held
 * to four reads a second. No cap bounds how many jobs a workspace runs at once (only its balance holds them), so a
 * workspace polling more jobs than that faster than they ask is paced by `retry-after`.
 */
export const VIDEO_READ_BURST = 240;
export const VIDEO_READ_REFILL_PER_SECOND = 4;
let videoReads = new KeyStatusBurstLimiter(VIDEO_READ_BURST, VIDEO_READ_REFILL_PER_SECOND);

/** Forgets every kept answer and read bucket (tests only). */
export function resetVideoReadState(): void {
  keptAnswers.clear();
  videoReads = new KeyStatusBurstLimiter(VIDEO_READ_BURST, VIDEO_READ_REFILL_PER_SECOND);
}

function videoReadRefusal(retryAfter: bigint): ApiError {
  const perMinute = VIDEO_READ_REFILL_PER_SECOND * 60;
  return new ApiError(429, "key_rate_limit")
    .withMessage(`This workspace reached its limit of ${perMinute} video job reads per minute. Retry in ${retryAfter} ${retryAfter === 1n ? "second" : "seconds"}.`)
    // Not the key's catalog help: no key setting changes a workspace's limit.
    .withHelp(null)
    .withMeta("limit_source", "workspace_rate_limit")
    .withMeta("remedy_hint", "Wait for retry-after, and poll each video job every few seconds.")
    .withRetryAfter(retryAfter)
    .withHeader("x-ratelimit-limit", String(perMinute))
    .withHeader("x-ratelimit-remaining", "0");
}

const notFound = (): ApiError => new ApiError(404, "video_not_found");
const storeUnavailable = (): ApiError => new ApiError(503, "video_store_unavailable").withRetryAfter(1n);
const sourceUnavailable = (): ApiError => new ApiError(503, "video_source_unavailable").withRetryAfter(2n);

/** The bounds of a finished video's download at the entry (VIDEO_CONTENT_*): no redirect is followed, so no hop count. */
function contentLimits(cfg: GatewayDeps["cfg"]): ContentLimits {
  return { bytes: cfg.videoContentBytes, headersMs: cfg.videoContentHeadersMs, idleMs: cfg.videoContentIdleMs, totalMs: cfg.videoContentTotalMs, hops: 0 };
}

export interface EntryVideoRequest {
  readonly request: Request;
  readonly route: EntryVideoRoute;
  readonly deps: GatewayDeps & { readonly lane: LaneDeps };
  readonly ctx: Pick<ExecutionContext, "waitUntil">;
  /** The path as the client named it (a declared prefix taken off), for the error's shape and the receipt. */
  readonly path: string;
}

/** One retrieve or content request's state: what its receipt is signed from. */
class VideoRouteRun {
  readonly requestId: string;
  private readonly origins: Origins;
  private draft: LaneReceiptDraft | null = null;
  private receiptId: string | null = null;
  private owner: string | null = null;
  private model: string | null = null;
  private announced = false;
  private readonly o: EntryVideoRequest;

  constructor(o: EntryVideoRequest) {
    this.o = o;
    this.requestId = newRequestId(o.deps.clock());
    o.deps.lane.setRequestId?.(this.requestId);
    this.origins = originsOf(o.deps.cfg, new URL(o.request.url));
  }

  /** The provider answered a GET for this job on `route`: the request has a receipt from here. */
  forwarded(route: RouteRecord, job: LaneVideoJob, owner: string): void {
    this.draft = receiptDraft({ modifiedEvents: [], policy: null, forwardedHash: bodyHashOf(new Uint8Array(0)), accountId: null, upstreamModel: route.upstreamModel, upstream: laneUpstreamOf(route) });
    this.receiptId ??= `rcpt_${crypto.randomUUID().replaceAll("-", "")}`;
    this.owner = owner;
    this.model = job.model;
  }

  private headers(base: Headers): Headers {
    base.set("x-request-id", this.requestId);
    if (this.draft !== null && this.receiptId !== null && this.owner !== null) {
      base.set("x-receipt-id", this.receiptId);
      this.o.deps.lane.state.receipts.announce(this.receiptId, this.owner);
      this.announced = true;
    }
    return base;
  }

  /** Signs and stores the receipt of the bytes the client got, once they are known; a failure is logged and changes no answer. */
  private async sign(responseBodyHash: string): Promise<void> {
    const lane = this.o.deps.lane;
    const receiptId = this.receiptId;
    try {
      if (this.draft !== null && receiptId !== null && this.owner !== null) {
        await signEntryReceipt(lane, {
          ctx: this.o.ctx,
          receiptId,
          model: this.model,
          path: this.o.path,
          method: this.o.request.method,
          servedAtMs: this.o.deps.clock(),
          receivedHash: bodyHashOf(new Uint8Array(0)),
          draft: this.draft,
          responseHash: responseBodyHash,
          owner: this.owner,
        });
      }
    } catch (error) {
      emitStructuredLog({ level: "error", event: "lane_finish_failed", request_id: this.requestId, receipt_id: receiptId, name: error instanceof Error ? error.name : "unknown" }, { stream: "error" });
    } finally {
      if (this.announced && receiptId !== null) lane.state.receipts.withdraw(receiptId);
    }
  }

  /** A HEAD: the GET's answer, its headers as the GET's, without its body. */
  get head(): boolean {
    return this.o.request.method === "HEAD";
  }

  /** A whole answer: its bytes hashed for the receipt, which is signed behind it. A HEAD gets none of them, and its receipt says so. */
  whole(status: number, body: Uint8Array, headers: Headers): Response {
    headers.set("content-length", String(body.length));
    const sent = this.head ? new Uint8Array(0) : body;
    const response = new Response(this.head ? null : body, { status, headers: this.headers(headers) });
    this.o.ctx.waitUntil(this.sign(bodyHashOf(sent)));
    return response;
  }

  error(error: ApiError): Response {
    const rendered = error.render({ shape: shapeOf(this.o.path), origins: this.origins, requestId: this.requestId });
    return this.whole(rendered.status, new TextEncoder().encode(rendered.body), new Headers(rendered.headers));
  }

  /** A streamed answer: `hash` is fed as the bytes pass, and the receipt is signed when the stream ends, however it ends. */
  streamed(response: Response, hash: ResponseHash, ended: Promise<unknown>): Response {
    const out = new Response(response.body, { status: response.status, headers: this.headers(new Headers(response.headers)) });
    this.o.ctx.waitUntil(ended.then(() => this.sign(hash.bodyHash())));
    return out;
  }
}

/**
 * Serves `o.route` for the caller the request's key names. workerd cancels a handler whose client is gone with whatever it
 * waits for, so the whole of it runs under `waitUntil` too (apis.ts `serve`): a read that finds the job finished settles it.
 */
export function serveEntryVideo(o: EntryVideoRequest): Promise<Response> {
  const serving = answer(o);
  o.ctx.waitUntil(serving.then(
    () => undefined,
    () => undefined,
  ));
  return serving;
}

async function answer(o: EntryVideoRequest): Promise<Response> {
  const run = new VideoRouteRun(o);
  try {
    return await serve(o, run);
  } catch (error) {
    if (error instanceof ApiError) return run.error(error);
    emitStructuredLog({ level: "error", event: "lane_video_route_failed", request_id: run.requestId, kind: o.route.kind, name: error instanceof Error ? error.name : "unknown" }, { stream: "error" });
    return run.error(new ApiError(500, "internal_error"));
  }
}

async function serve(o: EntryVideoRequest, run: VideoRouteRun): Promise<Response> {
  const { deps, request, route } = o;
  const { cfg, clock } = deps;
  const url = new URL(request.url);
  // Query credentials leak through URL logs (`preflight`): refuse before store-availability 404.
  if (hasQueryCredentials(url)) throw new ApiError(400, "query_credentials_unsupported");
  const io = videoJobIo(deps, deps.lane, deps.accounts, (work) => o.ctx.waitUntil(work));
  if (io === null) throw new ApiError(404, "unsupported_protocol");
  // Strict canonical `video_<32 lower hex>` ID pre-validation before auth, rate-limit, or VideoJobDO lookup (U-056).
  if (route === null || !VIDEO_JOB_ID_PATTERN.test(route.id)) {
    throw new ApiError(400, "invalid_request_field").withMessage("Invalid video job id.");
  }

  // 1. Canonical customer edge authentication (query creds, presented key, snapshot, keyRefusal,
  // and bounded `root_verified` checkStaleKey when the snapshot is stale).
  const outbound = new Outbound();
  const authClock = authClockTimers(clock, deps.waitTimers);
  const auth = await authenticateCustomerEdge({
    url,
    headers: request.headers,
    cfg,
    snapshots: deps.snapshots,
    source: deps.source,
    background: (p) => o.ctx.waitUntil(p),
    outbound,
    ...(authClock === undefined ? {} : { clockTimers: authClock }),
    stalePolicy: { kind: "root_verified", keyRevoked: deps.keyRevoked, timeoutMs: cfg.internalCallTimeoutMs, event: "video_key_check_failed" },
    lane: true,
    signal: request.signal,
  });
  if (auth.kind === "refused") throw auth.error;
  if (request.signal.aborted) throw new ApiError(499, "client_cancelled");
  const { key, snapshot, tokenHash: owner } = auth;

  // 2. The key's minute and live revocation at its account shard (fail-closed BEFORE hitting VideoJobDO,
  // so flooded random valid-format unknown/unauthorized video IDs are counted and rate-limited before DO lookup: U-056).
  const home = workspaceHome(snapshot, key.workspaceId);
  const over = await countLiveKeyRate({
    locate: outbound.accounts(deps.accounts),
    counts: deps.shardCounts,
    workspace: key.workspaceId,
    region: deps.region,
    home,
    keyId: key.keyId,
    requestId: run.requestId,
    waitMs: cfg.accountAdmitAttemptMs,
    clock,
    ...(deps.admissionTimers === undefined ? {} : { timers: deps.admissionTimers }),
    lane: true,
  });
  if (request.signal.aborted) throw new ApiError(499, "client_cancelled");
  if (over !== null) throw over;
  // The workspace's reads, after the key's live revocation, so a revoked key is told 401 rather than 429.
  const read = videoReads.take(key.workspaceId, clock());
  if (!read.allowed) {
    // Counted on the boot's state, beside the boot_ms the entry's signed refusal read carries (entry.ts
    // `/v1/aci/entry-refusals` `video_reads`), so a new boot starts the count again.
    deps.lane.state.videoReadRefusals?.record(key.workspaceId);
    throw videoReadRefusal(read.retryAfterSeconds);
  }

  // 3. Variant validation and job lookup (nonexistent and unauthorized jobs return identical 404 video_not_found).
  let variant: string | null = null;
  if (route.kind === "content") {
    for (const [name, value] of url.searchParams) if (name === "variant") variant = value;
    if (variant !== null && variant !== "video" && variant !== "thumbnail" && variant !== "spritesheet") throw new ApiError(400, "invalid_variant");
  }
  let job: LaneVideoJob | null;
  try {
    job = await io.store.get(route.id, undefined, request.signal);
  } catch {
    if (request.signal.aborted) throw new ApiError(499, "client_cancelled");
    throw storeUnavailable();
  }
  if (request.signal.aborted) throw new ApiError(499, "client_cancelled");
  if (job === null || !videoJobVisible(job, key)) throw notFound();
  return route.kind === "get" ? retrieve(io, run, snapshot, job, owner, request.headers, deps.lane.videos?.pollMinMs ?? VIDEO_POLL_MIN_MS) : content(o, io, run, snapshot, job, owner, variant);
}

/** One poll of the provider for a client's read: the observation applied, and the request's receipt begun when the provider answered. */
async function polled(io: VideoJobIo, run: VideoRouteRun, snapshot: GatewaySnapshot, job: LaneVideoJob, owner: string, client: Headers, probe = false): Promise<{ readonly job: LaneVideoJob; readonly observed: Awaited<ReturnType<typeof pollVideoJob>> }> {
  const route = videoJobRoute(snapshot, job);
  const observed = await pollVideoJob(io, route, job, undefined, client);
  if (route !== undefined && (observed.kind !== "unknown" || observed.why === "status" || observed.why === "unreadable" || observed.why === "other_job")) run.forwarded(route, job, owner);
  return { job: await advanceVideoJob(io, job, observed, false, route, client, { probe }), observed };
}

async function retrieve(io: VideoJobIo, run: VideoRouteRun, snapshot: GatewaySnapshot, job: LaneVideoJob, owner: string, client: Headers, pollMinMs: number): Promise<Response> {
  if (videoJobRoute(snapshot, job) === undefined) throw sourceUnavailable();
  const kept = keptAnswer(job, io.clock(), pollMinMs);
  if (kept !== null) return run.whole(200, kept, new Headers({ "content-type": "application/json", [POLL_AFTER_HEADER]: String(VIDEO_POLL_MIN_MS) }));
  const after = await polled(io, run, snapshot, job, owner, client);
  const observed = after.observed;
  if (observed.kind !== "object") {
    // No object of this job to hand on: the provider answered something else, or could not be asked.
    throw observed.kind === "unknown" && (observed.why === "unreadable" || observed.why === "other_job") ? new ApiError(502, "invalid_upstream_response") : sourceUnavailable();
  }
  const body = observed.object.forClient(after.job.id, after.job.state);
  keepAnswer(after.job, io.clock(), body);
  return run.whole(200, body, new Headers({ "content-type": "application/json", [POLL_AFTER_HEADER]: String(VIDEO_POLL_MIN_MS) }));
}

async function content(o: EntryVideoRequest, io: VideoJobIo, run: VideoRouteRun, snapshot: GatewaySnapshot, found: LaneVideoJob, owner: string, variant: string | null): Promise<Response> {
  let job = found;
  // A job whose state or hold is still open is polled once: a finished job is settled by it. A finished object without
  // `seconds` is measured here too (bounded `/content` Range probe), so the first content read settles and streams
  // instead of answering 503 until a background round settles it.
  if (!videoJobClosed(job) && !(job.state === "failed" && job.billing === "pending")) {
    job = (await polled(io, run, snapshot, job, owner, o.request.headers, true)).job;
  } else if (!videoJobClosed(job)) {
    job = await advanceVideoJob(io, job, { kind: "unknown", why: "route" }, false, videoJobRoute(snapshot, job), o.request.headers);
  }
  if (job.state === "failed") throw new ApiError(409, "video_failed");
  if (!videoJobTerminal(job)) throw new ApiError(409, "video_not_ready");
  // The bytes go out only once the hold is decided: a settlement that could not finish within this request is asked again.
  if (!videoJobClosed(job)) throw storeUnavailable();
  // Deliver content for settled, free (usage_missing), and released+invalid_usage (provider standard clause 13.9 / p.254);
  // refuse when the hold lapsed/ended externally or settlement was rejected.
  if (job.billing === "external" || (job.billing === "released" && job.billingReason !== "invalid_usage")) {
    throw new ApiError(409, "video_content_withheld");
  }
  const route = videoJobRoute(snapshot, job);
  const target = route === undefined ? undefined : videoJobUrl(route, job, true);
  if (route === undefined || target === undefined) throw sourceUnavailable();
  const limits = contentLimits(io.cfg);
  let credential: string | null;
  try {
    credential = await io.credentials.credential(route.endpointId, route.credentialGeneration, limits.headersMs);
  } catch {
    credential = null;
  }
  if (credential === null) throw sourceUnavailable();
  const address = new URL(target);
  if (variant !== null) address.searchParams.append("variant", variant);
  // The provider's fetch ends with the client: workerd aborts the request's signal when the client disconnects, which
  // is reliable. The answer body's cancel is not: workerd cancels it when a write to the closed connection fails while
  // it is still pulling, and does not once it has stopped pulling (a full queue, as in case B, 2026-11-26). The headers
  // timer ends with the headers, since a fetch's signal also governs its body; the client's signal and the transfer's
  // own end (`ended` below) govern the rest.
  const controller = new AbortController();
  const client = o.request.signal;
  const leave = (): void => controller.abort("video_content_client_left");
  if (client.aborted) leave();
  else client.addEventListener("abort", leave, { once: true });
  let streaming = false;
  try {
    const timer = setTimeout(() => controller.abort("video_content_headers_timeout"), limits.headersMs);
    let upstream: Response;
    try {
      upstream = await io.fetchFor(route)(address.toString(), { method: "GET", headers: videoJobHeaders(credential, o.request.headers), signal: controller.signal, redirect: "manual" });
    } catch {
      throw new ApiError(502, "upstream_content_unavailable");
    } finally {
      clearTimeout(timer);
    }
    if (upstream.status < 200 || upstream.status > 299) {
      // Not the video: an error, or a redirect, which Gray does not follow (the standard's clause 11.11). An answer egress
      // gave itself (its mark) from before it reached the provider sent the provider nothing.
      const head = await readWhole(upstream, CONTENT_ERROR_BYTES, io.clock() + limits.idleMs, io.clock);
      const own = head === null ? null : egressOwnAnswer(upstream.headers, head);
      if (own === null || !egressSentNothing(own)) run.forwarded(route, job, owner);
      throw new ApiError(502, "upstream_content_unavailable");
    }
    run.forwarded(route, job, owner);
    const hash = responseHash();
    let finish!: () => void;
    const ended = new Promise<void>((resolve) => (finish = resolve));
    // A HEAD asks the provider as a GET does (a provider need not take HEAD) and hands on its headers alone: the body is
    // cancelled unread, and the receipt hashes the no bytes the client got.
    const streamed = streamMedia(upstream, limits, {
      head: run.head,
      signal: client,
      ...(o.deps.timers === undefined ? {} : { timers: { now: o.deps.clock, setTimeout: o.deps.timers.setTimeout, clearTimeout: o.deps.timers.clearTimeout } }),
      tap: (bytes) => hash.update(bytes),
      ended: (how) => {
        client.removeEventListener("abort", leave);
        // A transfer cut or left closes the provider's connection now, whatever its body's cancel does.
        if (how !== "complete") controller.abort(`video_content_${how}`);
        emitStructuredLog({ level: how === "complete" ? "info" : "warn", event: "lane_video_content", request_id: run.requestId, job: job.id, ended: how, bytes: hash.byteLength }, { stream: "log" });
        finish();
      },
    });
    streaming = true;
    return run.streamed(streamed, hash, ended);
  } finally {
    if (!streaming) client.removeEventListener("abort", leave);
  }
}
