import type { LimitBucket } from "@gray/config/gateway";
import { isMaintenanceRefusal } from "@gray/config/maintenance";
import { emitStructuredLog } from "@gray/config/wide-log";
import { countOnce, type AdmitRefusal, type CountResult, type Region, type RetryTimers, type ShardCountTable, type ShardLocator } from "@gray/account";
import { ApiError } from "@gray/errors";
import { freeDisconnectThrottled, keyRateLimit, workspaceLimit } from "@gray/holds";
import { maintenanceError } from "./maintenance-mode.ts";

/**
 * A key's requests per minute as the server counts them (crates/gray-gateway/src/inference.rs `preflight_with`,
 * `key_rate`; apis/video.rs `job_caller`): every request that presents a usable key counts once, and a key over its
 * minute gets 429 `key_rate_limit` before any other refusal. Here an admitted request counts in its admission
 * (`AdmitInput.countsRate`); a request that ends without one (refused for its body, its parse, its model scope, no
 * route, its balance, ... or a video job route, which reaches no admission) makes this one call at the point it
 * ends (`@gray/account` `countOnce`), and the key's 429 answers in place of the other refusal (r31, the product
 * lead's decision 2 of 2026-10-24).
 *
 * What remains different (conformance/README.md "声明过的差别"; docs/cloudflare-native/gateway.md section 13): the
 * server counts before it reads the body, this gateway after, so the request record of such a 429 carries what
 * parsing the body learned (its tier, the model it named, the hold bound) where the server's has none (both keep the
 * body and its bytes: the server's request log reads a body refused unread after answering, request_log/capture.rs
 * `read_unread`, up to 2 MiB and 2 s); and a count no shard answered in its wait, or a request whose admission
 * attempt the gateway gave up on has not answered by its end (admission.ts `mayHaveCounted`), leaves the request's
 * own refusal standing, uncounted (the server's count is in its own memory).
 */
export interface KeyRateCount {
  readonly locate: ShardLocator;
  readonly counts: ShardCountTable;
  readonly workspace: string;
  /** The region the request came in. */
  readonly region: Region;
  /** The workspace's home region, from the snapshot's workspace row. */
  readonly home: Region;
  readonly keyId: string;
  /** The request's own id: it picks the shard. */
  readonly requestId: string;
  /** ACCOUNT_ADMIT_ATTEMPT_MS: what the call may take. */
  readonly waitMs: number;
  readonly clock: () => number;
  readonly timers?: RetryTimers;
  /**
   * The count runs at the confidential entry, whose container log is readable outside the VM
   * (deploy/tee/IMPLEMENTATION_NOTES.md §9, "public_logs"): its failure line names neither the workspace nor the key.
   */
  readonly lane?: boolean;
}

/** `key_rate_count_failed`: with the workspace and the key on the Cloudflare gateway, without them at the entry. */
function countFailed(o: KeyRateCount, code: string, extra: Readonly<Record<string, unknown>> = {}): void {
  const who = o.lane === true ? {} : { workspace: o.workspace, key: o.keyId };
  emitStructuredLog({ level: "warn", event: "key_rate_count_failed", request_id: o.requestId, ...who, code, ...extra }, { stream: "warn" });
}

/** The one call (`@gray/account` `countOnce`); a call that threw is a shard that did not answer. */
async function countAtShard(o: KeyRateCount): Promise<CountResult> {
  try {
    return await countOnce({ locate: o.locate, counts: o.counts, workspace: o.workspace, region: o.region, home: o.home, keyId: o.keyId, requestKey: o.requestId, waitMs: o.waitMs, ...(o.timers === undefined ? {} : { timers: o.timers }) });
  } catch (error) {
    return { ok: false, code: "unavailable", message: error instanceof Error ? error.message : String(error) };
  }
}

/** The one count of a request no admission counted, where it ends (`closeRate`): the key's 429 or 401 `api_key_revoked`, or null (counted, or not answered: its own refusal stands). */
export async function countKeyRate(o: KeyRateCount): Promise<ApiError | null> {
  const result = await countAtShard(o);
  if (result.ok) return null;
  if (result.code === "key_rate_limit") return keyRateRefusal(result.limit, result.retryAfterMs, o.clock());
  if (result.code === "revoked") return new ApiError(401, "api_key_revoked");
  // Unknown key at the shard or no answer: the request's own refusal stands.
  if (result.code === "unavailable" || result.code === "bad_request" || result.code === "moved") {
    countFailed(o, result.code);
  }
  return null;
}

/**
 * A model check's one count against its key's minute, made where a customer's admission counts one (inference.ts
 * `admit`; docs/model-authenticity-workflow.md, "Probes are not billed"): a model check holds nothing, so no admission
 * counts it. Answered as that admission is answered: the key's 429 over its minute, 401 `api_key_revoked` for a key its
 * shard has revoked, and 503 `billing_admission_unavailable` (`retry-after: 1`) for a count no shard made (no answer in
 * its wait, a key its shard does not know yet, a malformed call): the probe is never sent uncounted, so the minute's
 * bound holds for it (review r6 finding 3). Null: counted, the probe goes.
 */
export async function countModelCheck(o: KeyRateCount): Promise<ApiError | null> {
  const result = await countAtShard(o);
  if (result.ok) return null;
  if (result.code === "key_rate_limit") return keyRateRefusal(result.limit, result.retryAfterMs, o.clock());
  if (result.code === "revoked") return new ApiError(401, "api_key_revoked");
  // The lane bridge's maintenance refusal (GRAY_MAINTENANCE): the maintenance answer, and no count failure logged.
  if (isMaintenanceRefusal(result)) return maintenanceError();
  countFailed(o, result.code, { model_check: true });
  return admissionUnavailable(result.code === "unavailable" && result.quarantined === true);
}

/**
 * Live fail-closed key rate and revocation check for routes that reach no billing admission (video retrieve/content,
 * video idempotency replay). Rejects 429 `key_rate_limit`, 401 `api_key_revoked`, and 503
 * `billing_admission_unavailable` when no shard confirms the key and minute count.
 */
export async function countLiveKeyRate(o: KeyRateCount): Promise<ApiError | null> {
  const result = await countAtShard(o);
  if (result.ok) return null;
  if (result.code === "key_rate_limit") return keyRateRefusal(result.limit, result.retryAfterMs, o.clock());
  if (result.code === "revoked") return new ApiError(401, "api_key_revoked");
  if (isMaintenanceRefusal(result)) return maintenanceError();
  countFailed(o, result.code);
  return admissionUnavailable(result.code === "unavailable" && result.quarantined === true);
}

export const QUARANTINED_ADMISSION_RETRY_AFTER_S = 30n;
export const QUARANTINED_ADMISSION_MESSAGE =
  "Gray's billing service for this workspace is temporarily unavailable pending operator recovery. Nothing was charged. Retry later or contact support if this persists.";

/** What a request no admission could take is told (`admitRefusal`'s, and the spent pre phase's): 503 billing_admission_unavailable, retry in a second (or 30 s with honest copy when every candidate shard is quarantined). */
export function admissionUnavailable(quarantined = false): ApiError {
  if (quarantined) {
    return new ApiError(503, "billing_admission_unavailable")
      .withMessage(QUARANTINED_ADMISSION_MESSAGE)
      .withRetryAfter(QUARANTINED_ADMISSION_RETRY_AFTER_S);
  }
  return new ApiError(503, "billing_admission_unavailable").withRetryAfter(1n);
}

/**
 * The server's 429 for a key over its minute (inference.rs `RateLimitRejection`, @gray/holds `keyRateLimit`) from a
 * shard's refusal: `retryAfterMs` until the minute ends, in whole seconds rounded up (at least 1), as the server
 * rounds what is left of its window; `resets_at` and `x-ratelimit-reset` count from `nowMs`.
 */
export function keyRateRefusal(limit: number, retryAfterMs: number, nowMs: number): ApiError {
  const seconds = BigInt(Math.max(1, Math.ceil(retryAfterMs / 1000)));
  return keyRateLimit(BigInt(limit), seconds, BigInt(Math.floor(nowMs / 1000)));
}

/**
 * The 429 for an admission's `key_rate_limit` refusal: the workspace's limit it hit, when the shard named one
 * (`limitReason`), or the key's minute. `bucket`: the group the admission was sent with. A shard or bridge of a release
 * before the reason names none, and a reason this build does not know is one of a later release; both read as the key's,
 * as before.
 */
export function admitRateRefusal(result: Extract<AdmitRefusal, { code: "key_rate_limit" }>, bucket: LimitBucket | undefined, nowMs: number): ApiError {
  const seconds = BigInt(Math.max(1, Math.ceil(result.retryAfterMs / 1000)));
  const now = BigInt(Math.floor(nowMs / 1000));
  switch (result.limitReason) {
    case "workspace_rate":
    case "workspace_concurrency":
      return workspaceLimit({ reason: result.limitReason }, BigInt(result.limit), seconds, now);
    case "bucket_rate":
    case "bucket_concurrency":
      if (bucket !== undefined) return workspaceLimit({ reason: result.limitReason, bucket }, BigInt(result.limit), seconds, now);
      break;
  }
  return keyRateRefusal(result.limit, result.retryAfterMs, nowMs);
}

/**
 * 429 `free_disconnect_throttled` (CASE-05 T2): dedicated non-RPM refusal sending `Retry-After` only
 * (no `x-ratelimit-*` headers) when a key's qualifying unbilled-disconnect ratio triggers cooldown.
 */
export function freeDisconnectRefusal(retryAfterMs: number, nowMs: number): ApiError {
  const seconds = BigInt(Math.max(1, Math.ceil(retryAfterMs / 1000)));
  return freeDisconnectThrottled(seconds, BigInt(Math.floor(nowMs / 1000)));
}

/** Seconds until a client may ask again whether the request that has its key has ended. Nobody knows when it does. */
const RUNNING_RETRY_AFTER_SECONDS = 5n;

/**
 * 409 for a client's Idempotency-Key another request has. `running` (AdmitRefusal `running`): that request has not
 * ended. Otherwise it ended, or the shard did not say. `returnsResult` (lane/standard-api.ts `keyReturnsResult`): the key
 * answers with what that request makes once it is made, so the client is asked to come back with it. For any other API no
 * repeat of the key gets an answer, so none is asked for: an SDK that repeated a timed-out call with its key stops here.
 */
export function keyTaken(running: boolean, returnsResult: boolean): ApiError {
  if (!running) return new ApiError(409, "request_already_admitted");
  const error = returnsResult ? new ApiError(409, "video_still_creating") : new ApiError(409, "request_still_running");
  return error.withMeta("idempotency_key", "running").withRetryAfter(RUNNING_RETRY_AFTER_SECONDS);
}
