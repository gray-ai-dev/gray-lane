import type { GatewayConfig } from "@gray/config/gateway";
import { emitStructuredLog } from "@gray/config/wide-log";
import { ApiError, shapeOf } from "@gray/errors";
import { compareUtf8 } from "@gray/json";
import { newRequestId } from "@gray/ledger-keys";
import { type ClockTimers, within } from "@gray/snapshot";
import { expiredKeyRefusal } from "./auth.ts";
import { geminiModelValue, listedIn, openaiCatalogEntries, openaiModelValue, publishedMaxOutput, suggest, type CatalogJson, type ConfidentialFides } from "./catalog.ts";
import { authenticateCustomerEdge, authenticateOptionalCustomerEdge } from "./customer-edge-auth.ts";
import type { GatewayEnv } from "./env.ts";
import { originsOf } from "./hosts.ts";
import type { KeyRevocationCheck } from "./key-lookup.ts";
import { Outbound } from "./outbound.ts";
import type { GatewaySnapshot, SnapshotCache, SnapshotSource } from "./snapshot.ts";
import {
  EntryForwardAlertLimiter,
  entryForwardInvalid,
  keyForwardAcceptPoint,
  viaEntryOf,
  type EntryForwardInvalidReason,
  type EntryForwardMark,
  type KeyForwardAcceptCounts,
  type KeyForwardVersion,
} from "./entry-forward.ts";
import { translationRules, type TranslationRules } from "./translate.ts";
import { withDetailedCode } from "./detailed-code.ts";

/**
 * The model API's read-only routes beside the generation APIs (crates/gray-gateway/src/inference.rs
 * `router`, model_catalog.rs):
 *
 * - `GET /v1/models` (and its alias `GET /models`), `GET /v1/models/{id}`: the OpenAI model list with
 *   OpenRouter's model fields. Public without a key; with one, exactly the models the key may call.
 * - `GET /v1beta/models`, `GET /v1beta/models/{model}`: the Gemini list of the models a Gemini client can
 *   call. A key in the query string is refused, as on generation.
 * - `GET /v1/key`: what the presented key is and may still spend.
 *
 * The listings are worked out from the key and route snapshot the isolate holds (catalog.ts): nothing
 * else is asked. `GET /v1/key` reads the key's use and its workspace's balance, which no snapshot holds,
 * from gray-console's PublicSetup entrypoint (`keyStatus`), as the server reads them from its database
 * and the credit account. Every answer carries the request's id in `x-request-id`, and an error has it in
 * its body too, in the shape of the path's API (`public_errors::finish`); a `HEAD` is answered as the
 * `GET`, without a body (axum's `get`).
 */

export type CatalogRoute =
  | { readonly kind: "models" }
  | { readonly kind: "model"; readonly id: string }
  | { readonly kind: "gemini_models" }
  | { readonly kind: "gemini_model"; readonly id: string }
  | { readonly kind: "key" };

/** A path segment as axum's `Path` gives it: percent-decoded (the text as sent when it does not decode). */
function decoded(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

/** The read-only route `method` and `path` name (the client's base URL already taken off), or null. */
export function catalogRoute(method: string, path: string): CatalogRoute | null {
  if (method !== "GET" && method !== "HEAD") return null;
  if (path === "/v1/models" || path === "/models") return { kind: "models" };
  if (path === "/v1beta/models") return { kind: "gemini_models" };
  if (path === "/v1/key") return { kind: "key" };
  // `{*id}`: the rest of the path, slashes included; an empty rest matches no route.
  if (path.startsWith("/v1/models/") && path.length > "/v1/models/".length) return { kind: "model", id: decoded(path.slice("/v1/models/".length)) };
  if (path.startsWith("/v1beta/models/") && path.length > "/v1beta/models/".length) return { kind: "gemini_model", id: decoded(path.slice("/v1beta/models/".length)) };
  return null;
}

/** gray-console's PublicSetup `keyStatus` (workers/console/src/setup/key-status.ts). */
export interface KeyStatusRpc {
  keyStatus(input: KeyStatusInput): Promise<KeyStatusAnswer>;
}

/** The key as the snapshot holds it: its record and its spend limit (`key_limit` reads the auth record). */
export interface KeyStatusInput {
  readonly keyId: string;
  readonly workspaceId: string;
  readonly limitMicrousd: number | null;
  readonly limitPeriod: string | null;
}

/** Live key refusal reported by `keyStatus` when Postgres marks a key unusable before the snapshot rebuilds. */
export type KeyStatusRefusal = "revoked" | "frozen" | "disabled" | "expired";

/** The status's JSON text (`{"data": ...}`), or why it could not be read (a live key refusal, or an availability failure). */
export type KeyStatusAnswer =
  | { readonly ok: true; readonly body: string }
  | { readonly ok: false; readonly reason: string; readonly refusal?: KeyStatusRefusal; readonly expiredAt?: number };

export interface CatalogDeps {
  /** Whether this entry serves `GET /v1/key` (true on the main gateway, false on the confidential entry). */
  readonly serveKeyStatus: boolean;
  /** The main gateway's bindings, for `/v1/key`'s rate limit and console call; null on the lane, which serves only the listings. */
  readonly env: GatewayEnv | null;
  /** Real-time revocation check when the snapshot is stale (`checkStaleKey`). */
  readonly keyRevoked: KeyRevocationCheck;
  readonly cfg: GatewayConfig;
  readonly snapshots: SnapshotCache;
  readonly source: SnapshotSource;
  readonly background: (p: Promise<unknown>) => void;
  /**
   * The confidential entry's own listings (lane mode): the APIs it translates a model onto by its own rule
   * (translate.ts `entryRules`). Absent: the main gateway's, by the operator's policy.
   */
  readonly lane?: boolean;
  /** The confidential entry's `fides-cvm/v1` registry, for listing `:confidential` models on `/v1/models`. */
  readonly fidesUpstreams?: ConfidentialFides;
  /**
   * Optional coupled clock + timers pair for deterministic tests (snapshot/key-check waits and rate-limit
   * buckets share one `now()` clock so timers can never be forwarded without their matching clock).
   */
  readonly clockTimers?: ClockTimers;
  /** Optional per-isolate burst token bucket override for tests; defaults to the module-level isolate bucket. */
  readonly keyStatusBurst?: KeyStatusBurstLimiter;
  /** Optional per-isolate burst token bucket for keyed model listings (`GW-02`); defaults to the module-level listing bucket. */
  readonly listingBurst?: KeyStatusBurstLimiter;
  /** Entry forward-mark outcome from `takeEntryMark` on `GET/HEAD /v1/key`. */
  readonly entryMark?: EntryForwardMark;
  /** Optional per-isolate rate limiter for `entry_forward_mark_invalid` alerts (tests); defaults to the module-level limiter. */
  readonly entryForwardAlerts?: EntryForwardAlertLimiter;
}

/** Per-key `GET /v1/key` limit enforced by `KEY_STATUS_LIMIT` (wrangler.jsonc: 30 requests per 60 s per key id). */
export const KEY_STATUS_RATE_LIMIT = 30;
export const KEY_STATUS_RATE_PERIOD_SECONDS = 60n;
/** Per-isolate burst capacity in front of `KEY_STATUS_LIMIT`, smoothing parallel bursts before Cloudflare's location counter syncs. */
export const KEY_STATUS_BURST_LIMIT = 10;
/** Per-isolate steady refill rate (0.5 tokens/sec = 30 requests / 60 s, matching `KEY_STATUS_LIMIT`). */
export const KEY_STATUS_BURST_REFILL_PER_SECOND = 0.5;
const KEY_STATUS_BUCKET_MAX_KEYS = 4096;

interface TokenBucketState {
  tokens: number;
  atMs: number;
}

/**
 * Per-isolate token bucket keyed by API key id in front of `KEY_STATUS_LIMIT`: absorbs a short burst
 * (`capacity` tokens, default 10) and refills at `refillPerSecond` (default 0.5/s), so parallel bursts on
 * one isolate are smoothed immediately while `KEY_STATUS_LIMIT` caps sustained traffic across isolates.
 */
export class KeyStatusBurstLimiter {
  readonly #capacity: number;
  readonly #refillPerSecond: number;
  readonly #maxKeys: number;
  readonly #buckets = new Map<string, TokenBucketState>();

  constructor(
    capacity: number = KEY_STATUS_BURST_LIMIT,
    refillPerSecond: number = KEY_STATUS_BURST_REFILL_PER_SECOND,
    maxKeys: number = KEY_STATUS_BUCKET_MAX_KEYS,
  ) {
    this.#capacity = capacity;
    this.#refillPerSecond = refillPerSecond;
    this.#maxKeys = maxKeys;
  }

  take(keyId: string, nowMs: number): { readonly allowed: true } | { readonly allowed: false; readonly retryAfterSeconds: bigint } {
    const existing = this.#buckets.get(keyId);
    if (existing !== undefined) {
      const elapsedSec = Math.max(0, (nowMs - existing.atMs) / 1000);
      const tokens = Math.min(this.#capacity, existing.tokens + elapsedSec * this.#refillPerSecond);
      this.#buckets.delete(keyId);
      if (tokens < 1) {
        this.#buckets.set(keyId, { tokens, atMs: nowMs });
        const waitSec = Math.max(1, Math.ceil((1 - tokens) / this.#refillPerSecond));
        return { allowed: false, retryAfterSeconds: BigInt(waitSec) };
      }
      this.#buckets.set(keyId, { tokens: tokens - 1, atMs: nowMs });
      return { allowed: true };
    }
    if (this.#buckets.size >= this.#maxKeys) {
      for (const [k, b] of this.#buckets) {
        const refilled = b.tokens + Math.max(0, (nowMs - b.atMs) / 1000) * this.#refillPerSecond;
        if (refilled >= this.#capacity) this.#buckets.delete(k);
      }
      while (this.#buckets.size >= this.#maxKeys) {
        const oldest = this.#buckets.keys().next().value;
        if (oldest === undefined) break;
        this.#buckets.delete(oldest);
      }
    }
    this.#buckets.set(keyId, { tokens: this.#capacity - 1, atMs: nowMs });
    return { allowed: true };
  }

  /** Number of tracked key buckets (diagnostics / tests). */
  get size(): number {
    return this.#buckets.size;
  }

  reset(): void {
    this.#buckets.clear();
  }
}

/** Per-isolate burst capacity and refill rate for keyed model listings (`/v1/models`, `/v1beta/models`, `GW-02`). */
export const LISTING_BURST_LIMIT = 30;
export const LISTING_BURST_REFILL_PER_SECOND = 1;

const defaultKeyStatusBurst = new KeyStatusBurstLimiter();
const defaultListingBurst = new KeyStatusBurstLimiter(LISTING_BURST_LIMIT, LISTING_BURST_REFILL_PER_SECOND);
const defaultEntryForwardAlerts = new EntryForwardAlertLimiter();
const keyForwardAccepts: { v1: number; v2: number; none: number } = { v1: 0, v2: 0, none: 0 };

/** Resets the module-level per-isolate catalog and `GET /v1/key` burst limiters (tests only). */
export function resetKeyStatusBurstLimiter(): void {
  defaultKeyStatusBurst.reset();
  defaultListingBurst.reset();
}

/** Resets the module-level per-isolate `entry_forward_mark_invalid` alert limiter (tests only). */
export function resetEntryForwardAlertLimiter(): void {
  defaultEntryForwardAlerts.reset();
}

/** Per-isolate counts of accepted `GET/HEAD /v1/key` requests by forward-mark version (`v1`, `v2`, `none`). */
export function keyForwardAcceptCounts(): Readonly<KeyForwardAcceptCounts> {
  return { ...keyForwardAccepts };
}

/** Resets the module-level per-isolate `/v1/key` forward-mark accept counters (tests only). */
export function resetKeyForwardAcceptCounts(): void {
  keyForwardAccepts.v1 = 0;
  keyForwardAccepts.v2 = 0;
  keyForwardAccepts.none = 0;
}

function emitEntryForwardInvalidAlert(
  d: CatalogDeps,
  request: Request,
  path: string,
  requestId: string,
  keyId: string,
  problem: EntryForwardInvalidReason,
  nowMs: number,
): void {
  const windowMs = Math.floor(d.cfg.alertGroupMs / 2);
  const outcome = (d.entryForwardAlerts ?? defaultEntryForwardAlerts).record(keyId, problem, nowMs, windowMs);
  if (!outcome.emit) return;
  emitStructuredLog({
      level: "alert",
      event: "entry_forward_mark_invalid",
      alert_key: `entry_forward_mark_invalid:${keyId}:${problem}`,
      request_id: requestId,
      method: request.method,
      path,
      key_id: keyId,
      problem,
      count: outcome.count,
    }, { stream: "error" });
}

function recordKeyForwardAccept(env: GatewayEnv, request: Request, requestId: string, mark: EntryForwardMark | undefined): void {
  const version: KeyForwardVersion = mark?.kind === "v2" ? "v2" : mark?.kind === "v1" ? "v1" : "none";
  const entryKeyId = mark?.kind === "v2" || mark?.kind === "v1" ? mark.keyId : null;
  keyForwardAccepts[version] += 1;
  try {
    env.METRICS?.writeDataPoint(keyForwardAcceptPoint(version, entryKeyId));
  } catch {
    // Telemetry only: never fail `/v1/key` if Analytics Engine drops a point.
  }
  emitStructuredLog({
      level: "info",
      event: "key_forward_accepted",
      request_id: requestId,
      method: request.method,
      entry_forward_version: version,
      ...(entryKeyId === null ? {} : { entry_key_id: entryKeyId }),
      isolate_counts: { ...keyForwardAccepts },
    }, { stream: "log" });
}

/** `GET /v1/models` and `/v1beta/models` refusal when the per-key burst/rate limit rejects (`GW-02`). */
function listingRateLimited(retryAfterSeconds: bigint = KEY_STATUS_RATE_PERIOD_SECONDS): ApiError {
  return new ApiError(429, "key_rate_limit")
    .withMessage("Too many model catalog requests for this API key. Retry after the time in `retry-after`.")
    .withHelp(null)
    .withMeta("limit_source", "catalog_rate_limit")
    .withMeta("remedy_hint", "Wait for retry-after before listing models again.")
    .withRetryAfter(retryAfterSeconds)
    .withHeader("x-ratelimit-limit", String(KEY_STATUS_RATE_LIMIT))
    .withHeader("x-ratelimit-remaining", "0");
}

/** `GET /v1/key`'s refusal when the burst bucket or `KEY_STATUS_LIMIT` rejects: 429 `key_rate_limit` with `retry-after`. */
function statusRateLimited(retryAfterSeconds: bigint = KEY_STATUS_RATE_PERIOD_SECONDS): ApiError {
  return new ApiError(429, "key_rate_limit")
    .withMessage("Too many key status requests for this API key. Retry after the time in `retry-after`.")
    .withHelp(null)
    .withMeta("limit_source", "key_status_rate_limit")
    .withMeta("remedy_hint", "Wait for retry-after before checking key status again.")
    .withRetryAfter(retryAfterSeconds)
    .withHeader("x-ratelimit-limit", String(KEY_STATUS_RATE_LIMIT))
    .withHeader("x-ratelimit-remaining", "0");
}

/** `key_status`'s refusal when the key's record, use or balance cannot be read. */
function statusUnavailable(): ApiError {
  return new ApiError(503, "billing_admission_unavailable").withMessage("Gray could not read this key's usage right now. Retry in a moment.").withRetryAfter(5n);
}

/** `GET /v1/models` and `/v1beta/models` refusal when the catalog rate-limit binding fails. */
function catalogRateLimitUnavailable(): ApiError {
  return new ApiError(503, "billing_admission_unavailable")
    .withMessage("Gray could not check the model catalog rate limit right now. Retry in a moment.")
    .withRetryAfter(5n);
}

/** Maps a live Postgres key refusal from `CONSOLE.keyStatus` onto the gateway's standard 401/403 error; null for availability failures or older console builds. */
function keyStatusRefusal(answer: Extract<KeyStatusAnswer, { readonly ok: false }>, nowSeconds: number): ApiError | null {
  switch (answer.refusal) {
    case "revoked":
      return new ApiError(401, "api_key_revoked");
    case "frozen":
      return new ApiError(403, "card_keys_frozen");
    case "disabled":
      return new ApiError(401, "api_key_disabled");
    case "expired":
      return expiredKeyRefusal(answer.expiredAt ?? nowSeconds);
    default:
      return null;
  }
}

/** Serves `route` (`path` is the request's, its client's base URL taken off) as the request `requestId` (its record's, public-record.ts). */
export async function serveCatalog(request: Request, route: CatalogRoute, path: string, d: CatalogDeps, requestId: string = newRequestId(Date.now())): Promise<Response> {
  const url = new URL(request.url);
  const head = request.method === "HEAD";
  const outbound = new Outbound();
  const clock = d.clockTimers === undefined ? Date.now : () => d.clockTimers!.now();
  const baseAuth = {
    url,
    headers: request.headers,
    cfg: d.cfg,
    snapshots: d.snapshots,
    source: d.source,
    background: d.background,
    outbound,
    ...(d.clockTimers === undefined ? {} : { clockTimers: d.clockTimers }),
    ...(d.lane === true ? { lane: true } : {}),
  };
  // Per-key burst + rate guard for keyed model listings (`GW-02`): runs AFTER snapshot auth and
  // BEFORE any stale `AccountRootDO` revocation RPC so an authenticated flood cannot saturate root DO.
  const listingBeforeStaleCheck = async (key: { readonly keyId: string }): Promise<ApiError | null> => {
    const burst = (d.listingBurst ?? d.keyStatusBurst ?? defaultListingBurst).take(key.keyId, clock());
    if (!burst.allowed) return listingRateLimited(burst.retryAfterSeconds);
    const binding = d.env?.KEY_STATUS_LIMIT;
    if (binding === undefined) return null;
    let allowed: boolean;
    try {
      allowed = (await outbound.run(() => binding.limit({ key: `models:${key.keyId}` }))).success;
    } catch (error) {
      emitStructuredLog({ level: "warn", event: "catalog_rate_limit_failed", key: key.keyId, message: error instanceof Error ? error.message : String(error) }, { stream: "warn" });
      return catalogRateLimitUnavailable();
    }
    return allowed ? null : listingRateLimited(KEY_STATUS_RATE_PERIOD_SECONDS);
  };
  try {
    switch (route.kind) {
      case "models":
      case "model": {
        const auth = await authenticateOptionalCustomerEdge({
          ...baseAuth,
          stalePolicy: { kind: "root_verified", keyRevoked: d.keyRevoked, timeoutMs: d.cfg.internalCallTimeoutMs, event: "catalog_key_check_failed" },
          beforeStaleCheck: listingBeforeStaleCheck,
        });
        if (auth.kind === "refused") throw auth.error;
        const models = auth.kind === "authorized" ? auth.key.models : null;
        const confidential = d.lane === true && d.fidesUpstreams !== undefined ? { fides: d.fidesUpstreams } : undefined;
        return listing(route, auth.snapshot, models, d.cfg, requestId, head, rulesFor(d, request), url, clock(), confidential);
      }
      case "gemini_models":
      case "gemini_model": {
        const auth = await authenticateOptionalCustomerEdge({
          ...baseAuth,
          stalePolicy: { kind: "root_verified", keyRevoked: d.keyRevoked, timeoutMs: d.cfg.internalCallTimeoutMs, event: "catalog_key_check_failed" },
          beforeStaleCheck: listingBeforeStaleCheck,
        });
        if (auth.kind === "refused") throw auth.error;
        const models = auth.kind === "authorized" ? auth.key.models : null;
        return geminiListing(route, auth.snapshot, models, d.cfg, requestId, head, rulesFor(d, request), clock());
      }
      case "key": {
        // The lane serves no key status (its entry routes only the listings here).
        if (!d.serveKeyStatus || d.env === null) throw new ApiError(404, "unsupported_protocol");
        if (d.entryMark?.kind === "v2_failed") {
          emitEntryForwardInvalidAlert(d, request, path, requestId, d.entryMark.keyId, d.entryMark.problem, clock());
          throw entryForwardInvalid();
        }
        if (d.entryMark?.kind === "v1" && d.cfg.entryForwardKeyRequireV2 === "on") {
          emitEntryForwardInvalidAlert(d, request, path, requestId, d.entryMark.keyId, "v1_retired", clock());
          throw entryForwardInvalid();
        }
        const env = d.env;
        // Fixed per-key status read cap (30 / 60 s per key id) runs in `beforeStaleCheck`, AFTER snapshot
        // authentication and BEFORE any stale `AccountRootDO` call or `CONSOLE.keyStatus` Postgres query,
        // bounding both live Postgres and `AccountRootDO` reads without spending the key's model inference RPM.
        const auth = await authenticateCustomerEdge({
          ...baseAuth,
          ...(d.entryMark?.kind === "v2" ? { verifiedKeySha256: d.entryMark.keySha256 } : {}),
          stalePolicy: { kind: "root_verified", keyRevoked: d.keyRevoked, timeoutMs: d.cfg.internalCallTimeoutMs, event: "key_status_key_check_failed" },
          beforeStaleCheck: async (key) => {
            if (env.KEY_STATUS_LIMIT === undefined) return null;
            // Smooth local bursts per key id in this isolate before calling Cloudflare's location-synced binding.
            const burst = (d.keyStatusBurst ?? defaultKeyStatusBurst).take(key.keyId, clock());
            if (!burst.allowed) return statusRateLimited(burst.retryAfterSeconds);
            let allowed: boolean;
            try {
              allowed = (await outbound.run(() => env.KEY_STATUS_LIMIT!.limit({ key: key.keyId }))).success;
            } catch (error) {
              emitStructuredLog({ level: "warn", event: "key_status_rate_limit_failed", key: key.keyId, message: error instanceof Error ? error.message : String(error) }, { stream: "warn" });
              return statusUnavailable();
            }
            return allowed ? null : statusRateLimited(KEY_STATUS_RATE_PERIOD_SECONDS);
          },
        });
        if (auth.kind === "refused") throw auth.error;
        recordKeyForwardAccept(env, request, requestId, d.entryMark);
        const key = auth.key;
        let answer: KeyStatusAnswer;
        try {
          const console_ = env.CONSOLE as unknown as KeyStatusRpc;
          answer = await outbound.run(() =>
            within(console_.keyStatus({ keyId: key.keyId, workspaceId: key.workspaceId, limitMicrousd: key.limitMicrousd, limitPeriod: key.limitPeriod }), d.cfg.internalCallTimeoutMs, "the key status"),
          );
        } catch (error) {
          answer = { ok: false, reason: error instanceof Error ? error.message : String(error) };
        }
        if (!answer.ok) {
          const refused = keyStatusRefusal(answer, Math.floor(Date.now() / 1000));
          if (refused !== null) throw refused;
          emitStructuredLog({ level: "warn", event: "key_status_unavailable", key: key.keyId, reason: answer.reason }, { stream: "warn" });
          throw statusUnavailable();
        }
        return json(answer.body, requestId, head);
      }
    }
  } catch (error) {
    const refusal = error instanceof ApiError ? error : new ApiError(500, "internal_error");
    if (!(error instanceof ApiError)) {
      // The confidential entry's container log is readable outside the VM (deploy/tee/IMPLEMENTATION_NOTES.md §9,
      // "public_logs"): there the line has the error's class, never the client's path or the error's message.
      const line = d.lane === true
        ? { level: "error", event: "catalog_route_failed", code: error instanceof Error ? error.name : "error" }
        : { level: "error", event: "catalog_route_failed", path, message: error instanceof Error ? error.message : String(error) };
      emitStructuredLog(line, { stream: "error" });
    }
    const rendered = refusal.render({ shape: shapeOf(path), origins: originsOf(d.cfg, url), requestId });
    const headers = new Headers(rendered.headers);
    if ((route.kind === "models" || route.kind === "model") && !headers.has("request-id")) {
      headers.set("request-id", requestId);
    }
    return withDetailedCode(new Response(head ? null : rendered.body, { status: rendered.status, headers }), refusal.code);
  }
}

function json(body: string, requestId: string, head: boolean, anthropicId = false): Response {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    "x-request-id": requestId,
    "cache-control": "no-store",
    vary: "Authorization, x-api-key, x-goog-api-key",
  };
  if (anthropicId) headers["request-id"] = requestId;
  return new Response(head ? null : body, { status: 200, headers });
}

function value(v: CatalogJson, requestId: string, head: boolean, anthropicId = false): Response {
  return json(JSON.stringify(v), requestId, head, anthropicId);
}

/** Anthropic `/v1/models` cursor pagination query parameters (`?limit`, `?before_id`, `?after_id`). */
interface ModelPagination {
  readonly limit: number | null;
  readonly beforeId: string | null;
  readonly afterId: string | null;
}

const MAX_MODEL_PAGE_LIMIT = 1000;

function parseModelPagination(url: URL): ModelPagination {
  let limit: number | null = null;
  let beforeId: string | null = null;
  let afterId: string | null = null;
  for (const [key, raw] of url.searchParams) {
    if (key === "limit") {
      if (!/^[0-9]+$/.test(raw)) {
        throw new ApiError(400, "invalid_limit").withMessage("`limit` must be an integer from 1 to 1000.").withParam("limit");
      }
      const n = Number(raw);
      if (!Number.isSafeInteger(n) || n < 1 || n > MAX_MODEL_PAGE_LIMIT) {
        throw new ApiError(400, "invalid_limit").withMessage("`limit` must be an integer from 1 to 1000.").withParam("limit");
      }
      limit = n;
    } else if (key === "before_id") {
      if (raw === "") throw new ApiError(400, "invalid_request_field").withMessage("`before_id` must be a non-empty string.").withParam("before_id");
      beforeId = raw;
    } else if (key === "after_id") {
      if (raw === "") throw new ApiError(400, "invalid_request_field").withMessage("`after_id` must be a non-empty string.").withParam("after_id");
      afterId = raw;
    }
  }
  if (beforeId !== null && afterId !== null) {
    throw new ApiError(400, "invalid_request_field").withMessage("`before_id` and `after_id` cannot both be specified.");
  }
  return { limit, beforeId, afterId };
}

/**
 * Slices UTF-8 byte-ordered `ids` according to Anthropic's `/v1/models` cursor pagination. When none of `limit`,
 * `before_id` or `after_id` are set, returns the full list (`hasMore: false`) so OpenAI/OpenRouter clients still
 * receive the entire catalog.
 */
export function paginateModelIds(ids: readonly string[], page: ModelPagination): { readonly ids: readonly string[]; readonly hasMore: boolean } {
  let filtered: readonly string[];
  if (page.afterId !== null) {
    const after = page.afterId;
    filtered = ids.filter((id) => compareUtf8(id, after) > 0);
  } else if (page.beforeId !== null) {
    const before = page.beforeId;
    filtered = ids.filter((id) => compareUtf8(id, before) < 0);
  } else {
    filtered = ids;
  }
  if (page.limit === null) return { ids: filtered, hasMore: false };
  const hasMore = filtered.length > page.limit;
  if (page.beforeId !== null) {
    const start = Math.max(0, filtered.length - page.limit);
    return { ids: filtered.slice(start), hasMore };
  }
  return { ids: filtered.slice(0, page.limit), hasMore };
}

/**
 * The translation rules a listing reads (translate.ts `translationRules`): the entry's own at the entry; none for the
 * entry's own copy of this gateway's list (a request it marked), so the entry is told only the APIs this gateway serves
 * natively and never forwards a request this gateway would translate; else the operator's policy.
 */
function rulesFor(d: CatalogDeps, request: Request): (snapshot: GatewaySnapshot) => TranslationRules {
  const lane = d.lane === true;
  const viaEntry = !lane && viaEntryOf(request.headers) !== null;
  return (snapshot) => translationRules(snapshot, lane, viaEntry);
}

/** `list` and `model`: the OpenAI listing, every API (`listed(rt, auth, None)`). */
function listing(
  route: Extract<CatalogRoute, { kind: "models" | "model" }>,
  snapshot: GatewaySnapshot | null,
  scope: readonly string[] | null,
  cfg: GatewayConfig,
  requestId: string,
  head: boolean,
  rules: (snapshot: GatewaySnapshot) => TranslationRules,
  url: URL,
  nowMs: number,
  confidential?: { readonly fides: ConfidentialFides },
): Response {
  const pagination = route.kind === "models" ? parseModelPagination(url) : null;
  if (snapshot === null) {
    if (route.kind === "models") return value({ data: [], first_id: null, has_more: false, last_id: null, object: "list" }, requestId, head, true);
    throw notListed(route.id, []);
  }
  const policy = rules(snapshot);
  const models = openaiCatalogEntries(snapshot, policy, scope, nowMs, cfg.platformFeeBps, confidential);
  const facts = snapshot.facts ?? {};
  // A model id is client text (`constructor` is a valid one): only the record's own entries count.
  // The output cap it publishes is the one a request that states none is sent with (`publishedMaxOutput`).
  const objectOf = (id: string) => {
    const entry = models.get(id)!;
    const factsId = Object.hasOwn(facts, id) ? id : entry.factsId;
    const infoId = Object.hasOwn(snapshot.models, id) ? id : entry.factsId;
    const known = Object.hasOwn(facts, factsId) ? facts[factsId]! : {};
    const info = Object.hasOwn(snapshot.models, infoId) ? snapshot.models[infoId] : undefined;
    return openaiModelValue(id, entry.listed, { ...known, max_output_tokens: publishedMaxOutput(known, info, entry.listed.routeOutputCap) }, entry.apis);
  };
  if (route.kind === "models") {
    const page = paginateModelIds([...models.keys()], pagination!);
    const firstId = page.ids[0] ?? null;
    const lastId = page.ids.at(-1) ?? null;
    return value({ data: page.ids.map(objectOf), first_id: firstId, has_more: page.hasMore, last_id: lastId, object: "list" }, requestId, head, true);
  }
  if (models.has(route.id)) return value(objectOf(route.id), requestId, head, true);
  throw notListed(route.id, suggest(route.id, models.keys()));
}

/** `model`'s 404: the model is not listed for this key, with the most similar listed ones. */
function notListed(id: string, suggestions: readonly string[]): ApiError {
  let message = `The model \`${id}\` is not listed on Gray.`;
  if (suggestions.length > 0) message += ` Similar models: ${suggestions.join(", ")}.`;
  return new ApiError(404, "model_not_found").withMessage(message).withMeta("suggestions", [...suggestions]);
}

/** `gemini_list` and `gemini_model`: the models a Gemini client can call (`listed(rt, auth, Some(Gemini))`). */
function geminiListing(route: Extract<CatalogRoute, { kind: "gemini_models" | "gemini_model" }>, snapshot: GatewaySnapshot | null, scope: readonly string[] | null, cfg: GatewayConfig, requestId: string, head: boolean, rules: (snapshot: GatewaySnapshot) => TranslationRules, nowMs: number): Response {
  const models = snapshot === null ? new Map() : listedIn(snapshot, rules(snapshot), scope, "gemini", nowMs, cfg.platformFeeBps);
  if (route.kind === "gemini_models") return value({ models: [...models].map(([id, listed]) => geminiModelValue(id, listed.native)) }, requestId, head);
  const found = models.get(route.id);
  if (found !== undefined) return value(geminiModelValue(route.id, found.native), requestId, head);
  throw new ApiError(404, "model_not_found").withMessage(`The model \`${route.id}\` is not served to Gemini clients on Gray.`);
}
