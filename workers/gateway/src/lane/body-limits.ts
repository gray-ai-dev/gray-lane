import { ApiError } from "@gray/errors";
import { requestLimit } from "@gray/limits";
import type { Protocol } from "@gray/protocol";
import type { AnswerShare } from "../retained.ts";
import {
  LANE_BODY_RAW_MAX_BYTES,
  PEER_DEFAULT_MAX_BODY_BYTES,
  parseObservedRelayMaxBodyBytes,
  parsePeerMaxBodyBytes,
} from "./peer-model.ts";

export { LANE_BODY_RAW_MAX_BYTES, PEER_DEFAULT_MAX_BODY_BYTES, parseObservedRelayMaxBodyBytes, parsePeerMaxBodyBytes };

/**
 * How large a request body the confidential lane takes, in one place: the cap a lane reads a body up to,
 * the WASM relay-policy ceiling (4 MiB), the per-peer stack ceiling (default 4 MiB, negotiated up to 32 MiB),
 * and the isolate-wide JSON / large-body concurrency guards. A leaf module: the request path, the count path,
 * the peer routes and the stack code read it, and it imports nothing of theirs.
 */

const MIB = 1024 * 1024;

/**
 * Default / legacy stack peer ceiling (4 MiB, matching `@gray/relay-policy` `LANE_BODY_MAX_BYTES` and older
 * peers / partner relays that omit `max_body_bytes` / `X-Gray-Max-Body-Bytes`). Kept equal to
 * `LANE_BODY_MAX_BYTES` (`test/lane-hooks/stack-rewrite.test.ts`).
 */
export const STACK_BODY_MAX_BYTES = PEER_DEFAULT_MAX_BODY_BYTES;

/**
 * Hard ceiling for WASM `relay-policy` evaluation on sealed-credential `lane_relay` routes (4 MiB, matching
 * `@gray/relay-policy` `LANE_BODY_MAX_BYTES`). Requests larger than this skip sealed-credential `lane_relay`
 * candidates before invoking synchronous `wasmi`.
 */
export const LANE_POLICY_BODY_MAX_BYTES = STACK_BODY_MAX_BYTES;

/** Minimum valid `BODY_RAW_MAX_BYTES` / `BODY_PARSE_MAX_BYTES` configuration value (1 MiB, `@gray/config`). */
export const LANE_BODY_RAW_MIN_BYTES = 1 * MIB;

/** Maximum valid `BODY_RAW_MAX_BYTES` configuration value in `@gray/config` (64 MiB; lane clamps to 32 MiB). */
export const CONFIG_BODY_RAW_MAX_BYTES = 64 * MIB;

/** Maximum `count_tokens` request body on CF Workers (`gw.gray.ai`, bounded by the 64 MiB isolate JSON pool). */
export const CF_COUNT_TOKENS_MAX_BYTES = 32 * MIB;

/** Isolate-wide held JSON body byte cap for `count_tokens` on 128 MiB CF Workers (64 MiB). */
export const CF_COUNT_TOKENS_JSON_HELD_MAX_BYTES = 64 * MIB;

/** Threshold above which held JSON bodies consume a bounded large-body concurrency slot (>4 MiB). */
export const LARGE_BODY_THRESHOLD_BYTES = 4 * MIB;

/** Retry-After seconds returned on 503 `gateway_capacity` when large-body concurrency is saturated. */
export const LARGE_BODY_RETRY_AFTER_SECONDS = 2;

/** Maximum concurrent >4 MiB held JSON bodies per confidential entry CVM isolate. */
export const LANE_LARGE_BODY_MAX_CONCURRENT = 4;

/** Maximum concurrent >4 MiB held JSON bodies per confidential stack VM isolate. */
export const STACK_LARGE_BODY_MAX_CONCURRENT = 4;

/** Maximum concurrent >4 MiB held JSON bodies per 128 MiB CF Worker isolate (`count_tokens` & Tier B). */
export const CF_LARGE_BODY_MAX_CONCURRENT = 2;

/** Header sent by partner relays advertising their maximum supported request body size in bytes. */
export const RELAY_MAX_BODY_BYTES_HEADER = "x-gray-max-body-bytes";

/** The `limit_source` of a 413 for a body past what the lane holds: the VM's, not the provider API's. */
export const VM_BODY_LIMIT_SOURCE = "the most Gray's confidential VM holds of one request";

/**
 * The label a route too small for the body is passed over with: the stop of a 413 `request_body_limit`, which
 * the request ends with when no other route is left (@gray/errors `stopOfSkip`).
 */
export const STACK_OVER_LIMIT_SKIP = "request_body_limit" as const;

/**
 * The largest raw (Tier A + Tier B) body a lane reads of one request in `protocol`, held whole without spool:
 * the API's own limit within the lane's configured raw body cap (`LaneDeps.timing.bodyMaxBytes`).
 */
export function laneRawBodyCap(protocol: Protocol, laneBodyRawMaxBytes: number): number {
  return Math.min(Number(requestLimit(protocol)), laneBodyRawMaxBytes);
}

/**
 * Whether a stack route (or peer with `limitBytes`) cannot take a body: its base bytes (the client's, or their
 * zero-retention expansion) or, when known, the bytes the peer hop carries (`hopLen`) exceed `limitBytes`
 * (defaults to `STACK_BODY_MAX_BYTES`, 4 MiB).
 */
export function overStackBody(baseLen: number, hopLen: number | null = null, limitBytes: number = STACK_BODY_MAX_BYTES): boolean {
  return baseLen > limitBytes || (hopLen !== null && hopLen > limitBytes);
}

const UNSIGNED_INT_ENV = /^[0-9]+$/;

/**
 * Resolves the lane's raw Tier B body ceiling from `env.BODY_RAW_MAX_BYTES` and `parseMaxBytes`:
 * - When `BODY_RAW_MAX_BYTES` is unset or empty, defaults to `min(32 MiB, max(parseMaxBytes, 4 MiB))` so
 *   existing composes keep their 4 MiB ceiling until they explicitly opt into `BODY_RAW_MAX_BYTES=33554432`.
 * - When set, validates strictly (integer in `[1 MiB, 64 MiB]` and `>= parseMaxBytes`, recording a boot
 *   problem on invalid/non-positive/out-of-range values) and clamps the effective lane ceiling to `32 MiB`.
 */
export function resolveLaneBodyRawMaxBytes(
  env: Readonly<Record<string, unknown>>,
  parseMaxBytes: number,
  problems: string[],
): number {
  const fallback = Math.min(LANE_BODY_RAW_MAX_BYTES, Math.max(parseMaxBytes, STACK_BODY_MAX_BYTES));
  const raw = env.BODY_RAW_MAX_BYTES;
  if (raw === undefined || raw === null) return fallback;
  if (typeof raw !== "string") {
    problems.push("BODY_RAW_MAX_BYTES must be an integer string in [1048576, 67108864]");
    return fallback;
  }
  const trimmed = raw.trim();
  if (trimmed === "") return fallback;
  if (!UNSIGNED_INT_ENV.test(trimmed)) {
    problems.push("BODY_RAW_MAX_BYTES must be a positive integer");
    return fallback;
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < LANE_BODY_RAW_MIN_BYTES || parsed > CONFIG_BODY_RAW_MAX_BYTES) {
    problems.push(`BODY_RAW_MAX_BYTES must be between ${LANE_BODY_RAW_MIN_BYTES} and ${CONFIG_BODY_RAW_MAX_BYTES}`);
    return fallback;
  }
  if (parsed < parseMaxBytes) {
    problems.push("BODY_RAW_MAX_BYTES must be >= BODY_PARSE_MAX_BYTES");
    return fallback;
  }
  return Math.min(parsed, LANE_BODY_RAW_MAX_BYTES);
}

/**
 * Resolves the CF Worker (`run.lane === null`) `count_tokens` body cap from the dedicated
 * `env.CF_COUNT_TOKENS_MAX_BYTES` var (completely decoupled from `env.BODY_RAW_MAX_BYTES`):
 * - When `CF_COUNT_TOKENS_MAX_BYTES` is unset, whitespace-empty, non-integer, `< parseMaxBytes`, or outside
 *   `[1 MiB, 64 MiB]`, fails closed strictly to `parseMaxBytes` (`cfg.bodyParseMaxBytes`, 4 MiB).
 * - When explicitly set and valid, clamps to `min(parsed, CF_COUNT_TOKENS_MAX_BYTES)` (32 MiB).
 */
export function resolveCfCountTokensMaxBytes(
  env: Readonly<Record<string, unknown>>,
  parseMaxBytes: number,
): number {
  const raw = env.CF_COUNT_TOKENS_MAX_BYTES;
  if (raw === undefined || raw === null) return parseMaxBytes;
  if (typeof raw !== "string") return parseMaxBytes;
  const trimmed = raw.trim();
  if (trimmed === "" || !UNSIGNED_INT_ENV.test(trimmed)) return parseMaxBytes;
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < LANE_BODY_RAW_MIN_BYTES || parsed > CONFIG_BODY_RAW_MAX_BYTES || parsed < parseMaxBytes) {
    return parseMaxBytes;
  }
  return Math.min(CF_COUNT_TOKENS_MAX_BYTES, parsed);
}

/**
 * Effective `count_tokens` body cap for `protocol` on CF Workers (`run.lane === null`):
 * uses `configuredBytes` (resolved from explicit `CF_COUNT_TOKENS_MAX_BYTES`), defaulting to `parseMaxBytes` (4 MiB).
 */
export function cfCountTokensBodyCap(
  protocol: Protocol,
  parseMaxBytes: number,
  configuredBytes?: number,
): number {
  const bound = configuredBytes === undefined ? parseMaxBytes : Math.min(CF_COUNT_TOKENS_MAX_BYTES, Math.max(parseMaxBytes, configuredBytes));
  return Math.min(Number(requestLimit(protocol)), bound);
}

/** 503 `gateway_capacity` with `Retry-After` returned when concurrent >4 MiB large-body admission is saturated. */
export function largeBodyCapacityError(): ApiError {
  return new ApiError(503, "gateway_capacity")
    .withRetryAfter(BigInt(LARGE_BODY_RETRY_AFTER_SECONDS))
    .withMeta("limit_source", "gateway_large_body_concurrency")
    .withMessage("Gray is currently handling the maximum number of concurrent large request bodies (>4 MiB). Retry shortly.");
}

/** Builds a `BodyLimits.largeBody` gate backed by `share.acquireLargeBody(maxConcurrent)`. */
export function largeBodyGate(
  share: Pick<AnswerShare, "acquireLargeBody" | "releaseLargeBody">,
  maxConcurrent: number,
  onReject?: () => void,
): { readonly thresholdBytes: number; readonly acquire: () => boolean; readonly release: () => void; readonly error: () => ApiError } {
  return {
    thresholdBytes: LARGE_BODY_THRESHOLD_BYTES,
    acquire: () => {
      const ok = share.acquireLargeBody(maxConcurrent);
      if (!ok) onReject?.();
      return ok;
    },
    release: () => share.releaseLargeBody(),
    error: largeBodyCapacityError,
  };
}

/** Default fraction of `pooledBytes` any single workspace may hold concurrently (`64 MiB` of `256 MiB`, GW-12). */
export const ENTRY_FORM_OWNER_SHARE = 0.25;

/** Single-workspace concurrent multipart form cap for `pooledBytes` (`LANE_FORM_HELD_MAX_BYTES`) and `formBytes` (`LANE_FORM_MAX_BYTES`). */
export function entryFormOwnerMaxBytes(pooledBytes: number, formBytes: number): number {
  return Math.min(pooledBytes, Math.max(formBytes, Math.floor(pooledBytes * ENTRY_FORM_OWNER_SHARE)));
}

/**
 * Total concurrent in-flight JSON request body bytes an entry isolate holds (128 MiB, matching
 * `ENTRY_OTHER_BODY_BYTES` in `deploy/tee/app-compose.mjs` beside the 256 MiB multipart form pool).
 */
export const LANE_JSON_HELD_MAX_BYTES = 128 * 1024 * 1024;

/**
 * Total concurrent in-flight JSON request body bytes a relay-stack VM isolate holds (128 MiB, sized for
 * concurrent 32 MiB multimodal payloads on `tdx.large` Stack VMs beside egress's binary zero-copy registration).
 */
export const STACK_JSON_HELD_MAX_BYTES = 128 * 1024 * 1024;

/** Maximum fraction of the isolate's JSON request-body pool any single owner may hold concurrently (64 MiB entry, 64 MiB stack). */
export const LANE_JSON_OWNER_SHARE = 0.5;

/** Resolved global and per-owner JSON request-body pool bounds for a confidential lane isolate. */
export interface LaneJsonPoolBounds {
  readonly pooledBytes: number;
  readonly ownerMaxBytes: number;
}

/** Single-owner concurrent JSON request-body cap for `pooledBytes`. */
export function laneJsonOwnerMaxBytes(pooledBytes: number): number {
  return Math.max(1, Math.min(pooledBytes, Math.floor(pooledBytes * LANE_JSON_OWNER_SHARE)));
}

/** Global and per-owner JSON request-body pool bounds for an entry (`stack = false`) or stack VM (`stack = true`). */
export function laneJsonPoolBounds(stack: boolean, overridePooledBytes?: number): LaneJsonPoolBounds {
  const pooledBytes = overridePooledBytes ?? (stack ? STACK_JSON_HELD_MAX_BYTES : LANE_JSON_HELD_MAX_BYTES);
  return { pooledBytes, ownerMaxBytes: laneJsonOwnerMaxBytes(pooledBytes) };
}

/** Monotonic read-time reservation handle for one confidential-lane JSON request body. */
export interface LaneJsonReservation {
  /** Passed to `readBody` as `limits.reserve`: grows reservation monotonically and fails closed when capped. */
  readonly reserve: (needed: number) => boolean;
  /** Shrinks or updates reservation to the exact retained byte count once `readBody` finishes. */
  readonly settle: (finalBytes: number) => boolean;
  /** Immediately releases any reserved JSON body bytes for this request. */
  readonly release: () => void;
}

/** Creates a monotonic JSON request-body reservation backed by `share.holdJsonBody`. */
export function laneJsonBodyReservation(
  share: Pick<AnswerShare, "holdJsonBody" | "releaseJsonBody">,
  bounds: LaneJsonPoolBounds,
  owner?: string,
): LaneJsonReservation {
  let reserved = 0;
  const ownerLimit = owner === undefined ? undefined : bounds.ownerMaxBytes;
  return {
    reserve(needed: number): boolean {
      const target = Math.max(reserved, needed);
      if (!share.holdJsonBody(target, bounds.pooledBytes, owner, ownerLimit)) return false;
      reserved = target;
      return true;
    },
    settle(finalBytes: number): boolean {
      if (!share.holdJsonBody(finalBytes, bounds.pooledBytes, owner, ownerLimit)) return false;
      reserved = finalBytes;
      return true;
    },
    release(): void {
      reserved = 0;
      share.releaseJsonBody();
    },
  };
}
