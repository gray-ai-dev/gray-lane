import { requestLimit } from "@gray/limits";
import type { Protocol } from "@gray/protocol";
import type { AnswerShare } from "../retained.ts";

/**
 * How large a request body the confidential lane takes, in one place: the cap a lane reads a body up to, and the
 * stack's 4 MiB, which a stack route's body (the client's bytes, their zero-retention expansion, or the hop's bytes)
 * must fit. A leaf module: the request path, the count path, the peer routes and the stack code read it, and it
 * imports nothing of theirs.
 */

/**
 * The most bytes of a body a stack route is sent: the lane's body cap (`@gray/relay-policy` LANE_BODY_MAX_BYTES,
 * 4 MiB), which egress's stack budget and its `-max-body-bytes` and the policy fuel are sized from
 * (docs/relay-standard-v1.7.md section 4). Written out rather than imported: the request path loads this module, and
 * `@gray/relay-policy` computes its limits when it is loaded; `test/lane-hooks/stack-rewrite.test.ts` pins the two
 * equal.
 */
export const STACK_BODY_MAX_BYTES = 4 * 1024 * 1024;

/** The `limit_source` of a 413 for a body past what the lane holds: the VM's, not the provider API's. */
export const VM_BODY_LIMIT_SOURCE = "the most Gray's confidential VM holds of one request";

/**
 * The label a stack route too small for the body is passed over with: the stop of a 413 `request_body_limit`, which
 * the request ends with when no other route is left (@gray/errors `stopOfSkip`).
 */
export const STACK_OVER_LIMIT_SKIP = "request_body_limit" as const;

/**
 * The most a lane reads of one request in `protocol`, held whole (no spool): the API's own limit within the lane's
 * cap (`LaneDeps.timing.bodyMaxBytes`) and the parse cap (BODY_PARSE_MAX_BYTES).
 */
export function laneBodyCap(protocol: Protocol, laneBodyMaxBytes: number, parseMaxBytes: number): number {
  return Math.min(Number(requestLimit(protocol)), laneBodyMaxBytes, parseMaxBytes);
}

/**
 * Whether a stack route cannot take a body: its base bytes (the client's, or their zero-retention expansion) or, when
 * known, the bytes the peer hop carries (`hopLen`, the base with the entry's declared ops) are past
 * STACK_BODY_MAX_BYTES. Entry egress refuses a hop body past it.
 */
export function overStackBody(baseLen: number, hopLen: number | null = null): boolean {
  return baseLen > STACK_BODY_MAX_BYTES || (hopLen !== null && hopLen > STACK_BODY_MAX_BYTES);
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
 * Total concurrent in-flight JSON request body bytes a relay-stack VM isolate holds (64 MiB, matching
 * stack egress's 64 MiB default in-flight body budget beside its 192 MiB stack budget).
 */
export const STACK_JSON_HELD_MAX_BYTES = 64 * 1024 * 1024;

/** Maximum fraction of the isolate's JSON request-body pool any single owner may hold concurrently (64 MiB entry, 32 MiB stack). */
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
