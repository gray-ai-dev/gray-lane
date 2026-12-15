/**
 * Closed vocabularies and wire constants for aggregate pre-admission and in-entry refusal counters reported by a
 * confidential lane entry (total on public `/healthz`, full breakdown on signed `GET /v1/aci/entry-refusals` and as an
 * optional `entry_refusals` field of `stack.report`).
 *
 * Kept import-free so `workers/console/src/lane-stack/health-contract.ts` (and OpenAPI generation / frontend builds
 * without `workers/node_modules`) and `workers/lane-watch` can import these definitions directly from one source of truth.
 */

/** gray-lane-watch's mark header on a signed read of an entry's internal refusal breakdown route. */
export const LANE_WATCH_HEADER = "x-gray-lane-watch";
/** The entry's signed refusal breakdown path, read by gray-lane-watch (never exposed on public /healthz). */
export const ENTRY_REFUSALS_PATH = "/v1/aci/entry-refusals";

export const ENTRY_REFUSAL_REASONS = [
  "billing_admission_unavailable",
  "auth_snapshot_expired",
  "auth_refused",
  "billing_rejected",
  "rate_limited",
  "peer_unavailable",
  "no_route",
  "invalid_request",
  "client_cancelled",
  "entry_unavailable",
  "other",
] as const;
export type EntryRefusalReason = (typeof ENTRY_REFUSAL_REASONS)[number];

export const ENTRY_ROUTE_CLASSES = [
  "direct",
  "relay_stack",
  "lane_relay",
  "mixed",
  "unrouted",
] as const;
export type EntryRouteClass = (typeof ENTRY_ROUTE_CLASSES)[number];

export const ENTRY_REFUSAL_BUCKETS_MAX = ENTRY_REFUSAL_REASONS.length * ENTRY_ROUTE_CLASSES.length;

export interface EntryRefusalBucket {
  readonly reason: EntryRefusalReason;
  readonly route_class: EntryRouteClass;
  readonly count: number;
}

export interface EntryRefusalCounters {
  readonly total: number;
  readonly by: readonly EntryRefusalBucket[];
}

/**
 * The entry's 0-attempt dispatch refusals since boot (the `dispatch_no_attempt_refusal` warn line, gateway
 * inference/record.ts), aggregated: an optional `dispatch_no_attempt` member of the signed `GET /v1/aci/entry-refusals`
 * answer, which a reader before it ignores. Each bucket holds closed words and counts only: the dispatch step and
 * permit refusal from `@gray/routing`'s closed lists, the skip reason as a closed token (`DISPATCH_NO_ATTEMPT_TOKEN_PATTERN`,
 * `client_not_accepted` already redacted to `route_ineligible`, M13), whether the shard was borrowing, the shard's
 * `<region>/<index>` label, and the largest Retry-After the refusals answered. Never a request ID, key, workspace,
 * endpoint, model or any request content.
 */
export const DISPATCH_NO_ATTEMPT_BUCKETS_MAX = 64;
/** The skip reason's token (`@gray/routing` `ROUTING_DISPATCH_SKIP_REASON_PATTERN`, kept equal by a gateway test). */
export const DISPATCH_NO_ATTEMPT_TOKEN_PATTERN = /^[a-z][a-z0-9_]{0,63}(?::[a-z][a-z0-9_]{0,62})?$/;
/** The shard label (`@gray/routing` `ROUTING_DISPATCH_SHARD_PATTERN`, kept equal by a gateway test). */
export const DISPATCH_NO_ATTEMPT_SHARD_PATTERN = /^[A-Za-z0-9._:-]{1,32}\/(?:0|[1-9][0-9]{0,5})$/;

export interface DispatchNoAttemptBucket {
  readonly step: string;
  readonly reason: string;
  readonly permit_reason: string | null;
  readonly borrowing: boolean | null;
  readonly shard: string | null;
  readonly count: number;
  /** The largest Retry-After (seconds) the bucket's refusals answered; null when none carried one. */
  readonly retry_after_s_max: number | null;
}

export interface DispatchNoAttemptCounters {
  /** Every 0-attempt dispatch refusal since boot, the overflow included. */
  readonly total: number;
  /** Refusals of a bucket beyond the first `DISPATCH_NO_ATTEMPT_BUCKETS_MAX`, counted here only. */
  readonly overflow: number;
  readonly by: readonly DispatchNoAttemptBucket[];
}

/** Workspaces a video-read refusal counter keeps apart (`VideoReadRefusalCounters`); later ones go to `overflow`. */
export const VIDEO_READ_WORKSPACES_MAX = 4096;

/**
 * An entry's video-read refusals since boot (the per-workspace limit on `GET /v1/videos/{id}[/content]`, `limit_source`
 * `workspace_rate_limit`): counts only. The entry tells workspaces apart in its own memory and never names one; what
 * leaves it is how many were refused and how many times each was, as a histogram.
 */
export interface VideoReadRefusalCounters {
  /** Every video-read refusal since boot, the overflow included. */
  readonly refused: number;
  /** Distinct workspaces refused at least once, among those kept apart. */
  readonly workspaces: number;
  /** Refusals of workspaces past `VIDEO_READ_WORKSPACES_MAX`, counted here only. */
  readonly overflow: number;
  /** A workspace past the cap was refused (`overflow` > 0): `workspaces` is then a lower bound, not the distinct count. */
  readonly saturated: boolean;
  /** Kept workspaces by how many refusals each had: 1, 2 to 10, 11 to 100, above 100. */
  readonly by_refusals: { readonly one: number; readonly to_10: number; readonly to_100: number; readonly over_100: number };
}

