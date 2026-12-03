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
