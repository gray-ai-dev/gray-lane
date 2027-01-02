import { LANE_PICK_TIMEOUT, STOPS } from "@gray/errors";
import { LANE_CONNECTOR_CODES, LANE_SAFE_SKIP_REASONS } from "./lane-codes.ts";

/**
 * The closed lists a `dispatch_no_attempt_refusal` line's `reason` is made of, and the set it is checked against before
 * it counts toward the entry's signed refusal breakdown (`GET /v1/aci/entry-refusals`, read by gray-lane-watch): the one
 * field of that breakdown a later change could fill with relay- or vendor-supplied text. Each producer is typed with
 * its list, so a code added to a producer and not here fails tsc; anything else that reaches the tracker is `other`.
 *
 * Imports only @gray/errors and lane-codes.ts: observability.ts loads it, and gray-lane-bridge loads observability.ts.
 *
 * Producers of the reason (`noteNoAttemptRefusal`, inference/dispatch.ts): the recorded dispatch skip's label or the
 * dispatcher's last skip label (`Tried.skipReason`), else the dispatcher's stop (`STOPS`), else `no_route`.
 */

/** The labels a route is passed over with outside the lane's families: `skipLabel`'s, and the dispatcher's own. */
export const DISPATCH_SKIP_LABELS = [
  // skipLabel (dispatcher.ts): what an acquire or a repeat's refusal names.
  "capacity",
  "circuit",
  "route_inactive",
  "relay_decline_rest",
  "budget",
  "retry_concurrency",
  "gate",
  "price_above_bound",
  // The route is dearer than the hold, and the hold could not be raised to cover it (docs/holds-raise.md).
  "hold_raise_refused",
  "time_left",
  // The dispatcher's last resort for a held supplier (holdOffRoute), a body too large (admits, STACK_OVER_LIMIT_SKIP),
  // and a lane policy that answered nothing (dispatch-env.ts).
  "account_block",
  "request_body_limit",
  "lane_policy_unavailable",
] as const;
export type DispatchSkipLabel = (typeof DISPATCH_SKIP_LABELS)[number];

/** Why a stack route's attempt cannot be made (`StackPlan`, inference/stack-peer.ts). */
export const LANE_STACK_PLAN_CODES = [
  "body_not_held",
  "peer_unpinned",
  "body_over_stack_limit",
  "upstream_not_official",
  "protocol",
  "stack_rewrite_refused",
  "stream_options_unusable",
  "peer_capacity",
] as const;
export type LaneStackPlanCode = (typeof LANE_STACK_PLAN_CODES)[number];

/** A lane connector's failure, or `unknown` for any other (`laneFailureCode`, count-tokens/pure.ts). */
export type LaneFailureCode = (typeof LANE_CONNECTOR_CODES)[number] | "unknown";

/** Why a lane route's account pick found none (`LanePick`, inference/lane-attempt.ts). */
export const LANE_PICK_CODES = [
  "lane_unavailable",
  "lane_relay_missing",
  "lane_upstream_not_official",
  "client_cancelled",
  "lane_no_account",
  ...LANE_CONNECTOR_CODES,
  "unknown",
] as const;
export type LanePickCode = (typeof LANE_PICK_CODES)[number];

/** Every reason a `dispatch_no_attempt_refusal` line can carry, and `other`. */
export const DISPATCH_NO_ATTEMPT_REASONS: ReadonlySet<string> = new Set<string>([
  ...STOPS,
  ...DISPATCH_SKIP_LABELS,
  // A body over the stack's limit is passed as `request_body_limit` (inference/send.ts), never as this family.
  ...LANE_STACK_PLAN_CODES.filter((code) => code !== "body_over_stack_limit").map((code) => `lane_stack_unavailable:${code}`),
  ...LANE_PICK_CODES.map((code) => `lane_account_unavailable:${code}`),
  LANE_PICK_TIMEOUT,
  // The lane's own closed skip summary (laneSafeLog's `skipped`), and what laneSafeLog makes of a client policy
  // refusal (M13: `client_not_accepted` is never named).
  ...LANE_SAFE_SKIP_REASONS,
  // routes.ts ROUTE_INELIGIBLE, written out so this module stays a leaf (a test holds the two equal).
  "route_ineligible",
  "other",
]);

/** The reason as the breakdown counts it: a member of DISPATCH_NO_ATTEMPT_REASONS, else `other`. */
export function dispatchNoAttemptReason(reason: unknown): string {
  return typeof reason === "string" && DISPATCH_NO_ATTEMPT_REASONS.has(reason) ? reason : "other";
}
