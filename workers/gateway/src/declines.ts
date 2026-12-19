import type { Outcome as EndpointOutcome } from "@gray/endpoint";
import { DeclineMemory, SoftCapacityMemory, type CongestionMode, type SoftCapacityOutcome } from "@gray/routing";

let isolateMemory: DeclineMemory | null = null;
let isolateSoftCapacityMemory: SoftCapacityMemory | null = null;

/**
 * The isolate's recent pre-dial relay declines per route (@gray/routing `DeclineMemory`, docs/utility-routing.md "Draw
 * and order"): an attempt a relay declined says so here (inference/attempt.ts), and each ranking of the isolate draws
 * the route a little less for it (inference/ranking.ts). One per isolate, as its session store: an isolate that starts
 * empty draws every route at 1 until a relay declines there.
 */
export function isolateDeclines(): DeclineMemory {
  isolateMemory ??= new DeclineMemory();
  return isolateMemory;
}

/**
 * The isolate's decayed soft-capacity estimator (`SoftCapacityMemory`, 2026-12-19, PR #3122): active only when
 * `ROUTING_CONGESTION_MODE !== "off"`, tracking confirmed pre-dial pacing declines and accepted attempts per
 * `(endpointId, model)` in bounded O(1) LRU memory (4096 routes).
 */
export function isolateSoftCapacity(): SoftCapacityMemory {
  isolateSoftCapacityMemory ??= new SoftCapacityMemory();
  return isolateSoftCapacityMemory;
}

/** Fail-closed runtime parser for `ROUTING_CONGESTION_MODE`: defaults strictly to `"off"` on unset or invalid values. */
export function resolveCongestionMode(raw: unknown): CongestionMode {
  if (raw === "redraw_only" || raw === "all") return raw;
  return "off";
}

/**
 * Maps an ended attempt's gateway outcome to the closed `SoftCapacityOutcome` fed into `SoftCapacityMemory` (A1/A2):
 * - Synthetic model checks (`modelCheck`) -> `"model_check"` (ignored).
 * - Client-form refusals (`client_not_accepted`) and generic bare `relay_declined` (which carries no closed
 *   capacity-vs-client-form sub-reason on the wire today and is also emitted for client-form refusals such as
 *   `claude_code_only`) -> `"client_not_accepted"` (ignored; fail-closed against A1 poisoning).
 * - Rejected/unsent attempts (`rejected`, `dialect_refused`, `not_dispatched`, `gray_error`, `client_left`) -> `"unsent"` (ignored).
 * - Confirmed pre-dial capacity/pacing declines (`relay_pacing_declined`) -> `"relay_pacing_declined"` (decline).
 * - Post-pre-dial accepted attempts (`outcome.kind === "success"`) -> `"accepted"` (self-healing accept).
 * - Post-dial upstream failures (`supplier_failure`: 429, 5xx, timeout) -> `"upstream_429"` / `"upstream_timeout"` /
 *   `"upstream_5xx"` (ignored; stays exclusively with circuit breaker + LongRecord, A2).
 */
export function softCapacityOutcomeOf(input: {
  readonly modelCheck: boolean;
  readonly rejected: boolean;
  readonly outcome: EndpointOutcome;
  readonly routeAttemptCode?: string;
}): SoftCapacityOutcome {
  if (input.modelCheck) return "model_check";
  if (input.routeAttemptCode === "client_not_accepted") return "client_not_accepted";
  if (input.rejected) return "unsent";
  if (input.outcome.kind === "success") return "accepted";
  if (input.outcome.kind === "supplier_failure") {
    if (input.outcome.reason === "rate_limited") return "upstream_429";
    if (input.outcome.reason === "timeout") return "upstream_timeout";
    return "upstream_5xx";
  }
  switch (input.outcome.reason) {
    case "relay_pacing_declined":
      return "relay_pacing_declined";
    case "relay_declined":
      // Generic bare `relay_declined` has no closed capacity-vs-client-form wire reason today; ignore to uphold A1.
      return "client_not_accepted";
    case "request_refused":
      return "request_refused";
    default:
      return "unsent";
  }
}
