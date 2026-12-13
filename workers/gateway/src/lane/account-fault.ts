/**
 * The stack VM's side of `end.account_fault` (`@gray/lane-wire` `PEER_END_READS`, design-vendor-reset-blast-radius.md):
 * which ended attempts carry it, and which accounts egress rested for it. Pure; `backend.ts` asks egress for the count.
 *
 * Egress rests a proxied account whose call ended `vendor_reset` with nothing answered (rule `proxy_reset`, egress
 * stack_relay.go) before it writes the call's `end` record, so the lane reads the rest by the time it builds the hop's
 * `end`. The fault is one account's connection through its proxy; the entry's route breaker should count it only when
 * no other account of the route can take the next call.
 */
import { PEER_ACCOUNT_FAULT_CODES } from "@gray/lane-wire";
import type { StackFeedAttempt } from "./stack.ts";

/** What `accountFaultEnded` reads of how the attempt ended (`backend.ts` `Ended`). */
export interface EndedShape {
  readonly outcome: string;
  readonly code: string | null;
}

/**
 * Whether `ended` is an end the wire lets carry `account_fault`: `relay_failed` with one of `PEER_ACCOUNT_FAULT_CODES`. A
 * necessary condition only, so the member never makes the frame invalid; the cause is `proxyResetAccounts`'.
 */
export function accountFaultEnded(ended: EndedShape): boolean {
  return ended.outcome === "relay_failed" && ended.code !== null && (PEER_ACCOUNT_FAULT_CODES as readonly string[]).includes(ended.code);
}

/**
 * Whether egress's feed shows `attempt` as the case egress rests an account for (stack_relay.go `failed`, rule
 * proxy_reset): accepted on an account with a proxy, no vendor response, and an `end` of `vendor_reset` with 0 bytes read.
 * The member is derived from this reading of the feed alone, never from the end's code.
 */
export function proxyReset(attempt: StackFeedAttempt): boolean {
  return attempt.accepted !== null && attempt.accepted.proxyId !== null && attempt.response === null && attempt.end !== null && attempt.end.reason === "vendor_reset" && attempt.end.bytes === 0;
}

/**
 * The accounts egress rested for this rid (`proxyReset` calls), when the rid's last dialed call is one of them; null when
 * it is not (no call dialed, the last one answered, went direct, or ended otherwise), and then the end carries no
 * `account_fault`. Every such account of the rid is named, since egress rested each, so none of them counts as healthy.
 */
export function proxyResetAccounts(dialed: readonly StackFeedAttempt[]): readonly string[] | null {
  const last = dialed.at(-1);
  if (last === undefined || !proxyReset(last)) return null;
  return [...new Set(dialed.filter(proxyReset).map((attempt) => attempt.accepted!.accountId))];
}

/**
 * The route's accounts that `healthy_accounts` counts among: `routeAccounts` without the rested ones. The rested account
 * is left out whatever egress's cooling mode, so an account that is only observed (cooling `observe`) or not rested
 * (cooling `off`) is never counted as the healthy one behind its own fault.
 */
export function healthyCandidates(routeAccounts: readonly string[], rested: readonly string[]): readonly string[] {
  const out = new Set(rested);
  return routeAccounts.filter((id) => !out.has(id));
}
