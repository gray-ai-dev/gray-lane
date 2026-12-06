/**
 * Whose a stack call's fault is, and what follows from that, in one place for the stack VM (lane/backend.ts) and the
 * entry (`laneFaultCode`, `peerEndVerdict` in lane/stack.ts, read by inference/).
 *
 * | `by`     | words                                                                                     | the request's error                         | a gate refusal's word | answer checks counted as |
 * | -------- | ----------------------------------------------------------------------------------------- | ------------------------------------------- | --------------------- | ------------------------ |
 * | `relay`  | the container's: `relay_*`, the feed's, its answer's (`REFUSED_WHYS` among them)          | `lane_relay_failed` / `upstream_answer_refused` | the fault's word stands | the relay's ending     |
 * | `egress` | `egress_limit`, and any call whose feed egress cut at its budget (`feed.limited`)          | `lane_relay_failed`                         | the fault's word stands | `gray_error`             |
 * | `gray`   | `timeout`, `entry_closed`, `attempt_ended`, `entry_internal`, `egress_control`              | Gray's own bound or error                   | `PEER_GATE_REFUSED`     | `gray_error`             |
 * | `vendor` | `vendor_reset`                                                                            | the upstream's broken stream                | `PEER_GATE_REFUSED`     | the vendor's ending      |
 *
 * Egress is Gray's process: its cut at its budget fails the request as the relay's call (S24: nothing of the request is
 * released after it), and its answer checks are Gray's hold limit (review r14 blocker 7). `timeout` and `entry_closed`
 * are Gray's own ending of the rid (IMPLEMENTATION_NOTES.md, "Whose an ending is"), never blamed on the relay.
 */
import { STACK_FAULT_OWNER, type StackFaultWhy } from "@gray/lane-wire";

export { STACK_FAULT_OWNER };

/** A fault as the stack VM records it (`StackFault`) or as a peer's trace carries it (any string, checked here). */
export type FaultLike = { readonly by: string; readonly why: string };

/** The fault word `word` names, or null for a word that is no fault (a plan code, `PEER_GATE_REFUSED`). */
export function stackFaultWhy(word: string | null | undefined): StackFaultWhy | null {
  return typeof word === "string" && Object.hasOwn(STACK_FAULT_OWNER, word) ? (word as StackFaultWhy) : null;
}

/**
 * Whether the relay's call failed the request (the `relay` and `egress` rows): the request ends with the lane's own
 * error, the fault's word stands over a gate refusal, and the attempt counts against the relay's route. `limited`: egress
 * cut the call's feed at its budget, which is egress's fault whatever was recorded first.
 *
 * Canonical owner resolution prevents a partner-reported `fault.by` from exculpating a fault whose canonical owner in
 * `STACK_FAULT_OWNER` is `"relay"` or `"egress"`; a reported `fault.by` can only count more failures, never fewer.
 */
export function relayFaulted(fault: FaultLike | null, limited = false): boolean {
  if (limited) return true;
  if (fault === null) return false;
  const why = stackFaultWhy(fault.why);
  const canonical = why === null ? null : STACK_FAULT_OWNER[why];
  return canonical === "relay" || canonical === "egress" || fault.by === "relay" || fault.by === "egress";
}

/**
 * Whether an ending is Gray's own for the answer checks (the `egress` and `gray` rows): counted as `gray_error`.
 * A partner-reported `fault.by: "gray"` cannot claim Gray ownership for a fault whose canonical owner is `"relay"` or `"vendor"`.
 */
export function grayOwnsEnding(fault: FaultLike | null, limited = false): boolean {
  if (limited) return true;
  if (fault === null) return false;
  const why = stackFaultWhy(fault.why);
  if (why === null) return fault.by === "egress";
  const canonical = STACK_FAULT_OWNER[why];
  if (canonical === "egress") return true;
  if (canonical === "gray") return fault.by !== "relay";
  return false;
}
