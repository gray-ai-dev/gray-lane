import type { Peer } from "./peer-model.ts";

/** How long a stack VM that had no room for a body is asked last for one as large, after its first refusal in a row. */
export const FULL_PEER_FIRST_MS = 10_000;
/** The longest of these waits: each refusal in a row doubles the one before. */
export const FULL_PEER_MAX_MS = 5 * 60_000;
/** The wait before the one repeat at a full VM, when a request has no other route left. */
export const FULL_PEER_REPEAT_MS = 1_000;

interface Full {
  /** Refusals since the VM last served a body of `bytes` or more. */
  refusals: number;
  /** The smallest body refused in the row. */
  bytes: number;
  untilMs: number;
}

const held = new WeakMap<Peer, Full>();

/**
 * `peer` refused a body of `bytes` for want of room (`peer_overloaded`). This counts against no route: it only sends a
 * request as large to its other routes first until the wait ends (`fullPeer`), so that a VM that is always full is asked
 * first once a wait and not by every such request.
 */
export function peerRefusedBody(peer: Peer, bytes: number, nowMs: number): void {
  const last = held.get(peer);
  // A row ends with a quiet time as long as the longest wait: an old refusal says nothing of the VM now.
  const row = last !== undefined && nowMs - last.untilMs < FULL_PEER_MAX_MS ? last : { refusals: 0, bytes, untilMs: 0 };
  // Requests that were under way together find one full pool: they are one refusal.
  const refusals = nowMs < row.untilMs ? row.refusals : row.refusals + 1;
  const waitMs = Math.min(FULL_PEER_MAX_MS, FULL_PEER_FIRST_MS * 2 ** Math.min(refusals - 1, 16));
  held.set(peer, { refusals, bytes: Math.min(row.bytes, bytes), untilMs: nowMs < row.untilMs ? row.untilMs : nowMs + waitMs });
}

/** `peer` served a body of `bytes`: it has room for one as large again. */
export function peerTookBody(peer: Peer, bytes: number): void {
  const last = held.get(peer);
  if (last !== undefined && bytes >= last.bytes) held.delete(peer);
}

/** Whether `peer` is asked last for a body of `bytes` at `nowMs`. */
export function fullPeer(peer: Peer, bytes: number, nowMs: number): boolean {
  const last = held.get(peer);
  return last !== undefined && bytes >= last.bytes && nowMs < last.untilMs;
}
