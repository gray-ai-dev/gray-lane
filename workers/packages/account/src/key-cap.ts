/**
 * A key's spend limit as a soft cap (feedback round 3, item 2).
 * Pure, zero I/O: the shard decides every keyed admission through `keyAdmission`, the root sizes the tail through
 * `tailCap`, and specs/tla/key-soft-cap/KeySoftCap.tla models both.
 *
 * Every request still holds its whole bound M of the key's limit, across two pools of the key's period:
 * - `key/<keyId>/<period>`: the limit itself. A request takes M from it while it has M left (`full`), as before.
 * - `keytail/<keyId>/<period>`: the tail. When the limit has something left but less than M, a request takes all of
 *   what is left and the rest of M from the tail (`tail`). The root grants at most `tailCap` of it a period.
 *
 * So, whatever the number of requests, shards and regions, and across restarts:
 * - what a key is charged in a period never passes `limit + tailCap` (`limit + min(limit, KEY_SOFT_CAP_TAIL_MICROUSD)`);
 * - once everything of the limit is charged or held, nothing more is admitted (a tail needs something left);
 * - the last of a limit is spendable: a request whose M fits in what is left plus the tail is admitted.
 * The workspace's money is not involved: the spend pool still holds M (or H in debt mode) for every request.
 *
 * With the soft cap off (`softCap` false, the root's KEY_SOFT_CAP_TAIL_MICROUSD 0 or the workspace not listed) the
 * decision is the hard cap it always was: M from the limit, or refused.
 */

/** What a keyed admission takes from the key's two pools, or why it cannot. */
export type KeyAdmission =
  /** The limit has the whole bound left: it takes it, as without the soft cap. */
  | { readonly kind: "full"; readonly key: number; readonly tail: 0 }
  /** The soft cap: all the limit has left, and the rest of the bound from the tail. */
  | { readonly kind: "tail"; readonly key: number; readonly tail: number }
  /** The soft cap could admit it with `needTail` of tail, which this shard does not have (yet): ask the root. */
  | { readonly kind: "short"; readonly room: number; readonly needTail: number }
  /** Refused: the limit has nothing left, or less than the bound with the soft cap off. `room` is what one request may hold. */
  | { readonly kind: "refuse"; readonly room: number };

export interface KeyAdmissionInput {
  /** The most the request may be charged (M). */
  readonly bound: number;
  /** What the key's limit has left at this shard (after the root's grants and recalls for this admit). */
  readonly keyRemaining: number;
  /** What the key's tail has left at this shard. */
  readonly tailRemaining: number;
  /** Whether the soft cap is on for the workspace (the root's word). */
  readonly softCap: boolean;
}

export function keyAdmission({ bound, keyRemaining, tailRemaining, softCap }: KeyAdmissionInput): KeyAdmission {
  if (bound <= keyRemaining) return { kind: "full", key: bound, tail: 0 };
  const left = Math.max(0, keyRemaining);
  // Fail closed at the cap: everything of the limit is charged or held, so no tail.
  if (!softCap || left === 0) return { kind: "refuse", room: left };
  const needTail = bound - left;
  if (tailRemaining >= needTail) return { kind: "tail", key: left, tail: needTail };
  return { kind: "short", room: left + Math.max(0, tailRemaining), needTail };
}

/**
 * How much tail the root grants a key in a period: `min(limit, setting)`. 0 when the soft cap is off (setting 0), and
 * for a key whose limit is 0, which refuses every request.
 */
export function tailCap(limit: number, settingMicrousd: number): number {
  return Math.max(0, Math.min(limit, settingMicrousd));
}

/** Whether the soft cap is on for `workspace`: a tail ceiling above 0 and the workspace listed (`*`: every one; `none`: none). */
export function softCapOn(settings: { readonly keySoftCapTailMicrousd: number; readonly keySoftCapWorkspaces: string }, workspace: string): boolean {
  if (settings.keySoftCapTailMicrousd <= 0) return false;
  const list = settings.keySoftCapWorkspaces.trim();
  if (list === "*") return true;
  if (list === "none" || list === "") return false;
  return list.split(",").some((w) => w.trim() === workspace);
}
