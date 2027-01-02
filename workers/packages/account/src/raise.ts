/**
 * Raising an open hold's bound in place (`AccountShard.raise`, docs/holds-raise.md): what one raise takes, and what
 * decides it. Pure: the shard reads its pools and the hold, and these functions decide. No clock and no storage here.
 *
 * A gateway holds a request at the price of the routes it means to use, and raises the hold before it sends the request
 * to a dearer one, or before it settles usage above the hold. The target is absolute ("at least this much"), so a raise
 * that is repeated, late or out of order never adds twice and never lowers a bound.
 *
 * Imports nothing: scripts/check-lean.mjs loads this file to compare it with specs/lean/GraySpecs/HoldRaise.lean.
 */

/**
 * How often one hold's bound may go up: two route switches and one at settlement. The gateway counts its two switches by
 * the targets it sent, answered or not, so the third is always left for the settlement. A raise that changes nothing is
 * not counted.
 */
export const MAX_HOLD_RAISES = 3;

/** What decides a raise, in the order a refusal names the first that fails. */
export const RAISE_INPUTS = ["open", "above", "raisable", "withinCap", "keyFits", "spendFits"] as const;

/** What a raise comes to: `raise`, `unchanged` (the bound is already that high), or why it is refused. */
export const RAISE_OUTCOMES = ["ended", "unchanged", "unsupported", "cap", "key_limit", "insufficient", "raise"] as const;
export type RaiseOutcome = (typeof RAISE_OUTCOMES)[number];

export interface RaiseDecisionInput {
  /** The hold is open here: not settled, released, expired, or lost in a restart. */
  readonly open: boolean;
  /** The target is above the hold's bound. */
  readonly above: boolean;
  /** An ordinary request's hold: no private pool, commitment or long lifetime. */
  readonly raisable: boolean;
  /** The target is at most what one charge may be (shard.ts MAX_RAISED_BOUND), and the hold went up fewer than MAX_HOLD_RAISES times. */
  readonly withinCap: boolean;
  /** The key's spend limit and, at its soft cap, its tail have the difference left (`raiseKeyShares`), or the key has no limit. */
  readonly keyFits: boolean;
  /** The balance has what the raise takes of it left (`raiseShares`). */
  readonly spendFits: boolean;
}

/**
 * What a raise comes to. Whether the key was revoked or the account closed since the admission is no input: the request
 * was admitted, and today it settles all the same. Refusing it here would make revoking a key halfway a way not to pay.
 */
export function raiseDecision(i: RaiseDecisionInput): RaiseOutcome {
  if (!i.open) return "ended";
  if (!i.above) return "unchanged";
  if (!i.raisable) return "unsupported";
  if (!i.withinCap) return "cap";
  if (!i.keyFits) return "key_limit";
  if (!i.spendFits) return "insufficient";
  return "raise";
}

export interface RaiseSharesInput {
  /** The hold's bound now. */
  readonly bound: number;
  /** The bound it is raised to, above `bound`. */
  readonly target: number;
  /** Whether the hold was admitted below its bound (debt mode's expected cost), whatever it holds now. */
  readonly discounted: boolean;
  /** The shard's discount allowance left. */
  readonly discountRoom: number;
}

/** What a raise adds to a hold: `spend` from the balance, `discount` from debt mode's allowance; together the difference. */
export interface RaiseShares {
  readonly spend: number;
  readonly discount: number;
}

/**
 * What the difference is taken from (docs/holds-raise.md section 3). A hold admitted at its full bound is raised from the
 * balance alone, whatever discount the shard has left: a raise never turns a request that could not owe into one that
 * can. A hold admitted below its bound takes the discount first, as its admission did, and the rest from the balance.
 */
export function raiseShares(i: RaiseSharesInput): RaiseShares {
  const more = Math.max(0, i.target - i.bound);
  const discount = i.discounted ? Math.min(more, Math.max(0, i.discountRoom)) : 0;
  return { spend: more - discount, discount };
}

export interface RaiseKeySharesInput {
  /** The whole difference: a key's limit counts what a discount pays as well. */
  readonly more: number;
  /** What the key's limit has left at this shard. */
  readonly keyRoom: number;
  /** What the key's tail has left at this shard (key-cap.ts). */
  readonly tailRoom: number;
  /** The soft cap is on, and the root had its say on the limit: until then the limit may sit idle at another shard. */
  readonly tailOpen: boolean;
}

/** What a raise adds to a key's two shares; together the difference. */
export interface RaiseKeyShares {
  readonly key: number;
  readonly tail: number;
}

/**
 * What of a limited key the difference is taken from: its limit first, then its tail; null when the two do not have it.
 * Unlike an admission (`keyAdmission`), a raise may take all of it from the tail when nothing of the limit is left: the
 * request is running and holds a part of the limit already. What a key is charged stays within the limit and the tail's
 * cap, for the root grants no more of either.
 */
export function raiseKeyShares(i: RaiseKeySharesInput): RaiseKeyShares | null {
  const key = Math.min(i.more, Math.max(0, i.keyRoom));
  const tail = i.more - key;
  return tail === 0 || (i.tailOpen && tail <= i.tailRoom) ? { key, tail } : null;
}
