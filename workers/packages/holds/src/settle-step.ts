/**
 * What a settlement does with an answer's cost, given the hold it settles (docs/holds-raise.md section 5). Pure, and
 * imports nothing: scripts/check-lean.mjs loads this file to compare it with specs/lean/GraySpecs/HoldRaise.lean.
 */

/** What a settlement does with usage that costs `cost`, before any raise. */
export const SETTLE_STEPS = ["charge", "raise", "clamp", "refuse"] as const;
export type SettleStep = (typeof SETTLE_STEPS)[number];

/** Where a cost lies: within the token in hand, above it but within `M_full`, or above that too. */
export const COST_RANGES = ["within_bound", "within_full", "above_full"] as const;
export type CostRange = (typeof COST_RANGES)[number];

export function costRange(cost: bigint, bound: bigint, full: bigint): CostRange {
  if (cost <= bound) return "within_bound";
  return cost <= full ? "within_full" : "above_full";
}

export interface SettleDecisionInput {
  readonly range: CostRange;
  readonly clamps: boolean;
  /** The token in hand is below `M_full`, so a raise can still bring something. */
  readonly raisable: boolean;
  /** A raise for this settlement was refused already. */
  readonly raiseRefused: boolean;
}

/**
 * A settlement's next step (docs/holds-raise.md section 5). Usage above the hold but within what the whole candidate set
 * could cost is never refused, nor cut to the hold, before a raise was tried: narrowing the hold must not turn a charge
 * into a free answer.
 */
export function settleDecision(i: SettleDecisionInput): SettleStep {
  if (i.range === "within_bound") return "charge";
  if (!i.raiseRefused && i.raisable && (i.range === "within_full" || i.clamps)) return "raise";
  return i.clamps ? "clamp" : "refuse";
}
