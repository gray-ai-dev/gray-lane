/**
 * Canonical `deposit_events.state` values (migration 0116 `deposit_events_state_check`), shared by the jobs' deposit
 * watcher and a workspace closure's funds check (console/src/control/workspace-funds.ts).
 *
 * Parity against the live PostgreSQL constraint is verified in `workers/db/test/ledger-state-parity.test.ts`.
 */

/** Every legal `deposit_events.state` value. */
export const DEPOSIT_STATES = [
  "detected",
  "confirming",
  "mint_requested",
  "below_minimum",
  "held_closed_workspace",
  "held_over_cap",
  "refund_pending",
  "refunded",
  "reorged",
] as const;
export type DepositState = (typeof DEPOSIT_STATES)[number];

/**
 * A deposit Gray received and has neither credited nor sent back: not yet final, below the minimum, held (over a
 * cap, or for a closed workspace), or its refund on its way. `mint_requested` holds its money through its mint
 * (credit_mints); `refunded` and `reorged` hold nothing.
 */
export const DEPOSIT_HOLDING_STATES = [
  "detected",
  "confirming",
  "below_minimum",
  "held_closed_workspace",
  "held_over_cap",
  "refund_pending",
] as const satisfies readonly DepositState[];

/** Held for an operator, who credits it or sends it back (console routes/ops/deposits.ts `resolve`, Ops held funds). */
export const DEPOSIT_HELD_STATES = ["held_closed_workspace", "held_over_cap"] as const satisfies readonly DepositState[];
