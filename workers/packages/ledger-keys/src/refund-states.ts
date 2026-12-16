/**
 * Canonical `credit_refunds` state sets and absorbed-reason definitions shared by PostgreSQL
 * migrations (`0038`, `0119`, `0130`, `0132`, `0134`), `gray-console`, and `gray-jobs` (Note 3).
 *
 * Parity against live PostgreSQL constraints (`pg_constraint`) and trigger/helper functions
 * (`pg_proc` + transactional SAVEPOINT probing) is verified in
 * `workers/db/test/credit-refunds-state-parity.test.ts`.
 */

/** Every legal `credit_refunds.state` value (`credit_refunds_state_check`). */
export const CREDIT_REFUND_STATES = [
  "registered",
  "refunded",
  "cancelled",
  "mismatch",
  "credited",
  "resolved_credited",
  "resolved_cancelled",
  "resolved_misdirected",
] as const;
export type CreditRefundState = (typeof CREDIT_REFUND_STATES)[number];

/** States that hold their requests' provider accruals out of payout rounds (`HOLDING`). */
export const CREDIT_REFUND_HOLDING_STATES = ["registered", "mismatch"] as const;

/** States that keep single-live exclusivity over `credit_refund_usage` rows (`LIVE`). */
export const CREDIT_REFUND_LIVE_STATES = [
  "registered",
  "credited",
  "refunded",
  "mismatch",
  "resolved_credited",
] as const;

/** States that count as settled/credited in `ledger_totals_spent` and repeat-charge views. */
export const CREDIT_REFUND_CREDITED_STATES = [
  "credited",
  "refunded",
  "resolved_credited",
] as const;

/**
 * Credited by an on-chain `Refunded` event: the jobs' scan delivers it to the account root as top-up
 * `refunded:<refund_id>` (credit/src/api/account-root.ts), which the root holds once the event's block is final.
 * The credited states that carry a transaction.
 */
export const CREDIT_REFUND_CHAIN_CREDITED_STATES = ["refunded", "resolved_credited"] as const satisfies readonly CreditRefundState[];

/**
 * Credited by Gray at the account root (jobs/src/refund-credits.ts) as top-up `refunded:<refund_id>`, with no
 * transaction; `root_credited_ms` says the root took it.
 */
export const CREDIT_REFUND_ROOT_CREDITED_STATES = ["credited"] as const satisfies readonly CreditRefundState[];

/** States requiring a non-null `detail` column (`credit_refunds_check2`). */
export const CREDIT_REFUND_DETAIL_REQUIRED_STATES = [
  "cancelled",
  "mismatch",
  "resolved_credited",
  "resolved_cancelled",
  "resolved_misdirected",
] as const;

/** States requiring `tx_hash IS NULL` (`credit_refunds_check`). */
export const CREDIT_REFUND_TX_NULL_STATES = [
  "registered",
  "cancelled",
  "credited",
  "resolved_cancelled",
] as const;

/** States requiring `tx_hash IS NOT NULL` (`credit_refunds_check`). */
export const CREDIT_REFUND_TX_REQUIRED_STATES = [
  "refunded",
  "mismatch",
  "resolved_credited",
  "resolved_misdirected",
] as const;

/** Terminal states that `credit_intents_guard_fn` never allows transitioning out of. */
export const CREDIT_REFUND_TERMINAL_STATES = [
  "refunded",
  "cancelled",
  "resolved_credited",
  "resolved_cancelled",
  "resolved_misdirected",
] as const;

/** Operator outcomes accepted when resolving a `mismatch` refund. */
export const CREDIT_REFUND_MISMATCH_OUTCOMES = [
  "resolved_credited",
  "resolved_cancelled",
  "resolved_misdirected",
] as const;
export type CreditRefundMismatchOutcome = (typeof CREDIT_REFUND_MISMATCH_OUTCOMES)[number];

/**
 * Refund reasons absorbed by Gray (credited directly at the customer's AccountRoot before chain
 * settlement; `credit_usage` stays `charged`/`paid` so provider accruals still pay).
 */
export const CREDIT_REFUND_ABSORBED_REASONS = [
  "duplicate_client_key",
  "answer_withheld",
  "vm_platform_failure",
] as const;
export type CreditRefundAbsorbedReason = (typeof CREDIT_REFUND_ABSORBED_REASONS)[number];

export function isAbsorbedRefundReason(reason: string): reason is CreditRefundAbsorbedReason {
  return (CREDIT_REFUND_ABSORBED_REASONS as readonly string[]).includes(reason);
}

/** Formats a static state-set tuple as a SQL `IN (...)` literal list. */
export function sqlRefundStateList(states: readonly CreditRefundState[]): string {
  return states.map((s) => `'${s}'`).join(",");
}
