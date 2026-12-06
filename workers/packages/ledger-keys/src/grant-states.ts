/**
 * Canonical `credit_grants` state sets, transition rules, and `FunderDO` wire states shared by
 * PostgreSQL migrations (`0000`, `0093`, `0094`, `0145`, `0156`), `gray-console`, `gray-jobs`, and
 * the console frontend.
 *
 * Parity against live PostgreSQL constraints (`pg_constraint`) and `credit_grants_guard_fn()`
 * (`pg_proc` + transactional SAVEPOINT probing) is verified in
 * `workers/db/test/credit-grants-state-parity.test.ts`.
 *
 * Import-free so OpenAPI contract transforms and frontend modules can import directly.
 */

/** Every legal `credit_grants.state` value (`credit_grants_state_check`). */
export const CREDIT_GRANT_STATES = [
  "requested",
  "funding",
  "funded",
  "submitted",
  "confirmed",
  "rejected",
  "cancelled",
] as const;
export type CreditGrantState = (typeof CREDIT_GRANT_STATES)[number];

/** Open grants the background grant loop still drives (`credit_grants_open` partial index). */
export const CREDIT_GRANT_OPEN_STATES = [
  "requested",
  "funding",
  "funded",
  "submitted",
] as const;

/** States an operator may cancel when unfunded (`funding_tx`, `payment_id`, `payment_log_index`, `tx_hash`, and `block` all NULL). */
export const CREDIT_GRANT_CANCELLABLE_STATES = [
  "requested",
  "funding",
  "rejected",
] as const;

/** Terminal states that `credit_grants_guard_fn()` never allows leaving. */
export const CREDIT_GRANT_TERMINAL_STATES = [
  "confirmed",
  "cancelled",
] as const;

/** Every state `FunderDO` reports on the wire (`/v1/funder/fund`, `/v1/funder/fund-status`). */
export const FUND_WIRE_STATES = [
  "submitted",
  "confirmed",
  "rejected",
  "cancelled",
] as const;
export type FundWireState = (typeof FUND_WIRE_STATES)[number];

/** Legal state-to-state edges enforced by `credit_grants_guard_fn()`. */
export const CREDIT_GRANT_TRANSITIONS: Readonly<Record<CreditGrantState, readonly CreditGrantState[]>> = {
  requested: ["funding", "funded", "rejected", "cancelled"],
  funding: ["funded", "rejected", "cancelled"],
  funded: ["submitted", "confirmed", "rejected"],
  submitted: ["confirmed", "rejected"],
  rejected: ["confirmed", "funded", "cancelled"],
  confirmed: [],
  cancelled: [],
};

export function isCreditGrantState(value: string): value is CreditGrantState {
  return (CREDIT_GRANT_STATES as readonly string[]).includes(value);
}

export function isCreditGrantOpen(state: CreditGrantState): boolean {
  return (CREDIT_GRANT_OPEN_STATES as readonly string[]).includes(state);
}

export function isCreditGrantCancellable(
  state: CreditGrantState,
  fundingTx: string | null,
  paymentId: string | null = null,
  txHash: string | null = null,
  block: number | null = null,
  paymentLogIndex: number | null = null,
): boolean {
  return (
    (CREDIT_GRANT_CANCELLABLE_STATES as readonly string[]).includes(state) &&
    fundingTx === null &&
    paymentId === null &&
    txHash === null &&
    block === null &&
    paymentLogIndex === null
  );
}

export function isLegalCreditGrantTransition(from: CreditGrantState, to: CreditGrantState): boolean {
  return CREDIT_GRANT_TRANSITIONS[from].includes(to);
}

export function isFundWireState(value: string): value is FundWireState {
  return (FUND_WIRE_STATES as readonly string[]).includes(value);
}
