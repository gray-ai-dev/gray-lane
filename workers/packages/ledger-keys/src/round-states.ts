/**
 * Canonical payout-round, payout, halt-reason, and PayerDO wire-status state sets shared across
 * `gray-jobs`, `gray-console`, and the served OpenAPI contract.
 *
 * Pure module with zero imports so Node tooling (`scripts/gen-openapi.mjs`, `scripts/check-tla.mjs`)
 * can import it directly.
 */

/** Every legal `credit_rounds.state` value. */
export const ROUND_STATES = ["reconciling", "paying", "paid", "halted"] as const;
export type RoundState = (typeof ROUND_STATES)[number];

/** Every legal `credit_payouts.state` value. */
export const PAYOUT_STATES = ["pending", "submitted", "paid", "deferred"] as const;
export type PayoutState = (typeof PAYOUT_STATES)[number];

/** Every legal `credit_operator_actions.outcome` value (mirrored in `0000_baseline.sql`). */
export const OPERATOR_ACTION_OUTCOMES = ["requested", "done", "refused", "unknown"] as const;
export type OperatorActionOutcome = (typeof OPERATOR_ACTION_OUTCOMES)[number];

/** Every legal `credit_payouts.defer_reason` value (mirrored in migration `0185_payout_defer_workspace_closed.sql`). */
export const PAYOUT_DEFER_REASONS = [
  "not_active",
  "provider_cap",
  "global_cap",
  "pool_insufficient",
  "rejected",
  "unknown",
  "workspace_closed",
] as const;
export type PayoutDeferReason = (typeof PAYOUT_DEFER_REASONS)[number];

/** Top-level `PayerDO.payStatus` state values. */
export const PAY_WIRE_STATES = ["submitted", "failed", "confirmed"] as const;
export type PayWireState = (typeof PAY_WIRE_STATES)[number];

/** Per-transaction state values returned inside `PayerDO.payStatus().txs`. */
export const PAY_TX_WIRE_STATES = ["submitted", "confirmed", "reverted"] as const;
export type PayTxWireState = (typeof PAY_TX_WIRE_STATES)[number];

/** Recorded per-provider terminal outcomes inside `PayerDO` (`payouts.outcome`). */
export const PAY_OUTCOME_WIRE_STATES = ["paid", "replayed", "rejected"] as const;
export type PayOutcomeWireState = (typeof PAY_OUTCOME_WIRE_STATES)[number];

/** Finalized on-chain proof sources accepted when confirming a pinned incomplete chunk receipt. */
export const INCOMPLETE_CHUNK_PROOF_SOURCES = [
  "finalized_log",
  "finalized_last_paid_round",
  "finalized_receipt_and_last_paid_round",
] as const;
export type IncompleteChunkProofSource = (typeof INCOMPLETE_CHUNK_PROOF_SOURCES)[number];

/** Why `confirmIncompletePayoutChunk` confirmed PayerDO while skipping a PostgreSQL payout deferral. */
export const CONFIRM_CHUNK_DEFER_SKIP_REASONS = [
  "round_not_deferrable",
  "defer_unknown_disabled",
] as const;
export type ConfirmChunkDeferSkipReason = (typeof CONFIRM_CHUNK_DEFER_SKIP_REASONS)[number];

/**
 * Single canonical catalog of `credit_rounds.halt_reason` values and `<prefix><round>` patterns
 * emitted by `gray-jobs` (`driver.ts`, `payout-replay.ts`, `runner.ts`) and checked by
 * `rounds.ts`, `runner.ts`, and `gray-console`.
 */
export const ROUND_HALT_REASON_EXACT = {
  PAYER_LOST_ROUND: "payer_lost_round",
  BLOCK_HASH_CHANGED: "block_hash_changed",
  PAYMENT_REFUSED: "payment_refused",
  PAYMENT_CONTENT_CHANGED: "payment_content_changed",
} as const;
export type ExactRoundHaltReason = (typeof ROUND_HALT_REASON_EXACT)[keyof typeof ROUND_HALT_REASON_EXACT];

/** Canonical `<prefix><round>` halt-reason prefixes across resumable and non-resumable halts. */
export const ROUND_HALT_REASON_PREFIXES = {
  // Resumable (operator-actionable once verified):
  REJECTED_AFTER_LOST_PAYER_RESUME: "rejected_after_lost_payer_resume_",
  PAY_STATUS_UNAVAILABLE: "pay_status_unavailable_",
  DEFER_UNKNOWN_DISABLED: "defer_unknown_disabled_",
  PAY_REPLAYED_READ_FAILED: "pay_replayed_read_failed_",
  // Non-resumable (accounting, replay, or double-pay evidence; must be reconciled manually):
  PAYOUT_AMOUNT_MISMATCH: "payout_amount_mismatch_",
  PAYOUT_MARK_PAID_FAILED: "payout_mark_paid_failed_",
  PAY_REPLAYED_AFTER_PAID_ROUND: "pay_replayed_after_paid_round_",
  PAY_REPLAYED_UNVERIFIED_ROUND: "pay_replayed_unverified_round_",
  PAY_REPLAYED_MATCHES_LAST_PAID_ROUND: "pay_replayed_matches_last_paid_round_",
  PAY_REPLAYED_LAST_PAID_BELOW_ROUND: "pay_replayed_last_paid_below_round_",
} as const;
export type RoundHaltReasonPrefix = (typeof ROUND_HALT_REASON_PREFIXES)[keyof typeof ROUND_HALT_REASON_PREFIXES];

/** Exact halt reasons safe for operator resume via `POST /api/v1/ops/ledger/rounds/:round/resume`. */
export const RESUMABLE_EXACT_HALT_REASONS = [
  ROUND_HALT_REASON_EXACT.PAYER_LOST_ROUND,
  ROUND_HALT_REASON_EXACT.BLOCK_HASH_CHANGED,
  ROUND_HALT_REASON_EXACT.PAYMENT_REFUSED,
  ROUND_HALT_REASON_EXACT.PAYMENT_CONTENT_CHANGED,
] as const;

/** Per-round `<prefix><round>` halt reasons safe for guarded operator resume. */
export const RESUMABLE_ROUND_HALT_REASON_PREFIXES = [
  ROUND_HALT_REASON_PREFIXES.REJECTED_AFTER_LOST_PAYER_RESUME,
  ROUND_HALT_REASON_PREFIXES.PAY_STATUS_UNAVAILABLE,
  ROUND_HALT_REASON_PREFIXES.DEFER_UNKNOWN_DISABLED,
  ROUND_HALT_REASON_PREFIXES.PAY_REPLAYED_READ_FAILED,
] as const;

/** Per-round `<prefix><round>` halt reasons that MUST NEVER be auto-resumed or auto-deferred. */
export const NON_RESUMABLE_ROUND_HALT_REASON_PREFIXES = [
  ROUND_HALT_REASON_PREFIXES.PAYOUT_AMOUNT_MISMATCH,
  ROUND_HALT_REASON_PREFIXES.PAYOUT_MARK_PAID_FAILED,
  ROUND_HALT_REASON_PREFIXES.PAY_REPLAYED_AFTER_PAID_ROUND,
  ROUND_HALT_REASON_PREFIXES.PAY_REPLAYED_UNVERIFIED_ROUND,
  ROUND_HALT_REASON_PREFIXES.PAY_REPLAYED_MATCHES_LAST_PAID_ROUND,
  ROUND_HALT_REASON_PREFIXES.PAY_REPLAYED_LAST_PAID_BELOW_ROUND,
] as const;

/**
 * Explicit allowlist of proven accounting/double-pay `<prefix><round>` halt reasons permitted to
 * escalate (overwrite) an existing resumable `halt_reason` on an already-halted round.
 * Deliberately excludes `pay_replayed_unverified_round_`, `pay_replayed_read_failed_` (a failed
 * RPC read is never evidence and must not overwrite an existing halt reason), and any
 * arbitrary/unknown halt reason.
 */
export const ESCALATABLE_ROUND_HALT_REASON_PREFIXES = [
  ROUND_HALT_REASON_PREFIXES.PAYOUT_AMOUNT_MISMATCH,
  ROUND_HALT_REASON_PREFIXES.PAYOUT_MARK_PAID_FAILED,
  ROUND_HALT_REASON_PREFIXES.PAY_REPLAYED_AFTER_PAID_ROUND,
  ROUND_HALT_REASON_PREFIXES.PAY_REPLAYED_MATCHES_LAST_PAID_ROUND,
  ROUND_HALT_REASON_PREFIXES.PAY_REPLAYED_LAST_PAID_BELOW_ROUND,
] as const;

/** Complete list of all canonical per-round halt reason prefixes. */
export const ALL_ROUND_HALT_REASON_PREFIXES = [
  ...RESUMABLE_ROUND_HALT_REASON_PREFIXES,
  ...NON_RESUMABLE_ROUND_HALT_REASON_PREFIXES,
] as const;

/** Builds a canonical `<prefix><round>` halt reason string. */
export function roundHaltReason(prefix: RoundHaltReasonPrefix, round: number): string {
  return `${prefix}${round}`;
}

/**
 * Explicit allowlist of halt reasons that may be resumed (or deferred via `deferPayoutsByAddress`).
 * Refuses accounting/replay/double-pay evidence halts (`payout_amount_mismatch_*`, `pay_replayed_*`,
 * `payout_mark_paid_failed_*`) and any unknown or null reason.
 */
export function isResumableHaltReason(haltReason: string | null, round: number): boolean {
  if (haltReason === null) return false;
  if ((RESUMABLE_EXACT_HALT_REASONS as readonly string[]).includes(haltReason)) return true;
  return RESUMABLE_ROUND_HALT_REASON_PREFIXES.some((prefix) => haltReason === `${prefix}${round}`);
}

/**
 * Explicit allowlist of proven fatal halt reasons permitted to escalate an existing resumable halt
 * in `rounds.haltRound` (`payout_amount_mismatch_<round>`, `payout_mark_paid_failed_<round>`, and
 * proven `pay_replayed_*_<round>` reasons; never `pay_replayed_unverified_round_*` or arbitrary text).
 */
export function isEscalatableHaltReason(haltReason: string | null, round: number): boolean {
  if (haltReason === null) return false;
  return ESCALATABLE_ROUND_HALT_REASON_PREFIXES.some((prefix) => haltReason === `${prefix}${round}`);
}

/** Whether `haltReason` belongs to the canonical catalog of exact or `<prefix><round>` halt reasons. */
export function isKnownRoundHaltReason(haltReason: string | null, round?: number): boolean {
  if (haltReason === null) return false;
  if ((RESUMABLE_EXACT_HALT_REASONS as readonly string[]).includes(haltReason)) return true;
  if (round !== undefined) {
    return ALL_ROUND_HALT_REASON_PREFIXES.some((prefix) => haltReason === `${prefix}${round}`);
  }
  return ALL_ROUND_HALT_REASON_PREFIXES.some((prefix) => {
    if (!haltReason.startsWith(prefix)) return false;
    return /^[1-9][0-9]*$/.test(haltReason.slice(prefix.length));
  });
}

/**
 * Paired timeout budgets (ms) for operator round preflight, resume, and incomplete-chunk
 * receipt confirmation across `gray-console` -> `gray-jobs` (`RoundDO("chain")`).
 *
 * Exact inner/outer budget sum (outer > lock wait + inner sum):
 * - Lock wait (`OPS_ROUND_LOCK_WAIT_MS`):                15,000 ms (max wait for `RoundDO("chain").runLock`; timeout returns `not_run`)
 * - PayerDO calls (`OPS_ROUND_PAYER_TIMEOUT_MS * 2`):    10,000 ms (max 2 sequential calls: `payStatus` + `confirmIncompleteChunk`)
 * - On-chain RPC (`OPS_ROUND_CHAIN_TIMEOUT_MS * 2`):     20,000 ms (max 2 sequential stages: finalized head + parallel proof reads)
 * - PostgreSQL work (`OPS_ROUND_DB_TIMEOUT_MS`):         10,000 ms (cumulative connect + query/tx budget, enforced with `SET LOCAL statement_timeout` <= remaining ms)
 * - Audit read-back (`OPS_ROUND_AUDIT_READBACK_MS`):      2,000 ms (post-timeout read of jobs-side `credit_operator_actions` by `operation_id`)
 * - Inner body ceiling (`OPS_ROUND_INNER_BUDGET_MS`):    42,000 ms (= 10,000 + 20,000 + 10,000 + 2,000)
 * - Margin (`OPS_ROUND_OUTER_MARGIN_MS`):                 5,000 ms (RPC serialization & Worker scheduling slack)
 * - Outer console timeout (`OPS_ROUND_OUTER_TIMEOUT_MS`): 62,000 ms (= 15,000 + 42,000 + 5,000 > 57,000 inner sum)
 *
 * Isolate-abort behavior: `RoundRunner` wraps each mutating ops call in `withJobDeadline` with
 * `Math.min(jobTimeoutMs, OPS_ROUND_INNER_BUDGET_MS)` (42 s by default). An ops call that consumes
 * the full inner budget aborts the `chain` Durable Object isolate (`ctx.abort` via `onJobTimeout`)
 * after arming the next alarm so no stalled in-flight work can overlap subsequent turns.
 */
export const OPS_ROUND_LOCK_WAIT_MS = 15_000;
export const OPS_ROUND_PAYER_TIMEOUT_MS = 5_000;
export const OPS_ROUND_CHAIN_TIMEOUT_MS = 10_000;
export const OPS_ROUND_DB_TIMEOUT_MS = 10_000;
export const OPS_ROUND_AUDIT_READBACK_MS = 2_000;
export const OPS_ROUND_OUTER_MARGIN_MS = 5_000;
export const OPS_ROUND_INNER_BUDGET_MS =
  OPS_ROUND_PAYER_TIMEOUT_MS * 2 +
  OPS_ROUND_CHAIN_TIMEOUT_MS * 2 +
  OPS_ROUND_DB_TIMEOUT_MS +
  OPS_ROUND_AUDIT_READBACK_MS;
export const OPS_ROUND_OUTER_TIMEOUT_MS =
  OPS_ROUND_LOCK_WAIT_MS +
  OPS_ROUND_INNER_BUDGET_MS +
  OPS_ROUND_OUTER_MARGIN_MS;
