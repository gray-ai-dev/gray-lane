/**
 * Canonical `credit_mints.state` values (`credit_mints_state_check`), shared by the jobs' minter
 * (jobs/src/ledger/credit.ts `MintState`) and a workspace closure's funds check
 * (console/src/control/workspace-funds.ts).
 *
 * Parity against the live PostgreSQL constraint is verified in `workers/db/test/ledger-state-parity.test.ts`.
 */

/** Every legal `credit_mints.state` value. */
export const CREDIT_MINT_STATES = ["requested", "submitted", "confirmed", "rejected"] as const;
export type CreditMintState = (typeof CREDIT_MINT_STATES)[number];

/** A mint not yet on chain: requested, or sent and not yet confirmed. A confirmed one is a top-up once final. */
export const CREDIT_MINT_OPEN_STATES = ["requested", "submitted"] as const satisfies readonly CreditMintState[];
