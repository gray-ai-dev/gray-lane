/**
 * The most one charge may be, in micro-USD: the credit contract's `caps().maxEntryAmount`, $100
 * (`defaultCaps` in contracts/script/Deploy.s.sol, docs/onchain-credit.md 7.1;
 * crates/gray-gateway/src/config/mod.rs `MAX_ENTRY_MICROUSD`). A charge above it freezes the account,
 * so no request is held for more, and no hold is raised above it (@gray/account raise.ts).
 *
 * A module of its own (`@gray/holds/entry-cap`) that imports nothing: @gray/account reads it, and credit-api, jobs and
 * the console bundle @gray/account without the rest of this package.
 */
export const MAX_ENTRY_MICROUSD = 100_000_000n;
