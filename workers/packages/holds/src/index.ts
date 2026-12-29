/**
 * @gray/holds: the hold (reservation) of a request and the output cap it is sent with
 * (crates/gray-gateway/src/inference.rs, from `Hold` to `default_output_cap`; docs/holds-debt-mode.md),
 * the dearest rates of its routes (`CustomerRate`, `RateBound`), the refusals with amounts, and the
 * pricing arithmetic of gray-ledger (`price_tokens`, `customer_rate`). Pure arithmetic in Rust's
 * integer types, held to the conformance fixtures of area `holds`.
 */
export * from "./debt-terms.ts";
export * from "./hold.ts";
export * from "./ladder.ts";
// The prompt-size bound: its values come from `@gray/holds/prompt`, so that the lane bundle,
// which does not read it, does not load it. Its types stay here.
export type * from "./prompt.ts";
export * from "./output-seed.ts";
export * from "./rates.ts";
export * from "./refusals.ts";
export * from "./settle-step.ts";
