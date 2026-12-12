/**
 * The private pool routing decision: one member pool's answer for a request, as a pure and total function over a finite
 * fact set. `rate-overlay.ts` reads the facts from a snapshot pool and re-exports everything here.
 *
 * This module has no runtime import (type-only imports are erased): `scripts/check-lean.mjs` loads it without
 * node_modules and compares `decidePoolRouting` over its whole domain with the Lean copy proved in
 * specs/lean/GraySpecs/DarkPoolRouting.lean. A change here needs the same change there, and the proofs must still hold.
 */

import type { PoolPricingMode } from "./rate-overlay-constants.ts";

/**
 * Who asks `resolvePrivatePoolEntry`: the main gateway, a confidential lane entry, or an overlay-only caller. The
 * gateway and the lane decide alike (all model traffic in production comes through the lane entry).
 */
export const POOL_ROUTING_CALLERS = ["gateway", "lane", "overlay_only"] as const;
export type PoolRoutingCaller = (typeof POOL_ROUTING_CALLERS)[number];

/**
 * A member pool's overlay rows for the requested (model, protocol): `none` (the pool does not price it), `paused` (rows,
 * none active), `active` (at least one active row), or `unlisted`: a pool written before `coverage` with no active row
 * at all, which the rule before `coverage` read as covering every model.
 */
export const POOL_PAIR_STATES = ["none", "paused", "active", "unlisted"] as const;
export type PoolPairState = (typeof POOL_PAIR_STATES)[number];

/** The finite facts one member pool's decision reads (`decidePoolRouting`). */
export interface PoolRoutingFacts {
  readonly member: boolean;
  /** A size-budget stub (`PrivatePoolOverlay.stub`): its coverage is unknown. */
  readonly stub: boolean;
  readonly pair: PoolPairState;
  readonly poolActive: boolean;
  /** The pool's pricing fields are valid: its fee (overlay), or fee 0, tariff version and loss cap (uniform tariff). */
  readonly pricingValid: boolean;
  /** A valid uniform tariff for the pair; always true on an overlay pool. */
  readonly pairPriced: boolean;
  readonly pricingMode: PoolPricingMode;
  readonly fallbackToPublic: boolean;
  /** Its fallback may use confidential (TEE) routes alone. */
  readonly fallbackConfidentialOnly: boolean;
  readonly caller: PoolRoutingCaller;
}

/**
 * One member pool's answer for a request: `skip` (not its request), `hold` (refuses every model unless a pool covers
 * the pair; ranks after every covering pool), `private` (it serves), `refuse` (503 `private_pool_unavailable`),
 * `public_fallback` (it covers the pair, cannot serve it and allows public fallback, and the caller takes it) or
 * `confidential_fallback` (the same, on confidential routes alone).
 */
export const POOL_ROUTING_DECISIONS = ["skip", "hold", "private", "refuse", "public_fallback", "confidential_fallback"] as const;
export type PoolRoutingDecision = (typeof POOL_ROUTING_DECISIONS)[number];

/**
 * The decision for one member pool (pure and total). Corrupt pricing never routes publicly. The gateway and the lane
 * take a fallback the pool allows, on confidential routes alone when the pool asks for it; an overlay-only caller never
 * does, and refuses every uniform-tariff pool.
 */
export function decidePoolRouting(f: PoolRoutingFacts): PoolRoutingDecision {
  if (!f.member) return "skip";
  if (f.stub) return "hold";
  if (f.pair === "none") return "skip";
  if (f.pair === "unlisted") return "hold";
  if (!f.pricingValid) return "refuse";
  if (!f.poolActive || f.pair === "paused") {
    if (!f.fallbackToPublic || f.caller === "overlay_only") return "refuse";
    return f.fallbackConfidentialOnly ? "confidential_fallback" : "public_fallback";
  }
  if (!f.pairPriced) return "refuse";
  if (f.caller === "overlay_only" && f.pricingMode === "uniform_tariff") return "refuse";
  return "private";
}
