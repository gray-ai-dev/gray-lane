/**
 * The private pool price formula, the one place it is written: what a buyer pays for a supplier's net rate at a fee.
 * Zero imports beyond the zero-dependency constants, so pure code outside the workspace graph (the dark-pool RFQ
 * reducer that the console frontend and scripts/check-lean.mjs load directly) uses this very function.
 */

import { MAX_PRIVATE_POOL_FEE_BPS, MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION } from "./rate-overlay-constants.ts";

const MAX_RATE = BigInt(MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION);

/**
 * Pure agency pass-through rate: `ceil(supplierRate * (10_000 + feeBps) / 10_000)`.
 * Guaranteed `>= supplierRate` for every valid `feeBps` in `0..10_000`, preserving `payable <= charge`.
 */
export function computePrivateCustomerRate(supplierRateMicrousdPerMillion: bigint | number, feeBps: number): bigint {
  const v = supplierRateMicrousdPerMillion;
  let rate: bigint;
  if (typeof v === "bigint") {
    if (v < 0n || v > MAX_RATE) throw new RangeError(`supplierRateMicrousdPerMillion must be in 0..${MAX_RATE}, got ${v}`);
    rate = v;
  } else {
    if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0 || BigInt(v) > MAX_RATE) {
      throw new RangeError(`supplierRateMicrousdPerMillion must be a non-negative integer <= ${MAX_RATE}, got ${String(v)}`);
    }
    rate = BigInt(v);
  }
  if (typeof feeBps !== "number" || !Number.isSafeInteger(feeBps) || feeBps < 0 || feeBps > MAX_PRIVATE_POOL_FEE_BPS) {
    throw new RangeError(`feeBps must be an integer in 0..${MAX_PRIVATE_POOL_FEE_BPS}, got ${String(feeBps)}`);
  }
  return (rate * BigInt(10_000 + feeBps) + 9_999n) / 10_000n;
}
