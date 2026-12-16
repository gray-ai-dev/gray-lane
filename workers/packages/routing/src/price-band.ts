/**
 * Shared defaults for the gateway's default failover price band (OD-270 / OD-275-B, 2026-12-16).
 *
 * Kept dependency-free and browser-safe so `@gray/routing`, `workers/gateway`, and `frontend`
 * import the exact same overflow multiple, relative boundary slack, and `standard` preset workload.
 */

export interface StandardWorkload {
  readonly avgInputTokens: number;
  readonly avgOutputTokens: number;
  readonly cacheHitRatio: number;
}

/** Maximum workload-cost multiple over the cheapest eligible route under default routing (`price_overflow: "capped"`). */
export const DEFAULT_PRICE_OVERFLOW_MULTIPLE = 1.5;

/** Tiny relative slack at an exact multiple boundary to avoid IEEE-754 false rejection (`minCost * multiple * (1 + slack)`). */
export const PRICE_OVERFLOW_BOUNDARY_SLACK = 1e-12;

/** Token workload of the `standard` (and `flex`) routing preset: 6,000 input tokens at 50% cache hit and 400 output tokens. */
export const STANDARD_WORKLOAD: StandardWorkload = Object.freeze({
  avgInputTokens: 6_000,
  avgOutputTokens: 400,
  cacheHitRatio: 0.5,
});

/**
 * Unscaled token-cost numerator for `STANDARD_WORKLOAD` (positive scaling cancels in ratios across routes).
 * Matches `workloadCost` in `utility.ts`: `in * (1 - hit) * input + in * hit * (cacheRead ?? input) + out * output`.
 */
export function standardWorkloadCost(input: number, output: number, cacheRead: number | null | undefined): number {
  const tokensIn = STANDARD_WORKLOAD.avgInputTokens;
  const hit = STANDARD_WORKLOAD.cacheHitRatio;
  const effectiveCacheRead = cacheRead ?? input;
  return tokensIn * (1 - hit) * input + tokensIn * hit * effectiveCacheRead + STANDARD_WORKLOAD.avgOutputTokens * output;
}
