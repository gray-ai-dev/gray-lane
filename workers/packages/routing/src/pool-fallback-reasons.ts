// Its own module, with no import, so the console's served contract (scripts/gen-openapi.mjs, run without
// workers/node_modules) can name the reasons too (workers/console/src/pools/miss-reasons.ts).

/**
 * Why a request a private pool covers went public (`OpsRequestRouting.pool_fallback.reason`), a closed set:
 * - `pool_paused`: the pool or every overlay for the pair is paused;
 * - `pool_no_active_supply`: the pool's candidate routes came out empty after filtering (reserved routes absent, down,
 *   outdated, not admitting the client, out of region);
 * - `pool_capacity_saturated`: a clearing pool's reservation was refused at admission for its loss budget (exhausted,
 *   halted, its solvency lease or UTC day not synced);
 * - `pool_lane_unpriceable`: on a lane, a clearing pool the lane cannot price (lane-bridge's stub of it).
 */
export const ROUTING_POOL_FALLBACK_REASONS = ["pool_paused", "pool_no_active_supply", "pool_capacity_saturated", "pool_lane_unpriceable"] as const;
export type RoutingPoolFallbackReason = (typeof ROUTING_POOL_FALLBACK_REASONS)[number];
