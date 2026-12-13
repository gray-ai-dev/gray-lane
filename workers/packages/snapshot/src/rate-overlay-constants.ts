/**
 * Zero-dependency constants for private rate overlays.
 * Shared across `@gray/snapshot`, `gray-console`, and `scripts/gen-openapi.mjs`
 * (which runs without `workers/node_modules`).
 */

export const PRIVATE_POOL_STATUSES = ["active", "paused"] as const;
export type PrivatePoolStatus = (typeof PRIVATE_POOL_STATUSES)[number];

/** Neutral pricing modes carried in snapshot `PrivatePoolOverlay` records. */
export const POOL_PRICING_MODES = ["overlay", "uniform_tariff"] as const;
export type PoolPricingMode = (typeof POOL_PRICING_MODES)[number];

export const POOL_MEMBERSHIP_STATUSES = ["active", "revoked"] as const;
export type PoolMembershipStatus = (typeof POOL_MEMBERSHIP_STATUSES)[number];

/** Text-token generation protocols eligible for private rate overlays. */
export const RATE_OVERLAY_PROTOCOLS = ["anthropic_messages", "open_ai_chat", "open_ai_responses", "gemini"] as const;
export type RateOverlayProtocol = (typeof RATE_OVERLAY_PROTOCOLS)[number];

/** Maximum platform fee in basis points (matches `@gray/holds` `MAX_PLATFORM_FEE_BPS`). */
export const MAX_PRIVATE_POOL_FEE_BPS = 10_000;

/** Maximum private overlay rate in micro-USD per million tokens ($1,000,000 / M tokens, matching admission policy). */
export const MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION = 1_000_000_000_000;

/** Maximum UTF-8 byte size for the serialized `privatePools` section of a snapshot (256 KiB). */
export const PRIVATE_POOLS_SNAPSHOT_MAX_BYTES = 256 * 1024;

/**
 * The public fallback price cap of a pool (`PrivatePoolOverlay.fallbackMaxPriceBps`, `dark_pool_rfqs.fallback_max_price_bps`):
 * the most a fallback's public route may cost, in basis points of the model's reference price. 1.0x by default, 0.5x
 * to 10x. The console's commercial policy takes these numbers from here; migration 0188's CHECK repeats them.
 */
export const POOL_FALLBACK_PRICE_CAP_BPS = Object.freeze({ min: 5_000, max: 100_000, default: 10_000 });

/** Whether `value` is a fallback price cap the snapshot takes (`POOL_FALLBACK_PRICE_CAP_BPS`). */
export function isPoolFallbackPriceCapBps(value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) >= POOL_FALLBACK_PRICE_CAP_BPS.min && (value as number) <= POOL_FALLBACK_PRICE_CAP_BPS.max;
}

/**
 * The fallback cap a quote request asks for as a multiple of the reference price (`fallback_max_price_multiple`), in
 * basis points, rounded to the nearest; null when it is not a number or falls outside the bounds.
 */
export function fallbackCapBpsOf(multiple: unknown): number | null {
  if (typeof multiple !== "number" || !Number.isFinite(multiple)) return null;
  const bps = Math.round(multiple * 10_000);
  return isPoolFallbackPriceCapBps(bps) ? bps : null;
}

/** The multiple a fallback cap in basis points reads as (`fallback_max_price_multiple`). */
export function fallbackCapMultipleOf(bps: number): number {
  return bps / 10_000;
}

/**
 * Whether every lane entry runs an image whose pool resolver applies `fallbackMaxPriceBps` (since 2026-12-13:
 * a capped pool's fallback is never served uncapped). An entry before that image drops the member and would
 * fall back uncapped, so while this is false lane-bridge sends lanes no pool fallback at all (`sanitizedPools`): a
 * member's covered request on a lane is refused 503 rather than served above its cap, and the pool page says fallback
 * for Confidential pools starts with an upcoming Gray update. Flipped to true in the R4 m-order, once every entry runs
 * that image.
 */
export const LANE_ENTRY_ENFORCES_FALLBACK_CAP = false;
