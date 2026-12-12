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
