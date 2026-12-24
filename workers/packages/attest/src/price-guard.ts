/**
 * Canonical closed-vocabulary disclosure for requests served above the default 1.5x cross-protocol
 * price-overflow floor (OD-270 Option C, 2026-12-19):
 *
 * - `official_reference_anchor`: no route within 1.5x of the cheapest cross-protocol anchor could
 *   serve this request's API, so Gray anchored to the model's fresh (<= 30 days) first-party official
 *   API price and served a route on the requested API at or below official price (while keeping the
 *   within-API 1.5x guard active).
 * - `price_overflow_allowed`: the caller opted into `price_overflow: "allow"` (on the request, API
 *   key, or workspace default) and the request was served on a route priced above 1.5x of the
 *   cheapest cross-protocol anchor.
 * - `capacity_fallback`: every route inside the default 1.5x price band was refused at permit
 *   admission strictly as non-cold `"busy"` (zero vendor calls), and the request stepped across
 *   the band to an eligible higher-priced route (up to 6x Band 0's floor) with `allow_fallbacks`
 *   enabled, omitted `price_overflow`, and no explicit `max_price` or `max_price_multiple`.
 *
 * Kept dependency-free and browser-safe so `@gray/attest`, `@gray/lane-verify`, `@gray/lane-wire`,
 * `@gray/routing`, `workers/gateway`, `workers/console`, and `frontend` share one canonical definition
 * with zero copies.
 */

export const PRICE_OVERFLOW_DISCLOSURE_REASONS = [
  "official_reference_anchor",
  "price_overflow_allowed",
  "capacity_fallback",
] as const;

export type PriceOverflowDisclosureReason = (typeof PRICE_OVERFLOW_DISCLOSURE_REASONS)[number];

const REASON_SET: ReadonlySet<string> = new Set(PRICE_OVERFLOW_DISCLOSURE_REASONS);

/** Whether `value` is a closed price-overflow disclosure reason. */
export function isPriceOverflowDisclosureReason(value: unknown): value is PriceOverflowDisclosureReason {
  return typeof value === "string" && REASON_SET.has(value);
}

/** Smallest valid `price_guard.multiple_bps` (strictly above 1.00x = 10,000 bps). */
export const RECEIPT_PRICE_GUARD_MIN_MULTIPLE_BPS = 10_001n;

const RECEIPT_U64_MAX = 0xffff_ffff_ffff_ffffn;

/**
 * Signed top-level `price_guard` member carried on an entry receipt whenever a request was served
 * above the default 1.5x cross-protocol price floor: the closed reason and the integer ratio in basis
 * points (`bigint` for deterministic RFC 8785 JCS canonicalization, e.g. `24000n` = 2.40x).
 */
export interface ReceiptPriceGuard {
  readonly reason: PriceOverflowDisclosureReason;
  readonly multiple_bps: bigint;
}

/** Whether `value` is a valid top-level signed receipt `price_guard` object. */
export function isReceiptPriceGuard(value: unknown): value is ReceiptPriceGuard {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const keys = Object.keys(value as Record<string, unknown>);
  if (keys.length !== 2 || !keys.includes("reason") || !keys.includes("multiple_bps")) return false;
  const obj = value as Record<string, unknown>;
  if (!isPriceOverflowDisclosureReason(obj.reason)) return false;
  return (
    typeof obj.multiple_bps === "bigint" &&
    obj.multiple_bps >= RECEIPT_PRICE_GUARD_MIN_MULTIPLE_BPS &&
    obj.multiple_bps <= RECEIPT_U64_MAX
  );
}
