/**
 * Pure zero-I/O UTC weekly time-of-day pricing schedule engine for `@gray/snapshot`.
 *
 * Delegates all weekly schedule math to `@gray/control/time-windows` (zero-dependency pure module)
 * so `@gray/control/catalog`, `@gray/snapshot`, `gray-gateway`, `gray-console`, and `gray-jobs`
 * share a single canonical owner without circular package dependencies.
 */
import {
  validateOfferTimeWindows as validateSchedule,
  type OfferTimeWindow,
  type TimeWindowValidationOptions,
  type TimeWindowValidationResult,
} from "@gray/control/time-windows";
import { MAX_LONG_CONTEXT_THRESHOLD, MIN_LONG_CONTEXT_THRESHOLD } from "./long-context-bounds.ts";

export {
  DAYS_PER_WEEK,
  MAX_OFFER_TIME_WINDOWS,
  MINUTES_PER_DAY,
  MINUTES_PER_WEEK,
  MS_PER_MINUTE,
  activeGatewayTimeWindowIndex,
  activeTimeWindowIndex,
  allOfferRateSets,
  allOfferTokenRateSets,
  hasTimeWindowsOfferTerms,
  nextTimeWindowTransitionMs,
  resolveOfferTermsAt,
  resolvedTokenRatesAt,
  utcWeekMinuteOf,
  type GatewayTimeWindowSchedule,
  type OfferRateSet,
  type OfferTimeWindow,
  type OfferTokenRateSet,
  type ResolvedLongContextRates,
  type ResolvedOfferTerms,
  type ResolvedTokenRates,
  type TimeWindowLongContextRates,
  type TimeWindowSchedule,
  type TimeWindowValidationOptions,
  type TimeWindowValidationResult,
  type TimeWindowedOfferTerms,
} from "@gray/control/time-windows";

const SNAPSHOT_MAX_PRICE_MICROUSD_PER_MILLION = 1_000_000_000_000;

/**
 * Validates `windows` against schedule bounds, unique sorted `utc_days`, max count (<= 16),
 * weekly non-overlap across all 10,080 UTC minutes (including midnight-wrap spillovers),
 * `long_context` presence parity with the offer's base `long_context`, and valid integer micro-USD rates.
 */
export function validateOfferTimeWindows(
  windows: readonly OfferTimeWindow[] | null | undefined,
  options: Pick<TimeWindowValidationOptions, "hasBaseLongContext">,
): TimeWindowValidationResult {
  return validateSchedule(windows, {
    hasBaseLongContext: options.hasBaseLongContext,
    maxPriceMicrousdPerMillion: SNAPSHOT_MAX_PRICE_MICROUSD_PER_MILLION,
    minLongContextThreshold: MIN_LONG_CONTEXT_THRESHOLD,
    maxLongContextThreshold: MAX_LONG_CONTEXT_THRESHOLD,
  });
}
