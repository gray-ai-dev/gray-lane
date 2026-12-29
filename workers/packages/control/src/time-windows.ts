/**
 * Pure zero-I/O UTC weekly time-of-day pricing schedule evaluation and validation.
 *
 * Semantics (Option A, 2026-12-18):
 * - Every window is specified in UTC by `utc_days` (unique sorted integers `0..6`, `0 = Sunday .. 6 = Saturday`),
 *   inclusive `utc_start_minute` (`0..1439`), and exclusive `utc_end_minute`:
 *   - Same-day (`utc_start_minute < utc_end_minute`, `utc_end_minute` in `1..1440`):
 *     active on each `d` in `utc_days` for UTC minute-of-day `m` in `[utc_start_minute, utc_end_minute)`.
 *   - Midnight-wrap (`utc_start_minute > utc_end_minute`, `utc_end_minute` in `1..1439`):
 *     active on each `d` in `utc_days` for `m` in `[utc_start_minute, 1440)` AND on `(d + 1) % 7` for `m` in `[0, utc_end_minute)`.
 *   - `utc_start_minute === utc_end_minute` is forbidden (use `0..1440` for a full UTC day).
 * - Windows on an offer must be mutually non-overlapping across all 10,080 minutes of a UTC week,
 *   including midnight-wrap spillovers into the following day (`Sat -> Sun` included).
 * - Zero imports so `@gray/control`, `@gray/snapshot`, `gray-gateway`, `gray-console`, `gray-jobs`,
 *   and `frontend` share one canonical schedule engine without pulling `zod` into gateway bundles.
 */

export const MINUTES_PER_DAY = 1440;
export const DAYS_PER_WEEK = 7;
export const MINUTES_PER_WEEK = MINUTES_PER_DAY * DAYS_PER_WEEK; // 10_080
export const MS_PER_MINUTE = 60_000;
export const MAX_OFFER_TIME_WINDOWS = 16;

/** Unix epoch (1970-01-01T00:00:00Z) was Thursday (UTC day 4). */
const EPOCH_UTC_DAY_OFFSET = 4 * MINUTES_PER_DAY;

const DEFAULT_MAX_PRICE_MICROUSD_PER_MILLION = 1_000_000_000_000;
export const MIN_LONG_CONTEXT_THRESHOLD = 1_000;
export const MAX_LONG_CONTEXT_THRESHOLD = 100_000_000;

/** Schedule fields of an `OfferTimeWindow` (snake_case offer JSON shape). */
export interface TimeWindowSchedule {
  readonly utc_days: readonly number[];
  readonly utc_start_minute: number;
  readonly utc_end_minute: number;
}

/** Schedule fields of a `GatewayTimeWindow` (camelCase gateway quote shape). */
export interface GatewayTimeWindowSchedule {
  readonly utcDays: readonly number[];
  readonly utcStartMinute: number;
  readonly utcEndMinute: number;
}

/** Long-context tiered token rates (structurally identical to `OfferLongContextTerms`). */
export interface TimeWindowLongContextRates {
  readonly threshold_input_tokens: number;
  readonly input_microusd_per_million: number;
  readonly output_microusd_per_million: number;
  readonly cache_read_microusd_per_million: number | null;
  readonly cache_write_microusd_per_million: number | null;
  readonly cache_write_1h_microusd_per_million: number | null;
}

/** One UTC weekly time-of-day rate schedule entry on an offer (`OfferTerms.time_windows`). */
export interface OfferTimeWindow extends TimeWindowSchedule {
  readonly input_microusd_per_million: number;
  readonly output_microusd_per_million: number;
  readonly cache_read_microusd_per_million: number | null;
  readonly cache_write_microusd_per_million: number | null;
  readonly cache_write_1h_microusd_per_million: number | null;
  readonly long_context?: TimeWindowLongContextRates | null;
}

/** Minimal structural shape shared by `OfferTerms` and `CatalogTerms` for time-window resolution. */
export interface TimeWindowedOfferTerms {
  readonly input_microusd_per_million: number;
  readonly output_microusd_per_million: number;
  readonly cache_read_microusd_per_million: number | null;
  readonly cache_write_microusd_per_million: number | null;
  readonly cache_write_1h_microusd_per_million: number | null;
  readonly long_context?: TimeWindowLongContextRates | null;
  readonly service_tiers?: Readonly<Partial<Record<string, ServiceTierRawRates | null>>> | null;
  readonly serviceTiers?: Readonly<Partial<Record<string, ResolvedServiceTierRates | null>>> | null;
  readonly time_windows?: readonly OfferTimeWindow[] | null;
}

/** Snake_case native service-tier rates on an offer (`OfferServiceTierTerms`). */
export interface ServiceTierRawRates {
  readonly input_microusd_per_million: number;
  readonly output_microusd_per_million: number;
  readonly cache_read_microusd_per_million: number | null;
  readonly cache_write_microusd_per_million: number | null;
  readonly cache_write_1h_microusd_per_million: number | null;
  readonly long_context?: TimeWindowLongContextRates | null;
}

/** CamelCase native service-tier rates returned by canonical resolvers. */
export interface ResolvedServiceTierRates {
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number | null;
  readonly cacheWrite: number | null;
  readonly cacheWrite1h: number | null;
  readonly longContext: ResolvedLongContextRates | null;
}

/** Token rates resolved from `OfferTerms` at a single pricing instant `atMs`. */
export interface ResolvedOfferTerms {
  readonly input_microusd_per_million: number;
  readonly output_microusd_per_million: number;
  readonly cache_read_microusd_per_million: number | null;
  readonly cache_write_microusd_per_million: number | null;
  readonly cache_write_1h_microusd_per_million: number | null;
  readonly long_context: TimeWindowLongContextRates | null;
  /** Index into `terms.time_windows`, or `-1` when base rates apply. */
  readonly activeWindowIndex: number;
}

/** One rate block of an offer (`-1` for base, `0..n-1` for each time window), for policy & cache checks. */
export interface OfferRateSet {
  readonly windowIndex: number;
  readonly input_microusd_per_million: number;
  readonly output_microusd_per_million: number;
  readonly cache_read_microusd_per_million: number | null;
  readonly cache_write_microusd_per_million: number | null;
  readonly cache_write_1h_microusd_per_million: number | null;
  readonly long_context: TimeWindowLongContextRates | null;
}

/** CamelCase long-context token rates returned by canonical resolvers. */
export interface ResolvedLongContextRates {
  readonly thresholdInputTokens: number;
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number | null;
  readonly cacheWrite: number | null;
  readonly cacheWrite1h: number | null;
}

/** CamelCase token rates resolved from `OfferTerms` at a single pricing instant `atMs`. */
export interface ResolvedTokenRates {
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number | null;
  readonly cacheWrite: number | null;
  readonly cacheWrite1h: number | null;
  readonly longContext: ResolvedLongContextRates | null;
  /** Native service-tier rate tables when valid for this offer (`null` whenever `time_windows` is non-empty). */
  readonly serviceTiers: Readonly<Partial<Record<string, ResolvedServiceTierRates>>> | null;
  readonly activeWindowIndex: number;
}

/** CamelCase rate set for one block of an offer (`-1` base, `0..n-1` each window). */
export interface OfferTokenRateSet {
  readonly windowIndex: number;
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number | null;
  readonly cacheWrite: number | null;
  readonly cacheWrite1h: number | null;
  readonly longContext: ResolvedLongContextRates | null;
}

export interface TimeWindowValidationOptions {
  readonly hasBaseLongContext: boolean;
  readonly maxPriceMicrousdPerMillion?: number;
  readonly minLongContextThreshold?: number;
  readonly maxLongContextThreshold?: number;
}

export type TimeWindowValidationResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: string };

/** Whether `terms` declares at least one time-of-day pricing window. */
export function hasTimeWindowsOfferTerms(terms: { readonly time_windows?: readonly OfferTimeWindow[] | null } | null | undefined): boolean {
  return Array.isArray(terms?.time_windows) && terms.time_windows.length > 0;
}

/** UTC minute of the week (`0..10079`, where `0` is Sunday `00:00` UTC) for Unix milliseconds `atMs`. */
export function utcWeekMinuteOf(atMs: number): number {
  const epochMinute = Math.floor(atMs / MS_PER_MINUTE);
  return (((epochMinute + EPOCH_UTC_DAY_OFFSET) % MINUTES_PER_WEEK) + MINUTES_PER_WEEK) % MINUTES_PER_WEEK;
}

function matchesWindowAt(days: readonly number[], start: number, end: number, day: number, minuteOfDay: number): boolean {
  if (start === end) return false;
  if (start < end) {
    return minuteOfDay >= start && minuteOfDay < end && days.includes(day);
  }
  // Midnight wrap: [start, 1440) on day d, and [0, end) on (d + 1) % 7 (so today's day matches when (day + 6) % 7 is in days).
  if (minuteOfDay >= start && days.includes(day)) return true;
  if (minuteOfDay < end && days.includes((day + 6) % DAYS_PER_WEEK)) return true;
  return false;
}

function activeIndexAtWeekMinute(windows: readonly TimeWindowSchedule[], weekMinute: number): number {
  const day = Math.floor(weekMinute / MINUTES_PER_DAY);
  const minuteOfDay = weekMinute % MINUTES_PER_DAY;
  for (let i = 0; i < windows.length; i++) {
    const w = windows[i]!;
    if (matchesWindowAt(w.utc_days, w.utc_start_minute, w.utc_end_minute, day, minuteOfDay)) return i;
  }
  return -1;
}

/**
 * Index of the active window in `windows` at Unix milliseconds `atMs`, or `-1` when none is active
 * (or when `windows` is absent/empty or `atMs` is non-finite).
 */
export function activeTimeWindowIndex(windows: readonly TimeWindowSchedule[] | null | undefined, atMs: number): number {
  if (!Array.isArray(windows) || windows.length === 0 || !Number.isFinite(atMs)) return -1;
  return activeIndexAtWeekMinute(windows, utcWeekMinuteOf(atMs));
}

/**
 * Index of the active window in camelCase `GatewayTimeWindow` list at Unix milliseconds `atMs`,
 * or `-1` when none is active.
 */
export function activeGatewayTimeWindowIndex(windows: readonly GatewayTimeWindowSchedule[] | null | undefined, atMs: number): number {
  if (!Array.isArray(windows) || windows.length === 0 || !Number.isFinite(atMs)) return -1;
  const weekMinute = utcWeekMinuteOf(atMs);
  const day = Math.floor(weekMinute / MINUTES_PER_DAY);
  const minuteOfDay = weekMinute % MINUTES_PER_DAY;
  for (let i = 0; i < windows.length; i++) {
    const w = windows[i]!;
    if (matchesWindowAt(w.utcDays, w.utcStartMinute, w.utcEndMinute, day, minuteOfDay)) return i;
  }
  return -1;
}

/**
 * Resolves `terms` at the single UTC instant `atMs`: returns the active window's token rates and
 * `long_context` when a window matches, or the offer's base rates (`activeWindowIndex: -1`) otherwise.
 */
export function resolveOfferTermsAt(terms: TimeWindowedOfferTerms, atMs: number): ResolvedOfferTerms {
  const idx = activeTimeWindowIndex(terms.time_windows, atMs);
  if (idx < 0) {
    return {
      input_microusd_per_million: terms.input_microusd_per_million,
      output_microusd_per_million: terms.output_microusd_per_million,
      cache_read_microusd_per_million: terms.cache_read_microusd_per_million,
      cache_write_microusd_per_million: terms.cache_write_microusd_per_million,
      cache_write_1h_microusd_per_million: terms.cache_write_1h_microusd_per_million,
      long_context: terms.long_context ?? null,
      activeWindowIndex: -1,
    };
  }
  const w = terms.time_windows![idx]!;
  return {
    input_microusd_per_million: w.input_microusd_per_million,
    output_microusd_per_million: w.output_microusd_per_million,
    cache_read_microusd_per_million: w.cache_read_microusd_per_million,
    cache_write_microusd_per_million: w.cache_write_microusd_per_million,
    cache_write_1h_microusd_per_million: w.cache_write_1h_microusd_per_million,
    long_context: w.long_context ?? null,
    activeWindowIndex: idx,
  };
}

/**
 * Returns every rate set on `terms` — base first (`windowIndex: -1`), followed by each time window
 * (`windowIndex: 0..n-1`) — so policy max checks and cache-price validators inspect every rate block
 * through one helper without reading raw fields ad hoc.
 */
export function allOfferRateSets(terms: TimeWindowedOfferTerms): readonly OfferRateSet[] {
  const out: OfferRateSet[] = [
    {
      windowIndex: -1,
      input_microusd_per_million: terms.input_microusd_per_million,
      output_microusd_per_million: terms.output_microusd_per_million,
      cache_read_microusd_per_million: terms.cache_read_microusd_per_million,
      cache_write_microusd_per_million: terms.cache_write_microusd_per_million,
      cache_write_1h_microusd_per_million: terms.cache_write_1h_microusd_per_million,
      long_context: terms.long_context ?? null,
    },
  ];
  const windows = terms.time_windows;
  if (Array.isArray(windows)) {
    for (let i = 0; i < windows.length; i++) {
      const w = windows[i]!;
      out.push({
        windowIndex: i,
        input_microusd_per_million: w.input_microusd_per_million,
        output_microusd_per_million: w.output_microusd_per_million,
        cache_read_microusd_per_million: w.cache_read_microusd_per_million,
        cache_write_microusd_per_million: w.cache_write_microusd_per_million,
        cache_write_1h_microusd_per_million: w.cache_write_1h_microusd_per_million,
        long_context: w.long_context ?? null,
      });
    }
  }
  return out;
}

function camelLongContext(lc: TimeWindowLongContextRates | null): ResolvedLongContextRates | null {
  if (lc === null) return null;
  return {
    thresholdInputTokens: lc.threshold_input_tokens,
    input: lc.input_microusd_per_million,
    output: lc.output_microusd_per_million,
    cacheRead: lc.cache_read_microusd_per_million,
    cacheWrite: lc.cache_write_microusd_per_million,
    cacheWrite1h: lc.cache_write_1h_microusd_per_million,
  };
}

function camelTokenRates(r: ServiceTierRawRates): ResolvedServiceTierRates {
  return {
    input: r.input_microusd_per_million,
    output: r.output_microusd_per_million,
    cacheRead: r.cache_read_microusd_per_million,
    cacheWrite: r.cache_write_microusd_per_million,
    cacheWrite1h: r.cache_write_1h_microusd_per_million,
    longContext: camelLongContext(r.long_context ?? null),
  };
}

/**
 * CamelCase native service-tier rate tables for `terms`, returning `null` whenever the offer declares
 * `time_windows` (Option A mutual exclusion: time-windowed offers never expose out-of-window service-tier rates).
 */
export function resolvedServiceTiersOf(
  terms: Pick<TimeWindowedOfferTerms, "time_windows" | "service_tiers" | "serviceTiers">,
): Readonly<Partial<Record<string, ResolvedServiceTierRates>>> | null {
  if (hasTimeWindowsOfferTerms(terms)) return null;
  if (terms.serviceTiers != null) {
    const out: Record<string, ResolvedServiceTierRates> = {};
    for (const [name, tier] of Object.entries(terms.serviceTiers)) {
      if (tier != null) out[name] = tier;
    }
    return Object.keys(out).length > 0 ? out : null;
  }
  const raw = terms.service_tiers;
  if (raw == null) return null;
  const out: Record<string, ResolvedServiceTierRates> = {};
  for (const [name, tier] of Object.entries(raw)) {
    if (tier == null) continue;
    out[name] = camelTokenRates(tier);
  }
  return Object.keys(out).length > 0 ? out : null;
}

/** CamelCase projection of `resolveOfferTermsAt(terms, atMs)` for consumers outside raw-offer codecs. */
export function resolvedTokenRatesAt(terms: TimeWindowedOfferTerms, atMs: number): ResolvedTokenRates {
  const r = resolveOfferTermsAt(terms, atMs);
  return {
    ...camelTokenRates(r),
    serviceTiers: resolvedServiceTiersOf(terms),
    activeWindowIndex: r.activeWindowIndex,
  };
}

/** CamelCase projection of `allOfferRateSets(terms)` for policy/billability checks outside raw-offer codecs. */
export function allOfferTokenRateSets(terms: TimeWindowedOfferTerms): readonly OfferTokenRateSet[] {
  return allOfferRateSets(terms).map((r) => ({
    windowIndex: r.windowIndex,
    ...camelTokenRates(r),
  }));
}

/**
 * Exact next UTC millisecond strictly after `nowMs` (on a whole UTC minute boundary) at which
 * `activeTimeWindowIndex(windows, t)` changes value. Returns `Infinity` when `windows` is absent,
 * empty, non-finite `nowMs`, or when the active window index never changes across the week
 * (e.g. a single window covering all 10,080 minutes).
 */
export function nextTimeWindowTransitionMs(windows: readonly TimeWindowSchedule[] | null | undefined, nowMs: number): number {
  if (!Array.isArray(windows) || windows.length === 0 || !Number.isFinite(nowMs)) return Number.POSITIVE_INFINITY;
  const currentEpochMinute = Math.floor(nowMs / MS_PER_MINUTE);
  const currentWeekMinute = (((currentEpochMinute + EPOCH_UTC_DAY_OFFSET) % MINUTES_PER_WEEK) + MINUTES_PER_WEEK) % MINUTES_PER_WEEK;
  const currentIndex = activeIndexAtWeekMinute(windows, currentWeekMinute);

  let bestDelta = Number.POSITIVE_INFINITY;
  for (const w of windows) {
    const start = w.utc_start_minute;
    const end = w.utc_end_minute;
    if (start === end) continue;
    for (const d of w.utc_days) {
      const startWm = (d * MINUTES_PER_DAY + start) % MINUTES_PER_WEEK;
      const endWm =
        start < end
          ? (d * MINUTES_PER_DAY + end) % MINUTES_PER_WEEK
          : (((d + 1) % DAYS_PER_WEEK) * MINUTES_PER_DAY + end) % MINUTES_PER_WEEK;

      for (const boundary of [startWm, endWm]) {
        const delta = (((boundary - currentWeekMinute) % MINUTES_PER_WEEK) + MINUTES_PER_WEEK) % MINUTES_PER_WEEK;
        if (delta === 0 || delta >= bestDelta) continue;
        if (activeIndexAtWeekMinute(windows, boundary) !== currentIndex) {
          bestDelta = delta;
        }
      }
    }
  }

  return Number.isFinite(bestDelta) ? (currentEpochMinute + bestDelta) * MS_PER_MINUTE : Number.POSITIVE_INFINITY;
}

/**
 * Validates `windows` against all schedule, rate, long-context parity, and weekly non-overlap rules.
 * Empty or null/undefined `windows` is valid (no windows).
 */
export function validateOfferTimeWindows(
  windows: readonly OfferTimeWindow[] | null | undefined,
  options: TimeWindowValidationOptions,
): TimeWindowValidationResult {
  if (windows === null || windows === undefined) return { ok: true };
  if (!Array.isArray(windows)) return { ok: false, reason: "time_windows must be an array" };
  const list: readonly OfferTimeWindow[] = windows;
  if (list.length === 0) return { ok: true };
  if (list.length > MAX_OFFER_TIME_WINDOWS) {
    return { ok: false, reason: `time_windows may declare at most ${MAX_OFFER_TIME_WINDOWS} windows` };
  }

  const maxPrice = options.maxPriceMicrousdPerMillion ?? DEFAULT_MAX_PRICE_MICROUSD_PER_MILLION;
  const minLc = options.minLongContextThreshold ?? MIN_LONG_CONTEXT_THRESHOLD;
  const maxLc = options.maxLongContextThreshold ?? MAX_LONG_CONTEXT_THRESHOLD;
  const validPrice = (r: unknown): r is number => typeof r === "number" && Number.isSafeInteger(r) && r >= 0 && r <= maxPrice;

  // Occupancy bitmap over every UTC minute of the week (0..10079); 0 = free, 1 = occupied.
  const occupied = new Uint8Array(MINUTES_PER_WEEK);

  for (let i = 0; i < list.length; i++) {
    const w = list[i];
    const prefix = `time_windows[${i}]`;
    if (w === null || typeof w !== "object") {
      return { ok: false, reason: `${prefix} must be an object` };
    }

    if (!Array.isArray(w.utc_days) || w.utc_days.length === 0 || w.utc_days.length > DAYS_PER_WEEK) {
      return { ok: false, reason: `${prefix}.utc_days must be a non-empty array of 1..7 UTC weekdays` };
    }
    let prevDay = -1;
    for (const d of w.utc_days) {
      if (typeof d !== "number" || !Number.isSafeInteger(d) || d < 0 || d > 6) {
        return { ok: false, reason: `${prefix}.utc_days entries must be integers in 0..6` };
      }
      if (d <= prevDay) {
        return { ok: false, reason: `${prefix}.utc_days must be unique and sorted in ascending order` };
      }
      prevDay = d;
    }

    const start = w.utc_start_minute;
    const end = w.utc_end_minute;
    if (typeof start !== "number" || !Number.isSafeInteger(start) || start < 0 || start >= MINUTES_PER_DAY) {
      return { ok: false, reason: `${prefix}.utc_start_minute must be an integer in 0..1439` };
    }
    if (typeof end !== "number" || !Number.isSafeInteger(end) || end < 1 || end > MINUTES_PER_DAY) {
      return { ok: false, reason: `${prefix}.utc_end_minute must be an integer in 1..1440` };
    }
    if (start === end) {
      return { ok: false, reason: `${prefix}.utc_start_minute and utc_end_minute must not be equal` };
    }
    if (start > end && end >= MINUTES_PER_DAY) {
      return { ok: false, reason: `${prefix}.utc_end_minute must be in 1..1439 when wrapping past midnight` };
    }

    if (!validPrice(w.input_microusd_per_million)) {
      return { ok: false, reason: `${prefix}.input_microusd_per_million must be an integer in 0..${maxPrice}` };
    }
    if (!validPrice(w.output_microusd_per_million)) {
      return { ok: false, reason: `${prefix}.output_microusd_per_million must be an integer in 0..${maxPrice}` };
    }
    if (w.cache_read_microusd_per_million !== null) {
      if (!validPrice(w.cache_read_microusd_per_million) || w.cache_read_microusd_per_million > w.input_microusd_per_million) {
        return { ok: false, reason: `${prefix}.cache_read_microusd_per_million must be null or <= input_microusd_per_million` };
      }
    }
    if (w.cache_write_microusd_per_million !== null && !validPrice(w.cache_write_microusd_per_million)) {
      return { ok: false, reason: `${prefix}.cache_write_microusd_per_million must be null or an integer in 0..${maxPrice}` };
    }
    if (w.cache_write_1h_microusd_per_million !== null && !validPrice(w.cache_write_1h_microusd_per_million)) {
      return { ok: false, reason: `${prefix}.cache_write_1h_microusd_per_million must be null or an integer in 0..${maxPrice}` };
    }

    const lc = w.long_context ?? null;
    const hasWindowLc = lc !== null;
    if (hasWindowLc !== options.hasBaseLongContext) {
      return {
        ok: false,
        reason: options.hasBaseLongContext
          ? `${prefix}.long_context is required when the offer defines base long_context`
          : `${prefix}.long_context is not allowed when the offer has no base long_context`,
      };
    }
    if (lc !== null) {
      if (typeof lc.threshold_input_tokens !== "number" || !Number.isSafeInteger(lc.threshold_input_tokens) || lc.threshold_input_tokens < minLc || lc.threshold_input_tokens > maxLc) {
        return { ok: false, reason: `${prefix}.long_context.threshold_input_tokens is out of range` };
      }
      if (!validPrice(lc.input_microusd_per_million) || !validPrice(lc.output_microusd_per_million)) {
        return { ok: false, reason: `${prefix}.long_context input/output rates are out of range` };
      }
      if (lc.cache_read_microusd_per_million !== null && (!validPrice(lc.cache_read_microusd_per_million) || lc.cache_read_microusd_per_million > lc.input_microusd_per_million)) {
        return { ok: false, reason: `${prefix}.long_context.cache_read_microusd_per_million must be null or <= input_microusd_per_million` };
      }
      if (lc.cache_write_microusd_per_million !== null && !validPrice(lc.cache_write_microusd_per_million)) {
        return { ok: false, reason: `${prefix}.long_context.cache_write_microusd_per_million is out of range` };
      }
      if (lc.cache_write_1h_microusd_per_million !== null && !validPrice(lc.cache_write_1h_microusd_per_million)) {
        return { ok: false, reason: `${prefix}.long_context.cache_write_1h_microusd_per_million is out of range` };
      }
    }

    // Check overlap across all 10,080 minutes of a UTC week (including midnight wrap spillovers).
    for (const d of w.utc_days) {
      if (start < end) {
        const base = d * MINUTES_PER_DAY;
        for (let m = start; m < end; m++) {
          const idx = base + m;
          if (occupied[idx] !== 0) {
            return { ok: false, reason: `${prefix} overlaps another time window in the UTC weekly schedule` };
          }
          occupied[idx] = 1;
        }
      } else {
        const baseDay = d * MINUTES_PER_DAY;
        for (let m = start; m < MINUTES_PER_DAY; m++) {
          const idx = baseDay + m;
          if (occupied[idx] !== 0) {
            return { ok: false, reason: `${prefix} overlaps another time window in the UTC weekly schedule` };
          }
          occupied[idx] = 1;
        }
        const nextDayBase = ((d + 1) % DAYS_PER_WEEK) * MINUTES_PER_DAY;
        for (let m = 0; m < end; m++) {
          const idx = nextDayBase + m;
          if (occupied[idx] !== 0) {
            return { ok: false, reason: `${prefix} overlaps another time window across midnight in the UTC weekly schedule` };
          }
          occupied[idx] = 1;
        }
      }
    }
  }

  return { ok: true };
}
