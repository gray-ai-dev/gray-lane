/**
 * Pure functional rolling-window detector for sustained provider quota-cap saturation on a route.
 *
 * Tracks five independent saturation signals on a single route (`EndpointRootCore`) over a 5-minute
 * rolling window of 1-minute buckets (`QUOTA_SATURATION_BUCKETS = 5`, zero I/O, explicit clock):
 * - `concurrent`: genuine `max_concurrency` permit exhaustion (denials while the route's full
 *   concurrency cap is granted and no idle permits can be recalled), requiring at least 5 denials,
 *   >= 10% share of permit demand, and >= 2 minutes elapsed span across the window.
 * - `rpm`: dialed requests per minute reaching >= 85% of the offer's configured `requests_per_minute`
 *   in at least 2 distinct 1-minute buckets within the 5-minute window.
 * - `tpm`: consumed tokens per minute (`input_tokens + output_tokens`) reaching >= 85% of the offer's
 *   configured `tokens_per_minute` in at least 2 distinct 1-minute buckets within the 5-minute window.
 * - `upstream_429`: upstream rate-limit (`rate_limited` / HTTP 429) outcomes reaching at least 5
 *   occurrences, >= 10% share of dialed attempts, and >= 2 minutes elapsed span across the window.
 * - `pacing_declined`: egress-proven relay pacing declines (`relay_pacing_declined`) reaching at least
 *   5 occurrences, >= 10% share of relay attempts, and >= 2 minutes elapsed span across the window.
 *
 * Persistence invariant: `EndpointRootCore` persists `snapshot(now)` on `RootDurable.quotaBuckets`
 * only on pressure-state transitions (entering/leaving pressure, or first >= 85% cap-hit escalation
 * within a minute) and minute-bucket boundaries, keeping healthy low-utilization routes at zero SQLite
 * writes and bounding active-pressure persistence to at most once per minute during steady reporting.
 */

export const PROVIDER_QUOTA_LIMIT_KINDS = ["concurrent", "rpm", "tpm", "upstream_429", "pacing_declined"] as const;
export type ProviderQuotaLimitKind = (typeof PROVIDER_QUOTA_LIMIT_KINDS)[number];

/** Provider offer RPM/TPM limits propagated from snapshot configuration to `EndpointRootDO`. */
export interface ConfiguredQuotaLimits {
  readonly requestsPerMinute: number | null;
  readonly tokensPerMinute: number | null;
}

/** Rolling 1-minute bucket width (ms) for provider quota saturation monitoring. */
export const QUOTA_SATURATION_BUCKET_MS = 60_000;
/** Number of 1-minute buckets in the rolling quota saturation window (5 minutes). */
export const QUOTA_SATURATION_BUCKETS = 5;
/** Full rolling window length (ms) covered by `QuotaSaturationWindow` (5 minutes). */
export const QUOTA_SATURATION_WINDOW_MS = QUOTA_SATURATION_BUCKETS * QUOTA_SATURATION_BUCKET_MS;
/** Minimum elapsed span (ms) between earliest and latest saturation event (2 minutes) to filter bursts. */
export const QUOTA_SATURATION_MIN_SPAN_MS = 2 * QUOTA_SATURATION_BUCKET_MS;
/** Minimum upstream `rate_limited` (HTTP 429) outcomes in the 5-minute window before alerting. */
export const QUOTA_SATURATION_MIN_RATE_LIMITED = 5;
/** Minimum genuinely concurrency-exhausted permit denials in the 5-minute window before alerting. */
export const QUOTA_SATURATION_MIN_CONCURRENT_DENIED = 5;
/** Minimum egress-proven relay pacing declines in the 5-minute window before alerting. */
export const QUOTA_SATURATION_MIN_PACING_DECLINED = 5;
/** Exact integer share threshold (1 / 10 = 10%) for `concurrent`, `upstream_429`, and `pacing_declined` saturation. */
export const QUOTA_SATURATION_SHARE_NUM = 1;
export const QUOTA_SATURATION_SHARE_DEN = 10;
/** Exact integer utilization threshold (17 / 20 = 85%) for per-minute `rpm` and `tpm` cap saturation. */
export const QUOTA_SATURATION_CAP_PCT_NUM = 17;
export const QUOTA_SATURATION_CAP_PCT_DEN = 20;
/** Exact integer persistence-arm threshold (1 / 2 = 50%) so approaching-cap buckets survive DO eviction. */
export const QUOTA_SATURATION_PERSIST_PCT_NUM = 1;
export const QUOTA_SATURATION_PERSIST_PCT_DEN = 2;
/** Minimum distinct 1-minute buckets in the 5-minute window reaching >= 85% of configured RPM/TPM cap. */
export const QUOTA_SATURATION_CAP_MIN_MINUTES = 2;

/** Structured saturation alert produced by `QuotaSaturationWindow.record` and emitted by `EndpointRootDO`. */
export interface QuotaSaturationAlert {
  readonly limitKind: ProviderQuotaLimitKind;
  /** Observed count in the alert dimension: window denials (`concurrent`), peak saturated minute rate (`rpm`/`tpm`), window 429 count (`upstream_429`), or window pacing declines (`pacing_declined`). */
  readonly observed: number;
  /** Configured limit for this dimension (`maxConcurrency`, `requestsPerMinute`, `tokensPerMinute`), or `null` for `upstream_429` and `pacing_declined`. */
  readonly limit: number | null;
  /** Window denominator or aggregate total (permit demand, window dialed attempts, window tokens, or window relay attempts). */
  readonly totalSamples: number;
  /** Distinct 1-minute buckets in the window showing saturation for this dimension. */
  readonly saturatedMinutes: number;
  /** Elapsed span (ms) across saturation evidence in the window. */
  readonly windowSpanMs: number;
  /** Rolling window duration (ms). */
  readonly windowMs: number;
}

/** Compact JSON-safe bucket persisted in `RootDurable.quotaBuckets` only while quota pressure is active. */
export interface QuotaBucketDurable {
  readonly minute: number;
  readonly dialed: number;
  readonly tokens: number;
  readonly rateLimited: number;
  readonly firstRateLimitedAtMs?: number;
  readonly lastRateLimitedAtMs?: number;
  readonly concurrentDenied: number;
  readonly permitDemand: number;
  readonly firstConcurrentAtMs?: number;
  readonly lastConcurrentAtMs?: number;
  readonly pacingDeclined?: number;
  readonly pacingAttempts?: number;
  readonly firstPacingAtMs?: number;
  readonly lastPacingAtMs?: number;
}

/** One additive sample fed into `QuotaSaturationWindow.record` from a shard report or probe result. */
export interface QuotaSaturationSample {
  /** Dialed attempts sent to upstream (feeds `rpm` numerator and `upstream_429` denominator). */
  readonly dialed: number;
  /** Total tokens (`input_tokens + output_tokens`) consumed by upstream responses (feeds `tpm`). */
  readonly tokens: number;
  /** Upstream HTTP 429 / `rate_limited` supplier failures. */
  readonly rateLimited: number;
  /** Genuine concurrency-cap permit denials (excluding cold-start borrows, recalls, and warmup caps). */
  readonly concurrentDenied: number;
  /** Total permit demand (`issued + concurrentDenied`, feeds `concurrent` denominator). */
  readonly permitDemand: number;
  /** Egress-proven relay pacing declines (`relay_pacing_declined`, feeds `pacing_declined` numerator). */
  readonly pacingDeclined?: number;
  /** Total relay attempts (`dialed + declined + pacing`, feeds `pacing_declined` denominator). */
  readonly pacingAttempts?: number;
  /** Configured `max_concurrency` of the route. */
  readonly maxConcurrency: number;
  /** Configured provider offer RPM/TPM limits, if any. */
  readonly limits: ConfiguredQuotaLimits | null;
}

interface QuotaBucket {
  minute: number;
  dialed: number;
  tokens: number;
  rateLimited: number;
  firstRateLimitedAtMs: number;
  lastRateLimitedAtMs: number;
  concurrentDenied: number;
  permitDemand: number;
  firstConcurrentAtMs: number;
  lastConcurrentAtMs: number;
  pacingDeclined: number;
  pacingAttempts: number;
  firstPacingAtMs: number;
  lastPacingAtMs: number;
}

/** Pure integer predicate for sustained `concurrent` permit exhaustion (zero floating-point drift). */
export function evaluateConcurrentSaturation(denied: number, totalPermitDemand: number, spanMs: number): boolean {
  return (
    Number.isFinite(denied) &&
    Number.isFinite(totalPermitDemand) &&
    Number.isFinite(spanMs) &&
    denied >= QUOTA_SATURATION_MIN_CONCURRENT_DENIED &&
    totalPermitDemand >= denied &&
    spanMs >= QUOTA_SATURATION_MIN_SPAN_MS &&
    denied * QUOTA_SATURATION_SHARE_DEN >= totalPermitDemand * QUOTA_SATURATION_SHARE_NUM
  );
}

/** Pure integer predicate for sustained upstream HTTP `429` (`rate_limited`) saturation. */
export function evaluateUpstream429Saturation(rateLimited: number, totalDialed: number, spanMs: number): boolean {
  return (
    Number.isFinite(rateLimited) &&
    Number.isFinite(totalDialed) &&
    Number.isFinite(spanMs) &&
    rateLimited >= QUOTA_SATURATION_MIN_RATE_LIMITED &&
    totalDialed >= rateLimited &&
    spanMs >= QUOTA_SATURATION_MIN_SPAN_MS &&
    rateLimited * QUOTA_SATURATION_SHARE_DEN >= totalDialed * QUOTA_SATURATION_SHARE_NUM
  );
}

/** Pure integer predicate for sustained relay `pacing_declined` saturation. */
export function evaluatePacingDeclinedSaturation(pacingDeclined: number, totalAttempts: number, spanMs: number): boolean {
  return (
    Number.isFinite(pacingDeclined) &&
    Number.isFinite(totalAttempts) &&
    Number.isFinite(spanMs) &&
    pacingDeclined >= QUOTA_SATURATION_MIN_PACING_DECLINED &&
    totalAttempts >= pacingDeclined &&
    spanMs >= QUOTA_SATURATION_MIN_SPAN_MS &&
    pacingDeclined * QUOTA_SATURATION_SHARE_DEN >= totalAttempts * QUOTA_SATURATION_SHARE_NUM
  );
}

/** Pure integer predicate: true iff `observed` reaches >= 85% of positive configured per-minute `limit`. */
export function evaluateMinuteCapHit(observed: number, limit: number | null | undefined): boolean {
  if (limit == null || !Number.isSafeInteger(limit) || limit <= 0) return false;
  if (!Number.isFinite(observed) || observed <= 0) return false;
  return observed * QUOTA_SATURATION_CAP_PCT_DEN >= limit * QUOTA_SATURATION_CAP_PCT_NUM;
}

/** Pure predicate: true iff at least `QUOTA_SATURATION_CAP_MIN_MINUTES` distinct minutes hit the cap in-window. */
export function evaluateSustainedCapSaturation(saturatedMinutes: number): boolean {
  return Number.isSafeInteger(saturatedMinutes) && saturatedMinutes >= QUOTA_SATURATION_CAP_MIN_MINUTES;
}

function reachesPersistPressure(observed: number, limit: number | null | undefined): boolean {
  if (limit == null || !Number.isSafeInteger(limit) || limit <= 0) return false;
  if (!Number.isFinite(observed) || observed <= 0) return false;
  return observed * QUOTA_SATURATION_PERSIST_PCT_DEN >= limit * QUOTA_SATURATION_PERSIST_PCT_NUM;
}

/** Validates optional `ConfiguredQuotaLimits` on `ConfigureInput` or persisted `RootDurable`. */
export function validConfiguredQuotaLimits(value: unknown): value is ConfiguredQuotaLimits {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const o = value as Record<string, unknown>;
  const rpm = o.requestsPerMinute;
  const tpm = o.tokensPerMinute;
  const validRpm = rpm === null || (typeof rpm === "number" && Number.isSafeInteger(rpm) && rpm >= 1 && rpm <= 10_000_000);
  const validTpm = tpm === null || (typeof tpm === "number" && Number.isSafeInteger(tpm) && tpm >= 1 && tpm <= 1_000_000_000_000);
  return validRpm && validTpm;
}

/** Structural equality for optional `ConfiguredQuotaLimits`. */
export function sameConfiguredQuotaLimits(a: ConfiguredQuotaLimits | undefined, b: ConfiguredQuotaLimits | undefined): boolean {
  if (a === undefined && b === undefined) return true;
  if (a === undefined || b === undefined) return false;
  return a.requestsPerMinute === b.requestsPerMinute && a.tokensPerMinute === b.tokensPerMinute;
}

function emptyBucket(): QuotaBucket {
  return {
    minute: Number.NEGATIVE_INFINITY,
    dialed: 0,
    tokens: 0,
    rateLimited: 0,
    firstRateLimitedAtMs: Number.POSITIVE_INFINITY,
    lastRateLimitedAtMs: Number.NEGATIVE_INFINITY,
    concurrentDenied: 0,
    permitDemand: 0,
    firstConcurrentAtMs: Number.POSITIVE_INFINITY,
    lastConcurrentAtMs: Number.NEGATIVE_INFINITY,
    pacingDeclined: 0,
    pacingAttempts: 0,
    firstPacingAtMs: Number.POSITIVE_INFINITY,
    lastPacingAtMs: Number.NEGATIVE_INFINITY,
  };
}

function nonNegInt(v: number): number {
  return Number.isFinite(v) && v > 0 ? Math.trunc(v) : 0;
}

function safeAdd(a: number, b: number): number {
  const sum = a + b;
  return sum > Number.MAX_SAFE_INTEGER ? Number.MAX_SAFE_INTEGER : sum;
}

/**
 * Fixed-size 5-slot 1-minute ring buffer tracking sustained provider quota-cap saturation across all
 * five dimensions (`concurrent`, `rpm`, `tpm`, `upstream_429`, `pacing_declined`).
 */
export class QuotaSaturationWindow {
  private readonly buckets: QuotaBucket[];

  constructor() {
    this.buckets = Array.from({ length: QUOTA_SATURATION_BUCKETS }, emptyBucket);
  }

  clear(): void {
    for (let i = 0; i < QUOTA_SATURATION_BUCKETS; i += 1) {
      this.buckets[i] = emptyBucket();
    }
  }

  restore(buckets: readonly QuotaBucketDurable[] | undefined, now: number): void {
    this.clear();
    if (!Array.isArray(buckets) || buckets.length === 0 || !Number.isFinite(now)) return;
    const minute = Math.floor(now / QUOTA_SATURATION_BUCKET_MS);
    const minMinute = minute - QUOTA_SATURATION_BUCKETS;
    for (const raw of buckets) {
      if (
        raw === null ||
        typeof raw !== "object" ||
        !Number.isSafeInteger(raw.minute) ||
        !Number.isSafeInteger(raw.dialed) ||
        !Number.isSafeInteger(raw.tokens) ||
        !Number.isSafeInteger(raw.rateLimited) ||
        !Number.isSafeInteger(raw.concurrentDenied) ||
        !Number.isSafeInteger(raw.permitDemand) ||
        raw.dialed < 0 ||
        raw.tokens < 0 ||
        raw.rateLimited < 0 ||
        raw.rateLimited > raw.dialed ||
        raw.concurrentDenied < 0 ||
        raw.permitDemand < raw.concurrentDenied ||
        raw.minute <= minMinute ||
        raw.minute > minute
      ) {
        continue;
      }
      // Backwards-compatible with pre-deploy persisted `RootDurable.quotaBuckets` where pacing fields are absent.
      const pacingDeclined = raw.pacingDeclined === undefined ? 0 : raw.pacingDeclined;
      const pacingAttempts = raw.pacingAttempts === undefined ? 0 : raw.pacingAttempts;
      if (
        !Number.isSafeInteger(pacingDeclined) ||
        !Number.isSafeInteger(pacingAttempts) ||
        pacingDeclined < 0 ||
        pacingAttempts < pacingDeclined
      ) {
        continue;
      }
      const slotIdx = ((raw.minute % QUOTA_SATURATION_BUCKETS) + QUOTA_SATURATION_BUCKETS) % QUOTA_SATURATION_BUCKETS;
      const slot = this.buckets[slotIdx]!;
      const hasRateTs = raw.rateLimited > 0 && Number.isFinite(raw.firstRateLimitedAtMs) && Number.isFinite(raw.lastRateLimitedAtMs);
      const hasConcTs = raw.concurrentDenied > 0 && Number.isFinite(raw.firstConcurrentAtMs) && Number.isFinite(raw.lastConcurrentAtMs);
      const hasPacingTs = pacingDeclined > 0 && Number.isFinite(raw.firstPacingAtMs) && Number.isFinite(raw.lastPacingAtMs);
      slot.minute = raw.minute;
      slot.dialed = raw.dialed;
      slot.tokens = raw.tokens;
      slot.rateLimited = raw.rateLimited;
      slot.firstRateLimitedAtMs = hasRateTs ? raw.firstRateLimitedAtMs! : Number.POSITIVE_INFINITY;
      slot.lastRateLimitedAtMs = hasRateTs ? raw.lastRateLimitedAtMs! : Number.NEGATIVE_INFINITY;
      slot.concurrentDenied = raw.concurrentDenied;
      slot.permitDemand = raw.permitDemand;
      slot.firstConcurrentAtMs = hasConcTs ? raw.firstConcurrentAtMs! : Number.POSITIVE_INFINITY;
      slot.lastConcurrentAtMs = hasConcTs ? raw.lastConcurrentAtMs! : Number.NEGATIVE_INFINITY;
      slot.pacingDeclined = pacingDeclined;
      slot.pacingAttempts = pacingAttempts;
      slot.firstPacingAtMs = hasPacingTs ? raw.firstPacingAtMs! : Number.POSITIVE_INFINITY;
      slot.lastPacingAtMs = hasPacingTs ? raw.lastPacingAtMs! : Number.NEGATIVE_INFINITY;
    }
  }

  snapshot(now: number): readonly QuotaBucketDurable[] {
    if (!Number.isFinite(now)) return [];
    const minute = Math.floor(now / QUOTA_SATURATION_BUCKET_MS);
    const minMinute = minute - QUOTA_SATURATION_BUCKETS;
    const out: QuotaBucketDurable[] = [];
    for (let i = 0; i < QUOTA_SATURATION_BUCKETS; i += 1) {
      const b = this.buckets[i]!;
      if (b.minute <= minMinute || b.minute > minute) continue;
      if (
        b.dialed === 0 &&
        b.tokens === 0 &&
        b.rateLimited === 0 &&
        b.concurrentDenied === 0 &&
        b.permitDemand === 0 &&
        b.pacingDeclined === 0 &&
        b.pacingAttempts === 0
      ) {
        continue;
      }
      const hasRateTs = b.rateLimited > 0 && Number.isFinite(b.firstRateLimitedAtMs) && Number.isFinite(b.lastRateLimitedAtMs);
      const hasConcTs = b.concurrentDenied > 0 && Number.isFinite(b.firstConcurrentAtMs) && Number.isFinite(b.lastConcurrentAtMs);
      const hasPacingTs = b.pacingDeclined > 0 && Number.isFinite(b.firstPacingAtMs) && Number.isFinite(b.lastPacingAtMs);
      out.push({
        minute: b.minute,
        dialed: b.dialed,
        tokens: b.tokens,
        rateLimited: b.rateLimited,
        ...(hasRateTs ? { firstRateLimitedAtMs: b.firstRateLimitedAtMs, lastRateLimitedAtMs: b.lastRateLimitedAtMs } : {}),
        concurrentDenied: b.concurrentDenied,
        permitDemand: b.permitDemand,
        ...(hasConcTs ? { firstConcurrentAtMs: b.firstConcurrentAtMs, lastConcurrentAtMs: b.lastConcurrentAtMs } : {}),
        ...(b.pacingDeclined > 0 || b.pacingAttempts > 0 ? { pacingDeclined: b.pacingDeclined, pacingAttempts: b.pacingAttempts } : {}),
        ...(hasPacingTs ? { firstPacingAtMs: b.firstPacingAtMs, lastPacingAtMs: b.lastPacingAtMs } : {}),
      });
    }
    out.sort((a, b) => a.minute - b.minute);
    return out;
  }

  /** True when any unexpired bucket holds active saturation pressure that should survive DO eviction. */
  hasPressure(now: number, limits: ConfiguredQuotaLimits | null): boolean {
    if (!Number.isFinite(now)) return false;
    const minute = Math.floor(now / QUOTA_SATURATION_BUCKET_MS);
    const minMinute = minute - QUOTA_SATURATION_BUCKETS;
    for (let i = 0; i < QUOTA_SATURATION_BUCKETS; i += 1) {
      const b = this.buckets[i]!;
      if (b.minute <= minMinute || b.minute > minute) continue;
      if (b.rateLimited > 0 || b.concurrentDenied > 0 || b.pacingDeclined > 0) return true;
      if (limits !== null && (reachesPersistPressure(b.dialed, limits.requestsPerMinute) || reachesPersistPressure(b.tokens, limits.tokensPerMinute))) {
        return true;
      }
    }
    return false;
  }

  /** True when the current 1-minute bucket has reached >= 85% of a configured RPM or TPM cap. */
  currentMinuteCapHit(now: number, limits: ConfiguredQuotaLimits | null): boolean {
    if (limits === null || !Number.isFinite(now)) return false;
    const minute = Math.floor(now / QUOTA_SATURATION_BUCKET_MS);
    const slotIdx = ((minute % QUOTA_SATURATION_BUCKETS) + QUOTA_SATURATION_BUCKETS) % QUOTA_SATURATION_BUCKETS;
    const slot = this.buckets[slotIdx]!;
    if (slot.minute !== minute) return false;
    return evaluateMinuteCapHit(slot.dialed, limits.requestsPerMinute) || evaluateMinuteCapHit(slot.tokens, limits.tokensPerMinute);
  }

  /**
   * Records one additive report/probe sample at `now` and returns every `QuotaSaturationAlert` whose
   * dimension both received new activity in this sample and crosses its sustained saturation threshold.
   */
  record(now: number, sample: QuotaSaturationSample): readonly QuotaSaturationAlert[] {
    if (!Number.isFinite(now)) return [];
    const rateLimited = nonNegInt(sample.rateLimited);
    const dialed = Math.max(nonNegInt(sample.dialed), rateLimited);
    const tokens = nonNegInt(sample.tokens);
    const concurrentDenied = nonNegInt(sample.concurrentDenied);
    const permitDemand = Math.max(nonNegInt(sample.permitDemand), concurrentDenied);
    const pacingDeclined = nonNegInt(sample.pacingDeclined ?? 0);
    const pacingAttempts = Math.max(nonNegInt(sample.pacingAttempts ?? 0), pacingDeclined);
    if (
      dialed === 0 &&
      tokens === 0 &&
      rateLimited === 0 &&
      concurrentDenied === 0 &&
      permitDemand === 0 &&
      pacingDeclined === 0 &&
      pacingAttempts === 0
    ) {
      return [];
    }

    const minute = Math.floor(now / QUOTA_SATURATION_BUCKET_MS);
    const slotIdx = ((minute % QUOTA_SATURATION_BUCKETS) + QUOTA_SATURATION_BUCKETS) % QUOTA_SATURATION_BUCKETS;
    const slot = this.buckets[slotIdx]!;
    if (slot.minute !== minute) {
      slot.minute = minute;
      slot.dialed = dialed;
      slot.tokens = tokens;
      slot.rateLimited = rateLimited;
      slot.firstRateLimitedAtMs = rateLimited > 0 ? now : Number.POSITIVE_INFINITY;
      slot.lastRateLimitedAtMs = rateLimited > 0 ? now : Number.NEGATIVE_INFINITY;
      slot.concurrentDenied = concurrentDenied;
      slot.permitDemand = permitDemand;
      slot.firstConcurrentAtMs = concurrentDenied > 0 ? now : Number.POSITIVE_INFINITY;
      slot.lastConcurrentAtMs = concurrentDenied > 0 ? now : Number.NEGATIVE_INFINITY;
      slot.pacingDeclined = pacingDeclined;
      slot.pacingAttempts = pacingAttempts;
      slot.firstPacingAtMs = pacingDeclined > 0 ? now : Number.POSITIVE_INFINITY;
      slot.lastPacingAtMs = pacingDeclined > 0 ? now : Number.NEGATIVE_INFINITY;
    } else {
      slot.dialed = safeAdd(slot.dialed, dialed);
      slot.tokens = safeAdd(slot.tokens, tokens);
      slot.rateLimited = safeAdd(slot.rateLimited, rateLimited);
      if (rateLimited > 0) {
        if (now < slot.firstRateLimitedAtMs) slot.firstRateLimitedAtMs = now;
        if (now > slot.lastRateLimitedAtMs) slot.lastRateLimitedAtMs = now;
      }
      slot.concurrentDenied = safeAdd(slot.concurrentDenied, concurrentDenied);
      slot.permitDemand = safeAdd(slot.permitDemand, permitDemand);
      if (concurrentDenied > 0) {
        if (now < slot.firstConcurrentAtMs) slot.firstConcurrentAtMs = now;
        if (now > slot.lastConcurrentAtMs) slot.lastConcurrentAtMs = now;
      }
      slot.pacingDeclined = safeAdd(slot.pacingDeclined, pacingDeclined);
      slot.pacingAttempts = safeAdd(slot.pacingAttempts, pacingAttempts);
      if (pacingDeclined > 0) {
        if (now < slot.firstPacingAtMs) slot.firstPacingAtMs = now;
        if (now > slot.lastPacingAtMs) slot.lastPacingAtMs = now;
      }
    }

    const rpmLimit = sample.limits?.requestsPerMinute ?? null;
    const tpmLimit = sample.limits?.tokensPerMinute ?? null;
    const checkConcurrent = concurrentDenied > 0;
    const check429 = rateLimited > 0;
    const checkRpm = dialed > 0 && rpmLimit !== null && rpmLimit > 0;
    const checkTpm = tokens > 0 && tpmLimit !== null && tpmLimit > 0;
    const checkPacing = pacingDeclined > 0;
    if (!checkConcurrent && !check429 && !checkRpm && !checkTpm && !checkPacing) return [];

    const minMinute = minute - QUOTA_SATURATION_BUCKETS;
    let sumDialed = 0;
    let sumTokens = 0;
    let sumRateLimited = 0;
    let rateMinutes = 0;
    let earliestRate = Number.POSITIVE_INFINITY;
    let latestRate = Number.NEGATIVE_INFINITY;

    let sumConcurrentDenied = 0;
    let sumPermitDemand = 0;
    let concurrentMinutes = 0;
    let earliestConcurrent = Number.POSITIVE_INFINITY;
    let latestConcurrent = Number.NEGATIVE_INFINITY;

    let rpmSatMinutes = 0;
    let rpmPeak = 0;
    let earliestRpmMin = Number.POSITIVE_INFINITY;
    let latestRpmMin = Number.NEGATIVE_INFINITY;

    let tpmSatMinutes = 0;
    let tpmPeak = 0;
    let earliestTpmMin = Number.POSITIVE_INFINITY;
    let latestTpmMin = Number.NEGATIVE_INFINITY;

    let sumPacingDeclined = 0;
    let sumPacingAttempts = 0;
    let pacingMinutes = 0;
    let earliestPacing = Number.POSITIVE_INFINITY;
    let latestPacing = Number.NEGATIVE_INFINITY;

    for (let i = 0; i < QUOTA_SATURATION_BUCKETS; i += 1) {
      const b = this.buckets[i]!;
      if (b.minute <= minMinute || b.minute > minute) continue;
      sumDialed = safeAdd(sumDialed, b.dialed);
      sumTokens = safeAdd(sumTokens, b.tokens);
      sumRateLimited = safeAdd(sumRateLimited, b.rateLimited);
      if (b.rateLimited > 0) {
        rateMinutes += 1;
        if (b.firstRateLimitedAtMs < earliestRate) earliestRate = b.firstRateLimitedAtMs;
        if (b.lastRateLimitedAtMs > latestRate) latestRate = b.lastRateLimitedAtMs;
      }
      sumConcurrentDenied = safeAdd(sumConcurrentDenied, b.concurrentDenied);
      sumPermitDemand = safeAdd(sumPermitDemand, b.permitDemand);
      if (b.concurrentDenied > 0) {
        concurrentMinutes += 1;
        if (b.firstConcurrentAtMs < earliestConcurrent) earliestConcurrent = b.firstConcurrentAtMs;
        if (b.lastConcurrentAtMs > latestConcurrent) latestConcurrent = b.lastConcurrentAtMs;
      }
      if (checkRpm && evaluateMinuteCapHit(b.dialed, rpmLimit)) {
        rpmSatMinutes += 1;
        if (b.dialed > rpmPeak) rpmPeak = b.dialed;
        if (b.minute < earliestRpmMin) earliestRpmMin = b.minute;
        if (b.minute > latestRpmMin) latestRpmMin = b.minute;
      }
      if (checkTpm && evaluateMinuteCapHit(b.tokens, tpmLimit)) {
        tpmSatMinutes += 1;
        if (b.tokens > tpmPeak) tpmPeak = b.tokens;
        if (b.minute < earliestTpmMin) earliestTpmMin = b.minute;
        if (b.minute > latestTpmMin) latestTpmMin = b.minute;
      }
      sumPacingDeclined = safeAdd(sumPacingDeclined, b.pacingDeclined);
      sumPacingAttempts = safeAdd(sumPacingAttempts, b.pacingAttempts);
      if (b.pacingDeclined > 0) {
        pacingMinutes += 1;
        if (b.firstPacingAtMs < earliestPacing) earliestPacing = b.firstPacingAtMs;
        if (b.lastPacingAtMs > latestPacing) latestPacing = b.lastPacingAtMs;
      }
    }

    const alerts: QuotaSaturationAlert[] = [];
    if (checkConcurrent) {
      const spanMs = earliestConcurrent <= latestConcurrent ? latestConcurrent - earliestConcurrent : 0;
      if (evaluateConcurrentSaturation(sumConcurrentDenied, sumPermitDemand, spanMs)) {
        alerts.push({
          limitKind: "concurrent",
          observed: sumConcurrentDenied,
          limit: sample.maxConcurrency > 0 ? sample.maxConcurrency : null,
          totalSamples: sumPermitDemand,
          saturatedMinutes: concurrentMinutes,
          windowSpanMs: spanMs,
          windowMs: QUOTA_SATURATION_WINDOW_MS,
        });
      }
    }
    if (checkRpm && evaluateMinuteCapHit(slot.dialed, rpmLimit) && evaluateSustainedCapSaturation(rpmSatMinutes)) {
      alerts.push({
        limitKind: "rpm",
        observed: rpmPeak,
        limit: rpmLimit,
        totalSamples: sumDialed,
        saturatedMinutes: rpmSatMinutes,
        windowSpanMs: earliestRpmMin <= latestRpmMin ? (latestRpmMin - earliestRpmMin) * QUOTA_SATURATION_BUCKET_MS : 0,
        windowMs: QUOTA_SATURATION_WINDOW_MS,
      });
    }
    if (checkTpm && evaluateMinuteCapHit(slot.tokens, tpmLimit) && evaluateSustainedCapSaturation(tpmSatMinutes)) {
      alerts.push({
        limitKind: "tpm",
        observed: tpmPeak,
        limit: tpmLimit,
        totalSamples: sumTokens,
        saturatedMinutes: tpmSatMinutes,
        windowSpanMs: earliestTpmMin <= latestTpmMin ? (latestTpmMin - earliestTpmMin) * QUOTA_SATURATION_BUCKET_MS : 0,
        windowMs: QUOTA_SATURATION_WINDOW_MS,
      });
    }
    if (check429) {
      const spanMs = earliestRate <= latestRate ? latestRate - earliestRate : 0;
      if (evaluateUpstream429Saturation(sumRateLimited, sumDialed, spanMs)) {
        alerts.push({
          limitKind: "upstream_429",
          observed: sumRateLimited,
          limit: null,
          totalSamples: sumDialed,
          saturatedMinutes: rateMinutes,
          windowSpanMs: spanMs,
          windowMs: QUOTA_SATURATION_WINDOW_MS,
        });
      }
    }
    if (checkPacing) {
      const spanMs = earliestPacing <= latestPacing ? latestPacing - earliestPacing : 0;
      if (evaluatePacingDeclinedSaturation(sumPacingDeclined, sumPacingAttempts, spanMs)) {
        alerts.push({
          limitKind: "pacing_declined",
          observed: sumPacingDeclined,
          limit: null,
          totalSamples: sumPacingAttempts,
          saturatedMinutes: pacingMinutes,
          windowSpanMs: spanMs,
          windowMs: QUOTA_SATURATION_WINDOW_MS,
        });
      }
    }
    return alerts;
  }
}
