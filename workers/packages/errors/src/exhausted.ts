/**
 * Pure exhausted-route 429 vs 502 verdict and outbound client `Retry-After` cap
 * (single canonical owner, proved in `specs/lean/GraySpecs/PacingVerdict.lean`).
 *
 * Kept dependency-free so `scripts/check-lean.mjs` can execute it directly against Lean 4
 * decision tables without workspace installs.
 */

/**
 * Maximum outbound `Retry-After` (seconds) sent to a customer on an exhausted-route 429.
 * When every throttled or pacing-declined attempt states a longer wait (for example a multi-day
 * quota reset), the gateway falls back to 502 `upstream_unavailable` instead of handing the client
 * an unactionable multi-hour or multi-day `Retry-After`.
 */
export const CLIENT_RETRY_AFTER_MAX_SECONDS = 3_600;
export const CLIENT_RETRY_AFTER_MAX_MS = CLIENT_RETRY_AFTER_MAX_SECONDS * 1_000;

/** Per-attempt failure summary used to decide the exhausted-route customer verdict. */
export type ExhaustedAttemptFailure =
  | { readonly kind: "vendor_throttled"; readonly retryAfterMs?: number }
  | { readonly kind: "pacing_declined"; readonly retryAfterMs: number }
  | { readonly kind: "other" };

export type ExhaustedRateLimitSource = "provider_rate_limit" | "quota";

export type ExhaustedVerdict =
  | { readonly kind: "http429"; readonly retryAfterMs: number | undefined; readonly source: ExhaustedRateLimitSource }
  | { readonly kind: "http502" };

/** Rounded-up positive seconds for a millisecond delay (matches `retryAfterSeconds`). */
export function retryAfterCeilSeconds(delayMs: number): number {
  const seconds = Math.ceil(Math.floor(delayMs) / 1000);
  return Math.max(1, seconds);
}

/** True iff `attempts` is non-empty and every attempt was vendor-throttled or pacing-declined. */
export function allThrottledOrPacing(attempts: readonly ExhaustedAttemptFailure[]): boolean {
  return attempts.length > 0 && attempts.every((a) => a.kind === "vendor_throttled" || a.kind === "pacing_declined");
}

/** Minimum stated `retryAfterMs` across throttled and pacing-declined attempts, or undefined when none stated one. */
export function leastRetryAfterMsOf(attempts: readonly ExhaustedAttemptFailure[]): number | undefined {
  let least: number | undefined = undefined;
  for (const a of attempts) {
    if (a.kind === "other") continue;
    const ms = a.retryAfterMs;
    if (ms !== undefined) least = least === undefined ? ms : Math.min(least, ms);
  }
  return least;
}

/**
 * Exhausted-route verdict when every candidate route failed:
 * - empty or any `other` failure -> `http502`;
 * - all `vendor_throttled` / `pacing_declined`, but minimum stated wait exceeds `CLIENT_RETRY_AFTER_MAX_SECONDS` -> `http502`;
 * - otherwise -> `http429` with the minimum stated wait (`source: "quota"` when pacing/quota exhaustion contributed,
 *   `"provider_rate_limit"` when every failure was vendor rate limiting).
 */
export function evaluateExhaustedVerdict(attempts: readonly ExhaustedAttemptFailure[]): ExhaustedVerdict {
  if (!allThrottledOrPacing(attempts)) return { kind: "http502" };
  const least = leastRetryAfterMsOf(attempts);
  if (least !== undefined && retryAfterCeilSeconds(least) > CLIENT_RETRY_AFTER_MAX_SECONDS) {
    return { kind: "http502" };
  }
  const hasPacing = attempts.some((a) => a.kind === "pacing_declined");
  return { kind: "http429", retryAfterMs: least, source: hasPacing ? "quota" : "provider_rate_limit" };
}
