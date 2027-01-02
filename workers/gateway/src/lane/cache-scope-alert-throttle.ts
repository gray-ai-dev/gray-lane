/**
 * Per-upstream re-emit throttle for `cache_scope_echo_mismatch` alerts.
 *
 * Its own module with no imports so both the lane entry (`attested-upstream.ts`) and the
 * production configuration check (`workers/production/src/check.ts`) read the exact same
 * constant: `ALERT_GROUP_MS` must stay strictly above this interval or `gray-alerts` will
 * auto-close an ongoing fault between re-emits.
 */

/** Re-emit `cache_scope_echo_mismatch` at most every 30 min per upstream while mismatches continue. */
export const CACHE_SCOPE_ALERT_THROTTLE_MS = 30 * 60_000;
