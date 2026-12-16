/**
 * Canonical verified-host eligibility state names, strip reasons, and recovery constants (OD-208 Variant A).
 * Kept dependency-free so `@gray/snapshot`, console OpenAPI contracts (`scripts/gen-openapi.mjs`), and
 * `frontend/src/runtime/BedrockHostEligibility.tsx` share one single source of truth with zero duplicated enums.
 */

/** Why a host was stripped. */
export type StripReason =
  /** The account's model invocation logging is on, or names a destination (review F6). */
  | "logging_on"
  /** An inference profile a mapping names does not serve the model the mapping sells (review F10). */
  | "profile_mismatch"
  /** The check got an answer it could not read as a pass or as one of the above: refused access, unknown members, malformed. */
  | "check_failed";

export const STRIP_REASONS: readonly StripReason[] = Object.freeze(["logging_on", "profile_mismatch", "check_failed"]);

/** Passes in a row a stripped host needs before it is verified again. */
export const RECOVERY_PASSES = 3;

/**
 * How long after its most recent failure a stripped host must wait before a pass can verify it again: one hour, so a
 * provider who turns logging on for a while and off again loses trusted traffic for at least an hour, not one check
 * interval. Three passes at the check interval (five minutes) take ten minutes, so this is the bound that holds.
 */
export const RECOVERY_COOLDOWN_MS = 3_600_000;

/**
 * The most a reader's clock may be behind a pass's time (the checker's clock) for the pass to count. Both clocks are
 * synchronised; a pass further in the reader's future means a clock is wrong, and a wrong clock fails closed.
 */
export const MAX_CLOCK_SKEW_MS = 60_000;

export const ELIGIBILITY_STATES = Object.freeze(["unverified", "verified", "stripped", "recovering"] as const);
export type EligibilityStateName = (typeof ELIGIBILITY_STATES)[number];
