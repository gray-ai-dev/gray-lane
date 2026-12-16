/**
 * Verified host eligibility: whether an AWS Bedrock route (@gray/snapshot `bedrockHost` of its base URL) may serve a
 * request kept to trusted hosts (`trusted_hosts: true`). The owner ruled Bedrock into the same tier as the vendors'
 * official APIs on the strict condition that its model invocation logging is checked off (2026-12-16, 「不行 直接把aws
 * 和原厂视为一个等级」 then 「要这个啊」 for the checked version). The one owner of the state; nothing else writes or
 * interprets it.
 *
 * Eligibility is not availability. A route that is stripped here still serves every request that names no trusted
 * host (as a plain Direct API route); only its place in trusted-hosts traffic is withdrawn. Availability (route
 * performance, model checks, verification expiry) is decided elsewhere and is not read here.
 *
 * Two parts, both pure:
 * - `stepEligibility`, a total reducer over (state, check event) given by `TRANSITIONS`, one function per pair. The
 *   checker (the console's periodic check of each Bedrock endpoint: its model invocation logging and the inference
 *   profiles its mappings name, bedrock-checks.ts) folds its results through it and stores the state it returns.
 * - `eligibleAt`, read where a route is chosen (the gateway, with the reader's own clock): eligible only while the
 *   state is `verified` and its last pass is no older than the window. No eligibility boolean is ever stored: a
 *   checker that stops running makes every route ineligible once the window runs out (review F7).
 *
 * Stripping is immediate on any failed check; coming back takes RECOVERY_PASSES passes in a row, the last of them at
 * least RECOVERY_COOLDOWN_MS after the most recent failure (review F12). Penalties for a violation are the adjudication
 * process's, not this machine's.
 */

import { VERIFICATION_OUTCOMES } from "./control.ts";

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

/** The eligibility state of one endpoint. Times are Unix milliseconds of the checker's clock. */
export type HostEligibility =
  /** No check has passed or failed yet (a new endpoint). */
  | { readonly state: "unverified" }
  /** Every check since the last failure passed; the latest at `lastPassAtMs`. */
  | { readonly state: "verified"; readonly lastPassAtMs: number }
  /** The latest check failed for `reason` at `strippedAtMs`. `lastPassAtMs`: the last pass before it, if any. */
  | { readonly state: "stripped"; readonly reason: StripReason; readonly strippedAtMs: number; readonly lastPassAtMs: number | null }
  /** `passes` checks in a row passed since the failure at `strippedAtMs` (for `reason`); the latest at `lastPassAtMs`. */
  | { readonly state: "recovering"; readonly reason: StripReason; readonly strippedAtMs: number; readonly passes: number; readonly lastPassAtMs: number };

export type EligibilityStateName = HostEligibility["state"];
export const ELIGIBILITY_STATES: readonly EligibilityStateName[] = Object.freeze(["unverified", "verified", "stripped", "recovering"]);

/** The initial state of an endpoint never checked. */
export const UNVERIFIED: HostEligibility = Object.freeze({ state: "unverified" });

/** One completed check of an endpoint, at `atMs` (the checker's clock). */
export type EligibilityEvent =
  /** Logging is off and every profile serves its mapping's model. */
  | { readonly kind: "pass"; readonly atMs: number }
  /** The check read an answer that is no pass. */
  | { readonly kind: "fail"; readonly reason: StripReason; readonly atMs: number }
  /**
   * The check got no answer to judge (a timeout, a network error, a 5xx or a throttle). It changes nothing: it is no
   * pass, so freshness runs out on its own if it persists, and it is no failure, so a provider is not stripped for
   * AWS's or Gray's own outage. It does not break a recovery streak either.
   */
  | { readonly kind: "inconclusive"; readonly atMs: number };

export type EligibilityEventKind = EligibilityEvent["kind"];
export const ELIGIBILITY_EVENTS: readonly EligibilityEventKind[] = VERIFICATION_OUTCOMES;

type Step<S extends EligibilityStateName, E extends EligibilityEventKind> = (
  state: Extract<HostEligibility, { state: S }>,
  event: Extract<EligibilityEvent, { kind: E }>,
) => HostEligibility;

const verified = (atMs: number): HostEligibility => ({ state: "verified", lastPassAtMs: atMs });
const stripped = (reason: StripReason, atMs: number, lastPassAtMs: number | null): HostEligibility => ({ state: "stripped", reason, strippedAtMs: atMs, lastPassAtMs });

/** A pass after `passes - 1` earlier passes in a row since the failure at `strippedAtMs`. */
function recoveringPass(reason: StripReason, strippedAtMs: number, passes: number, atMs: number): HostEligibility {
  if (passes >= RECOVERY_PASSES && atMs - strippedAtMs >= RECOVERY_COOLDOWN_MS) return verified(atMs);
  return { state: "recovering", reason, strippedAtMs, passes, lastPassAtMs: atMs };
}

/**
 * The transition table: one step for every (state, event) pair, so the reducer is total by construction (a missing
 * pair is a type error).
 */
export const TRANSITIONS: { readonly [S in EligibilityStateName]: { readonly [E in EligibilityEventKind]: Step<S, E> } } = {
  unverified: {
    // A first pass verifies: nothing has failed yet, so there is nothing to recover from.
    pass: (_s, e) => verified(e.atMs),
    // A first failure strips, so a host that fails before it ever passes still waits out the cooldown.
    fail: (_s, e) => stripped(e.reason, e.atMs, null),
    inconclusive: (s) => s,
  },
  verified: {
    pass: (_s, e) => verified(e.atMs),
    fail: (s, e) => stripped(e.reason, e.atMs, s.lastPassAtMs),
    inconclusive: (s) => s,
  },
  stripped: {
    pass: (s, e) => recoveringPass(s.reason, s.strippedAtMs, 1, e.atMs),
    // A further failure restarts the cooldown and records the newest reason.
    fail: (s, e) => stripped(e.reason, e.atMs, s.lastPassAtMs),
    inconclusive: (s) => s,
  },
  recovering: {
    pass: (s, e) => recoveringPass(s.reason, s.strippedAtMs, s.passes + 1, e.atMs),
    fail: (s, e) => stripped(e.reason, e.atMs, s.lastPassAtMs),
    inconclusive: (s) => s,
  },
};

/** The state after `event`. Total: every state and event has a step. */
export function stepEligibility(state: HostEligibility, event: EligibilityEvent): HostEligibility {
  const row = TRANSITIONS[state.state] as { readonly [E in EligibilityEventKind]: (s: HostEligibility, e: EligibilityEvent) => HostEligibility };
  return row[event.kind](state, event);
}

/**
 * The state a new binding of an endpoint (a rotated key, an edited base URL or mapping) starts from. Its checks were
 * of another key or configuration, possibly another AWS account, so no pass carries over: a verified endpoint starts
 * unverified, and a recovering one's passes are dropped. A strip does carry over, with its time, so rotating a key
 * does not skip the cooldown.
 */
export function rebindEligibility(previous: HostEligibility): HostEligibility {
  switch (previous.state) {
    case "unverified":
    case "verified":
      return UNVERIFIED;
    case "stripped":
    case "recovering":
      return { state: "stripped", reason: previous.reason, strippedAtMs: previous.strippedAtMs, lastPassAtMs: null };
  }
}

/** Whether `value` is exactly a `verified` state: a plain object whose own keys are `state` and `lastPassAtMs` alone. */
function verifiedShape(value: unknown): value is Extract<HostEligibility, { state: "verified" }> {
  // An array is refused by its own `length` key below, and by its prototype.
  if (value === null || typeof value !== "object") return false;
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return false;
  const keys = Reflect.ownKeys(value);
  if (keys.length !== 2 || !keys.includes("state") || !keys.includes("lastPassAtMs")) return false;
  const v = value as { readonly state: unknown; readonly lastPassAtMs: unknown };
  return v.state === "verified" && typeof v.lastPassAtMs === "number";
}

/**
 * Whether a Bedrock route may serve a request kept to trusted hosts now: its endpoint's state is `verified` and its last pass
 * is at most `windowMs` old by the reader's clock `nowMs`, and not more than MAX_CLOCK_SKEW_MS in the reader's future.
 * An absent state (a snapshot that carries none, an endpoint never checked) is not eligible. Read at every choice of
 * route; never stored.
 */
export function eligibleAt(eligibility: HostEligibility | null | undefined, nowMs: number, windowMs: number): boolean {
  // A snapshot is data, read fail closed: only a plain object of exactly `state` and `lastPassAtMs` is a pass (an extra
  // member, an array, another prototype is no state this version wrote), its time and the reader's finite numbers, and
  // the window a finite number of 0 or more (an Infinity window would make every old pass fresh).
  if (!verifiedShape(eligibility)) return false;
  if (!Number.isFinite(eligibility.lastPassAtMs) || !Number.isFinite(nowMs) || !Number.isFinite(windowMs) || windowMs < 0) return false;
  const age = nowMs - eligibility.lastPassAtMs;
  return age <= windowMs && age >= -MAX_CLOCK_SKEW_MS;
}
