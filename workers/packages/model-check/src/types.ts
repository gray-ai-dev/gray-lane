/**
 * The shapes of @gray/model-check: what an assessment says (`Assessment`), the only part of it any public or provider
 * API serializes (`PublicAssessment`), the hour rows a history strip is drawn from (`HourSums`, `HourSummary`), and the
 * contract a detection method keeps (`CheckMethod`): its own state, folded round by round and assessed on its own, which
 * the caller stores per method and fuses into the route's standing (`fuse`). A method's evidence, rules and calibration
 * are its own package's (ModelTrace's: @gray/modeltrace `SampleObservation`, `SampleRules`, `Calibration`).
 */

/**
 * What an assessment says of a route: `not_covered` (the method does not check the route's model), `insufficient` (not
 * enough evidence yet), `consistent` (the evidence agrees with the declared model), `mixed` (more answers unlike the
 * declared model than a genuine route shows) or `not_model` (the answers of the latest rounds did not match this model).
 */
export const STATUSES = ["not_covered", "insufficient", "consistent", "mixed", "not_model"] as const;
export type Status = (typeof STATUSES)[number];
/** A status that says something of the route: what a history strip colours an hour by. */
export type Finding = "consistent" | "mixed" | "not_model";
/** One answered round as a history strip shows it: passed, part of a mixed window, or not the model. */
export type RoundVerdict = "passed" | "mixed" | "not_model";
/** Where evidence came from: a probe Gray sent (`active`), or the route's own traffic (`passive`, none yet). */
export type Source = "active" | "passive";
/** What the assessment asks of the next probe: nothing, or a confirmation round. */
export type RecheckHint = "none" | "confirm";
/** Plain JSON. */
export type Json = null | boolean | number | string | readonly Json[] | { readonly [key: string]: Json };
/** A plain JSON object. */
export type JsonObject = { readonly [key: string]: Json };

/** Internal detail of an assessment: shown to operators only, never serialized by a public or provider API. */
export type Diagnostics = { readonly __brand: "model_check_diagnostics"; readonly data: Json };

/** What the evidence says of a route. */
export interface Assessment {
  readonly v: 1;
  readonly status: Status;
  readonly signals: {
    /** The share of answers that look genuine, beyond the genuine rate; null below a decision's evidence. */
    readonly genuineShare: number | null;
    /** How sure the status is. */
    readonly confidence: number | null;
  } | null;
  readonly freshness: {
    readonly observedAtMs: number | null;
    readonly active: { readonly observedAtMs: number; readonly samples: number } | null;
    readonly passive: { readonly observedAtMs: number; readonly samples: number } | null;
  };
  readonly probe: { readonly hint: RecheckHint };
  readonly diagnostics: Diagnostics;
}

/** Runtime allowlist public shape — the ONLY assessment shape serialized to public & provider APIs. */
export interface PublicAssessment {
  readonly status: Status;
  readonly observed_hour_ms: number | null;
}

/** One UTC hour of a route's checks, as stored. */
export interface HourSums {
  readonly hourMs: number;
  /** The worst standing the hour saw: the one it entered with and each after a check. */
  readonly worst: Finding | null;
  /** The standing after the hour's last answered check. */
  readonly endStatus: Finding | null;
  readonly lastAtMs: number;
  /** Until when the last answered check's standing carries into quiet hours; null after an unanswered round. */
  readonly carryUntilMs: number | null;
  readonly activeChecks: number;
  readonly passiveChecks: number;
  readonly rounds: string; // compact per-answered-round letters: p (passed), m (mixed), s (not_model)
}

/** One UTC hour of a route's strip, as the APIs answer it. */
export interface HourSummary {
  readonly hour_ms: number;
  readonly evidence: "observed" | "carried" | "none" | "held";
  readonly status: Finding | null; // worst standing status for bar color
  readonly end: Finding | null; // standing status at hour end for badge
  readonly rounds: readonly RoundVerdict[];
  readonly live: boolean;
  readonly held: boolean;
}

/**
 * How a method's standing weighs in a route's (`fuse`): a `verdict` method's finding is the route's when it is the
 * worst; a `screen` method's is recorded beside it (the route's diagnostics) and never moves the route's status.
 */
export type MethodAuthority = "verdict" | "screen";

/** A follow-up round a method's standing asks for (a confirmation round), until `expiresAtMs`. */
export interface PendingFollowUp {
  /** The observation it follows up. */
  readonly parent: string;
  /** The calibration it must run under. */
  readonly calibration: string;
  readonly expiresAtMs: number;
}

/** What a method's state says of a route: its assessment, and a follow-up round it asks for. */
export interface MethodStanding {
  readonly assessment: Assessment;
  readonly pending: PendingFollowUp | null;
}

/** A round folded into a method's state. */
export interface MethodFold<S> {
  readonly state: S;
  /** The answered round's verdict as a history strip shows it; null when the round adds no finding. */
  readonly roundVerdict: RoundVerdict | null;
  /**
   * Compact, bounded, operator-only audit detail for the 7-day round log (never exposed publicly): a JSON object, as the
   * operators' read serves it. The caller keeps at most 16 KiB of it.
   */
  readonly detail?: JsonObject;
}

/**
 * A detection method: a pure fold of its observations (`O`) into a state of its own (`S`), judged under a calibration of
 * the declared model (`C`, whose id names exactly what it was judged with). No I/O, no clock: how a round is sent and
 * where the state is kept are the caller's.
 */
export interface CheckMethod<S, O, C extends { readonly id: string } = { readonly id: string }> {
  /** The method's name, as its stored rows record it. */
  readonly name: string;
  readonly authority: MethodAuthority;
  /** The calibration of `model`'s answers, or null when the method does not cover the model. */
  calibration(model: string): C | null;
  /** A state with nothing in it. */
  empty(): S;
  /** A stored state read back (parsed JSON), or null when it is not one this release reads. */
  parse(json: unknown): S | null;
  /** The state of a binding that changed (rotated, edited): its evidence starts again, adverse findings carried. */
  restart(state: S): S;
  /** A round folded in. */
  fold(state: S, observation: O, calibration: C): MethodFold<S>;
  /** What the state says of the route. */
  standing(state: S, calibration: C): MethodStanding;
}
