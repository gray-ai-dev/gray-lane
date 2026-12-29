/**
 * The publish gate (ruled 2026-12-15 by the owner, "rule A"): what every reader but an operator is shown of a route's
 * model check, from the route's own standing (`raw`, its methods' fused finding, kept as it is in the method rows and
 * the receipts) and an operator's review of it (control_model_check_reviews). The console's write of a round and an
 * operator's decision are the only writers of a route's public row and hours, and both write what this says, so the
 * routing's hold, the catalog, the provider pages and the hour strip read one gated standing.
 *
 * - An adverse finding (`mixed`, `not_model`) an operator confirmed is published as confirmed: the route is held back
 *   from customers (`routing.ts`, unchanged) and shown so.
 * - An adverse finding no operator confirmed (none, dismissed, restored) is published as `consistent`, green: no
 *   warning, no hold, no adverse diagnostics. A route without the evidence to say anything stays as it is
 *   (`insufficient`, `not_covered`).
 * - A confirmation ends when the method clears the finding by its own rule (#2654: a clean full round clears
 *   `not_model`, the window clears `mixed`), and whenever an operator restores the route.
 * - A dismissal is of the one conclusion the operator saw, with no time limit (ruled 2026-12-24): the finding asks for
 *   review again only once the check computes a new conclusion that is still adverse, a round that decided the window
 *   suspected or fired the alarm (`mixed` turned `not_model` is one too). That round's write drops the dismissal.
 *
 * Pure: no I/O and no clock.
 */
import { diagnostics } from "./base.ts";
import type { Assessment, RoundVerdict, Status } from "./types.ts";

/** What an operator decided of a route's finding: confirmed it, dismissed it as a false alarm, or restored the route. */
export const REVIEW_STATES = ["confirmed", "dismissed", "restored"] as const;
export type ReviewState = (typeof REVIEW_STATES)[number];
/** A finding an operator reviews. */
export type AdverseStatus = "mixed" | "not_model";

/** A route's review as the gate reads it (control_model_check_reviews). */
export interface RouteReview {
  readonly state: ReviewState;
  /** The finding confirmed (state `confirmed`), else null. */
  readonly confirmedStatus: AdverseStatus | null;
  /** The finding dismissed (state `dismissed`), else null. */
  readonly dismissedStatus: AdverseStatus | null;
}

/** Whether `s` is an adverse finding. */
export const isAdverse = (s: string | null | undefined): s is AdverseStatus => s === "mixed" || s === "not_model";

/**
 * The assessment published for a route whose standing is `raw`, under `review` (null: none), when the route's latest
 * method observation is `latestObservedAtMs` (null: `raw`'s own). Not adverse: `raw` as it is. Adverse and confirmed as
 * it stands: `raw`. Adverse and confirmed as another finding: the confirmed one, observed when `raw` was, with nothing of
 * the finding the operator did not see (no signals, hint, samples or diagnostics). Adverse otherwise: `consistent`,
 * observed at the latest observation, so a route still probed stays green rather than reading `insufficient` twelve
 * hours after it (`standingAt`), with nothing of the finding either.
 */
export function publishedAssessment(raw: Assessment, review: Pick<RouteReview, "state" | "confirmedStatus"> | null, latestObservedAtMs: number | null): Assessment {
  if (!isAdverse(raw.status)) return raw;
  if (review?.state === "confirmed" && review.confirmedStatus !== null) {
    return raw.status === review.confirmedStatus ? raw : bare(review.confirmedStatus, raw.freshness.observedAtMs);
  }
  const at = raw.freshness.observedAtMs;
  return bare("consistent", latestObservedAtMs !== null && (at === null || latestObservedAtMs > at) ? latestObservedAtMs : at);
}

/** A published standing that carries only its status and when it was observed. */
const bare = (status: Status, observedAtMs: number | null): Assessment => ({
  v: 1,
  status,
  signals: null,
  freshness: { observedAtMs, active: null, passive: null },
  probe: { hint: "none" },
  diagnostics: diagnostics(null),
});

/**
 * A round's verdict as the published hour records it, under the published standing after the round: none stays none,
 * a pass stays a pass; under a standing that is not adverse every answered round is a pass, and under a confirmed
 * `mixed` a `not_model` round is a `mixed` one.
 */
export function publishedVerdict(verdict: RoundVerdict | null, published: Status): RoundVerdict | null {
  if (verdict === null || verdict === "passed") return verdict;
  if (!isAdverse(published)) return "passed";
  return verdict === "not_model" && published === "mixed" ? "mixed" : verdict;
}

/**
 * What a round's write does with the route's review once the route stands at `raw` after it, `verdict` being what a
 * `verdict` method's round concluded (null: a screen's round, or one that concluded nothing): a confirmation of a
 * finding the method cleared ends (`restore`, the route is published green again); a dismissal is dropped (`drop`: the
 * route asks for review at once) when its finding cleared, when the round reached a new adverse conclusion, or when a
 * dismissed `mixed` turned `not_model`; anything else is kept.
 */
export function reviewAfterRound(review: Pick<RouteReview, "state" | "dismissedStatus"> | null, raw: Status, verdict: RoundVerdict | null): "keep" | "restore" | "drop" {
  if (review === null) return "keep";
  if (!isAdverse(raw)) return review.state === "confirmed" ? "restore" : review.state === "dismissed" ? "drop" : "keep";
  if (review.state !== "dismissed") return "keep";
  return isAdverse(verdict) || (review.dismissedStatus === "mixed" && raw === "not_model") ? "drop" : "keep";
}

/**
 * Whether a route standing at `raw` waits for an operator (the Ops queue and its alert): an adverse finding no operator
 * confirmed or dismissed. A new conclusion needs no check here: its round's write dropped the dismissal
 * (`reviewAfterRound`). A dismissed `mixed` that stands `not_model` waits all the same.
 */
export function awaitingReview(raw: Status, review: RouteReview | null): boolean {
  if (!isAdverse(raw)) return false;
  if (review === null || review.state === "restored") return true;
  if (review.state === "confirmed") return false;
  return review.dismissedStatus === "mixed" && raw === "not_model";
}

/** An operator's action on a route's review. */
export const REVIEW_ACTIONS = ["confirm", "dismiss", "restore"] as const;
export type ReviewAction = (typeof REVIEW_ACTIONS)[number];

/**
 * Why `action` may not be taken on a route standing at `raw` under `review`, or null when it may: a finding is
 * confirmed or dismissed only while the route stands at one (`not_adverse`), and only a confirmed route is restored
 * (`not_confirmed`), whatever it stands at now.
 */
export function reviewRefusal(action: ReviewAction, raw: Status, review: Pick<RouteReview, "state"> | null): "not_adverse" | "not_confirmed" | null {
  if (action === "restore") return review?.state === "confirmed" ? null : "not_confirmed";
  return isAdverse(raw) ? null : "not_adverse";
}
