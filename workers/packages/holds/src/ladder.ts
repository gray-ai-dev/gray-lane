/**
 * What a text request's hold covers while its routes are tried and its usage is settled (docs/holds-raise.md): the hold
 * is sized for the price tier of the route tried first, and raised before the request goes to a dearer one or is charged
 * more than it holds. Pure: no clock, no storage, no call. The gateway carries out the action each step names, and
 * @gray/account `AccountShard.raise` is the raise.
 */
import { includeRate, max, min, rateBound, within, type BilledInput, type CustomerRate, type RateBound } from "./rates.ts";
import { costRange, settleDecision } from "./settle-step.ts";

// ---------------------------------------------------------------- price tiers

/** A route as a tier reads it: the rate its hold is priced at, and whether its endpoint never bills a cache write that was not asked for. */
export interface TierRoute {
  readonly rate: CustomerRate;
  readonly ttlAsRequested: boolean;
}

export interface FundedTier<T> {
  /** The dearest rates the hold is priced at: the head's. */
  readonly bound: RateBound;
  /** The routes that bound covers, in the order given: the hold's allowances are the largest of theirs. */
  readonly covered: readonly T[];
  /** The routes it does not cover, in the order given: each needs a raise first. */
  readonly dearer: readonly T[];
}

/** The routes a hold priced at `head` covers: those no dearer than it in any rate the request can be billed at. The order the routes are tried in does not change. */
export function fundedTier<T extends TierRoute>(head: T, routes: readonly T[], billed: BilledInput): FundedTier<T> {
  const bound = widenBound(rateBound(billed), head);
  const covered: T[] = [];
  const dearer: T[] = [];
  for (const route of routes) (within(route.rate, bound, route.ttlAsRequested) ? covered : dearer).push(route);
  return { bound, covered, dearer };
}

/** `bound` with `route` in it: the dearer of the two in every rate, so what was covered stays covered. */
export function widenBound(bound: RateBound, route: TierRoute): RateBound {
  return includeRate(bound, route.rate, route.ttlAsRequested);
}

// ---------------------------------------------------------------- the hold while the request runs

/** Raises a request may ask for to change route. Counted by the targets sent, answered or not (@gray/account MAX_HOLD_RAISES leaves one more for the settlement). */
export const MAX_ROUTE_RAISES = 2;

export const LADDER_PHASES = ["sized", "held", "raising", "settling", "closed"] as const;
export type LadderPhase = (typeof LADDER_PHASES)[number];

export interface Ladder {
  readonly phase: LadderPhase;
  /** What the token in hand may be charged at most, micro-USD. */
  readonly bound: bigint;
  /** What the whole candidate set could cost at admission (`M_full`): usage up to it is charged once the hold is raised. */
  readonly full: bigint;
  /** Raises asked for to change route. */
  readonly routeRaises: number;
  /** The bound asked for while `raising` or `settling`; null otherwise. */
  readonly target: bigint | null;
  /** While `settling`: the usage's cost, and whether an answer of its kind is charged up to its hold when the raise fails. */
  readonly cost: bigint | null;
  readonly clamps: boolean;
}

export type LadderEvent =
  | { readonly kind: "admitted" }
  /** The next route to try, and what a hold that covers it must be at least. */
  | { readonly kind: "route"; readonly needs: bigint }
  /** The shard's answer to a raise: the token's bound now. */
  | { readonly kind: "raised"; readonly bound: bigint }
  | { readonly kind: "raise_refused" }
  /** No answer to the raise nor to its one repeat: the shard may have raised the hold or not. */
  | { readonly kind: "raise_unanswered" }
  /** The answer's usage priced. `clamps`: an early disconnect, or a tool the vendor ran, whose usage past the hold is charged the hold. */
  | { readonly kind: "usage"; readonly cost: bigint; readonly clamps: boolean }
  /** The request ends with nothing to charge (every route failed, the client left before an answer). */
  | { readonly kind: "nothing_to_charge" };

export type LadderAction =
  | { readonly kind: "send" }
  | { readonly kind: "raise"; readonly target: bigint }
  /** Pass the route over; the hold stands. */
  | { readonly kind: "skip" }
  | { readonly kind: "charge"; readonly amount: bigint }
  /** Charge nothing for this answer: usage past what its route can cost. The hold stays, for another route or its release. */
  | { readonly kind: "refuse" }
  /** The raise's outcome is unknown: settle later, raise first (the hold is not released). */
  | { readonly kind: "settle_later"; readonly target: bigint }
  | { readonly kind: "release" }
  | { readonly kind: "none" }
  /** An event the phase does not take: a caller's bug. The state is unchanged. */
  | { readonly kind: "invalid" };

export interface LadderStep {
  readonly state: Ladder;
  readonly action: LadderAction;
}

/** A request sized for its first tier at `bound`, out of `full` for every candidate; not yet admitted. */
export function newLadder(bound: bigint, full: bigint): Ladder {
  return { phase: "sized", bound, full: max(bound, full), routeRaises: 0, target: null, cost: null, clamps: false };
}

const step = (state: Ladder, action: LadderAction): LadderStep => ({ state, action });

function settle(s: Ladder, cost: bigint, clamps: boolean, raiseRefused: boolean): LadderStep {
  const next = settleDecision({ range: costRange(cost, s.bound, s.full), clamps, raisable: s.bound < s.full, raiseRefused });
  switch (next) {
    case "charge":
      return step({ ...s, phase: "closed", target: null, cost, clamps }, { kind: "charge", amount: cost });
    case "raise": {
      const target = min(cost, s.full);
      return step({ ...s, phase: "settling", target, cost, clamps }, { kind: "raise", target });
    }
    case "clamp":
      return step({ ...s, phase: "closed", target: null, cost, clamps }, { kind: "charge", amount: s.bound });
    case "refuse":
      // Still held: an answer nobody read yet may be tried at another route, and `nothing_to_charge` releases it otherwise.
      return step({ ...s, phase: "held", target: null, cost: null, clamps: false }, { kind: "refuse" });
  }
}

/** The next state and what the gateway does. Total: an event its phase does not take is `invalid` and changes nothing. */
export function reduceLadder(s: Ladder, e: LadderEvent): LadderStep {
  const invalid = step(s, { kind: "invalid" });
  switch (s.phase) {
    case "sized":
      return e.kind === "admitted" ? step({ ...s, phase: "held" }, { kind: "none" }) : invalid;
    case "held":
      switch (e.kind) {
        case "route":
          if (e.needs <= s.bound) return step(s, { kind: "send" });
          // Dearer than the whole candidate set was at admission: a wrong sizing, never a reason to hold more than that.
          if (e.needs > s.full || s.routeRaises >= MAX_ROUTE_RAISES) return step(s, { kind: "skip" });
          return step({ ...s, phase: "raising", routeRaises: s.routeRaises + 1, target: e.needs }, { kind: "raise", target: e.needs });
        case "usage":
          return settle(s, e.cost, e.clamps, false);
        case "nothing_to_charge":
          return step({ ...s, phase: "closed" }, { kind: "release" });
        default:
          return invalid;
      }
    case "raising":
      switch (e.kind) {
        case "raised":
          // A shard answers with at least the target; anything less covers no route it was asked for.
          if (e.bound < s.target!) return step({ ...s, phase: "held", target: null }, { kind: "skip" });
          return step({ ...s, phase: "held", bound: max(s.bound, e.bound), target: null }, { kind: "send" });
        case "raise_refused":
        case "raise_unanswered":
          return step({ ...s, phase: "held", target: null }, { kind: "skip" });
        case "nothing_to_charge":
          return step({ ...s, phase: "closed", target: null }, { kind: "release" });
        default:
          return invalid;
      }
    case "settling":
      switch (e.kind) {
        case "raised":
          return settle({ ...s, bound: max(s.bound, e.bound) }, s.cost!, s.clamps, true);
        case "raise_refused":
          return settle(s, s.cost!, s.clamps, true);
        case "raise_unanswered":
          // What is charged up to the hold in any case is charged now, with the token in hand, which is good either way.
          if (s.clamps) return settle(s, s.cost!, true, true);
          return step(s, { kind: "settle_later", target: s.target! });
        default:
          return invalid;
      }
    case "closed":
      return invalid;
  }
}
