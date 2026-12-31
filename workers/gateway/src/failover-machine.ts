/**
 * Canonical pure zero-I/O failover lifecycle state machine for a single model's dispatch (2026-12-19).
 *
 * `Dispatcher` (`dispatcher.ts`) owns one `FailoverMachineState` and routes every lifecycle transition
 * (`going`, `sent`, `unsend`, `armEarlyProbe`, `consumeEarlyProbe`, `abandonEarlyProbe`, `fail`, `commit`,
 * `stop`) through `reduceFailover`.
 *
 * State set, terminal set, and transition adjacency matrix (`FAILOVER_STATES`, `TERMINAL_FAILOVER_STATES`,
 * `FAILOVER_TRANSITIONS`) are mirrored 1:1 by `specs/tla/request-failover/RequestFailover.tla` and verified
 * by `scripts/check-tla.mjs`.
 */
import type { Next, Stop } from "@gray/errors";

/** The exact 6 lifecycle states of one model dispatch's failover state machine. */
export const FAILOVER_STATES = [
  "admitted",
  "dialing",
  "declined",
  "probing",
  "served",
  "refused",
] as const;
export type FailoverState = (typeof FAILOVER_STATES)[number];

/** Absorbing terminal states: once reached, zero outgoing transitions are permitted. */
export const TERMINAL_FAILOVER_STATES = ["served", "refused"] as const;
export type TerminalFailoverState = (typeof TERMINAL_FAILOVER_STATES)[number];

/**
 * Exhaustive legal phase transition table mirrored 1:1 by `RequestFailover.tla` (`AllowedTransitions`).
 * Terminal states (`served`, `refused`) have empty target lists.
 */
export const FAILOVER_TRANSITIONS: Readonly<Record<FailoverState, readonly FailoverState[]>> = {
  admitted: ["dialing", "probing", "refused"],
  dialing: ["admitted", "declined", "served", "refused"],
  declined: ["dialing", "probing", "refused"],
  probing: ["admitted", "declined", "served", "refused"],
  served: [],
  refused: [],
};

/** Whether `phase` is an absorbing terminal state (`served` or `refused`). */
export function isTerminalFailoverState(phase: FailoverState): phase is TerminalFailoverState {
  return phase === "served" || phase === "refused";
}

/** Whether moving from `from` to `to` (or stuttering on `from`) is permitted by `FAILOVER_TRANSITIONS`. */
export function isLegalFailoverTransition(from: FailoverState, to: FailoverState): boolean {
  return from === to || FAILOVER_TRANSITIONS[from].includes(to);
}

/**
 * The most relay declines before any vendor call one model dispatch takes (`BoundedDeclines`). They reach no vendor and
 * cost no provider any work, so they have this bound of their own instead of spending `maxAttempts`: three full relays
 * no longer end a request that a fourth could serve. The request's deadlines hold through all of them.
 */
export const MAX_PRE_DIAL_DECLINES = 6;

/**
 * Whether a dispatch has no attempt left: `maxAttempts` attempts that were no pre-dial decline, one in flight included,
 * or `maxDeclines` declines. `ahead` counts attempts about to end as no decline.
 */
export function attemptsSpent(state: FailoverMachineState, ahead = 0): boolean {
  return state.attempts - state.declinedAttempts + ahead >= state.maxAttempts || state.declinedAttempts >= state.maxDeclines;
}

/**
 * Choice-stage attempt-budget guard (`BoundedAttempts`, `BoundedDeclines`): `Dispatcher.choose()` admits a new attempt
 * only while the dispatch is non-terminal and neither bound is spent.
 */
export function canChooseAttempt(state: FailoverMachineState): boolean {
  return !isTerminalFailoverState(state.phase) && !attemptsSpent(state);
}

/** Snapshot captured immediately before `prepare_dial` / `dispatch_attempt` so `unsend_attempt` restores cleanly. */
export interface FailoverPreGoingSnapshot {
  readonly phase: "admitted" | "declined" | "probing";
  readonly followedRefusal: boolean;
  readonly followedWork: boolean;
  readonly current: Next;
  readonly gated: boolean;
  readonly heldFollowed: boolean;
  readonly heldSameOperator: boolean;
}

/** Complete immutable state of one model dispatch's failover lifecycle. */
export interface FailoverMachineState {
  readonly phase: FailoverState;
  /** The most attempts that are no pre-dial decline (RETRY_MAX_ATTEMPTS). */
  readonly maxAttempts: number;
  /** The most pre-dial declines: `MAX_PRE_DIAL_DECLINES`, or 1 when `maxAttempts` is 1, which turns every retry off. */
  readonly maxDeclines: number;
  /** Total attempts dispatched, declines included (excluding undone unsent attempts). */
  readonly attempts: number;
  /** Completed pre-dial relay declines (zero vendor contact). */
  readonly declinedAttempts: number;
  /** Completed non-decline attempts (vendor failures or served commit). */
  readonly vendorAttempts: number;
  /** True between `dispatch_attempt` and the matching `record_*` / `commit_served` / `unsend_attempt` / `stop_refused`. */
  readonly inFlight: boolean;
  /** How the active (or last) attempt was chosen after a failure. */
  readonly current: Next;
  /** True while an in-flight second-opinion attempt runs through its refusal gate. */
  readonly gated: boolean;
  /** Whether the latest dispatched attempt followed a held refusal (caps follow-up budget to 1 unless undone). */
  readonly followedRefusal: boolean;
  /** Whether the latest dispatched attempt of a `no_work_proven` request followed possible upstream work. */
  readonly followedWork: boolean;
  /** Whether a held refusal is currently live on the dispatcher. */
  readonly heldRefusalActive: boolean;
  /** Whether a subsequent attempt has followed the live held refusal. */
  readonly heldFollowed: boolean;
  /** Whether the attempt following the live held refusal targeted the same operator. */
  readonly heldSameOperator: boolean;
  /** Monotonic flag: true once this request has armed its single `early_probe_after_decline`. */
  readonly earlyProbeUsed: boolean;
  /** Endpoint id currently armed for `early_probe_after_decline` awaiting `acquire`, or null. */
  readonly earlyProbeEndpoint: string | null;
  /** Endpoint id whose `early_probe_after_decline` permit was granted by the root, or null. */
  readonly earlyProbeTried: string | null;
  /** Terminal stop reason once `phase === "refused"`, else null. */
  readonly stop: Stop | null;
  /** Pre-going snapshot for `unsend_attempt` restoration; null outside an active going/in-flight step. */
  readonly beforeGoing: FailoverPreGoingSnapshot | null;
}

/** Discriminated union of every lifecycle transition event handled by `reduceFailover`. */
export type FailoverEvent =
  | {
      readonly kind: "prepare_dial";
      readonly next: Next;
      readonly afterRefusal: boolean;
      readonly afterPossibleWork: boolean;
    }
  | {
      readonly kind: "dispatch_attempt";
      readonly next: Next;
      readonly afterRefusal: boolean;
      readonly afterPossibleWork: boolean;
    }
  | {
      readonly kind: "unsend_attempt";
    }
  | {
      readonly kind: "settle_passed";
    }
  | {
      readonly kind: "arm_early_probe";
      readonly endpointId: string;
      readonly resting: boolean;
    }
  | {
      readonly kind: "consume_early_probe";
      readonly endpointId: string;
      readonly granted: boolean;
    }
  | {
      readonly kind: "abandon_early_probe";
    }
  | {
      readonly kind: "record_decline";
    }
  | {
      readonly kind: "record_vendor_failure";
      readonly heldRefusal: boolean;
    }
  | {
      readonly kind: "commit_served";
    }
  | {
      readonly kind: "stop_refused";
      readonly stop: Stop;
    };

export interface FailoverTransitionResult {
  readonly accepted: boolean;
  readonly state: FailoverMachineState;
  readonly reason?: string;
}

/** Creates the initial `admitted` state for a model dispatch bounded by `maxAttempts`. */
export function createFailoverState(
  maxAttempts: number,
  options: { readonly earlyProbeUsed?: boolean } = {},
): FailoverMachineState {
  if (!Number.isSafeInteger(maxAttempts) || maxAttempts <= 0) {
    throw new RangeError(`createFailoverState: maxAttempts must be a positive safe integer (got ${String(maxAttempts)})`);
  }
  return {
    phase: "admitted",
    maxAttempts,
    maxDeclines: maxAttempts === 1 ? 1 : MAX_PRE_DIAL_DECLINES,
    attempts: 0,
    declinedAttempts: 0,
    vendorAttempts: 0,
    inFlight: false,
    current: "none",
    gated: false,
    followedRefusal: false,
    followedWork: false,
    heldRefusalActive: false,
    heldFollowed: false,
    heldSameOperator: false,
    earlyProbeUsed: options.earlyProbeUsed === true,
    earlyProbeEndpoint: null,
    earlyProbeTried: null,
    stop: null,
    beforeGoing: null,
  };
}

function accept(prev: FailoverMachineState, next: FailoverMachineState): FailoverTransitionResult {
  if (!isLegalFailoverTransition(prev.phase, next.phase)) {
    return { accepted: false, state: prev, reason: `illegal_transition:${prev.phase}->${next.phase}` };
  }
  return { accepted: true, state: next };
}

function reject(state: FailoverMachineState, reason: string): FailoverTransitionResult {
  return { accepted: false, state, reason };
}

function applyPrepareDial(
  state: FailoverMachineState,
  event: { readonly next: Next; readonly afterRefusal: boolean; readonly afterPossibleWork: boolean },
): FailoverTransitionResult {
  if (state.inFlight) return reject(state, "attempt_already_in_flight");
  const snapshot: FailoverPreGoingSnapshot =
    state.beforeGoing !== null
      ? state.beforeGoing
      : state.phase === "admitted" || state.phase === "declined" || state.phase === "probing"
        ? {
            phase: state.phase,
            followedRefusal: state.followedRefusal,
            followedWork: state.followedWork,
            current: state.current,
            gated: state.gated,
            heldFollowed: state.heldFollowed,
            heldSameOperator: state.heldSameOperator,
          }
        : {
            phase: "admitted",
            followedRefusal: state.followedRefusal,
            followedWork: state.followedWork,
            current: state.current,
            gated: state.gated,
            heldFollowed: state.heldFollowed,
            heldSameOperator: state.heldSameOperator,
          };
  const nextPhase: FailoverState = state.phase === "probing" ? "probing" : "dialing";
  return accept(state, {
    ...state,
    phase: nextPhase,
    followedRefusal: event.afterRefusal,
    followedWork: event.afterPossibleWork,
    current: event.next,
    gated: event.next === "second_opinion",
    heldFollowed: state.heldRefusalActive ? true : state.heldFollowed,
    heldSameOperator: state.heldRefusalActive ? event.next !== "other_operator" : state.heldSameOperator,
    beforeGoing: snapshot,
  });
}

/**
 * Pure total reducer over `FailoverMachineState` and `FailoverEvent`.
 *
 * Guarantees:
 * - Terminal states (`served`, `refused`) are strictly absorbing.
 * - `canChooseAttempt` enforces both bounds at `Dispatcher.choose()` and `arm_early_probe` (`BoundedAttempts`, `BoundedDeclines`).
 * - `dispatch_attempt` always records a genuinely dialed non-terminal attempt without dropping bookkeeping.
 * - `arm_early_probe` succeeds at most once per request, only from idle `declined` or `admitted` with
 *   `declinedAttempts > 0`, and never for a resting route (`AtMostOneEarlyProbe`, `NeverProbesResting`).
 * - `record_decline` never increments `vendorAttempts` (`DeclineNeverConsumesVendorAttempt`).
 * - `unsend_attempt` restores the exact pre-going snapshot (including `followedRefusal`, `followedWork`,
 *   `heldFollowed`, and `attempts`) while preserving `earlyProbeUsed` monotonically (`HeldRefusalRetryBudget`).
 */
export function reduceFailover(state: FailoverMachineState, event: FailoverEvent): FailoverTransitionResult {
  if (isTerminalFailoverState(state.phase)) {
    return reject(state, "terminal_state_absorbing");
  }

  switch (event.kind) {
    case "prepare_dial": {
      if (state.phase !== "admitted" && state.phase !== "declined" && state.phase !== "probing" && !(state.phase === "dialing" && state.beforeGoing !== null && !state.inFlight)) {
        return reject(state, "invalid_phase_for_prepare_dial");
      }
      return applyPrepareDial(state, event);
    }

    case "dispatch_attempt": {
      const prepared =
        state.beforeGoing !== null && !state.inFlight && (state.phase === "dialing" || state.phase === "probing")
          ? { accepted: true, state }
          : applyPrepareDial(state, event);
      if (!prepared.accepted) return prepared;
      const s = prepared.state;
      if (s.inFlight) return reject(state, "attempt_already_in_flight");
      return accept(state, {
        ...s,
        inFlight: true,
        attempts: s.attempts + 1,
      });
    }

    case "unsend_attempt": {
      if (!state.inFlight || state.beforeGoing === null || state.attempts <= 0) {
        return reject(state, "no_in_flight_attempt_to_unsend");
      }
      if (state.phase !== "dialing" && state.phase !== "probing") {
        return reject(state, "invalid_phase_for_unsend");
      }
      const snap = state.beforeGoing;
      return accept(state, {
        ...state,
        phase: snap.phase,
        attempts: state.attempts - 1,
        inFlight: false,
        followedRefusal: snap.followedRefusal,
        followedWork: snap.followedWork,
        current: snap.current,
        gated: snap.gated,
        heldFollowed: snap.heldFollowed,
        heldSameOperator: snap.heldSameOperator,
        beforeGoing: null,
      });
    }

    case "settle_passed": {
      if (!state.inFlight && state.beforeGoing === null) {
        return reject(state, "no_in_flight_or_prepared_attempt_to_settle");
      }
      return accept(state, {
        ...state,
        phase: state.phase === "dialing" || state.phase === "probing" ? "admitted" : state.phase,
        inFlight: false,
        gated: false,
        earlyProbeEndpoint: null,
        beforeGoing: null,
      });
    }

    case "arm_early_probe": {
      if ((state.phase !== "declined" && state.phase !== "admitted") || state.inFlight) {
        return reject(state, "early_probe_requires_idle_after_decline");
      }
      if (state.declinedAttempts <= 0) {
        return reject(state, "early_probe_requires_prior_decline");
      }
      if (state.earlyProbeUsed) {
        return reject(state, "early_probe_already_used");
      }
      if (event.resting) {
        return reject(state, "early_probe_route_resting");
      }
      if (!canChooseAttempt(state)) {
        return reject(state, "max_attempts_reached");
      }
      return accept(state, {
        ...state,
        phase: "probing",
        earlyProbeUsed: true,
        earlyProbeEndpoint: event.endpointId,
      });
    }

    case "consume_early_probe": {
      if (state.phase !== "probing" || state.inFlight || state.earlyProbeEndpoint !== event.endpointId) {
        return reject(state, "no_matching_armed_early_probe");
      }
      if (event.granted) {
        return accept(state, {
          ...state,
          earlyProbeEndpoint: null,
          earlyProbeTried: event.endpointId,
        });
      }
      return accept(state, {
        ...state,
        phase: "declined",
        earlyProbeEndpoint: null,
      });
    }

    case "abandon_early_probe": {
      if (state.phase !== "probing" || state.inFlight) {
        return reject(state, "no_idle_early_probe_to_abandon");
      }
      return accept(state, {
        ...state,
        phase: "declined",
        gated: false,
        earlyProbeEndpoint: null,
        beforeGoing: null,
      });
    }

    case "record_decline": {
      if (!state.inFlight || (state.phase !== "dialing" && state.phase !== "probing")) {
        return reject(state, "no_in_flight_attempt_for_decline");
      }
      return accept(state, {
        ...state,
        phase: "declined",
        declinedAttempts: state.declinedAttempts + 1,
        inFlight: false,
        gated: false,
        earlyProbeEndpoint: null,
        beforeGoing: null,
      });
    }

    case "record_vendor_failure": {
      if (!state.inFlight || (state.phase !== "dialing" && state.phase !== "probing")) {
        return reject(state, "no_in_flight_attempt_for_vendor_failure");
      }
      return accept(state, {
        ...state,
        phase: "admitted",
        vendorAttempts: state.vendorAttempts + 1,
        inFlight: false,
        gated: false,
        heldRefusalActive: event.heldRefusal ? true : state.heldRefusalActive,
        heldFollowed: event.heldRefusal ? false : state.heldFollowed,
        heldSameOperator: event.heldRefusal ? false : state.heldSameOperator,
        earlyProbeEndpoint: null,
        beforeGoing: null,
      });
    }

    case "commit_served": {
      if (!state.inFlight || (state.phase !== "dialing" && state.phase !== "probing")) {
        return reject(state, "no_in_flight_attempt_for_commit");
      }
      return accept(state, {
        ...state,
        phase: "served",
        vendorAttempts: state.vendorAttempts + 1,
        inFlight: false,
        gated: false,
        earlyProbeEndpoint: null,
        beforeGoing: null,
      });
    }

    case "stop_refused": {
      return accept(state, {
        ...state,
        phase: "refused",
        stop: event.stop,
        inFlight: false,
        gated: false,
        earlyProbeEndpoint: null,
        beforeGoing: null,
      });
    }
  }
}
