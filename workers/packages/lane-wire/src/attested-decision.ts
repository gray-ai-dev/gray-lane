/**
 * Pure total decision table for attested-upstream verification and admission.
 *
 * Mirrored 1:1 in `specs/lean/GraySpecs/AttestedUpstreamDecision.lean`. Zero I/O, zero runtime
 * dependencies: callers gather inputs, invoke `decideAttestedUpstream`, and apply the returned
 * decision.
 */

export const ATTESTED_VERIFICATION_MODES = ["required", "optional"] as const;
export type AttestedVerificationMode = (typeof ATTESTED_VERIFICATION_MODES)[number];

export const ATTESTED_ROUTE_KINDS = ["attested", "direct", "lane_relay"] as const;
export type AttestedRouteKind = (typeof ATTESTED_ROUTE_KINDS)[number];

export const ATTESTED_PROTOCOL_MODES = ["native", "translated"] as const;
export type AttestedProtocolMode = (typeof ATTESTED_PROTOCOL_MODES)[number];

export const ATTESTED_UPSTREAM_STATES = ["verified_fresh", "stale", "unverified", "equivocated_quarantined"] as const;
export type AttestedUpstreamState = (typeof ATTESTED_UPSTREAM_STATES)[number];

export const ATTESTED_PIN_STATES = ["matched", "mismatched", "unpinned"] as const;
export type AttestedPinState = (typeof ATTESTED_PIN_STATES)[number];

export const ATTESTED_DECISION_OUTCOMES = [
  "allow_verified_receipt",
  "allow_unverified_receipt",
  "refuse_translation_unsupported",
  "refuse_equivocated_quarantined",
  "refuse_unverified",
  "refuse_pin_mismatch",
] as const;
export type AttestedDecisionOutcome = (typeof ATTESTED_DECISION_OUTCOMES)[number];

export interface AttestedUpstreamDecision {
  readonly outcome: AttestedDecisionOutcome;
  readonly quarantine: boolean;
}

/**
 * Total decision function over `(mode, routeKind, protocolMode, upstreamState, pinState)`.
 *
 * `required` is a request that asked for confidential serving: only an attested route may take it, translated onto that
 * route's API or not. A request that did not ask (`optional`) is never translated onto an attested route.
 */
export function decideAttestedUpstream(
  mode: AttestedVerificationMode,
  routeKind: AttestedRouteKind,
  protocolMode: AttestedProtocolMode,
  upstreamState: AttestedUpstreamState,
  pinState: AttestedPinState,
): AttestedUpstreamDecision {
  if (routeKind === "attested" && upstreamState === "equivocated_quarantined") {
    return { outcome: "refuse_equivocated_quarantined", quarantine: true };
  }
  if (routeKind === "attested" && pinState === "mismatched") {
    return { outcome: "refuse_pin_mismatch", quarantine: false };
  }
  if (mode === "required") {
    if (routeKind !== "attested" || upstreamState !== "verified_fresh") {
      return { outcome: "refuse_unverified", quarantine: false };
    }
    if (pinState === "unpinned") {
      return { outcome: "refuse_pin_mismatch", quarantine: false };
    }
    return { outcome: "allow_verified_receipt", quarantine: false };
  }
  if (routeKind !== "attested") {
    return { outcome: "allow_unverified_receipt", quarantine: false };
  }
  if (protocolMode === "translated") {
    return { outcome: "refuse_translation_unsupported", quarantine: false };
  }
  if (upstreamState !== "verified_fresh") {
    return { outcome: "refuse_unverified", quarantine: false };
  }
  if (pinState === "unpinned") {
    return { outcome: "refuse_pin_mismatch", quarantine: false };
  }
  return { outcome: "allow_verified_receipt", quarantine: false };
}
