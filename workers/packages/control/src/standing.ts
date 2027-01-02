import type { Protocol } from "@gray/protocol";
import { CATALOG_REASONS, type CatalogReason } from "./catalog.ts";

/**
 * Where a route stands with the control plane, and why a model has no route (crates/gray-gateway/src/catalog.rs
 * `standing`, `lane_standing`, `reasons`): the console's provider route view and the snapshot writer's public
 * catalog (gray-jobs' ConfigDO) both derive them from one read of supply. Pure; each caller reads the rows and
 * decodes them into the shapes below, which are the fields the rules read of its own types.
 */

/** An endpoint's mappings and the states that decide whether it is routable (gray-control `EndpointState`). */
export interface EndpointState {
  readonly endpoint_id: string;
  readonly mappings: readonly (readonly [string, Protocol])[];
  readonly enabled: boolean;
  readonly paused: boolean;
  readonly quarantined: boolean;
  readonly active_revoked: boolean;
  readonly workspace_closed: boolean;
  readonly provider_active: boolean;
  /** Whether the endpoint uses `auth: "lane_relay"` (`laneStanding`). */
  readonly lane?: boolean;
  /** Whether the endpoint is a relay stack (`lane.mode === "stack"`), whose daily check failures report `verification_failed`. */
  readonly stack?: boolean;
}

/** Where one route stands with the control plane (catalog.rs `Standing`). */
export type Standing = "withdrawn" | "suspended" | "paused" | "awaiting_verification" | "verification_failed" | "verification_expired" | "no_approved_price" | "price_expired" | "ready";

/** `From<Standing> for Reason`: the catalog folds the two kinds of waiting into `recovering`. */
export function catalogReason(s: Standing): CatalogReason {
  switch (s) {
    case "withdrawn":
      return "provider_withdrawn";
    case "suspended":
      return "provider_suspended";
    case "paused":
      return "provider_paused";
    case "awaiting_verification":
    case "ready":
      return "recovering";
    default:
      return s;
  }
}

/** The OfferKey of a route, as a map key. */
export const offerKey = (endpointId: string, model: string, protocol: Protocol): string => JSON.stringify([endpointId, model, protocol]);

/** What the rules read of a routable endpoint (gray-control `ProviderEndpoint`). */
export interface StandingEndpoint {
  readonly id: string;
  readonly credential_generation: number;
  readonly config_fingerprint: string;
}

/** What the rules read of a verification (gray-control `VerificationRecord`). */
export interface StandingRecord {
  readonly endpoint_id: string;
  readonly model: string;
  readonly protocol: Protocol;
  readonly credential_generation: number;
  readonly config_fingerprint: string;
  readonly outcome: "pass" | "fail" | "inconclusive";
  /** Unix seconds. */
  readonly checked_at: number;
  /** Unix seconds. */
  readonly expires_at: number;
  readonly evaluator_version: string;
}

/** What one read of supply holds, which the standings are derived from (catalog.rs `Supply`). */
export interface Supply<O extends { readonly eligible_until: number } = { readonly eligible_until: number }> {
  /** Every endpoint mapping one of the models asked about, routable or not. */
  readonly states: readonly EndpointState[];
  /** The routable endpoints (`gateway_registry`). */
  readonly registry: readonly StandingEndpoint[];
  /** Their latest verification per binding. */
  readonly evidence: readonly StandingRecord[];
  /** Optional recent verifications (newest-first, up to 4 per binding) used for consecutive check-failure rules. */
  readonly recentEvidence?: readonly StandingRecord[];
  /** Optional closed-list attempt-code validator (`isRouteAttemptCode`) for stack check failure records (N3 soak). */
  readonly isAttemptCode?: (code: string) => boolean;
  /** The active approved offers, by `offerKey`. */
  readonly offers: ReadonlyMap<string, O>;
  /** The `offerKey`s of approved offers among `states` whose validity has ended. */
  readonly lapsed: ReadonlySet<string>;
  /** Whether the gateway can bill an offer. */
  readonly billable: (offer: O) => boolean;
  /** Unix seconds. */
  readonly now: number;
  /**
   * The routes whose relay declines every request for their model, as `endpoint_id\u0000model\u0000protocol`
   * (@gray/snapshot `declineRunKey`): such a route's reason is `declining`, whatever its standing.
   */
  readonly declining?: ReadonlySet<string>;
  /**
   * The routes their model check holds back from customers, by `offerKey`: such a route's reason is `model_check_held`
   * where its standing alone would say it is about to return (`recovering`); any other standing keeps its own.
   */
  readonly held?: ReadonlySet<string>;
}

/** `withdrawn_by_gray`: a record of Gray's own maintenance (an interrupted re-check, a master key rotation). */
export function withdrawnByGray(r: Pick<StandingRecord, "evaluator_version">): boolean {
  return r.evaluator_version.startsWith("operational-withdrawal-v1/") || r.evaluator_version.startsWith("master-key-rotation-v1/");
}

/** Base evaluator version of passing confidential-lane stack daily checks. */
export const STACK_DAILY_CHECK_VERSION = "stack-daily-check/v1";
/** Prefix of Z24+ failed/inconclusive stack daily checks carrying a closed-list attempt code (`stack-daily-check/v1/<code>`). */
export const STACK_DAILY_CHECK_CODED_PREFIX = "stack-daily-check/v1/";

const CLOSED_ATTEMPT_CODE_TOKEN = /^[a-z][a-z0-9_]{1,63}$/;

/**
 * Extracts the closed-list attempt code from a stack daily check record's `evaluator_version`
 * (`stack-daily-check/v1/<code>`), or returns `null` when the record lacks a closed-list attempt code
 * (for example a pre-Z24 bare `stack-daily-check/v1` record). When `isAttemptCode` is supplied,
 * the extracted code must also be a member of that closed allowlist.
 */
export function stackCheckAttemptCode(
  evaluatorVersion: string | undefined,
  isAttemptCode?: (code: string) => boolean,
): string | null {
  if (typeof evaluatorVersion !== "string" || !evaluatorVersion.startsWith(STACK_DAILY_CHECK_CODED_PREFIX)) return null;
  const code = evaluatorVersion.slice(STACK_DAILY_CHECK_CODED_PREFIX.length);
  if (!CLOSED_ATTEMPT_CODE_TOKEN.test(code)) return null;
  if (isAttemptCode !== undefined && !isAttemptCode(code)) return null;
  return code;
}

/** Minimum consecutive non-withdrawn failed checks before verification hides a stack route. */
export const ROUTE_CHECK_FAILURE_MIN_COUNT = 2;
/** Minimum elapsed seconds between oldest and newest consecutive failed checks before hiding (5 minutes). */
export const ROUTE_CHECK_FAILURE_MIN_SPAN_SECONDS = 5 * 60;

export interface CheckFailureStreak {
  /** True iff >= 2 consecutive non-withdrawn coded failed/inconclusive checks span >= 5 minutes. */
  readonly tripped: boolean;
  /** Number of consecutive non-withdrawn coded failed/inconclusive checks at the head of history. */
  readonly count: number;
  /** Newest consecutive coded failed check timestamp (Unix seconds), or null if none. */
  readonly latestFailSec: number | null;
  /** Oldest consecutive coded failed check timestamp in the active streak (Unix seconds), or null if none. */
  readonly firstFailSec: number | null;
}

/**
 * Evaluates whether a binding's recent verification records hold at least `ROUTE_CHECK_FAILURE_MIN_COUNT` (2)
 * consecutive non-withdrawn coded failed/inconclusive stack checks spanning at least
 * `ROUTE_CHECK_FAILURE_MIN_SPAN_SECONDS` (5 minutes). Gray withdrawals and pre-Z24 records missing a closed-list
 * attempt code (`stack-daily-check/v1/<code>`) are skipped and NEVER count toward hiding or `'not_passed'`;
 * any pass breaks the streak.
 */
export function hasConsecutiveFailedChecks(
  verifications: readonly (Pick<StandingRecord, "outcome" | "checked_at"> & { readonly evaluator_version?: string })[],
  isAttemptCode?: (code: string) => boolean,
): CheckFailureStreak {
  if (verifications.length === 0) return { tripped: false, count: 0, latestFailSec: null, firstFailSec: null };
  // Stable sort descending by `checked_at` preserves newest-first SQL rowid order on same-second ties.
  const ordered = [...verifications].sort((a, b) => b.checked_at - a.checked_at);
  let count = 0;
  let latestFailSec: number | null = null;
  let firstFailSec: number | null = null;
  for (const v of ordered) {
    if (v.outcome === "inconclusive" && withdrawnByGray({ evaluator_version: v.evaluator_version ?? "" })) continue;
    if (v.outcome === "fail" || v.outcome === "inconclusive") {
      // N3 soak guard: a stack check record without a closed-list attempt code (pre-Z24 entry) never counts.
      if (stackCheckAttemptCode(v.evaluator_version, isAttemptCode) === null) continue;
      count += 1;
      if (latestFailSec === null) latestFailSec = v.checked_at;
      firstFailSec = v.checked_at;
      continue;
    }
    break;
  }
  const tripped =
    count >= ROUTE_CHECK_FAILURE_MIN_COUNT &&
    latestFailSec !== null &&
    firstFailSec !== null &&
    latestFailSec - firstFailSec >= ROUTE_CHECK_FAILURE_MIN_SPAN_SECONDS;
  return { tripped, count, latestFailSec, firstFailSec };
}

/** The price part of `standing` and `lane_standing`, once the endpoint is in the registry. */
function priceStanding<O extends { readonly eligible_until: number }>(endpointId: string, model: string, protocol: Protocol, supply: Supply<O>): Standing {
  const key = offerKey(endpointId, model, protocol);
  const offer = supply.offers.get(key);
  if (offer !== undefined) {
    if (offer.eligible_until <= supply.now) return "price_expired";
    if (!supply.billable(offer)) return "no_approved_price";
    // Verified and priced: the route is (being) published.
    return "ready";
  }
  return supply.lapsed.has(key) ? "price_expired" : "no_approved_price";
}

/** `standing`: the first thing, in the order the gateway checks them, that keeps the route out of the published set. */
export function standing<O extends { readonly eligible_until: number }>(state: EndpointState, model: string, protocol: Protocol, supply: Supply<O>): Standing {
  if (state.workspace_closed) return "withdrawn";
  if (!state.provider_active || state.quarantined) return "suspended";
  if (state.paused || state.active_revoked || !state.enabled) return "paused";
  const endpoint = supply.registry.find((e) => e.id === state.endpoint_id);
  // Routable by its state, but not in the registry this read found.
  if (endpoint === undefined) return "awaiting_verification";
  const record = supply.evidence.find(
    (v) => v.endpoint_id === endpoint.id && v.model === model && v.protocol === protocol && v.credential_generation === endpoint.credential_generation && v.config_fingerprint === endpoint.config_fingerprint,
  );
  // No verification of the current credential and configuration yet.
  if (record === undefined) return "awaiting_verification";
  if (record.outcome === "fail") return "verification_failed";
  if (record.outcome === "inconclusive") return withdrawnByGray(record) ? "awaiting_verification" : "verification_failed";
  if (record.checked_at > supply.now) return "awaiting_verification";
  if (record.expires_at <= supply.now) return "verification_expired";
  return priceStanding(endpoint.id, model, protocol, supply);
}

/**
 * `lane_standing`: `standing` for a confidential-lane relay's route, which has no console verification to wait
 * for: the lane verifies the relay by attestation and signatures, so the bar is the workspace, the endpoint
 * and its approved price (design v2 section B, module L3). Every other route keeps `standing`'s order, where
 * a missing record is `awaiting_verification`.
 */
export function laneStanding<O extends { readonly eligible_until: number }>(state: EndpointState, model: string, protocol: Protocol, supply: Supply<O>): Standing {
  if (state.workspace_closed) return "withdrawn";
  if (!state.provider_active || state.quarantined) return "suspended";
  if (state.paused || state.active_revoked || !state.enabled) return "paused";
  const endpoint = supply.registry.find((e) => e.id === state.endpoint_id);
  // An endpoint the registry does not list serves nothing, whatever its price.
  if (endpoint === undefined) return "withdrawn";
  if (state.stack === true) {
    const source = supply.recentEvidence ?? supply.evidence;
    const records = source.filter(
      (v) => v.endpoint_id === endpoint.id && v.model === model && v.protocol === protocol && v.credential_generation === endpoint.credential_generation && v.config_fingerprint === endpoint.config_fingerprint,
    );
    if (hasConsecutiveFailedChecks(records, supply.isAttemptCode).tripped) return "verification_failed";
  }
  return priceStanding(endpoint.id, model, protocol, supply);
}

/** One mapping of a model and why it has no route. */
export interface RouteReason {
  readonly endpoint_id: string;
  readonly protocol: Protocol;
  readonly reason: CatalogReason;
}

/**
 * Why each mapping of `model` under one of the `protocols` it was listed under has no route (a mapping under another
 * protocol never served what the customer lost): held by its model check before declining, and either before its
 * standing's own reason, but for a held one whose standing keeps it out by itself.
 */
export function routeReasons<O extends { readonly eligible_until: number }>(model: string, protocols: readonly string[], supply: Supply<O>): RouteReason[] {
  const out: RouteReason[] = [];
  for (const state of supply.states) {
    const judge = state.lane === true ? laneStanding : standing;
    for (const [mapped, protocol] of state.mappings) {
      if (mapped !== model || !protocols.includes(protocol)) continue;
      const own = catalogReason(judge(state, model, protocol, supply));
      const reason =
        own === "recovering" && supply.held?.has(offerKey(state.endpoint_id, model, protocol)) === true
          ? "model_check_held"
          : supply.declining?.has(`${state.endpoint_id}\u0000${model}\u0000${protocol}`) === true
            ? "declining"
            : own;
      out.push({ endpoint_id: state.endpoint_id, protocol, reason });
    }
  }
  return out;
}

/** `given` once each, in the declaration order of catalog.rs `Reason` (the server's BTreeSet). */
export const orderedReasons = (given: Iterable<string>): CatalogReason[] => {
  const all = new Set(given);
  return CATALOG_REASONS.filter((r) => all.has(r));
};

/** `reasons`: why `model` has no route, one reason per distinct cause among its mappings' (`routeReasons`), in order. */
export function reasons<O extends { readonly eligible_until: number }>(model: string, protocols: readonly string[], supply: Supply<O>): CatalogReason[] {
  const found = routeReasons(model, protocols, supply);
  return found.length === 0 ? ["provider_withdrawn"] : orderedReasons(found.map((r) => r.reason));
}
