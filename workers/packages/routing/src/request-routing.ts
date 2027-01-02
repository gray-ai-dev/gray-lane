// How one request was routed, as the request log keeps it (docs/utility-routing-reads.md "Request routing evidence"):
// the record both entries write into `request_logs.routing` and the two views the reads answer. Wire shapes in
// snake_case, as the column and the API carry them; the server's request_log/routing.rs is the same.

import {
  PRICE_OVERFLOW_DISCLOSURE_REASONS,
  type PriceOverflowDisclosureReason,
} from "@gray/attest/price-guard";
import { STOPS, type Stop } from "@gray/errors/stops";
import { asBool, asF64, asStr, asU64, get, isArray, isObject, type Json, type JsonObject } from "@gray/json";
import { PROTOCOLS, type Protocol } from "@gray/protocol";
import type { ModeSource } from "./params.ts";
import { AFFINITY_MODES, REQUESTED_SORTS, type AffinityMode, type Constraint, type MetricSource, type Preset, type RequestedSort, type SessionRedraw, type TtftPercentile } from "./utility-types.ts";

export { PRICE_OVERFLOW_DISCLOSURE_REASONS, type PriceOverflowDisclosureReason };

/** The record's format; a reader that meets another answers `routing: null`. */
export const REQUEST_ROUTING_VERSION = 1;

/** Minimum served/initial route cost ratio recorded as a notable price failover (`failover_price_multiple`, OD-270). */
export const FAILOVER_PRICE_MULTIPLE_THRESHOLD = 1.1;

/** A requirement of the routing parameters: the constraints, in the order they filter. */
export type RoutingRequirementName = Constraint;
/** Why the plan put its head first (`routing_head_reason`). */
export type RoutingHeadReason = "ranking" | "session" | "order" | "tool_call_issuer" | "account_block" | "unselected" | "recovery_probe" | "recovery_trial";
/** The level a provider preference member came from. */
export type PreferenceLevel = "request" | "key" | "workspace";
/** Closed list of preference levels (`request`, `key`, `workspace`). */
export const ROUTING_PREFERENCE_LEVELS = ["request", "key", "workspace"] as const satisfies readonly PreferenceLevel[];
/** Upper bound on recorded preference list lengths (`order_len`, `only_len`, `ignore_len`). */
export const ROUTING_PREFERENCE_LEN_MAX = 4_096;

/**
 * Closed-value summary of the request's layered routing preference (`OpsRequestRouting.preference_summary`,
 * 2026-12-19): levels that stated a preference, bounded list lengths, requested sort, price-ceiling presence,
 * `allow_fallbacks`, and affinity mode. Never carries provider IDs, supplier refs, tag patterns, prices, or free text.
 */
export interface RoutingPreferenceSummary {
  readonly sources: readonly PreferenceLevel[];
  readonly order_len: number;
  readonly only_len: number;
  readonly ignore_len: number;
  readonly sort: RequestedSort | null;
  readonly max_price_set: boolean;
  readonly allow_fallbacks: boolean;
  readonly affinity_mode: AffinityMode;
  /**
   * True when the customer explicitly pinned or ordered routes (`only`, `order`, `model@<ref>`, key/workspace-level
   * `only`, or `ignore` leaving a single supplier), excluding Gray's own model checks (2026-12-23 anti-griefing).
   * Absent when false and in records written before this field.
   */
  readonly pinned?: boolean;
}

/**
 * Canonical closed retry-stop vocabulary (re-exported directly from `@gray/errors/stops`):
 * why no further upstream attempt was made after a failure, or `served` when a retry succeeded.
 */
export const ROUTING_RETRY_STOPS = STOPS;
/**
 * What a request offers to tell its conversation from others (`conversation_source`, 2026-12-22), the first that applies:
 * `client` a session header; `continuation` stored state of an earlier turn; `cache_key` a cache key the client states;
 * `prefix` a prompt that caches and was read whole, so that its beginning can name it; `none`. A word, never the value.
 */
export const CONVERSATION_SOURCES = ["client", "continuation", "cache_key", "prefix", "none"] as const;
export type ConversationSource = (typeof CONVERSATION_SOURCES)[number];
export type RoutingRetryStop = Stop;

/** A requirement in force, in the filter order; `percentile` for `max_ttft_ms` only, one entry per percentile. */
export interface RoutingRequirement {
  readonly name: RoutingRequirementName;
  readonly percentile?: TtftPercentile;
  readonly limit: number;
  readonly source: "request" | "preset";
  /** The preset's own limit the request's value took the place of. */
  readonly replaces: number | null;
}

export interface RoutingPreferenceEntry {
  /** As written: a supplier or route reference, or a tag pattern. */
  readonly value: string;
  readonly source: PreferenceLevel;
  /** It names a route of this model on this API. */
  readonly serves: boolean;
}

export interface RoutingPreference {
  readonly only: readonly RoutingPreferenceEntry[];
  readonly ignore: readonly RoutingPreferenceEntry[];
  readonly order: readonly RoutingPreferenceEntry[];
  readonly max_price: {
    readonly input_microusd_per_million: number | null;
    readonly output_microusd_per_million: number | null;
    readonly source: PreferenceLevel;
  } | null;
}

/** What left a route out, or in a refusal what emptied the set (the best value seen); never names a route. */
export type RoutingExclusion =
  /** `value` null when the route has no finite value: `min_context_tokens` on a model whose context window is unknown, or `max_price_multiple` against a reference whose workload cost is 0. */
  | { readonly name: RoutingRequirementName; readonly percentile?: TtftPercentile; readonly value: number | null; readonly limit: number; readonly source: "request" | "preset" }
  | { readonly name: "only" | "ignore"; readonly source: PreferenceLevel }
  | { readonly name: "max_price"; readonly rate: "input" | "output"; readonly value: number; readonly limit: number; readonly source: PreferenceLevel };

export interface RoutingSession {
  readonly state: "new" | "kept" | "changed" | "off";
  /** When a kept session was established. */
  readonly since_ms: number | null;
  readonly change: {
    readonly reason: SessionRedraw;
    /** The supplier reference of the session's provider until then; null when the reader no longer knows that route. */
    readonly provider: string | null;
    /** For `price` on the main entry only: the workload at the established and at the current price, fee included. */
    readonly previous_cost_microusd: number | null;
    readonly cost_microusd: number | null;
  } | null;
}

/** One of the model's routes as routing saw it for the request (operators only). */
export interface RoutingCandidate {
  /** The supplier reference, the route reference, the offer's declared region, the endpoint. */
  readonly provider: string;
  readonly route: string;
  readonly region: string | null;
  readonly endpoint_id: string;
  readonly standing: "chosen" | "draw" | "behind" | "excluded" | "unavailable";
  /** Its probability of being first for a new session, for a route in the band. */
  readonly share: number | null;
  /** U_best / U − 1 (0 for the best); null when not scored. */
  readonly behind: number | null;
  /** `c_workload` at its customer price, fee included, whole micro-USD. */
  readonly cost_microusd: number | null;
  readonly ttft_ms: number | null;
  readonly tps: number | null;
  readonly availability: number | null;
  readonly basis: { readonly ttft: MetricSource; readonly tps: MetricSource; readonly availability: MetricSource } | null;
  /** Cumulative TTFT samples, never decayed. */
  readonly measured: number;
  readonly excluded_by: RoutingExclusion | null;
}

/** The record (`request_logs.routing`) and the operator's view (the record without `v`). */
export interface OpsRequestRouting {
  readonly entry: "main" | "confidential";
  readonly policy_version: number;
  readonly preset: Preset;
  readonly preset_stated: boolean | null;
  /**
   * Where the preset came from: the request named it; null when it did not (the standard preset). Written by both
   * entries; a record written before r20 has none. `key`, its API key's default named it, is only in records r20 wrote:
   * since r21 a key's default names no mode (`ModeSource`).
   */
  readonly mode_source: ModeSource | null;
  readonly explicit: boolean | null;
  readonly api: "generation" | "other";
  readonly ttft_percentile: TtftPercentile;
  /** e^Δ − 1. */
  readonly band: number;
  readonly thresholds: { readonly own: number; readonly p99: number };
  readonly requirements: readonly RoutingRequirement[] | null;
  readonly preference: RoutingPreference | null;
  readonly workload: { readonly input_tokens: number; readonly output_tokens: number; readonly cache_hit_ratio: number; readonly source: "request" | "preset" } | null;
  readonly reference: { readonly cost_microusd: number; readonly source: "catalog" | "override" } | null;
  readonly head_reason: RoutingHeadReason | null;
  readonly session: RoutingSession | null;
  readonly eligible: number;
  readonly in_draw: number;
  readonly chosen: { readonly supplier: string; readonly endpoint_id: string; readonly region: string | null } | null;
  readonly candidates: readonly RoutingCandidate[] | null;
  readonly omitted: number;
  readonly refusal: { readonly exclusion: RoutingExclusion } | null;
  /**
   * `unapplied`: the request asked for a check that reads the feed (`min_availability`, `max_ttft_ms`, `min_tps`) and
   * routing made none, the isolate having no current ranking base; its routes stood on the fixed values. Absent when the
   * checks were made or none was asked for, and in every record written before it. Written by both entries, a session's
   * head included; the customer's view never names it.
   *
   * `relaxed` (2026-11-26): the preset's own `min_availability` alone left the request no route, so routing served the
   * most available routes that pass every other check (docs/utility-routing.md "Constraints and the price cap"); the
   * requirement keeps the preset's limit, and the chosen route's availability is below it. Never with `unapplied`: a
   * floor is relaxed only where it was checked.
   */
  readonly checks?: RoutingChecks;
  /**
   * Candidate skip reasons recorded on 0-attempt capacity/quote/rest refusals (operators only; absent on
   * normal served requests, customer views, confidential projections, and records written before this field).
   */
  readonly skipped?: readonly RoutingSkippedCandidate[];
  /**
   * Terminal post-choice dispatch skip recorded on 0-attempt refusals where `refusal === null` (operators only;
   * carried by both main and confidential entries, never in customer views, and absent on normal served requests
   * or any request with >= 1 attempt).
   */
  readonly dispatch_skip?: RoutingDispatchSkip;
  /**
   * A request a private pool covers but could not serve, served as plain public traffic because the pool allows it
   * (dark pool public fallback): the pool and why. Written by both entries (a lane falls back to its own public
   * routes, design note item 8); absent on every other request and in records written before it. Never in customer
   * views.
   */
  readonly pool_fallback?: RoutingPoolFallback;
  /**
   * A request a private pool covers that the pool refused 503 `private_pool_unavailable`: the pool and why. Written by
   * both entries, also on a refusal made before any route was ranked (the record then has no candidates, chosen route or
   * head); absent on every other request and in records written before it. Never in customer views.
   */
  readonly pool_refusal?: RoutingPoolRefusal;
  /**
   * Present when failover succeeded on a route priced more than 1.1× higher than the first attempted route (OD-270,
   * 2026-12-16): ratio of served route workload cost to first attempted route workload cost, rounded to 2 decimal places.
   */
  readonly failover_price_multiple?: number;
  /**
   * Present when the served route exceeded the default 1.5x cross-protocol price-overflow floor (OD-270 Option C,
   * 2026-12-19): closed reason (`official_reference_anchor` or `price_overflow_allowed`), paired with
   * `price_guard_multiple`. Carried on both main and confidential entries and visible in customer and operator views.
   */
  readonly price_guard_reason?: PriceOverflowDisclosureReason;
  /**
   * Ratio of the served route's all-in workload cost to the cheapest eligible cross-protocol anchor workload cost
   * (> 1, rounded to 2 decimal places), paired with `price_guard_reason`.
   */
  readonly price_guard_multiple?: number;
  /**
   * Present only when `head_reason` is `unselected` (guarded exploration, docs/utility-routing.md "Draw and order" 5,
   * 2026-12-18): the in-window route the draw had put first, before exploration moved an outside-window route ahead of
   * it, and the price cap the explored route was held to. Absent on every other request and in records written before
   * it. Operators only: never in customer views. The confidential entry's record carries the pick's endpoint id alone
   * (ruled 2026-12-18): both amounts or neither.
   */
  readonly explore?: RoutingExplore;
  /**
   * Closed-value summary of the layered routing preference (2026-12-19): levels, bounded list lengths, sort enum,
   * price-ceiling flag, `allow_fallbacks`, and affinity mode. Carried by both main and confidential entries; absent in
   * pre-upgrade records and pre-preference refusals. Operators only: never in customer views.
   */
  readonly preference_summary?: RoutingPreferenceSummary;
  /**
   * Whether the request was marked as a client retry (`x-stainless-retry-count >= 1`, 2026-12-19). Carried by both
   * main and confidential entries when dispatch ran; absent in pre-upgrade records and pre-dispatch refusals.
   * Operators only: never in customer views.
   */
  readonly client_retrying?: boolean;
  /**
   * What the request offers to tell its conversation from others (`CONVERSATION_SOURCES`, 2026-12-22). Carried by both
   * main and confidential entries once a generation request was priced; absent before that and in earlier records.
   * Operators only: never in customer views.
   */
  readonly conversation_source?: ConversationSource;
  /**
   * Closed reason retries stopped (`ROUTING_RETRY_STOPS`, matching `@gray/errors` `STOPS`, 2026-12-19). Carried by
   * both main and confidential entries when a retry occurred or stopped; absent on clean first-attempt replies and in
   * pre-upgrade records. Operators only: never in customer views.
   */
  readonly retry_stop?: RoutingRetryStop;
  /**
   * Present when a dearer route was passed over because the request's hold could not be raised to cover it
   * (docs/holds-raise.md section 6), whether or not another route then served: why, and the bound the last such route
   * needed. Carried by both entries; never beside a `refusal`, which ranks no route. In the customer's view and the
   * operator's: it names no balance, route or supplier. Never in a supplier's or a relay's.
   */
  readonly hold_raise?: RoutingHoldRaise;
}

/** Closed reasons a hold was not raised (@gray/lane-wire `LANE_ROUTING_HOLD_RAISE_REASONS`): the balance or the key's limit had no room, the shard refused for a reason of its own, or nobody answered. */
export const ROUTING_HOLD_RAISE_REASONS = ["balance", "key_limit", "refused", "unconfirmed"] as const;
export type RoutingHoldRaiseReason = (typeof ROUTING_HOLD_RAISE_REASONS)[number];

/** The most a recorded bound may be: what one charge may be (@gray/holds `MAX_ENTRY_MICROUSD`, $100). */
export const ROUTING_HOLD_RAISE_MAX_MICROUSD = 100_000_000;

/** `OpsRequestRouting.hold_raise`: why the hold was not raised, and the bound the route passed over needed, 1 to `ROUTING_HOLD_RAISE_MAX_MICROUSD`. */
export interface RoutingHoldRaise {
  readonly reason: RoutingHoldRaiseReason;
  readonly required_microusd: number;
}

/**
 * `OpsRequestRouting.explore`: the in-window pick exploration compared against, and the cap it applied. The main entry
 * writes all three members; the confidential entry the endpoint id alone (`confidentialRouting`).
 */
export interface RoutingExplore {
  /** The in-window pick's endpoint, as `chosen.endpoint_id` names one. */
  readonly pick_endpoint_id: string;
  /** The in-window pick's `c_workload` at its customer price, fee included, whole micro-USD (as a candidate's `cost_microusd`). */
  readonly pick_cost_microusd?: number;
  /** `max(pick c_workload, COST_FLOOR_USD) × 1.25 × (1 + 1e-12)`, whole micro-USD, rounded the same way. */
  readonly cap_microusd?: number;
}

/**
 * Why a private pool refused a request it covers (`OpsRequestRouting.pool_refusal.reason`), a closed set:
 * - `pool_paused`: the pool or every overlay for the pair is paused;
 * - `pool_unpriced`: the snapshot holds no valid price of the pool for the pair (its pricing does not parse, a uniform
 *   tariff missing or off, a stub the snapshot's size budget made, a pool written before `coverage` with no active
 *   overlay), so it fails closed;
 * - `pool_lane_unpriceable`: on a lane, a clearing pool the lane cannot price (lane-bridge's stub of it);
 * - `pool_no_verified_route_on_api`: no endpoint the pool prices has a current route on the request's API able to carry
 *   it (its check on that API has not passed or did not prove what the request needs, or it does not map the model
 *   there); a pool request is never translated onto another API;
 * - `pool_no_live_route`: the pool's endpoints have routes on the API, but none can take the request now (down,
 *   outdated, out of region, not admitting the client, or the endpoint holding its continuation left the pool);
 * - `pool_capacity_saturated`: the pool's reservation was refused at admission for its loss budget (exhausted, halted,
 *   its solvency lease or UTC day not synced);
 * - `pool_budget_unavailable`: the pool's reservation could not be made for another cause (its budget service did not
 *   answer, refused the reservation as invalid, or the hold's loss could not be bounded);
 * - `pool_request_excluded`: the request's own constraints (its price cap, `verifiable`) left none of the pool's routes;
 * - `fallback_price_cap`: the pool let the request go public, and every public route costs more than the pool's
 *   fallback price cap (`fallback_max_price_multiple` of the model's reference price) where the request's own cap is
 *   not lower;
 * - `fallback_no_reference`: the pool let the request go public, and the model has no reference price, so the pool's
 *   fallback price cap cannot be applied: the request is refused rather than served uncapped.
 */
export const ROUTING_POOL_REFUSAL_REASONS = [
  "pool_paused",
  "pool_unpriced",
  "pool_lane_unpriceable",
  "pool_no_verified_route_on_api",
  "pool_no_live_route",
  "pool_capacity_saturated",
  "pool_budget_unavailable",
  "pool_request_excluded",
  "fallback_price_cap",
  "fallback_no_reference",
] as const;
export type RoutingPoolRefusalReason = (typeof ROUTING_POOL_REFUSAL_REASONS)[number];

/** `OpsRequestRouting.pool_refusal`: the pool's opaque id and the reason. */
export interface RoutingPoolRefusal {
  readonly pool_id: string;
  readonly reason: RoutingPoolRefusalReason;
}

import { ROUTING_POOL_FALLBACK_REASONS, type RoutingPoolFallbackReason } from "./pool-fallback-reasons.ts";

export { ROUTING_POOL_FALLBACK_REASONS, type RoutingPoolFallbackReason };

/** `OpsRequestRouting.pool_fallback`: the pool's opaque id and the reason. */
export interface RoutingPoolFallback {
  readonly pool_id: string;
  readonly reason: RoutingPoolFallbackReason;
}

/** The pattern of `pool_fallback.pool_id` (a dark pool id, as @gray/snapshot validates it). */
export const ROUTING_POOL_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

/** What the record says of the checks that read the feed (`OpsRequestRouting.checks`): one closed word. */
export type RoutingChecks = "unapplied" | "relaxed";

/** High-level cause of a candidate skip on a 0-attempt refusal (`OpsRequestRouting.skipped`). */
export const ROUTING_SKIP_REASONS = ["capacity", "quote", "rest"] as const;
export type RoutingSkipReason = (typeof ROUTING_SKIP_REASONS)[number];

/** One candidate skipped before a 0-attempt refusal (operators only). */
export interface RoutingSkippedCandidate {
  readonly endpoint_id: string;
  readonly reason: RoutingSkipReason;
  /** Underlying gateway skip or shard refusal label (e.g. `busy`, `unanswered`, `price_above_bound`, `resting`). */
  readonly detail: string;
  /**
   * Skipped route's exact protocol (`route.protocol`, Rule 3) on `resting`, `breaker_open`, and
   * `breaker_recovering` skips so translated skips bucket onto the skipped route's exact `offerKey`.
   * Absent on other skip details and records written before this field.
   */
  readonly protocol?: Protocol;
}

/** Closed post-choice dispatch step where a candidate was passed over without sending an attempt (`OpsRequestRouting.dispatch_skip`). */
export const ROUTING_DISPATCH_SKIP_STEPS = ["permit", "policy", "stack_plan", "lane_pick", "bound", "body_limit", "other"] as const;
export type RoutingDispatchSkipStep = (typeof ROUTING_DISPATCH_SKIP_STEPS)[number];

/** Closed permit refusal reasons recorded when `dispatch_skip.step === "permit"` (`@gray/endpoint` `RefusalReason | "unanswered"`). */
export const ROUTING_DISPATCH_PERMIT_REASONS = [
  "unconfigured",
  "withdrawn",
  "breaker_open",
  "breaker_recovering",
  "busy",
  "circuit",
  "budget",
  "retry_concurrency",
  "resting",
  "relay_decline_rest",
  "unanswered",
] as const;
export type RoutingDispatchPermitReason = (typeof ROUTING_DISPATCH_PERMIT_REASONS)[number];

/** Closed token pattern for `dispatch_skip.reason` (1..128 chars, e.g. `capacity`, `lane_stack_unavailable:peer_unpinned`). */
export const ROUTING_DISPATCH_SKIP_REASON_PATTERN = /^[a-z][a-z0-9_]{0,63}(?::[a-z][a-z0-9_]{0,62})?$/;

/** Opaque `<region>/<index>` shard label pattern for `dispatch_skip.shard` (3..39 chars, e.g. `wnam/0`). */
export const ROUTING_DISPATCH_SHARD_PATTERN = /^[A-Za-z0-9._:-]{1,32}\/(?:0|[1-9][0-9]{0,5})$/;

/** Terminal post-choice dispatch skip recorded on 0-attempt refusals (operators only). */
export interface RoutingDispatchSkip {
  readonly step: RoutingDispatchSkipStep;
  readonly reason: string;
  readonly permit_reason?: RoutingDispatchPermitReason;
  readonly borrowing?: boolean;
  readonly shard?: string;
}

export interface RequestRoutingRecord extends OpsRequestRouting {
  readonly v: typeof REQUEST_ROUTING_VERSION;
}

/** The customer's view: nothing about other providers. */
export interface RequestRouting {
  readonly entry: "main" | "confidential";
  /** The stored record's `preset` (format v1 keeps the member's name; r20 renamed it where a customer reads it). */
  readonly mode: Preset;
  readonly mode_source: ModeSource | null;
  readonly api: "generation" | "other";
  readonly requirements: readonly RoutingRequirement[] | null;
  readonly preference: RoutingPreference | null;
  readonly head_reason: RoutingHeadReason | null;
  readonly in_draw: number;
  readonly session: RoutingSession | null;
  readonly chosen: { readonly supplier: string } | null;
  readonly refusal: { readonly exclusion: RoutingExclusion } | null;
  readonly failover_price_multiple?: number;
  readonly price_guard_reason?: PriceOverflowDisclosureReason;
  readonly price_guard_multiple?: number;
  readonly hold_raise?: RoutingHoldRaise;
}

// ---------------------------------------------------------------- reading a stored record back

/** What `requestRoutingOf` throws inside: the value is not a record of this format. */
class Unreadable extends Error {}
const fail = (): never => {
  throw new Unreadable();
};
type Read<T> = (v: Json) => T;

/** The largest integer a record holds (2^53 − 1): what a JavaScript number holds exactly, as the server reads it. */
const SAFE_INTEGER = BigInt(Number.MAX_SAFE_INTEGER);
/** The most candidates a record keeps (`omitted` counts the rest). */
const MAX_CANDIDATES = 8;

/** The words of a closed type, listed once each (a missing or extra word fails the type check). */
const wordsOf = <W extends string>(all: Readonly<Record<W, true>>): readonly W[] => Object.keys(all) as W[];

/** `v` as an object with every member of `required` and no member outside `required` and `optional`. */
function object(v: Json, required: readonly string[], optional: readonly string[] = []): JsonObject {
  if (!isObject(v)) return fail();
  if (!required.every((member) => Object.hasOwn(v, member))) return fail();
  if (!Object.keys(v).every((member) => required.includes(member) || optional.includes(member))) return fail();
  return v;
}
/** The member `key` of `o`, which `object` has checked is there. */
const at = (o: JsonObject, key: string): Json => get(o, key) as Json;
/** An integer from 0 to 2^53 − 1, written as one (never `1.0`): serde_json's `as_u64`. */
const count: Read<number> = (v) => {
  const n = asU64(v);
  return n === undefined || n > SAFE_INTEGER ? fail() : Number(n);
};
/** Any number, an integer as the nearest double: serde_json's `as_f64`. */
const number: Read<number> = (v) => asF64(v) ?? fail();
const atLeastZero: Read<number> = (v) => {
  const x = number(v);
  return x >= 0 ? x : fail();
};
const aboveFailoverThreshold: Read<number> = (v) => {
  const x = number(v);
  return x > FAILOVER_PRICE_MULTIPLE_THRESHOLD ? x : fail();
};
const aboveOne: Read<number> = (v) => {
  const x = number(v);
  return x > 1 ? x : fail();
};
/** A share: from 0 to 1. */
const fraction: Read<number> = (v) => {
  const x = number(v);
  return x >= 0 && x <= 1 ? x : fail();
};
const text: Read<string> = (v) => asStr(v) ?? fail();
/** A route or supplier reference: 64 lowercase hex digits. */
const reference: Read<string> = (v) => {
  const s = text(v);
  return /^[0-9a-f]{64}$/.test(s) ? s : fail();
};
const flag: Read<boolean> = (v) => asBool(v) ?? fail();
const word =
  <W extends string>(words: readonly W[]): Read<W> =>
  (v) =>
    typeof v === "string" && (words as readonly string[]).includes(v) ? (v as W) : fail();
/** A member that may be null. */
const nullable =
  <T>(read: Read<T>): Read<T | null> =>
  (v) =>
    v === null ? null : read(v);
const list =
  <T>(read: Read<T>): Read<T[]> =>
  (v) =>
    isArray(v) ? v.map((item) => read(item)) : fail();

const ENTRIES = wordsOf<OpsRequestRouting["entry"]>({ main: true, confidential: true });
const APIS = wordsOf<OpsRequestRouting["api"]>({ generation: true, other: true });
const PRESETS = wordsOf<Preset>({ interactive: true, autonomous: true, standard: true, flex: true });
const MODE_SOURCES = wordsOf<ModeSource>({ request: true, key: true });
const PERCENTILES = wordsOf<TtftPercentile>({ p50: true, p90: true, p99: true });
const CONSTRAINTS = wordsOf<Constraint>({ min_availability: true, max_ttft_ms: true, min_tps: true, min_context_tokens: true, max_price_multiple: true });
const VALUE_SOURCES = wordsOf<RoutingRequirement["source"]>({ request: true, preset: true });
const LEVELS = wordsOf<PreferenceLevel>({ request: true, key: true, workspace: true });
const HEAD_REASONS = wordsOf<RoutingHeadReason>({
  ranking: true,
  session: true,
  order: true,
  tool_call_issuer: true,
  account_block: true,
  unselected: true,
  recovery_probe: true,
  recovery_trial: true,
});
const SESSION_STATES = wordsOf<RoutingSession["state"]>({ new: true, kept: true, changed: true, off: true });
const REDRAWS = wordsOf<SessionRedraw>({ failed: true, circuit: true, rest: true, blocked: true, price: true, preference: true, constraint: true, gone: true });
const STANDINGS = wordsOf<RoutingCandidate["standing"]>({ chosen: true, draw: true, behind: true, excluded: true, unavailable: true });
const METRIC_SOURCES = wordsOf<MetricSource>({ own: true, estimated: true, start: true, fixed: true });
const RATES = wordsOf<"input" | "output">({ input: true, output: true });
const REFERENCE_SOURCES = wordsOf<"catalog" | "override">({ catalog: true, override: true });
const CHECKS = wordsOf<RoutingChecks>({ unapplied: true, relaxed: true });

/** A requirement's or an exclusion's `percentile`: absent, or a percentile (never null); written only when there is one. */
const percentileOf = (o: JsonObject): { readonly percentile?: TtftPercentile } =>
  Object.hasOwn(o, "percentile") ? { percentile: word(PERCENTILES)(at(o, "percentile")) } : {};

const requirement: Read<RoutingRequirement> = (v) => {
  const o = object(v, ["name", "limit", "source", "replaces"], ["percentile"]);
  return { name: word(CONSTRAINTS)(at(o, "name")), ...percentileOf(o), limit: number(at(o, "limit")), source: word(VALUE_SOURCES)(at(o, "source")), replaces: nullable(number)(at(o, "replaces")) };
};

const preferenceEntry: Read<RoutingPreferenceEntry> = (v) => {
  const o = object(v, ["value", "source", "serves"]);
  return { value: text(at(o, "value")), source: word(LEVELS)(at(o, "source")), serves: flag(at(o, "serves")) };
};

const maxPrice: Read<NonNullable<RoutingPreference["max_price"]>> = (v) => {
  const o = object(v, ["input_microusd_per_million", "output_microusd_per_million", "source"]);
  return {
    input_microusd_per_million: nullable(count)(at(o, "input_microusd_per_million")),
    output_microusd_per_million: nullable(count)(at(o, "output_microusd_per_million")),
    source: word(LEVELS)(at(o, "source")),
  };
};

const preference: Read<RoutingPreference> = (v) => {
  const o = object(v, ["only", "ignore", "order", "max_price"]);
  const entries = list(preferenceEntry);
  return { only: entries(at(o, "only")), ignore: entries(at(o, "ignore")), order: entries(at(o, "order")), max_price: nullable(maxPrice)(at(o, "max_price")) };
};

/** One of the three kinds, told apart by its `name`, each with exactly its members (`exclusion`, routing.rs). */
const exclusion: Read<RoutingExclusion> = (v) => {
  const name = isObject(v) ? get(v, "name") : undefined;
  if (name === "max_price") {
    const o = object(v, ["name", "rate", "value", "limit", "source"]);
    return { name: "max_price", rate: word(RATES)(at(o, "rate")), value: count(at(o, "value")), limit: count(at(o, "limit")), source: word(LEVELS)(at(o, "source")) };
  }
  if (name === "only" || name === "ignore") {
    const o = object(v, ["name", "source"]);
    return { name, source: word(LEVELS)(at(o, "source")) };
  }
  const o = object(v, ["name", "value", "limit", "source"], ["percentile"]);
  return { name: word(CONSTRAINTS)(at(o, "name")), ...percentileOf(o), value: nullable(number)(at(o, "value")), limit: number(at(o, "limit")), source: word(VALUE_SOURCES)(at(o, "source")) };
};

const sessionChange: Read<NonNullable<RoutingSession["change"]>> = (v) => {
  const o = object(v, ["reason", "provider", "previous_cost_microusd", "cost_microusd"]);
  return {
    reason: word(REDRAWS)(at(o, "reason")),
    provider: nullable(reference)(at(o, "provider")),
    previous_cost_microusd: nullable(count)(at(o, "previous_cost_microusd")),
    cost_microusd: nullable(count)(at(o, "cost_microusd")),
  };
};

const session: Read<RoutingSession> = (v) => {
  const o = object(v, ["state", "since_ms", "change"]);
  return { state: word(SESSION_STATES)(at(o, "state")), since_ms: nullable(count)(at(o, "since_ms")), change: nullable(sessionChange)(at(o, "change")) };
};

const basis: Read<NonNullable<RoutingCandidate["basis"]>> = (v) => {
  const o = object(v, ["ttft", "tps", "availability"]);
  const source = word(METRIC_SOURCES);
  return { ttft: source(at(o, "ttft")), tps: source(at(o, "tps")), availability: source(at(o, "availability")) };
};

const CANDIDATE = ["provider", "route", "region", "endpoint_id", "standing", "share", "behind", "cost_microusd", "ttft_ms", "tps", "availability", "basis", "measured", "excluded_by"];

const candidate: Read<RoutingCandidate> = (v) => {
  const o = object(v, CANDIDATE);
  return {
    provider: reference(at(o, "provider")),
    route: reference(at(o, "route")),
    region: nullable(text)(at(o, "region")),
    endpoint_id: text(at(o, "endpoint_id")),
    standing: word(STANDINGS)(at(o, "standing")),
    share: nullable(fraction)(at(o, "share")),
    behind: nullable(atLeastZero)(at(o, "behind")),
    cost_microusd: nullable(count)(at(o, "cost_microusd")),
    ttft_ms: nullable(atLeastZero)(at(o, "ttft_ms")),
    tps: nullable(atLeastZero)(at(o, "tps")),
    availability: nullable(fraction)(at(o, "availability")),
    basis: nullable(basis)(at(o, "basis")),
    measured: count(at(o, "measured")),
    excluded_by: nullable(exclusion)(at(o, "excluded_by")),
  };
};

const workload: Read<NonNullable<OpsRequestRouting["workload"]>> = (v) => {
  const o = object(v, ["input_tokens", "output_tokens", "cache_hit_ratio", "source"]);
  return { input_tokens: count(at(o, "input_tokens")), output_tokens: count(at(o, "output_tokens")), cache_hit_ratio: fraction(at(o, "cache_hit_ratio")), source: word(VALUE_SOURCES)(at(o, "source")) };
};

const referenceCost: Read<NonNullable<OpsRequestRouting["reference"]>> = (v) => {
  const o = object(v, ["cost_microusd", "source"]);
  return { cost_microusd: count(at(o, "cost_microusd")), source: word(REFERENCE_SOURCES)(at(o, "source")) };
};

const chosen: Read<NonNullable<OpsRequestRouting["chosen"]>> = (v) => {
  const o = object(v, ["supplier", "endpoint_id", "region"]);
  return { supplier: reference(at(o, "supplier")), endpoint_id: text(at(o, "endpoint_id")), region: nullable(text)(at(o, "region")) };
};

const candidates: Read<RoutingCandidate[]> = (v) => {
  const read = list(candidate)(v);
  return read.length <= MAX_CANDIDATES ? read : fail();
};

const MAX_SKIPPED = 32;

const skippedCandidate: Read<RoutingSkippedCandidate> = (v) => {
  const o = object(v, ["endpoint_id", "reason", "detail"], ["protocol"]);
  const endpoint_id = text(at(o, "endpoint_id"));
  const reason = word(ROUTING_SKIP_REASONS)(at(o, "reason"));
  const detail = text(at(o, "detail"));
  if (endpoint_id.length === 0 || endpoint_id.length > 256 || detail.length === 0 || detail.length > 128) fail();
  const protocol = Object.hasOwn(o, "protocol") ? word(PROTOCOLS)(at(o, "protocol")) : undefined;
  return { endpoint_id, reason, detail, ...(protocol === undefined ? {} : { protocol }) };
};

const skippedCandidates: Read<RoutingSkippedCandidate[]> = (v) => {
  const read = list(skippedCandidate)(v);
  return read.length <= MAX_SKIPPED ? read : fail();
};

const dispatchSkip: Read<RoutingDispatchSkip> = (v) => {
  const o = object(v, ["step", "reason"], ["permit_reason", "borrowing", "shard"]);
  const step = word(ROUTING_DISPATCH_SKIP_STEPS)(at(o, "step"));
  const reason = text(at(o, "reason"));
  if (!ROUTING_DISPATCH_SKIP_REASON_PATTERN.test(reason)) fail();
  const hasPermitReason = Object.hasOwn(o, "permit_reason");
  const hasBorrowing = Object.hasOwn(o, "borrowing");
  const hasShard = Object.hasOwn(o, "shard");
  if (step !== "permit" && (hasPermitReason || hasBorrowing || hasShard)) fail();
  const permit_reason = hasPermitReason ? word(ROUTING_DISPATCH_PERMIT_REASONS)(at(o, "permit_reason")) : undefined;
  const borrowing = hasBorrowing ? flag(at(o, "borrowing")) : undefined;
  const shard = hasShard ? text(at(o, "shard")) : undefined;
  if (shard !== undefined && !ROUTING_DISPATCH_SHARD_PATTERN.test(shard)) fail();
  return {
    step,
    reason,
    ...(permit_reason === undefined ? {} : { permit_reason }),
    ...(borrowing === undefined ? {} : { borrowing }),
    ...(shard === undefined ? {} : { shard }),
  };
};

const poolFallback: Read<RoutingPoolFallback> = (v) => {
  const o = object(v, ["pool_id", "reason"]);
  const pool_id = text(at(o, "pool_id"));
  if (!ROUTING_POOL_ID_PATTERN.test(pool_id)) fail();
  return { pool_id, reason: word(ROUTING_POOL_FALLBACK_REASONS)(at(o, "reason")) };
};

const poolRefusal: Read<RoutingPoolRefusal> = (v) => {
  const o = object(v, ["pool_id", "reason"]);
  const pool_id = text(at(o, "pool_id"));
  if (!ROUTING_POOL_ID_PATTERN.test(pool_id)) fail();
  return { pool_id, reason: word(ROUTING_POOL_REFUSAL_REASONS)(at(o, "reason")) };
};

const holdRaise: Read<RoutingHoldRaise> = (v) => {
  const o = object(v, ["reason", "required_microusd"]);
  const required_microusd = count(at(o, "required_microusd"));
  if (required_microusd < 1 || required_microusd > ROUTING_HOLD_RAISE_MAX_MICROUSD) fail();
  return { reason: word(ROUTING_HOLD_RAISE_REASONS)(at(o, "reason")), required_microusd };
};

/** `explore`: the endpoint id, with both amounts (the main entry's) or neither (the confidential entry's); one alone is malformed. */
const explore: Read<RoutingExplore> = (v) => {
  const o = object(v, ["pick_endpoint_id"], ["pick_cost_microusd", "cap_microusd"]);
  const pick_endpoint_id = text(at(o, "pick_endpoint_id"));
  if (pick_endpoint_id.length === 0) fail();
  const priced = Object.hasOwn(o, "pick_cost_microusd");
  if (priced !== Object.hasOwn(o, "cap_microusd")) fail();
  return priced ? { pick_endpoint_id, pick_cost_microusd: count(at(o, "pick_cost_microusd")), cap_microusd: count(at(o, "cap_microusd")) } : { pick_endpoint_id };
};

const preferenceLen: Read<number> = (v) => {
  const n = count(v);
  return n <= ROUTING_PREFERENCE_LEN_MAX ? n : fail();
};

const preferenceSummary: Read<RoutingPreferenceSummary> = (v) => {
  const o = object(v, ["sources", "order_len", "only_len", "ignore_len", "sort", "max_price_set", "allow_fallbacks", "affinity_mode"], ["pinned"]);
  const sources = list(word(LEVELS))(at(o, "sources"));
  if (sources.length > LEVELS.length || new Set(sources).size !== sources.length) fail();
  return {
    sources,
    order_len: preferenceLen(at(o, "order_len")),
    only_len: preferenceLen(at(o, "only_len")),
    ignore_len: preferenceLen(at(o, "ignore_len")),
    sort: nullable(word(REQUESTED_SORTS))(at(o, "sort")),
    max_price_set: flag(at(o, "max_price_set")),
    allow_fallbacks: flag(at(o, "allow_fallbacks")),
    affinity_mode: word(AFFINITY_MODES)(at(o, "affinity_mode")),
    ...(Object.hasOwn(o, "pinned") ? { pinned: flag(at(o, "pinned")) } : {}),
  };
};

/** The record's members (docs/utility-routing-reads.md "The record"), every one present. */
const RECORD = [
  "v",
  "entry",
  "policy_version",
  "preset",
  "preset_stated",
  "explicit",
  "api",
  "ttft_percentile",
  "band",
  "thresholds",
  "requirements",
  "preference",
  "workload",
  "reference",
  "head_reason",
  "session",
  "eligible",
  "in_draw",
  "chosen",
  "candidates",
  "omitted",
  "refusal",
];

/**
 * The record's members a later release added, which a record written before it lacks: `mode_source` absent reads as
 * null; `checks` absent stays absent (never null: the record has it only when the checks were not made).
 */
const RECORD_LATER = ["mode_source", "checks", "skipped", "dispatch_skip", "pool_fallback", "pool_refusal", "failover_price_multiple", "price_guard_reason", "price_guard_multiple", "explore", "preference_summary", "client_retrying", "retry_stop", "conversation_source", "hold_raise"];

/** The members after `v`, in the server's order (`OpsRequestRouting`). */
function opsMembers(o: JsonObject): OpsRequestRouting {
  const thresholds = object(at(o, "thresholds"), ["own", "p99"]);
  const refusal = nullable((r) => ({ exclusion: exclusion(at(object(r, ["exclusion"]), "exclusion")) }))(at(o, "refusal"));
  const parsedDispatchSkip = Object.hasOwn(o, "dispatch_skip") ? dispatchSkip(at(o, "dispatch_skip")) : undefined;
  if (refusal !== null && parsedDispatchSkip !== undefined) fail();
  const parsedHoldRaise = Object.hasOwn(o, "hold_raise") ? holdRaise(at(o, "hold_raise")) : undefined;
  if (refusal !== null && parsedHoldRaise !== undefined) fail();
  const headReason = nullable(word(HEAD_REASONS))(at(o, "head_reason"));
  // Exploration's evidence belongs to an explored head alone.
  const parsedExplore = Object.hasOwn(o, "explore") ? explore(at(o, "explore")) : undefined;
  if (parsedExplore !== undefined && headReason !== "unselected") fail();
  const parsedPriceGuardReason = Object.hasOwn(o, "price_guard_reason") ? word(PRICE_OVERFLOW_DISCLOSURE_REASONS)(at(o, "price_guard_reason")) : undefined;
  const parsedPriceGuardMultiple = Object.hasOwn(o, "price_guard_multiple") ? aboveOne(at(o, "price_guard_multiple")) : undefined;
  if ((parsedPriceGuardReason === undefined) !== (parsedPriceGuardMultiple === undefined)) fail();
  return {
    entry: word(ENTRIES)(at(o, "entry")),
    policy_version: count(at(o, "policy_version")),
    preset: word(PRESETS)(at(o, "preset")),
    preset_stated: nullable(flag)(at(o, "preset_stated")),
    mode_source: Object.hasOwn(o, "mode_source") ? nullable(word(MODE_SOURCES))(at(o, "mode_source")) : null,
    explicit: nullable(flag)(at(o, "explicit")),
    api: word(APIS)(at(o, "api")),
    ttft_percentile: word(PERCENTILES)(at(o, "ttft_percentile")),
    band: atLeastZero(at(o, "band")),
    thresholds: { own: count(at(thresholds, "own")), p99: count(at(thresholds, "p99")) },
    requirements: nullable(list(requirement))(at(o, "requirements")),
    preference: nullable(preference)(at(o, "preference")),
    workload: nullable(workload)(at(o, "workload")),
    reference: nullable(referenceCost)(at(o, "reference")),
    head_reason: headReason,
    session: nullable(session)(at(o, "session")),
    eligible: count(at(o, "eligible")),
    in_draw: count(at(o, "in_draw")),
    chosen: nullable(chosen)(at(o, "chosen")),
    candidates: nullable(candidates)(at(o, "candidates")),
    omitted: count(at(o, "omitted")),
    refusal,
    ...(Object.hasOwn(o, "checks") ? { checks: word(CHECKS)(at(o, "checks")) } : {}),
    ...(Object.hasOwn(o, "skipped") ? { skipped: skippedCandidates(at(o, "skipped")) } : {}),
    ...(parsedDispatchSkip === undefined ? {} : { dispatch_skip: parsedDispatchSkip }),
    ...(Object.hasOwn(o, "pool_fallback") ? { pool_fallback: poolFallback(at(o, "pool_fallback")) } : {}),
    ...(Object.hasOwn(o, "pool_refusal") ? { pool_refusal: poolRefusal(at(o, "pool_refusal")) } : {}),
    ...(Object.hasOwn(o, "failover_price_multiple") ? { failover_price_multiple: aboveFailoverThreshold(at(o, "failover_price_multiple")) } : {}),
    ...(parsedPriceGuardReason === undefined || parsedPriceGuardMultiple === undefined ? {} : { price_guard_reason: parsedPriceGuardReason, price_guard_multiple: parsedPriceGuardMultiple }),
    ...(parsedExplore === undefined ? {} : { explore: parsedExplore }),
    ...(Object.hasOwn(o, "preference_summary") ? { preference_summary: preferenceSummary(at(o, "preference_summary")) } : {}),
    ...(Object.hasOwn(o, "client_retrying") ? { client_retrying: flag(at(o, "client_retrying")) } : {}),
    ...(Object.hasOwn(o, "retry_stop") ? { retry_stop: word(ROUTING_RETRY_STOPS)(at(o, "retry_stop")) } : {}),
    ...(Object.hasOwn(o, "conversation_source") ? { conversation_source: word(CONVERSATION_SOURCES)(at(o, "conversation_source")) } : {}),
    ...(parsedHoldRaise === undefined ? {} : { hold_raise: parsedHoldRaise }),
  };
}

/**
 * The stored record read back: null for another `v` or a value that does not parse (lane18/reads). `value` is the
 * column's text as serde_json reads it (@gray/json `parseSerde`: an integer is a `bigint`, any other number a float),
 * read strictly as the server's `request_routing_of` reads it (docs/utility-routing-reads.md "Where it is kept"): an
 * object of exactly the record's members, `v` the integer 1, each value of its type and within the range
 * docs/openapi.json's OpsRequestRouting gives it, every integer at most 2^53 − 1. A requirement's `percentile` is
 * written only when there is one.
 */
export function requestRoutingOf(value: unknown): RequestRoutingRecord | null {
  try {
    const o = object(value as Json, RECORD, RECORD_LATER);
    if (count(at(o, "v")) !== REQUEST_ROUTING_VERSION) return null;
    return { v: REQUEST_ROUTING_VERSION, ...opsMembers(o) };
  } catch (error) {
    if (error instanceof Unreadable) return null;
    throw error;
  }
}

/**
 * The customer's view of a record (lane18/reads, `customer_routing`): what the request set and what it was given,
 * nothing about the other providers (no candidates, counts beyond the draw's, workload, reference price or policy
 * version), and of the chosen route only its supplier.
 */
export function customerRouting(record: RequestRoutingRecord): RequestRouting {
  return {
    entry: record.entry,
    mode: record.preset,
    mode_source: record.mode_source,
    api: record.api,
    requirements: record.requirements,
    preference: record.preference,
    head_reason: record.head_reason,
    in_draw: record.in_draw,
    session: record.session,
    chosen: record.chosen === null ? null : { supplier: record.chosen.supplier },
    refusal: record.refusal,
    ...(record.failover_price_multiple === undefined ? {} : { failover_price_multiple: record.failover_price_multiple }),
    ...(record.price_guard_reason === undefined || record.price_guard_multiple === undefined
      ? {}
      : { price_guard_reason: record.price_guard_reason, price_guard_multiple: record.price_guard_multiple }),
    ...(record.hold_raise === undefined ? {} : { hold_raise: record.hold_raise }),
  };
}

/** The operator's view of a record: the record without `v` (lane18/reads). */
export function opsRouting(record: RequestRoutingRecord): OpsRequestRouting {
  const { v, ...ops } = record;
  void v;
  return ops;
}
