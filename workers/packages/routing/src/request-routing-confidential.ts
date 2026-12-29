// The confidential entry's projection of a request's routing record (docs/utility-routing-reads.md "The confidential
// entry's record"): only what may leave the CVM, the rest null. lane-wire's index message holds a record of exactly
// this shape; the server's request_log/routing_build.rs is the same, for the `request-routing` vectors.

import { isPriceOverflowDisclosureReason } from "@gray/attest/price-guard";
import { PROTOCOLS, type Protocol } from "@gray/protocol";
import { AFFINITY_MODES, REQUESTED_SORTS, type AffinityMode, type RequestedSort } from "./utility-types.ts";
import {
  FAILOVER_PRICE_MULTIPLE_THRESHOLD,
  ROUTING_DISPATCH_PERMIT_REASONS,
  ROUTING_DISPATCH_SHARD_PATTERN,
  ROUTING_DISPATCH_SKIP_REASON_PATTERN,
  ROUTING_DISPATCH_SKIP_STEPS,
  ROUTING_HOLD_RAISE_MAX_MICROUSD,
  ROUTING_HOLD_RAISE_REASONS,
  ROUTING_POOL_FALLBACK_REASONS,
  ROUTING_POOL_ID_PATTERN,
  ROUTING_POOL_REFUSAL_REASONS,
  ROUTING_PREFERENCE_LEN_MAX,
  ROUTING_PREFERENCE_LEVELS,
  CONVERSATION_SOURCES,
  ROUTING_RETRY_STOPS,
  type ConversationSource,
  ROUTING_SKIP_REASONS,
  type OpsRequestRouting,
  type PreferenceLevel,
  type PriceOverflowDisclosureReason,
  type RequestRoutingRecord,
  type RoutingChecks,
  type RoutingDispatchPermitReason,
  type RoutingDispatchSkip,
  type RoutingDispatchSkipStep,
  type RoutingExclusion,
  type RoutingExplore,
  type RoutingHoldRaise,
  type RoutingPoolFallback,
  type RoutingPoolRefusal,
  type RoutingPreferenceSummary,
  type RoutingRetryStop,
  type RoutingSkippedCandidate,
} from "./request-routing.ts";

/** `checks` when it is one of the words it may be: a fixed word, nothing of the request or a route. */
const checksOnly = (checks: RoutingChecks | undefined): { readonly checks?: RoutingChecks } => (checks === "unapplied" || checks === "relaxed" ? { checks } : {});

const DISPATCH_SKIP_STEPS: ReadonlySet<string> = new Set(ROUTING_DISPATCH_SKIP_STEPS);
const DISPATCH_PERMIT_REASONS: ReadonlySet<string> = new Set(ROUTING_DISPATCH_PERMIT_REASONS);

/**
 * `dispatch_skip` copied member-by-member when valid and `refusal === null`: closed step, closed reason token
 * (never `client_not_accepted`), and for `step === "permit"` alone its closed permit reason, borrowing flag, and
 * opaque `<region>/<index>` shard label. Any invalid or extra field is dropped fail-closed.
 */
function dispatchSkipOnly(skip: RoutingDispatchSkip | undefined, refusal: OpsRequestRouting["refusal"]): { readonly dispatch_skip?: RoutingDispatchSkip } {
  if (skip === undefined || skip === null || typeof skip !== "object" || refusal !== null) return {};
  if (typeof skip.step !== "string" || !DISPATCH_SKIP_STEPS.has(skip.step)) return {};
  if (typeof skip.reason !== "string" || skip.reason === "client_not_accepted" || !ROUTING_DISPATCH_SKIP_REASON_PATTERN.test(skip.reason)) return {};
  const step = skip.step as RoutingDispatchSkipStep;
  const permit_reason =
    step === "permit" && typeof skip.permit_reason === "string" && DISPATCH_PERMIT_REASONS.has(skip.permit_reason)
      ? (skip.permit_reason as RoutingDispatchPermitReason)
      : undefined;
  const borrowing = step === "permit" && typeof skip.borrowing === "boolean" ? skip.borrowing : undefined;
  const shard = step === "permit" && typeof skip.shard === "string" && ROUTING_DISPATCH_SHARD_PATTERN.test(skip.shard) ? skip.shard : undefined;
  return {
    dispatch_skip: {
      step,
      reason: skip.reason,
      ...(permit_reason === undefined ? {} : { permit_reason }),
      ...(borrowing === undefined ? {} : { borrowing }),
      ...(shard === undefined ? {} : { shard }),
    },
  };
}

/** A refusal's exclusion with its own members and no other: it names a requirement or a list, never a route. */
function exclusionOnly(e: RoutingExclusion): RoutingExclusion {
  if (e.name === "max_price") return { name: e.name, rate: e.rate, value: e.value, limit: e.limit, source: e.source };
  if (!("limit" in e)) return { name: e.name, source: e.source };
  return { name: e.name, ...(e.percentile === undefined ? {} : { percentile: e.percentile }), value: e.value, limit: e.limit, source: e.source };
}

/**
 * The record as the confidential entry writes it (`confidential_routing`): the policy version, the preset, the API, the
 * percentile, the band and the thresholds, the head's reason, the session (never when it was established, which would
 * tie a session's requests together, and its change without costs), the counts, the provider chosen and the refusal;
 * every other member null, `omitted` 0; and `checks` when the checks that read the feed were not made (a fixed word, for
 * a session's head too). Each member is copied by name, so a member a later record gains never leaves the CVM through it.
 */
export function confidentialRouting(record: RequestRoutingRecord): RequestRoutingRecord {
  const session = record.session;
  const change = session?.change ?? null;
  return {
    v: record.v,
    entry: "confidential",
    policy_version: record.policy_version,
    preset: record.preset,
    preset_stated: null,
    // A fixed word or null: whether the request named the preset (`key`, its key's, only in records r20 wrote), nothing of
    // the request's content.
    mode_source: record.mode_source,
    explicit: null,
    api: record.api,
    ttft_percentile: record.ttft_percentile,
    band: record.band,
    thresholds: { own: record.thresholds.own, p99: record.thresholds.p99 },
    requirements: null,
    preference: null,
    workload: null,
    reference: null,
    head_reason: record.head_reason,
    session:
      session === null
        ? null
        : {
            state: session.state,
            since_ms: null,
            change: change === null ? null : { reason: change.reason, provider: change.provider, previous_cost_microusd: null, cost_microusd: null },
          },
    eligible: record.eligible,
    in_draw: record.in_draw,
    chosen: record.chosen === null ? null : { supplier: record.chosen.supplier, endpoint_id: record.chosen.endpoint_id, region: record.chosen.region },
    candidates: null,
    omitted: 0,
    refusal: record.refusal === null ? null : { exclusion: exclusionOnly(record.refusal.exclusion) },
    ...checksOnly(record.checks),
    ...dispatchSkipOnly(record.dispatch_skip, record.refusal),
    ...skippedOnly(record.skipped),
    ...poolFallbackOnly(record.pool_fallback),
    ...poolRefusalOnly(record.pool_refusal),
    ...failoverPriceMultipleOnly(record.failover_price_multiple),
    ...priceGuardOnly(record.price_guard_reason, record.price_guard_multiple),
    ...exploreOnly(record.explore, record.head_reason),
    ...preferenceSummaryOnly(record.preference_summary),
    ...clientRetryingOnly(record.client_retrying),
    ...retryStopOnly(record.retry_stop),
    ...conversationSourceOnly(record.conversation_source),
    ...holdRaiseOnly(record.hold_raise, record.refusal),
  };
}

/** Failover price ratio (> 1.1): dimensionless ratio of served vs initial attempted route cost; nothing of request content. */
function failoverPriceMultipleOnly(multiple: number | undefined): { readonly failover_price_multiple?: number } {
  return typeof multiple === "number" && Number.isFinite(multiple) && multiple > FAILOVER_PRICE_MULTIPLE_THRESHOLD ? { failover_price_multiple: multiple } : {};
}

/**
 * Closed-vocabulary price-guard disclosure (`official_reference_anchor` | `price_overflow_allowed`) paired with the
 * dimensionless served-vs-floor ratio (> 1): zero request content, zero raw prices, zero endpoint IDs.
 */
function priceGuardOnly(
  reason: PriceOverflowDisclosureReason | undefined,
  multiple: number | undefined,
): { readonly price_guard_reason?: PriceOverflowDisclosureReason; readonly price_guard_multiple?: number } {
  if (!isPriceOverflowDisclosureReason(reason)) return {};
  if (typeof multiple !== "number" || !Number.isFinite(multiple) || multiple <= 1) return {};
  return { price_guard_reason: reason, price_guard_multiple: multiple };
}

/**
 * An explored head's in-window pick, by its endpoint id alone (ruled 2026-12-18): a workload cost is a price times this
 * request's token estimate, so an amount would leak the request's size and even a ratio its input/output mix; the
 * endpoint id is of the kind `chosen.endpoint_id` already carries. Never `pick_cost_microusd` or `cap_microusd`.
 */
function exploreOnly(explore: RoutingExplore | undefined, head: OpsRequestRouting["head_reason"]): { readonly explore?: RoutingExplore } {
  if (explore === undefined || explore === null || typeof explore !== "object" || head !== "unselected") return {};
  const id = explore.pick_endpoint_id;
  return typeof id === "string" && id.length > 0 && id.length <= 256 ? { explore: { pick_endpoint_id: id } } : {};
}

const SKIP_REASONS: ReadonlySet<string> = new Set(ROUTING_SKIP_REASONS);
const VALID_PROTOCOLS: ReadonlySet<string> = new Set(PROTOCOLS);

/**
 * The candidates passed over before a 0-attempt refusal (`skipped`, since 2026-12-13: a read names why a
 * route was out), each copied by name: the route's endpoint id (as `chosen` names one), its closed reason, its detail
 * when the detail is one of the dispatch skip's closed tokens and never `client_not_accepted` (which would say what the
 * client is), and optional closed route `protocol` (`PROTOCOLS`, Rule 3). An entry that is not so is dropped; none left,
 * no member.
 */
function skippedOnly(skipped: readonly RoutingSkippedCandidate[] | undefined): { readonly skipped?: readonly RoutingSkippedCandidate[] } {
  if (!Array.isArray(skipped)) return {};
  const kept: RoutingSkippedCandidate[] = [];
  for (const e of skipped) {
    if (e === null || typeof e !== "object") continue;
    if (typeof e.endpoint_id !== "string" || e.endpoint_id.length === 0 || e.endpoint_id.length > 256) continue;
    if (typeof e.reason !== "string" || !SKIP_REASONS.has(e.reason)) continue;
    if (typeof e.detail !== "string" || e.detail === "client_not_accepted" || !ROUTING_DISPATCH_SKIP_REASON_PATTERN.test(e.detail)) continue;
    if (e.protocol !== undefined && (typeof e.protocol !== "string" || !VALID_PROTOCOLS.has(e.protocol))) continue;
    kept.push({
      endpoint_id: e.endpoint_id,
      reason: e.reason,
      detail: e.detail,
      ...(e.protocol === undefined ? {} : { protocol: e.protocol as Protocol }),
    });
    if (kept.length === 32) break;
  }
  return kept.length === 0 ? {} : { skipped: kept };
}

/**
 * A lane request a private pool covered and let go to the lane's public routes (design note item 8): the pool's opaque
 * id, already on the row as `private_pool_id` for a pool request, and a closed word. Copied by name; anything else
 * leaves nothing.
 */
function poolFallbackOnly(fallback: RoutingPoolFallback | undefined): { readonly pool_fallback?: RoutingPoolFallback } {
  if (fallback === undefined || !ROUTING_POOL_ID_PATTERN.test(fallback.pool_id) || !(ROUTING_POOL_FALLBACK_REASONS as readonly string[]).includes(fallback.reason)) return {};
  return { pool_fallback: { pool_id: fallback.pool_id, reason: fallback.reason } };
}

/**
 * A lane request a private pool covered and refused (`private_pool_unavailable`): the pool's opaque id, already on the
 * row as `private_pool_id`, and a closed word. Copied by name; anything else leaves nothing.
 */
function poolRefusalOnly(refusal: RoutingPoolRefusal | undefined): { readonly pool_refusal?: RoutingPoolRefusal } {
  if (refusal === undefined || !ROUTING_POOL_ID_PATTERN.test(refusal.pool_id) || !(ROUTING_POOL_REFUSAL_REASONS as readonly string[]).includes(refusal.reason)) return {};
  return { pool_refusal: { pool_id: refusal.pool_id, reason: refusal.reason } };
}

const PREFERENCE_LEVELS: ReadonlySet<string> = new Set(ROUTING_PREFERENCE_LEVELS);
const SORTS: ReadonlySet<string> = new Set(REQUESTED_SORTS);
const AFFINITIES: ReadonlySet<string> = new Set(AFFINITY_MODES);
const RETRY_STOPS: ReadonlySet<string> = new Set(ROUTING_RETRY_STOPS);

function isBoundedPreferenceLen(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= ROUTING_PREFERENCE_LEN_MAX;
}

/**
 * Closed-value preference summary copied member-by-member (2026-12-19): distinct closed levels, bounded non-negative
 * list lengths, closed sort enum or null, booleans, and closed affinity mode. Any invalid member drops the summary
 * fail-closed; extra properties are never copied.
 */
function preferenceSummaryOnly(summary: RoutingPreferenceSummary | undefined): { readonly preference_summary?: RoutingPreferenceSummary } {
  if (summary === undefined || summary === null || typeof summary !== "object" || Array.isArray(summary)) return {};
  if (!Array.isArray(summary.sources) || summary.sources.length > ROUTING_PREFERENCE_LEVELS.length) return {};
  const sources: PreferenceLevel[] = [];
  const seen = new Set<string>();
  for (const s of summary.sources) {
    if (typeof s !== "string" || !PREFERENCE_LEVELS.has(s) || seen.has(s)) return {};
    seen.add(s);
    sources.push(s as PreferenceLevel);
  }
  if (!isBoundedPreferenceLen(summary.order_len) || !isBoundedPreferenceLen(summary.only_len) || !isBoundedPreferenceLen(summary.ignore_len)) return {};
  if (summary.sort !== null && (typeof summary.sort !== "string" || !SORTS.has(summary.sort))) return {};
  if (typeof summary.max_price_set !== "boolean" || typeof summary.allow_fallbacks !== "boolean") return {};
  if (typeof summary.affinity_mode !== "string" || !AFFINITIES.has(summary.affinity_mode)) return {};
  if (summary.pinned !== undefined && typeof summary.pinned !== "boolean") return {};
  return {
    preference_summary: {
      sources,
      order_len: summary.order_len,
      only_len: summary.only_len,
      ignore_len: summary.ignore_len,
      sort: summary.sort as RequestedSort | null,
      max_price_set: summary.max_price_set,
      allow_fallbacks: summary.allow_fallbacks,
      affinity_mode: summary.affinity_mode as AffinityMode,
      ...(summary.pinned === undefined ? {} : { pinned: summary.pinned }),
    },
  };
}

/** Closed boolean recording whether the request arrived marked as a client retry (`x-stainless-retry-count >= 1`). */
function clientRetryingOnly(retrying: boolean | undefined): { readonly client_retrying?: boolean } {
  return typeof retrying === "boolean" ? { client_retrying: retrying } : {};
}

/** Which kind of thing could name the conversation (`CONVERSATION_SOURCES`), one closed word: never the name, a hash or a length. */
function conversationSourceOnly(source: ConversationSource | undefined): { readonly conversation_source?: ConversationSource } {
  return source !== undefined && (CONVERSATION_SOURCES as readonly unknown[]).includes(source) ? { conversation_source: source } : {};
}

/** A raise of the hold that failed: a closed word and the bound it needed, each copied by name, and none beside a refusal; anything else leaves nothing. */
function holdRaiseOnly(raise: RoutingHoldRaise | undefined, refusal: OpsRequestRouting["refusal"]): { readonly hold_raise?: RoutingHoldRaise } {
  if (raise === undefined || raise === null || typeof raise !== "object" || refusal !== null) return {};
  const { reason, required_microusd } = raise;
  if (!(ROUTING_HOLD_RAISE_REASONS as readonly unknown[]).includes(reason)) return {};
  if (!Number.isSafeInteger(required_microusd) || required_microusd < 1 || required_microusd > ROUTING_HOLD_RAISE_MAX_MICROUSD) return {};
  return { hold_raise: { reason, required_microusd } };
}

/** Closed retry-stop reason (`ROUTING_RETRY_STOPS`), dropped fail-closed on any unknown value. */
function retryStopOnly(stop: RoutingRetryStop | undefined): { readonly retry_stop?: RoutingRetryStop } {
  return typeof stop === "string" && RETRY_STOPS.has(stop) ? { retry_stop: stop as RoutingRetryStop } : {};
}
