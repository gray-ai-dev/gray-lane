import {
  hasConsecutiveFailedChecks,
  ROUTE_CHECK_FAILURE_MIN_COUNT,
  ROUTE_CHECK_FAILURE_MIN_SPAN_SECONDS,
  STACK_DAILY_CHECK_CODED_PREFIX,
  STACK_DAILY_CHECK_VERSION,
  stackCheckAttemptCode,
  withdrawnByGray,
  type CheckFailureStreak,
} from "@gray/control/standing";
import { parsePlain } from "@gray/json";
import type { Protocol } from "@gray/protocol";
import type { Capabilities } from "./capabilities.ts";
import type { VerificationOutcome } from "./control.ts";
import { ENTRY_TRANSLATED_APIS, entryEndpointRoute } from "./endpoint-route.ts";
import { routeTakesTraffic } from "./expiry.ts";
import { offerKey } from "./offers.ts";
import { carriedByDeferral, isHold, TRAFFIC_RENEWAL_PREFIX } from "./rests.ts";

export {
  hasConsecutiveFailedChecks,
  ROUTE_CHECK_FAILURE_MIN_COUNT,
  ROUTE_CHECK_FAILURE_MIN_SPAN_SECONDS,
  STACK_DAILY_CHECK_CODED_PREFIX,
  STACK_DAILY_CHECK_VERSION,
  stackCheckAttemptCode,
  type CheckFailureStreak,
};

/**
 * Pure live route availability rules aligned with `route_uptime_public_v2` (migration 0136 / 0149):
 * decides whether a route is currently availability-down from its recent `route_performance_hours`
 * rows and recent verification records, with:
 * - N3 soak enforcement: only traffic failures and check records carrying a closed-list attempt code count,
 * - N4 relay 4xx handling: the SAME relay 4xx HTTP status from >= 2 distinct customer workspaces with zero
 *   successes over >= 10 minutes counts toward traffic-down (differing 4xx statuses or 1 workspace do NOT),
 * - two-workspace isolation, 10-minute continuous zero-success hysteresis going down and 10-minute stay-up
 *   hold after recovery, sustained multi-workspace `relay_declined` unavailability,
 * - 2-consecutive-coded-check failure confirmation (>= 5 min apart),
 * - N1 multi-workspace / multi-relay correlation guard suppressing ONLY the routes in the 10-minute cluster
 *   (>= 3 distinct supplier workspaces, >= 2 distinct relays, clustered by `firstProblemMs`) with a hard 2-hour
 *   suppression cap and state-change-only alerting.
 *
 * Accepted blind spot: a relay that declines 100% of requests with zero prior traffic is detected only
 * once the first customers from at least 2 distinct workspaces hit it (~10 minutes of 502s).
 */

/** Share of failures over (s + f) above which legacy untimed hours trip availability-down, in basis points (20%). */
export const ROUTE_AVAILABILITY_MAX_FAILURE_BP = 2_000;
/** Minimum failures (or rest skips / same-4xx statuses) to trip availability-down. */
export const ROUTE_AVAILABILITY_MIN_FAILURES = 5;
/** Minimum distinct customer workspaces required before traffic failures, rest skips, or same-4xx can take a route down directly. */
export const ROUTE_AVAILABILITY_MIN_WORKSPACES = 2;
/** Minimum sustained zero-success failure/rest-skip/same-4xx span before Trigger A trips availability-down (15 minutes). */
export const ROUTE_AVAILABILITY_DOWN_SPAN_MS = 15 * 60_000;
/** Minimum stay-up hold after recovery and N1 correlation clustering window (10 minutes). */
export const ROUTE_AVAILABILITY_HYSTERESIS_MS = 10 * 60_000;
/** Minimum consecutive `inconclusive(rate_limited|upstream_unavailable)` probe reports for Trigger B (Rule 4). */
export const PROBE_INCONCLUSIVE_MIN_COUNT = 4;
/** Minimum span from oldest to newest consecutive inconclusive probe report for Trigger B (30 minutes, Rule 4). */
export const PROBE_INCONCLUSIVE_MIN_SPAN_MS = 30 * 60_000;
/** Closed allowlist of probe check `code` values that count toward Trigger B (excludes paid-media `timeout`). */
export const PROBE_INCONCLUSIVE_CODES: ReadonlySet<string> = new Set(["rate_limited", "upstream_unavailable"]);
/** Lookback window for live route availability (168 whole hours, matching `route_uptime_public_v2`). */
export const ROUTE_AVAILABILITY_WINDOW_HOURS = 168;
/** Minimum distinct stack relays in a 10-minute `firstProblemMs` window before the correlation guard suppresses the cluster. */
export const STACK_CORRELATION_MIN_RELAYS = 2;
/** Minimum distinct supplier workspaces in the 10-minute `firstProblemMs` cluster before suppressing (N1). */
export const STACK_CORRELATION_MIN_WORKSPACES = 3;
/** Minimum tripped stack routes in the 10-minute cluster to trigger the correlation guard regardless of fleet size. */
export const STACK_CORRELATION_MIN_ROUTES = 3;
/** Maximum duration a suppressed cluster may remain suppressed before routes hide and ops is paged (2 hours, N1). */
export const STACK_CORRELATION_MAX_SUPPRESSION_MS = 2 * 60 * 60_000;
/** Maximum age of `lane_stack_check_readiness.updated_at_ms` before snapshot building treats readiness as stale (5 minutes, R1). */
export const STACK_CHECK_READINESS_MAX_AGE_MS = 5 * 60_000;
/** Grace window before a missing `lane_stack_check_readiness` row pages `lane_stack_check_readiness_stale` (10 minutes). */
export const STACK_CHECK_READINESS_MISSING_GRACE_MS = 10 * 60_000;
/**
 * Bounded re-admission window for client-restricted routes (B3): `availabilityDown` on a route
 * declaring `accepted_clients` lapses 30 minutes after its latest counted problem because Gray never
 * poses as a client app to run synthetic recovery checks. The lapse starts a fresh failure chain at
 * the lapse moment so a single post-lapse failure does not re-trip; re-tripping requires a new
 * sustained outage (>= 5 failures/declines/same-4xx across >= 2 workspaces over >= 10 minutes).
 */
export const RESTRICTED_ROUTE_AVAILABILITY_LAPSE_MS = 30 * 60_000;

/**
 * Persisted per-route lapse anchor for a client-restricted route (B3): records the lapse moment
 * (`preLapseProblemMs + RESTRICTED_ROUTE_AVAILABILITY_LAPSE_MS`) and the cumulative counts already
 * present in that lapse hour so a post-lapse failure arriving inside the SAME `route_performance_hours`
 * hour starts a fresh chain at the lapse moment instead of inheriting pre-lapse failures. Cross-hour
 * lapses also reset statelessly inside `routeAvailabilityByKey` whenever an hour begins at or after
 * the prior tripped outage's lapse moment.
 */
export interface RestrictedRouteLapseState {
  readonly lapsedAtMs: number;
  readonly hourMs: number;
  readonly baselineCodedFailures: number;
  /** Rollback compat for pre-#1661 ConfigDO readers (`config.ts:933`): always written as `0` for one release (issue #1662). */
  readonly baselineDeclines?: number;
  readonly baselineRelay4xx: Readonly<Record<string, number>>;
  readonly postLapseFirstFailureMs: number | null;
  /** Rollback compat for pre-#1661 ConfigDO readers (`config.ts:936`): always written as `null` for one release (issue #1662). */
  readonly postLapseFirstDeclineMs?: number | null;
  readonly postLapseFirstRelay4xxMs: Readonly<Record<string, number>>;
}

/** Raw cumulative counts of one `route_performance_hours` hour needed to seed or advance a `RestrictedRouteLapseState`. */
export interface RouteAvailabilityHourSnapshot {
  readonly hourMs: number;
  readonly codedFailures: number;
  readonly lastFailureMs: number | null;
  readonly relay4xx: Readonly<Record<string, { readonly count: number; readonly lastMs: number }>>;
}

/** Post-lapse traffic-down evaluation for a client-restricted route whose failure chain reset at a 30-min lapse. */
export interface RestrictedAvailabilityAfterLapse {
  readonly trafficDown: boolean;
  readonly latestProblemMs: number | null;
  readonly firstProblemMs: number | null;
  readonly trippedAtMs: number | null;
}

/** Optional inputs for `routeAvailabilityByKey`. */
export interface RouteAvailabilityOptions {
  /** Persisted per-route same-hour lapse anchors keyed by `offerKey(endpointId, model, protocol)` (B3). */
  readonly restrictedLapses?: ReadonlyMap<string, RestrictedRouteLapseState>;
}

/**
 * Pure B3 lapse predicate: returns true when `availabilityDown` on a client-restricted route has aged
 * at least `RESTRICTED_ROUTE_AVAILABILITY_LAPSE_MS` (30 min) past its latest counted problem timestamp.
 * Unrestricted routes never lapse via this rule.
 */
export function availabilityLapsedForRestrictedRoute(
  latestProblemMs: number | null,
  nowMs: number | undefined,
  restricted: boolean,
): boolean {
  if (!restricted || latestProblemMs === null || nowMs === undefined) return false;
  return nowMs - latestProblemMs >= RESTRICTED_ROUTE_AVAILABILITY_LAPSE_MS;
}

/**
 * Shared read query for `route_performance_hours` over `($1 = endpointIds, $2 = availabilityWindowStart(nowMs))`.
 * Used by both `gray-jobs` snapshot publication and `gray-console` maintenance recovery scheduling.
 */
export const ROUTE_AVAILABILITY_SQL =
  "SELECT endpoint_id,model,protocol,hour_ms," +
  "SUM(s)::BIGINT AS s," +
  "SUM(f)::BIGINT AS f," +
  "SUM(coded_failures)::BIGINT AS coded_failures," +
  "SUM(rate_limited_outside)::BIGINT AS rate_limited_outside," +
  "SUM(declines)::BIGINT AS declines," +
  "SUM(rest_skips)::BIGINT AS rest_skips," +
  "MAX(last_success_ms)::BIGINT AS last_success_ms," +
  "MIN(first_failure_ms)::BIGINT AS first_failure_ms," +
  "MAX(last_failure_ms)::BIGINT AS last_failure_ms," +
  "MIN(first_decline_ms)::BIGINT AS first_decline_ms," +
  "MAX(last_decline_ms)::BIGINT AS last_decline_ms," +
  "MIN(first_rest_skip_ms)::BIGINT AS first_rest_skip_ms," +
  "MAX(last_rest_skip_ms)::BIGINT AS last_rest_skip_ms," +
  "ARRAY_REMOVE(ARRAY_AGG(DISTINCT first_failure_workspace) || ARRAY_AGG(DISTINCT second_failure_workspace), NULL) AS failure_workspaces," +
  "ARRAY_REMOVE(ARRAY_AGG(DISTINCT first_decline_workspace) || ARRAY_AGG(DISTINCT second_decline_workspace), NULL) AS decline_workspaces," +
  "ARRAY_REMOVE(ARRAY_AGG(DISTINCT first_rest_skip_workspace) || ARRAY_AGG(DISTINCT second_rest_skip_workspace), NULL) AS rest_skip_workspaces," +
  "JSONB_AGG(relay_4xx) FILTER (WHERE relay_4xx <> '{}'::jsonb) AS relay_4xx_list " +
  "FROM route_performance_hours " +
  "WHERE endpoint_id=ANY($1::TEXT[]) AND hour_ms>=$2::BIGINT AND (s>0 OR f>0 OR coded_failures>0 OR rate_limited_outside>0 OR rest_skips>0 OR last_success_ms IS NOT NULL OR relay_4xx<>'{}'::jsonb) " +
  "GROUP BY endpoint_id,model,protocol,hour_ms";

const HOUR_MS = 3_600_000;
const RELAY_4XX_KEY = /^4\d\d$/;

/**
 * Number of prior whole UTC hours queried fresh alongside the current UTC hour (`[H-4..H]`, 5 hours out of 168).
 * `route_performance_hours.hour_ms` is bucketed by request `created_ms`, so keeping a 4-hour live tail covers
 * long-running streaming completions, `request-index` queue retries, and 2-hour correlation-cap windows with
 * wide margin while cutting steady-state `ROUTE_AVAILABILITY_SQL` scans by ~33.6x (~97%).
 */
export const ROUTE_AVAILABILITY_LIVE_TAIL_HOURS = 4;

/** Start of the UTC hour (Unix ms) containing `nowMs` (matches `availabilityWindowStart`). */
export function availabilityHourStart(nowMs: number): number {
  return Math.floor(nowMs / HOUR_MS) * HOUR_MS;
}

/** First hour (Unix ms) of the live availability window at `nowMs` (matches `uptimeWindowStart`). */
export function availabilityWindowStart(nowMs: number): number {
  return availabilityHourStart(nowMs) + HOUR_MS - ROUTE_AVAILABILITY_WINDOW_HOURS * HOUR_MS;
}

/** First hour (Unix ms) re-queried on steady-state incremental ticks (`[H-4..H]`). */
export function availabilityLiveTailStart(nowMs: number): number {
  return Math.max(availabilityWindowStart(nowMs), availabilityHourStart(nowMs) - ROUTE_AVAILABILITY_LIVE_TAIL_HOURS * HOUR_MS);
}

/**
 * In-memory cache of closed historical `route_performance_hours` rows (`[windowStart, cutoffHour)`) keyed by
 * `endpointId`, held by `ConfigDO` and `MaintenanceDO` across ticks. Reset and reloaded in full on cold start,
 * UTC hour rollover, or backward clock shift across an hour boundary so closed hours evict strictly at 168h
 * and retired endpoints never accumulate. `generation` fences overlapping async reads (e.g. a timed-out scan
 * still in flight across a UTC hour rollover) so a stale completion never clobbers a newer hour's cache.
 */
export interface RouteAvailabilityHourCache {
  currentHourStart: number | null;
  generation: number;
  readonly closedByEndpoint: Map<string, readonly RouteAvailabilityHour[]>;
}

export function createRouteAvailabilityHourCache(): RouteAvailabilityHourCache {
  return {
    currentHourStart: null,
    generation: 0,
    closedByEndpoint: new Map(),
  };
}

function groupClosedHoursByEndpoint(
  endpointIds: readonly string[],
  rows: readonly RouteAvailabilityHour[],
  windowStart: number,
  cutoffHour: number,
): Map<string, RouteAvailabilityHour[]> {
  const grouped = new Map<string, RouteAvailabilityHour[]>();
  for (const id of endpointIds) grouped.set(id, []);
  for (const row of rows) {
    if (row.hourMs < windowStart || row.hourMs >= cutoffHour) continue;
    const list = grouped.get(row.endpointId);
    if (list !== undefined) list.push(row);
  }
  return grouped;
}

/**
 * Reads `RouteAvailabilityHour` rows over `[availabilityWindowStart(nowMs), ∞)` using `cache` so steady-state
 * ticks only query the live tail (`hour_ms >= availabilityLiveTailStart(nowMs)`, 5 hours `[H-4..H]`) while closed historical
 * hours (`[windowStart, cutoffHour)`) are served from memory. Returns the exact disjoint union `closed ∪ live`.
 *
 * Concurrency & failure safety:
 * - Closed-hour entries needed by a steady-state call are snapshotted BEFORE any `await`, so an overlapping
 *   UTC hour rollover can never cause a call's return value to mix old live-tail rows with new closed-hour entries.
 * - After every `await`, cache write-backs check `cache.currentHourStart` and `cache.generation` so a stale
 *   in-flight read never overwrites a newer hour's closed entries, and transient errors never poison the cache.
 */
export async function readRouteAvailabilityHoursWithCache(
  endpointIds: readonly string[],
  nowMs: number,
  cache: RouteAvailabilityHourCache | undefined,
  queryHours: (ids: readonly string[], sinceHourMs: number) => Promise<readonly RouteAvailabilityHour[]>,
): Promise<RouteAvailabilityHour[]> {
  if (endpointIds.length === 0) return [];
  const uniqueIds = [...new Set(endpointIds)];
  const windowStart = availabilityWindowStart(nowMs);
  if (cache === undefined) {
    return (await queryHours(uniqueIds, windowStart)).filter((r) => r.hourMs >= windowStart);
  }
  const hourStart = availabilityHourStart(nowMs);
  const cutoffHour = availabilityLiveTailStart(nowMs);

  // Cold start, UTC hour rollover, or backward clock jump across an hour boundary: reload the full 168h window
  // and rebuild `closedByEndpoint` so hours older than 168h and retired endpoints are evicted cleanly.
  if (cache.currentHourStart !== hourStart) {
    const observedHourStart = cache.currentHourStart;
    const observedGen = cache.generation;
    const fullRows = await queryHours(uniqueIds, windowStart);
    const grouped = groupClosedHoursByEndpoint(uniqueIds, fullRows, windowStart, cutoffHour);
    if (cache.generation === observedGen && cache.currentHourStart === observedHourStart) {
      // Uncontested transition (includes cold start, forward rollover, or sequential backward clock jump).
      cache.closedByEndpoint.clear();
      cache.currentHourStart = hourStart;
      cache.generation += 1;
      for (const [id, list] of grouped) cache.closedByEndpoint.set(id, list);
    } else if (cache.currentHourStart === hourStart) {
      // Another concurrent call already rolled the cache to this exact `hourStart`: fill only missing endpoints
      // without clearing endpoints populated by the sibling call.
      for (const [id, list] of grouped) {
        if (!cache.closedByEndpoint.has(id)) cache.closedByEndpoint.set(id, list);
      }
    } else if (cache.currentHourStart === null || hourStart > cache.currentHourStart) {
      // A concurrent older-hour call committed while this strictly newer hour was in flight: newer hour wins.
      cache.closedByEndpoint.clear();
      cache.currentHourStart = hourStart;
      cache.generation += 1;
      for (const [id, list] of grouped) cache.closedByEndpoint.set(id, list);
    }
    // Otherwise another concurrent call rolled the cache to a strictly newer hour: discard stale write-back.
    return fullRows.filter((r) => r.hourMs >= windowStart);
  }

  // Snapshot cached closed hours and cache generation BEFORE any await so an overlapping rollover cannot
  // corrupt our local return value or let our stale write-back overwrite the new hour's cache.
  const observedGen = cache.generation;
  const missingIds: string[] = [];
  const cachedIds: string[] = [];
  const snapshotClosed = new Map<string, readonly RouteAvailabilityHour[]>();
  for (const id of uniqueIds) {
    const closed = cache.closedByEndpoint.get(id);
    if (closed !== undefined) {
      cachedIds.push(id);
      snapshotClosed.set(id, closed);
    } else {
      missingIds.push(id);
    }
  }

  let missingLive: RouteAvailabilityHour[] = [];
  if (missingIds.length > 0) {
    const missingRows = await queryHours(missingIds, windowStart);
    const grouped = groupClosedHoursByEndpoint(missingIds, missingRows, windowStart, cutoffHour);
    for (const [id, list] of grouped) snapshotClosed.set(id, list);
    if (cache.currentHourStart === hourStart && cache.generation === observedGen) {
      for (const [id, list] of grouped) cache.closedByEndpoint.set(id, list);
    }
    missingLive = missingRows.filter((r) => r.hourMs >= cutoffHour);
  }

  const cachedLive =
    cachedIds.length > 0
      ? (await queryHours(cachedIds, cutoffHour)).filter((r) => r.hourMs >= cutoffHour)
      : [];

  const out: RouteAvailabilityHour[] = [];
  for (const id of uniqueIds) {
    const closed = snapshotClosed.get(id);
    if (closed !== undefined) {
      for (const row of closed) out.push(row);
    }
  }
  for (const row of missingLive) out.push(row);
  for (const row of cachedLive) out.push(row);
  return out;
}

/**
 * Matches `route_uptime_public_v2`'s legacy untimed traffic failure rule (migration 0136 lines 105-106):
 * - at least 5 counted failures AND failure share strictly greater than 20% of `(s + f)`, OR
 * - at least 5 combined failures + out-of-session rate limits with zero successes (`s === 0`).
 */
export function hourTrippedAvailability(s: number, f: number, rateLimitedOutside: number): boolean {
  return (
    (f >= ROUTE_AVAILABILITY_MIN_FAILURES && f * 10_000 > (s + f) * ROUTE_AVAILABILITY_MAX_FAILURE_BP) ||
    (f + rateLimitedOutside >= ROUTE_AVAILABILITY_MIN_FAILURES && s === 0)
  );
}

/** Aggregated per-status relay 4xx observations (`relay_error_status` with 400..499) for one hour or merged span (N4). */
export interface Relay4xxStatusBucket {
  readonly count: number;
  readonly firstMs: number;
  readonly lastMs: number;
  readonly workspaces: readonly string[];
}

/**
 * Parses a PG `relay_4xx` JSONB object (`{ "404": { c, f, l, w1, w2 } }`) or `JSONB_AGG(relay_4xx)` array
 * into a merged map of per-status `Relay4xxStatusBucket`s. Malformed entries are ignored fail-safe.
 */
export function parseRelay4xxBuckets(raw: unknown): Readonly<Record<string, Relay4xxStatusBucket>> {
  if (raw === null || raw === undefined) return {};
  const list = Array.isArray(raw) ? raw : [raw];
  const merged = new Map<string, { count: number; firstMs: number; lastMs: number; workspaces: Set<string> }>();
  for (const item of list) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
    for (const [status, entry] of Object.entries(item as Record<string, unknown>)) {
      if (!RELAY_4XX_KEY.test(status)) continue;
      if (entry === null || typeof entry !== "object" || Array.isArray(entry)) continue;
      const obj = entry as Record<string, unknown>;
      const count = typeof obj.c === "number" ? obj.c : typeof obj.count === "number" ? obj.count : 0;
      const firstMs = typeof obj.f === "number" ? obj.f : typeof obj.firstMs === "number" ? obj.firstMs : null;
      const lastMs = typeof obj.l === "number" ? obj.l : typeof obj.lastMs === "number" ? obj.lastMs : null;
      if (!Number.isFinite(count) || count <= 0 || firstMs === null || !Number.isFinite(firstMs) || lastMs === null || !Number.isFinite(lastMs)) {
        continue;
      }
      let bucket = merged.get(status);
      if (bucket === undefined) {
        bucket = { count: 0, firstMs, lastMs, workspaces: new Set() };
        merged.set(status, bucket);
      }
      bucket.count += Math.trunc(count);
      bucket.firstMs = Math.min(bucket.firstMs, firstMs);
      bucket.lastMs = Math.max(bucket.lastMs, lastMs);
      const w1 = typeof obj.w1 === "string" && obj.w1.length > 0 ? obj.w1 : null;
      const w2 = typeof obj.w2 === "string" && obj.w2.length > 0 ? obj.w2 : null;
      if (w1 !== null) bucket.workspaces.add(w1);
      if (w2 !== null) bucket.workspaces.add(w2);
      if (Array.isArray(obj.workspaces)) {
        for (const w of obj.workspaces) if (typeof w === "string" && w.length > 0) bucket.workspaces.add(w);
      }
    }
  }
  const out: Record<string, Relay4xxStatusBucket> = {};
  for (const [status, bucket] of merged) {
    out[status] = {
      count: bucket.count,
      firstMs: bucket.firstMs,
      lastMs: bucket.lastMs,
      workspaces: [...bucket.workspaces],
    };
  }
  return out;
}

/** Aggregated `route_performance_hours` row for one `(endpoint_id, model, protocol, hour_ms)`. */
export interface RouteAvailabilityHour {
  readonly endpointId: string;
  readonly model: string;
  readonly protocol: Protocol;
  readonly hourMs: number;
  readonly s: number;
  readonly f: number;
  /** Failures + out-of-session rate limits carrying a closed-list attempt code (N3 soak guard). */
  readonly codedFailures?: number;
  readonly rateLimitedOutside: number;
  readonly declines?: number;
  /** 0-attempt rest/breaker skips (`resting`, `breaker_open`, `breaker_recovering`) attributed to this exact route protocol (Rule 3). */
  readonly restSkips?: number;
  readonly lastSuccessMs: number | null;
  readonly firstFailureMs?: number | null;
  readonly lastFailureMs: number | null;
  readonly failureWorkspaces?: readonly string[];
  readonly firstDeclineMs?: number | null;
  readonly lastDeclineMs?: number | null;
  readonly declineWorkspaces?: readonly string[];
  readonly firstRestSkipMs?: number | null;
  readonly lastRestSkipMs?: number | null;
  readonly restSkipWorkspaces?: readonly string[];
  /** Per-status relay 4xx observations (`"400"`, `"404"`, etc.) for N4 same-4xx multi-workspace detection. */
  readonly relay4xx?: Readonly<Record<string, Relay4xxStatusBucket>>;
}

/**
 * Single-workspace rest-skip Trigger A candidate (`ws = 1, restSkips >= 5, span >= 15m`, Rule 2.3):
 * requires 1 Gray verification check at or after `firstProblemMs` to fail or return inconclusive
 * before pausing (a passing Gray check blocks single-workspace griefing).
 */
export interface SingleWorkspaceRestPending {
  readonly restSkips: number;
  readonly firstProblemMs: number;
  readonly latestProblemMs: number;
  readonly trippedAtMs: number;
}

/** Per-route live traffic availability summary keyed by `offerKey(endpointId, model, protocol)`. */
export interface RouteAvailabilitySummary {
  readonly trafficDown: boolean;
  readonly latestSuccessMs: number | null;
  readonly latestFailureMs: number | null;
  /** Always `null`: `relay_declined` is universally exempt from route availability on all routes. */
  readonly latestDeclineMs: number | null;
  readonly latestRestSkipMs?: number | null;
  readonly latestRelay4xxMs?: number | null;
  /** Latest timestamp of the tripping coded failure, rest skip, or same-4xx signal (or latest observed problem when healthy). */
  readonly latestProblemMs: number | null;
  /** Earliest timestamp at which the active outage's first problem started (`firstProblemMs`), or null when healthy. */
  readonly firstProblemMs: number | null;
  /** Earliest timestamp at which the active outage crossed the 15-minute Trigger A threshold (`firstProblemMs + 15m`), or null when healthy. */
  readonly trippedAtMs: number | null;
  /**
   * Present when a single customer workspace hit >= 5 rest/breaker skips over >= 15 minutes with zero successes
   * while `trafficDown` is still false (Rule 2.3): pauses only after 1 Gray check fails or returns inconclusive.
   */
  readonly singleWorkspaceRestPending?: SingleWorkspaceRestPending;
  /**
   * Present when a client-restricted route had a 30-minute lapse reset its failure chain (either across
   * hourly buckets or via a persisted same-hour `RestrictedRouteLapseState`). `routeAvailabilityDownDetails`
   * reads this when `restricted: true` so pre-lapse failures cannot immediately re-trip the route.
   */
  readonly restrictedAfterLapse?: RestrictedAvailabilityAfterLapse;
  /**
   * Hour snapshots keyed by `String(hourMs)` for seeding/advancing same-hour `RestrictedRouteLapseState`
   * entries in `ConfigDO` (populated when `routeAvailabilityByKey` is given `options.restrictedLapses`).
   */
  readonly lapseHourSnapshots?: Readonly<Record<string, RouteAvailabilityHourSnapshot>>;
}

const maxOpt = (a: number | null, b: number | null): number | null => {
  if (a === null) return b;
  if (b === null) return a;
  return Math.max(a, b);
};

const minOpt = (a: number | null, b: number | null): number | null => {
  if (a === null) return b;
  if (b === null) return a;
  return Math.min(a, b);
};

interface MutableRelay4xx {
  count: number;
  firstMs: number;
  lastMs: number;
  workspaces: Set<string>;
}

interface MergedHour {
  readonly hourMs: number;
  s: number;
  f: number;
  codedFailures: number;
  rateLimitedOutside: number;
  restSkips: number;
  lastSuccessMs: number | null;
  hasUntimedSuccess: boolean;
  firstFailureMs: number | null;
  lastFailureMs: number | null;
  failureWorkspaces: Set<string>;
  firstRestSkipMs: number | null;
  lastRestSkipMs: number | null;
  restSkipWorkspaces: Set<string>;
  relay4xx: Map<string, MutableRelay4xx>;
}

interface SignalSlice {
  readonly count: number;
  readonly firstMs: number;
  readonly lastMs: number;
  readonly workspaces: ReadonlySet<string>;
}

interface EffectiveRestrictedBucket {
  readonly fail: SignalSlice | null;
  readonly r4: ReadonlyMap<string, SignalSlice>;
}

interface RestrictedChainResult {
  readonly down: boolean;
  readonly latestProblemMs: number | null;
  readonly firstProblemMs: number | null;
  readonly trippedAtMs: number | null;
  readonly lapseOccurred: boolean;
}

/**
 * Evaluates a client-restricted route's sorted hourly buckets forward from the latest success (and
 * optional persisted same-hour `RestrictedRouteLapseState`), resetting the coded-failure / same-4xx
 * chain at each 30-minute lapse moment (`trippingLastMs + RESTRICTED_ROUTE_AVAILABILITY_LAPSE_MS`)
 * so pre-lapse failures cannot combine with a single post-lapse failure to re-trip immediately.
 * Deliberately evaluates coded failures and same-4xx only: post-30m expiry does not re-trigger on
 * `rest_skips` alone (a resting restricted route needs renewed coded failures or same-4xx after the lapse).
 */
function evaluateRestrictedChain(
  buckets: readonly MergedHour[],
  latestSuccessMs: number | null,
  latestUntimedSuccessHourMs: number | null,
  inPostSuccessHold: boolean,
  lapse: RestrictedRouteLapseState | undefined,
): RestrictedChainResult {
  const activeLapse =
    lapse !== undefined && (latestSuccessMs === null || latestSuccessMs < lapse.lapsedAtMs) ? lapse : undefined;
  if (inPostSuccessHold) {
    return {
      down: false,
      latestProblemMs: null,
      firstProblemMs: null,
      trippedAtMs: null,
      lapseOccurred: activeLapse !== undefined,
    };
  }

  let lastSuccessBucketIdx = -1;
  for (let i = buckets.length - 1; i >= 0; i--) {
    if (buckets[i]!.s > 0 || buckets[i]!.lastSuccessMs !== null) {
      lastSuccessBucketIdx = i;
      break;
    }
  }
  const startIdx = lastSuccessBucketIdx >= 0 ? lastSuccessBucketIdx : 0;

  const effectiveBuckets: EffectiveRestrictedBucket[] = [];
  for (let i = startIdx; i < buckets.length; i++) {
    const b = buckets[i]!;
    if (latestUntimedSuccessHourMs !== null && b.hourMs <= latestUntimedSuccessHourMs) continue;
    if (activeLapse !== undefined && b.hourMs < activeLapse.hourMs) continue;

    const requireAfterSuccess = b.s > 0 || b.lastSuccessMs !== null;
    let fail: SignalSlice | null = null;
    const r4 = new Map<string, SignalSlice>();

    if (activeLapse !== undefined && b.hourMs === activeLapse.hourMs) {
      const deltaFail = Math.max(0, b.codedFailures - activeLapse.baselineCodedFailures);
      if (
        deltaFail > 0 &&
        b.lastFailureMs !== null &&
        b.lastFailureMs >= activeLapse.lapsedAtMs &&
        (!requireAfterSuccess || (latestSuccessMs !== null && b.lastFailureMs > latestSuccessMs))
      ) {
        const firstMs =
          b.firstFailureMs !== null && b.firstFailureMs >= activeLapse.lapsedAtMs
            ? b.firstFailureMs
            : activeLapse.postLapseFirstFailureMs !== null
              ? Math.min(activeLapse.postLapseFirstFailureMs, b.lastFailureMs)
              : b.lastFailureMs;
        fail = { count: deltaFail, firstMs, lastMs: b.lastFailureMs, workspaces: b.failureWorkspaces };
      }
      for (const [status, entry] of b.relay4xx) {
        const delta = Math.max(0, entry.count - (activeLapse.baselineRelay4xx[status] ?? 0));
        if (
          delta > 0 &&
          entry.lastMs >= activeLapse.lapsedAtMs &&
          (!requireAfterSuccess || (latestSuccessMs !== null && entry.lastMs > latestSuccessMs))
        ) {
          const prevFirst = activeLapse.postLapseFirstRelay4xxMs[status];
          const firstMs =
            entry.firstMs >= activeLapse.lapsedAtMs
              ? entry.firstMs
              : prevFirst !== undefined
                ? Math.min(prevFirst, entry.lastMs)
                : entry.lastMs;
          r4.set(status, { count: delta, firstMs, lastMs: entry.lastMs, workspaces: entry.workspaces });
        }
      }
    } else {
      if (
        b.codedFailures > 0 &&
        b.firstFailureMs !== null &&
        b.lastFailureMs !== null &&
        (!requireAfterSuccess || (latestSuccessMs !== null && b.firstFailureMs > latestSuccessMs))
      ) {
        fail = { count: b.codedFailures, firstMs: b.firstFailureMs, lastMs: b.lastFailureMs, workspaces: b.failureWorkspaces };
      }
      for (const [status, entry] of b.relay4xx) {
        if (!requireAfterSuccess || (latestSuccessMs !== null && entry.firstMs > latestSuccessMs)) {
          r4.set(status, { count: entry.count, firstMs: entry.firstMs, lastMs: entry.lastMs, workspaces: entry.workspaces });
        }
      }
    }

    if (fail !== null || r4.size > 0) {
      effectiveBuckets.push({ fail, r4 });
    }
  }

  let failCount = 0;
  let failFirstMs: number | null = null;
  let failLastMs: number | null = null;
  const failWs = new Set<string>();

  const r4Chain = new Map<string, MutableRelay4xx>();
  let lapseOccurred = activeLapse !== undefined;

  const resetChain = (): void => {
    failCount = 0;
    failFirstMs = null;
    failLastMs = null;
    failWs.clear();
    r4Chain.clear();
  };

  const evaluateCurrent = () => {
    const failTripped =
      failCount >= ROUTE_AVAILABILITY_MIN_FAILURES &&
      failWs.size >= ROUTE_AVAILABILITY_MIN_WORKSPACES &&
      failFirstMs !== null &&
      failLastMs !== null &&
      (latestSuccessMs === null || failFirstMs > latestSuccessMs) &&
      failLastMs - failFirstMs >= ROUTE_AVAILABILITY_DOWN_SPAN_MS;
    let r4TripLastMs: number | null = null;
    let r4FirstMs: number | null = null;
    let r4TrippedAtMs: number | null = null;
    const r4TrippedStatuses = new Set<string>();
    for (const [status, entry] of r4Chain) {
      if (
        entry.count >= ROUTE_AVAILABILITY_MIN_FAILURES &&
        entry.workspaces.size >= ROUTE_AVAILABILITY_MIN_WORKSPACES &&
        (latestSuccessMs === null || entry.firstMs > latestSuccessMs) &&
        entry.lastMs - entry.firstMs >= ROUTE_AVAILABILITY_DOWN_SPAN_MS
      ) {
        r4TrippedStatuses.add(status);
        r4TripLastMs = maxOpt(r4TripLastMs, entry.lastMs);
        r4FirstMs = minOpt(r4FirstMs, entry.firstMs);
        r4TrippedAtMs = minOpt(r4TrippedAtMs, entry.firstMs + ROUTE_AVAILABILITY_DOWN_SPAN_MS);
      }
    }
    const trippingLastMs = maxOpt(failTripped ? failLastMs : null, r4TripLastMs);
    const firstProblemMs = minOpt(failTripped ? failFirstMs : null, r4FirstMs);
    const trippedAtMs = minOpt(
      failTripped && failFirstMs !== null ? failFirstMs + ROUTE_AVAILABILITY_DOWN_SPAN_MS : null,
      r4TrippedAtMs,
    );
    return { failTripped, r4TrippedStatuses, trippingLastMs, firstProblemMs, trippedAtMs };
  };

  const foldBucket = (eb: EffectiveRestrictedBucket, minFirstMs: number | null): void => {
    if (eb.fail !== null && (minFirstMs === null || eb.fail.firstMs >= minFirstMs)) {
      failCount += eb.fail.count;
      failFirstMs = minOpt(failFirstMs, eb.fail.firstMs);
      failLastMs = maxOpt(failLastMs, eb.fail.lastMs);
      for (const w of eb.fail.workspaces) failWs.add(w);
    }
    for (const [status, entry] of eb.r4) {
      if (minFirstMs !== null && entry.firstMs < minFirstMs) continue;
      let cur = r4Chain.get(status);
      if (cur === undefined) {
        cur = { count: 0, firstMs: entry.firstMs, lastMs: entry.lastMs, workspaces: new Set() };
        r4Chain.set(status, cur);
      }
      cur.count += entry.count;
      cur.firstMs = Math.min(cur.firstMs, entry.firstMs);
      cur.lastMs = Math.max(cur.lastMs, entry.lastMs);
      for (const w of entry.workspaces) cur.workspaces.add(w);
    }
  };

  for (const eb of effectiveBuckets) {
    const cur = evaluateCurrent();
    if (cur.trippingLastMs !== null) {
      const lapseAtMs = cur.trippingLastMs + RESTRICTED_ROUTE_AVAILABILITY_LAPSE_MS;
      const extendsBeforeLapse =
        (cur.failTripped && eb.fail !== null && eb.fail.firstMs < lapseAtMs) ||
        [...cur.r4TrippedStatuses].some((status) => {
          const entry = eb.r4.get(status);
          return entry !== undefined && entry.firstMs < lapseAtMs;
        });
      const hasAtOrAfterLapse =
        (eb.fail !== null && eb.fail.firstMs >= lapseAtMs) ||
        [...eb.r4.values()].some((entry) => entry.firstMs >= lapseAtMs);
      if (!extendsBeforeLapse && hasAtOrAfterLapse) {
        resetChain();
        lapseOccurred = true;
        foldBucket(eb, lapseAtMs);
        continue;
      }
    }
    foldBucket(eb, null);
  }

  const final = evaluateCurrent();
  return {
    down: final.trippingLastMs !== null,
    latestProblemMs: final.trippingLastMs,
    firstProblemMs: final.trippingLastMs !== null ? final.firstProblemMs : null,
    trippedAtMs: final.trippingLastMs !== null ? final.trippedAtMs : null,
    lapseOccurred,
  };
}

function hourSnapshotOf(b: MergedHour): RouteAvailabilityHourSnapshot {
  const relay4xx: Record<string, { readonly count: number; readonly lastMs: number }> = {};
  for (const [status, entry] of b.relay4xx) {
    relay4xx[status] = { count: entry.count, lastMs: entry.lastMs };
  }
  return {
    hourMs: b.hourMs,
    codedFailures: b.codedFailures,
    lastFailureMs: b.lastFailureMs,
    relay4xx,
  };
}

/**
 * Reduces recent `route_performance_hours` rows into a per-route live availability summary.
 *
 * Rules:
 * - Pre-migration rows with NULL timestamps are treated as unknown (never synthesize `hourMs`, never trip).
 * - N3 soak guard: only failures with a closed-list attempt code (`codedFailures > 0`) count toward failure
 *   traffic-down. Pre-Z24 failures (`codedFailures === 0`) never count toward hiding.
 * - N4 relay 4xx: the SAME 4xx HTTP status from >= 2 distinct customer workspaces with >= 5 occurrences over
 *   >= 15 minutes and strictly zero successes in the span counts toward traffic-down. Differing 4xx statuses
 *   or a single workspace never trip.
 * - `relay_declined` (`declines`) is universally exempt on all routes (including historical pre-deploy rows)
 *   and never trips `trafficDown`, `availabilityDown`, `lane_stack_mass_unavailable`, or recovery checks.
 * - Any success strictly after the latest problem recovers the route, and the route stays up for at least
 *   `ROUTE_AVAILABILITY_HYSTERESIS_MS` after recovery.
 * - For client-restricted routes (B3), a 30-minute lapse starts a fresh failure chain at the lapse moment
 *   (statelessly across hourly buckets, and inside the same hour when `options.restrictedLapses` is provided).
 */
export function routeAvailabilityByKey(
  hours: readonly RouteAvailabilityHour[],
  nowMs?: number,
  options?: RouteAvailabilityOptions,
): Map<string, RouteAvailabilitySummary> {
  const byRoute = new Map<string, Map<number, MergedHour>>();
  for (const h of hours) {
    const codedFailures = h.codedFailures ?? 0;
    const restSkips = h.restSkips ?? 0;
    const hasRelay4xx = h.relay4xx !== undefined && Object.keys(h.relay4xx).length > 0;
    // Ignore historical `route_performance_hours.declines`: `relay_declined` never marks any route down.
    // Keep rows carrying `lastSuccessMs` even when `s === 0` (customer-pinned success vetoes Triggers A & B).
    if (h.s <= 0 && h.lastSuccessMs === null && h.f <= 0 && codedFailures <= 0 && restSkips <= 0 && h.rateLimitedOutside <= 0 && !hasRelay4xx) continue;
    const key = offerKey(h.endpointId, h.model, h.protocol);
    let routeHoursMap = byRoute.get(key);
    if (routeHoursMap === undefined) {
      routeHoursMap = new Map();
      byRoute.set(key, routeHoursMap);
    }
    let bucket = routeHoursMap.get(h.hourMs);
    if (bucket === undefined) {
      bucket = {
        hourMs: h.hourMs,
        s: 0,
        f: 0,
        codedFailures: 0,
        rateLimitedOutside: 0,
        restSkips: 0,
        lastSuccessMs: null,
        hasUntimedSuccess: false,
        firstFailureMs: null,
        lastFailureMs: null,
        failureWorkspaces: new Set(),
        firstRestSkipMs: null,
        lastRestSkipMs: null,
        restSkipWorkspaces: new Set(),
        relay4xx: new Map(),
      };
      routeHoursMap.set(h.hourMs, bucket);
    }
    bucket.s += h.s;
    bucket.f += h.f;
    bucket.codedFailures += codedFailures;
    bucket.rateLimitedOutside += h.rateLimitedOutside;
    bucket.restSkips += restSkips;
    // Never synthesize `h.hourMs` when timestamps are NULL (pre-migration rows stay unknown).
    if (h.lastSuccessMs !== null) bucket.lastSuccessMs = maxOpt(bucket.lastSuccessMs, h.lastSuccessMs);
    else if (h.s > 0) bucket.hasUntimedSuccess = true;
    // N3: only coded failures (`codedFailures > 0`) contribute failure timestamps and workspaces.
    if (codedFailures > 0) {
      const firstFail = h.firstFailureMs ?? null;
      if (firstFail !== null) bucket.firstFailureMs = minOpt(bucket.firstFailureMs, firstFail);
      if (h.lastFailureMs !== null) bucket.lastFailureMs = maxOpt(bucket.lastFailureMs, h.lastFailureMs);
      if (h.failureWorkspaces !== undefined) {
        for (const w of h.failureWorkspaces) if (w.length > 0) bucket.failureWorkspaces.add(w);
      }
    }
    if (restSkips > 0) {
      const firstSkip = h.firstRestSkipMs ?? null;
      const lastSkip = h.lastRestSkipMs ?? null;
      if (firstSkip !== null) bucket.firstRestSkipMs = minOpt(bucket.firstRestSkipMs, firstSkip);
      if (lastSkip !== null) bucket.lastRestSkipMs = maxOpt(bucket.lastRestSkipMs, lastSkip);
      if (h.restSkipWorkspaces !== undefined) {
        for (const w of h.restSkipWorkspaces) if (w.length > 0) bucket.restSkipWorkspaces.add(w);
      }
    }
    if (h.relay4xx !== undefined) {
      for (const [status, entry] of Object.entries(h.relay4xx)) {
        if (!RELAY_4XX_KEY.test(status) || entry.count <= 0) continue;
        let cur = bucket.relay4xx.get(status);
        if (cur === undefined) {
          cur = { count: 0, firstMs: entry.firstMs, lastMs: entry.lastMs, workspaces: new Set() };
          bucket.relay4xx.set(status, cur);
        }
        cur.count += entry.count;
        cur.firstMs = Math.min(cur.firstMs, entry.firstMs);
        cur.lastMs = Math.max(cur.lastMs, entry.lastMs);
        for (const w of entry.workspaces) if (w.length > 0) cur.workspaces.add(w);
      }
    }
  }

  const out = new Map<string, RouteAvailabilitySummary>();
  for (const [key, routeHoursMap] of byRoute) {
    const buckets = [...routeHoursMap.values()].sort((a, b) => a.hourMs - b.hourMs);
    let latestSuccessMs: number | null = null;
    let latestUntimedSuccessHourMs: number | null = null;
    let latestFailureMs: number | null = null;
    let latestRestSkipMs: number | null = null;
    let latestRelay4xxMs: number | null = null;
    const seenRelay4xxStatuses = new Set<string>();
    for (const b of buckets) {
      latestSuccessMs = maxOpt(latestSuccessMs, b.lastSuccessMs);
      if (b.hasUntimedSuccess) latestUntimedSuccessHourMs = maxOpt(latestUntimedSuccessHourMs, b.hourMs);
      latestFailureMs = maxOpt(latestFailureMs, b.lastFailureMs);
      latestRestSkipMs = maxOpt(latestRestSkipMs, b.lastRestSkipMs);
      for (const [status, r4] of b.relay4xx) {
        seenRelay4xxStatuses.add(status);
        latestRelay4xxMs = maxOpt(latestRelay4xxMs, r4.lastMs);
      }
    }

    const inPostSuccessHold =
      latestSuccessMs !== null &&
      nowMs !== undefined &&
      nowMs - latestSuccessMs < ROUTE_AVAILABILITY_HYSTERESIS_MS;

    // 1. Trigger A: coded traffic failures + exact-protocol rest/breaker skips over a continuous >= 15-minute
    //    zero-success span with >= 5 combined events.
    //    - Multi-workspace (`ws >= 2`): trips `trafficDown = true` directly.
    //    - Single-workspace with `restSkips >= 5` (`ws === 1`, Rule 2.3): emits `singleWorkspaceRestPending`
    //      so `routeAvailabilityDownDetails` requires 1 confirming Gray check before pausing.
    let failureTripLastMs: number | null = null;
    let failureFirstProblemMs: number | null = null;
    let failureTrippedAtMs: number | null = null;
    let singleWorkspaceRestPending: SingleWorkspaceRestPending | undefined;
    const latestFailOrSkipMs = maxOpt(latestFailureMs, latestRestSkipMs);
    if (!inPostSuccessHold && latestFailOrSkipMs !== null && (latestSuccessMs === null || latestFailOrSkipMs > latestSuccessMs)) {
      let trailFail = 0;
      let trailRestSkips = 0;
      let trailFirstMs: number | null = null;
      let trailLastMs: number | null = null;
      const trailWorkspaces = new Set<string>();
      for (let i = buckets.length - 1; i >= 0; i--) {
        const b = buckets[i]!;
        if (latestUntimedSuccessHourMs !== null && b.hourMs <= latestUntimedSuccessHourMs) break;
        if (b.s > 0 || b.lastSuccessMs !== null) {
          if (
            b.codedFailures > 0 &&
            b.firstFailureMs !== null &&
            b.lastFailureMs !== null &&
            latestSuccessMs !== null &&
            b.firstFailureMs > latestSuccessMs
          ) {
            trailFail += b.codedFailures;
            trailFirstMs = minOpt(trailFirstMs, b.firstFailureMs);
            trailLastMs = maxOpt(trailLastMs, b.lastFailureMs);
            for (const w of b.failureWorkspaces) trailWorkspaces.add(w);
          }
          if (
            b.restSkips > 0 &&
            b.firstRestSkipMs !== null &&
            b.lastRestSkipMs !== null &&
            latestSuccessMs !== null &&
            b.firstRestSkipMs > latestSuccessMs
          ) {
            trailRestSkips += b.restSkips;
            trailFirstMs = minOpt(trailFirstMs, b.firstRestSkipMs);
            trailLastMs = maxOpt(trailLastMs, b.lastRestSkipMs);
            for (const w of b.restSkipWorkspaces) trailWorkspaces.add(w);
          }
          break;
        }
        if (b.codedFailures > 0 && b.firstFailureMs !== null && b.lastFailureMs !== null) {
          trailFail += b.codedFailures;
          trailFirstMs = minOpt(trailFirstMs, b.firstFailureMs);
          trailLastMs = maxOpt(trailLastMs, b.lastFailureMs);
          for (const w of b.failureWorkspaces) trailWorkspaces.add(w);
        }
        if (b.restSkips > 0 && b.firstRestSkipMs !== null && b.lastRestSkipMs !== null) {
          trailRestSkips += b.restSkips;
          trailFirstMs = minOpt(trailFirstMs, b.firstRestSkipMs);
          trailLastMs = maxOpt(trailLastMs, b.lastRestSkipMs);
          for (const w of b.restSkipWorkspaces) trailWorkspaces.add(w);
        }
      }
      const trailEvents = trailFail + trailRestSkips;
      const sustained =
        trailEvents >= ROUTE_AVAILABILITY_MIN_FAILURES &&
        trailFirstMs !== null &&
        trailLastMs !== null &&
        (latestSuccessMs === null || trailFirstMs > latestSuccessMs) &&
        trailLastMs - trailFirstMs >= ROUTE_AVAILABILITY_DOWN_SPAN_MS;
      if (sustained && trailWorkspaces.size >= ROUTE_AVAILABILITY_MIN_WORKSPACES) {
        failureTripLastMs = trailLastMs;
        failureFirstProblemMs = trailFirstMs;
        failureTrippedAtMs = trailFirstMs! + ROUTE_AVAILABILITY_DOWN_SPAN_MS;
      } else if (sustained && trailWorkspaces.size === 1 && trailRestSkips >= ROUTE_AVAILABILITY_MIN_FAILURES) {
        singleWorkspaceRestPending = {
          restSkips: trailRestSkips,
          firstProblemMs: trailFirstMs!,
          latestProblemMs: trailLastMs!,
          trippedAtMs: trailFirstMs! + ROUTE_AVAILABILITY_DOWN_SPAN_MS,
        };
      }
    }

    // 2. Sustained same-4xx relay error status check (N4): evaluated per HTTP 4xx status independently so
    //    differing 4xxs across workspaces never combine, while the SAME 4xx from >= 2 workspaces with zero
    //    successes in span (>= 5 occurrences, >= 15 minutes) takes the route down.
    let relay4xxTripLastMs: number | null = null;
    let relay4xxFirstProblemMs: number | null = null;
    let relay4xxTrippedAtMs: number | null = null;
    if (!inPostSuccessHold && latestRelay4xxMs !== null && (latestSuccessMs === null || latestRelay4xxMs > latestSuccessMs)) {
      for (const status of seenRelay4xxStatuses) {
        let trailCount = 0;
        let trailFirstMs: number | null = null;
        let trailLastMs: number | null = null;
        const trailWs = new Set<string>();
        for (let i = buckets.length - 1; i >= 0; i--) {
          const b = buckets[i]!;
          if (latestUntimedSuccessHourMs !== null && b.hourMs <= latestUntimedSuccessHourMs) break;
          const entry = b.relay4xx.get(status);
          if (b.s > 0 || b.lastSuccessMs !== null) {
            if (entry !== undefined && latestSuccessMs !== null && entry.firstMs > latestSuccessMs) {
              trailCount += entry.count;
              trailFirstMs = minOpt(trailFirstMs, entry.firstMs);
              trailLastMs = maxOpt(trailLastMs, entry.lastMs);
              for (const w of entry.workspaces) trailWs.add(w);
            }
            break;
          }
          if (entry !== undefined) {
            trailCount += entry.count;
            trailFirstMs = minOpt(trailFirstMs, entry.firstMs);
            trailLastMs = maxOpt(trailLastMs, entry.lastMs);
            for (const w of entry.workspaces) trailWs.add(w);
          }
        }
        if (
          trailCount >= ROUTE_AVAILABILITY_MIN_FAILURES &&
          trailWs.size >= ROUTE_AVAILABILITY_MIN_WORKSPACES &&
          trailFirstMs !== null &&
          trailLastMs !== null &&
          (latestSuccessMs === null || trailFirstMs > latestSuccessMs) &&
          trailLastMs - trailFirstMs >= ROUTE_AVAILABILITY_DOWN_SPAN_MS
        ) {
          relay4xxTripLastMs = maxOpt(relay4xxTripLastMs, trailLastMs);
          relay4xxFirstProblemMs = minOpt(relay4xxFirstProblemMs, trailFirstMs);
          relay4xxTrippedAtMs = minOpt(relay4xxTrippedAtMs, trailFirstMs + ROUTE_AVAILABILITY_DOWN_SPAN_MS);
        }
      }
    }

    const trippingProblemMs = maxOpt(failureTripLastMs, relay4xxTripLastMs);
    const firstProblemMs = minOpt(failureFirstProblemMs, relay4xxFirstProblemMs);
    const trippedAtMs = minOpt(failureTrippedAtMs, relay4xxTrippedAtMs);
    const trafficDown = trippingProblemMs !== null;

    const persistedLapse = options?.restrictedLapses?.get(key);
    const restrictedEval = evaluateRestrictedChain(
      buckets,
      latestSuccessMs,
      latestUntimedSuccessHourMs,
      inPostSuccessHold,
      persistedLapse,
    );
    const restrictedAfterLapse: RestrictedAvailabilityAfterLapse | undefined = restrictedEval.lapseOccurred
      ? {
          trafficDown: restrictedEval.down,
          latestProblemMs: restrictedEval.latestProblemMs,
          firstProblemMs: restrictedEval.firstProblemMs,
          trippedAtMs: restrictedEval.trippedAtMs,
        }
      : undefined;

    let lapseHourSnapshots: Record<string, RouteAvailabilityHourSnapshot> | undefined;
    if (options?.restrictedLapses !== undefined) {
      const candidateHours = new Set<number>();
      if (persistedLapse !== undefined) candidateHours.add(persistedLapse.hourMs);
      for (const probMs of [trippingProblemMs, restrictedEval.latestProblemMs]) {
        if (probMs !== null) {
          const lapseMs = probMs + RESTRICTED_ROUTE_AVAILABILITY_LAPSE_MS;
          candidateHours.add(lapseMs - (lapseMs % HOUR_MS));
        }
      }
      for (const h of candidateHours) {
        const b = routeHoursMap.get(h);
        if (b !== undefined) {
          lapseHourSnapshots ??= {};
          lapseHourSnapshots[String(h)] = hourSnapshotOf(b);
        }
      }
    }

    out.set(key, {
      trafficDown,
      latestSuccessMs,
      latestFailureMs,
      latestDeclineMs: null,
      ...(latestRestSkipMs === null ? {} : { latestRestSkipMs }),
      ...(latestRelay4xxMs === null ? {} : { latestRelay4xxMs }),
      latestProblemMs: trafficDown ? trippingProblemMs : maxOpt(latestFailOrSkipMs, latestRelay4xxMs),
      firstProblemMs: trafficDown ? firstProblemMs : null,
      trippedAtMs: trafficDown ? trippedAtMs : null,
      ...(trafficDown || singleWorkspaceRestPending === undefined ? {} : { singleWorkspaceRestPending }),
      ...(restrictedAfterLapse === undefined ? {} : { restrictedAfterLapse }),
      ...(lapseHourSnapshots === undefined ? {} : { lapseHourSnapshots }),
    });
  }
  return out;
}

export interface AvailabilityVerification {
  readonly outcome: VerificationOutcome;
  readonly checked_at: number;
  readonly evaluator_version?: string;
}

/** One recent `control_probe_reports` summary for a current route binding (Trigger B & Rule 2.3). */
export interface RecentProbeReport {
  readonly endpointId: string;
  readonly model: string;
  readonly protocol: Protocol;
  readonly generation: number;
  readonly fingerprint: string;
  readonly checkedMs: number;
  /** `router_evidence.status` (`"pass"`, `"fail"`, `"inconclusive"`, etc.). */
  readonly status: string;
  /** Check codes on checks whose status is `"inconclusive"` (e.g. `["rate_limited"]`, `["upstream_unavailable"]`). */
  readonly inconclusiveCodes: readonly string[];
}

export interface ProbeInconclusiveStreak {
  readonly tripped: boolean;
  readonly count: number;
  readonly firstMs: number | null;
  readonly latestMs: number | null;
  readonly trippedAtMs: number | null;
}

/**
 * Whether `v` is a genuine passing Gray verification check for its binding (Rule 2.1):
 * `outcome === "pass"`, excluding Gray operational/master-key withdrawals, `inconclusive-hold-v1/*`,
 * deferral carries (`budget-deferral-v1/*`, `account-block-deferral-v1/*`), and `traffic-renewal-v1/*`.
 * Must stay in exact parity with `BINDING_HAS_PASSED_CHECK_SQL`.
 */
export function isGenuinePassVerification(v: Pick<AvailabilityVerification, "outcome" | "evaluator_version">): boolean {
  if (v.outcome !== "pass") return false;
  const version = v.evaluator_version ?? "";
  if (withdrawnByGray({ evaluator_version: version })) return false;
  if (isHold(version)) return false;
  if (carriedByDeferral(version)) return false;
  if (version.startsWith(TRAFFIC_RENEWAL_PREFIX)) return false;
  return true;
}

/**
 * Parses a SQL-extracted summary row from `RECENT_PROBE_REPORTS_SQL` (never carrying the full `signed_report`
 * blob over Hyperdrive) into a `RecentProbeReport` for Trigger B / Rule 2.3 evaluation.
 */
export function recentProbeReportFromSqlRow(row: {
  readonly endpoint_id: string;
  readonly model: string;
  readonly protocol: Protocol;
  readonly generation: number;
  readonly fingerprint: string;
  readonly checked_ms: number;
  readonly status: string | null;
  readonly evaluator_version: string | null;
  readonly inconclusive_codes: readonly string[] | null;
}): RecentProbeReport | null {
  if (!Number.isSafeInteger(row.checked_ms) || row.checked_ms < 0) return null;
  const evVersion = typeof row.evaluator_version === "string" ? row.evaluator_version : "";
  if (evVersion.length > 0 && withdrawnByGray({ evaluator_version: evVersion })) return null;
  if (typeof row.status !== "string" || row.status.length === 0) return null;
  const inconclusiveCodes: string[] = [];
  if (Array.isArray(row.inconclusive_codes)) {
    for (const code of row.inconclusive_codes) {
      if (typeof code === "string" && code.length > 0 && !inconclusiveCodes.includes(code)) {
        inconclusiveCodes.push(code);
      }
    }
  }
  return {
    endpointId: row.endpoint_id,
    model: row.model,
    protocol: row.protocol,
    generation: row.generation,
    fingerprint: row.fingerprint,
    checkedMs: row.checked_ms,
    status: row.status,
    inconclusiveCodes,
  };
}

/**
 * Parses a raw `control_probe_reports` row into a `RecentProbeReport` for Trigger B / Rule 2.3 evaluation.
 * Explicitly excludes `operational-withdrawal-v1/*` and `master-key-rotation-v1/*` and ignores malformed rows.
 */
export function parseRecentProbeReportRow(row: {
  readonly endpoint_id: string;
  readonly model: string;
  readonly protocol: Protocol;
  readonly generation: number;
  readonly fingerprint: string;
  readonly checked_ms: number;
  readonly signed_report: string;
}): RecentProbeReport | null {
  if (!Number.isSafeInteger(row.checked_ms) || row.checked_ms < 0) return null;
  let parsed: unknown;
  try {
    parsed = parsePlain(row.signed_report);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const outer = parsed as Record<string, unknown>;
  const report = outer.report;
  if (report === null || typeof report !== "object" || Array.isArray(report)) return null;
  const rep = report as Record<string, unknown>;
  const evVersion =
    typeof rep.evaluator_version === "string"
      ? rep.evaluator_version
      : typeof (rep.router_evidence as Record<string, unknown> | undefined)?.evaluator_version === "string"
        ? String((rep.router_evidence as Record<string, unknown>).evaluator_version)
        : "";
  if (evVersion.length > 0 && withdrawnByGray({ evaluator_version: evVersion })) return null;
  const routerEvidence = rep.router_evidence;
  if (routerEvidence === null || typeof routerEvidence !== "object" || Array.isArray(routerEvidence)) return null;
  const status = (routerEvidence as Record<string, unknown>).status;
  if (typeof status !== "string" || status.length === 0) return null;
  const inconclusiveCodes: string[] = [];
  if (Array.isArray(rep.checks)) {
    for (const c of rep.checks) {
      if (c === null || typeof c !== "object" || Array.isArray(c)) continue;
      const check = c as Record<string, unknown>;
      if (check.status === "inconclusive" && typeof check.code === "string" && check.code.length > 0) {
        if (!inconclusiveCodes.includes(check.code)) inconclusiveCodes.push(check.code);
      }
    }
  }
  return {
    endpointId: row.endpoint_id,
    model: row.model,
    protocol: row.protocol,
    generation: row.generation,
    fingerprint: row.fingerprint,
    checkedMs: row.checked_ms,
    status,
    inconclusiveCodes,
  };
}

/**
 * Trigger B (Rule 4): returns `tripped: true` when a route's current binding has at least
 * `PROBE_INCONCLUSIVE_MIN_COUNT` (4) consecutive `inconclusive` probe reports with code
 * `rate_limited` or `upstream_unavailable` spanning at least `PROBE_INCONCLUSIVE_MIN_SPAN_MS` (30 min),
 * strictly ZERO customer successes at or after `firstMs` (`latestSuccessMs < firstMs`), and no strictly
 * newer fresh passing verification. Explicitly excludes `operational-withdrawal-v1/*` and paid-media `timeout`.
 */
export function hasConsecutiveInconclusiveProbes(
  reports: readonly RecentProbeReport[],
  latestSuccessMs: number | null,
  latestFreshPassSec: number | null,
): ProbeInconclusiveStreak {
  if (reports.length === 0) return { tripped: false, count: 0, firstMs: null, latestMs: null, trippedAtMs: null };
  const ordered = [...reports].sort((a, b) => b.checkedMs - a.checkedMs);
  let count = 0;
  let firstMs: number | null = null;
  let latestMs: number | null = null;
  let prevCheckedMs: number | null = null;
  for (const r of ordered) {
    if (prevCheckedMs === r.checkedMs) continue;
    prevCheckedMs = r.checkedMs;
    if (r.status === "inconclusive" && r.inconclusiveCodes.some((c) => PROBE_INCONCLUSIVE_CODES.has(c))) {
      count += 1;
      if (latestMs === null) latestMs = r.checkedMs;
      firstMs = r.checkedMs;
      continue;
    }
    break;
  }
  if (count < PROBE_INCONCLUSIVE_MIN_COUNT || firstMs === null || latestMs === null) {
    return { tripped: false, count, firstMs, latestMs, trippedAtMs: null };
  }
  if (latestMs - firstMs < PROBE_INCONCLUSIVE_MIN_SPAN_MS) {
    return { tripped: false, count, firstMs, latestMs, trippedAtMs: null };
  }
  if (latestSuccessMs !== null && latestSuccessMs >= firstMs) {
    return { tripped: false, count, firstMs, latestMs, trippedAtMs: null };
  }
  if (latestFreshPassSec !== null && latestFreshPassSec > Math.floor(latestMs / 1000)) {
    return { tripped: false, count, firstMs, latestMs, trippedAtMs: null };
  }
  return {
    tripped: true,
    count,
    firstMs,
    latestMs,
    // Trigger B trips when the 4th qualifying inconclusive probe completes (`latestMs`),
    // so MaintenanceDO's 5-minute recovery cadence waits 5 minutes after `latestMs`.
    trippedAtMs: latestMs,
  };
}

export type RouteAvailabilityDownReason = "traffic" | "check" | "probe_inconclusive";

export interface RouteAvailabilityDecision {
  readonly down: boolean;
  /** Timestamp when the route's active outage first started (for N1 correlation clustering & Rule 1 ordering). */
  readonly firstProblemMs: number | null;
  readonly trippedAtMs: number | null;
  readonly reason: RouteAvailabilityDownReason | null;
  /** Present when a client-restricted route's traffic-down state lapsed at `problemMs + 30 min` (B3). */
  readonly lapsedAtMs?: number;
  /** True when a single-workspace rest-skip window awaits 1 confirming Gray check before pausing (Rule 2.3). */
  readonly ws1CheckPending?: true;
  /** True when the route tripped Trigger A/B/check but its current binding never passed a genuine Gray check (Rule 2.1: alert-only, never paused, no 30m lapse). */
  readonly unprobedAlert?: true;
}

/**
 * Evaluates whether a route is currently availability-down, when its first problem started, and when it
 * tripped, given its traffic summary, recent verification records, recent probe reports (Trigger B / Rule 2.3),
 * and whether its current binding has ever passed a genuine Gray check (Rule 2.1).
 *
 * Whole-second verification timestamps (`checked_at`, Unix seconds) are compared safely against
 * millisecond traffic timestamps so same-second truncation never falsely declares recovery.
 * Once a passing verification recovers a route, a 10-minute stay-up hysteresis holds it up
 * against fresh failures within `ROUTE_AVAILABILITY_HYSTERESIS_MS` of the pass.
 * A failed stack verification check never hides a route on its own: it requires at least 2
 * consecutive non-withdrawn coded failed checks >= 5 minutes apart (`hasConsecutiveFailedChecks`).
 */
export function routeAvailabilityDownDetails(input: {
  readonly summary: RouteAvailabilitySummary | undefined;
  readonly latestVerification?: AvailabilityVerification | undefined;
  readonly recentVerifications?: readonly AvailabilityVerification[] | undefined;
  /** Up to 6 newest `control_probe_reports` summaries for the current binding (Trigger B & Rule 2.3). */
  readonly recentProbeReports?: readonly RecentProbeReport[] | undefined;
  /**
   * Whether the route's current `(credential_generation, config_fingerprint)` has ever passed a genuine Gray
   * check (Rule 2.1). When explicitly `false`, a failing route is alert-only (`down: false, unprobedAlert: true`)
   * and never paused (no 30-minute lapse).
   */
  readonly bindingHasPassedCheck?: boolean | undefined;
  readonly stack: boolean;
  readonly nowMs?: number;
  readonly isAttemptCode?: (code: string) => boolean;
  /** True for routes declaring non-empty `accepted_clients`: applies the 30-minute bounded lapse (B3) only when `bindingHasPassedCheck !== false`. */
  readonly restricted?: boolean;
}): RouteAvailabilityDecision {
  const {
    summary,
    latestVerification,
    recentVerifications,
    recentProbeReports,
    bindingHasPassedCheck,
    stack,
    nowMs,
    isAttemptCode,
    restricted = false,
  } = input;
  const history = recentVerifications !== undefined ? recentVerifications : latestVerification !== undefined ? [latestVerification] : [];
  const effectiveLatest = history[0] ?? latestVerification;

  const latestVersion = effectiveLatest?.evaluator_version ?? "";
  // Only a genuine fresh passing probe recovers a traffic-down or probe-inconclusive route: synthetic carried/held passes
  // (`inconclusive-hold-v1/`, `budget-deferral-v1/`, `account-block-deferral-v1/`, `traffic-renewal-v1/`)
  // never mask a broken route or cancel recovery backoff.
  const isFreshPass =
    effectiveLatest?.outcome === "pass" &&
    !withdrawnByGray({ evaluator_version: latestVersion }) &&
    !isHold(latestVersion) &&
    !carriedByDeferral(latestVersion) &&
    !latestVersion.startsWith(TRAFFIC_RENEWAL_PREFIX);

  let trafficDecision: RouteAvailabilityDecision | null = null;
  let trafficLapsedAtMs: number | undefined;
  let ws1CheckPending = false;
  let ws1FirstProblemMs: number | null = null;
  let ws1TrippedAtMs: number | null = null;

  const applyRestrictedLapse = restricted && bindingHasPassedCheck !== false;
  const restrictedView = applyRestrictedLapse ? summary?.restrictedAfterLapse : undefined;
  const effectiveTrafficDown =
    summary === undefined
      ? false
      : restrictedView !== undefined
        ? restrictedView.trafficDown
        : summary.trafficDown === true;
  if (summary !== undefined && effectiveTrafficDown) {
    const problemMs =
      restrictedView !== undefined
        ? restrictedView.latestProblemMs
        : (summary.latestProblemMs ?? summary.latestFailureMs ?? summary.latestRestSkipMs ?? summary.latestRelay4xxMs ?? null);
    const firstProblemMs =
      restrictedView !== undefined
        ? restrictedView.firstProblemMs ?? problemMs ?? nowMs ?? null
        : (summary.firstProblemMs ?? problemMs ?? nowMs ?? null);
    const trippedAtMs =
      restrictedView !== undefined
        ? restrictedView.trippedAtMs ?? problemMs ?? nowMs ?? null
        : (summary.trippedAtMs ?? problemMs ?? nowMs ?? null);
    const latestProblemSec = problemMs === null ? null : Math.floor(problemMs / 1000);
    if (isFreshPass) {
      const passSec = effectiveLatest!.checked_at;
      const recoveredByPass = latestProblemSec === null || passSec > latestProblemSec;
      if (recoveredByPass) {
        // Recovered by a strictly later passing check.
      } else if (latestProblemSec > passSec) {
        // Problem occurred strictly after the passing check's second: apply 10-min stay-up hysteresis after recovery.
        const passMs = passSec * 1000;
        const withinProblemHold = problemMs !== null && problemMs - passMs < ROUTE_AVAILABILITY_HYSTERESIS_MS;
        const withinNowHold = nowMs !== undefined && nowMs - passMs < ROUTE_AVAILABILITY_HYSTERESIS_MS;
        if (!withinProblemHold && !withinNowHold) {
          trafficDecision = { down: true, firstProblemMs, trippedAtMs, reason: "traffic" };
        }
      } else {
        // Same-second truncation (`passSec === latestProblemSec`): never assume the pass beat the failure.
        trafficDecision = { down: true, firstProblemMs, trippedAtMs, reason: "traffic" };
      }
    } else {
      trafficDecision = { down: true, firstProblemMs, trippedAtMs, reason: "traffic" };
    }
    if (trafficDecision !== null && availabilityLapsedForRestrictedRoute(problemMs, nowMs, applyRestrictedLapse)) {
      trafficDecision = null;
      if (problemMs !== null) trafficLapsedAtMs = problemMs + RESTRICTED_ROUTE_AVAILABILITY_LAPSE_MS;
    }
  } else if (summary?.singleWorkspaceRestPending !== undefined) {
    // Rule 2.3 (`ws = 1` griefing guard): require 1 genuine Gray check at/after `firstProblemMs` before pausing.
    const pending = summary.singleWorkspaceRestPending;
    const latestProblemSec = Math.floor(pending.latestProblemMs / 1000);
    const recoveredByPass = isFreshPass && effectiveLatest!.checked_at > latestProblemSec;
    if (!recoveredByPass) {
      let newestCheckMs: number | null = null;
      let newestCheckOutcome: VerificationOutcome | null = null;
      const consider = (atMs: number, outcome: VerificationOutcome) => {
        if (atMs < pending.firstProblemMs) return;
        // A passing confirming check blocks single-workspace griefing for 1 hour; if failures continue > 1h later,
        // re-check once rather than staying blind indefinitely.
        if (outcome === "pass" && pending.latestProblemMs - atMs >= 60 * 60_000) return;
        if (newestCheckMs === null || atMs > newestCheckMs || (atMs === newestCheckMs && outcome !== "pass")) {
          newestCheckMs = atMs;
          newestCheckOutcome = outcome;
        }
      };
      for (const r of recentProbeReports ?? []) {
        if (r.status === "pass" || r.status === "fail" || r.status === "inconclusive") {
          consider(r.checkedMs, r.status);
        }
      }
      for (const v of history) {
        const ver = v.evaluator_version ?? "";
        if (withdrawnByGray({ evaluator_version: ver }) || isHold(ver) || carriedByDeferral(ver) || ver.startsWith(TRAFFIC_RENEWAL_PREFIX)) {
          continue;
        }
        consider(v.checked_at * 1000, v.outcome);
      }
      if (newestCheckOutcome === null) {
        ws1CheckPending = true;
        ws1FirstProblemMs = pending.firstProblemMs;
        ws1TrippedAtMs = pending.trippedAtMs;
      } else if (newestCheckOutcome === "fail" || newestCheckOutcome === "inconclusive") {
        // Confirmed by a non-passing Gray check -> trips Trigger A (subject to Rule 2.1 and Rule 1).
        if (isFreshPass) {
          const passMs = effectiveLatest!.checked_at * 1000;
          const withinNowHold = nowMs !== undefined && nowMs - passMs < ROUTE_AVAILABILITY_HYSTERESIS_MS;
          if (!withinNowHold) {
            trafficDecision = { down: true, firstProblemMs: pending.firstProblemMs, trippedAtMs: pending.trippedAtMs, reason: "traffic" };
          }
        } else {
          trafficDecision = { down: true, firstProblemMs: pending.firstProblemMs, trippedAtMs: pending.trippedAtMs, reason: "traffic" };
        }
      }
      // If `newestCheckOutcome === "pass"`: single-workspace griefing blocked, route stays live.
    }
  }

  // Trigger B (Rule 4): >= 4 consecutive inconclusive(rate_limited|upstream_unavailable) probes over >= 30m with 0 customer successes in span.
  let probeDecision: RouteAvailabilityDecision | null = null;
  if (recentProbeReports !== undefined && recentProbeReports.length > 0) {
    const probeStreak = hasConsecutiveInconclusiveProbes(
      recentProbeReports,
      summary?.latestSuccessMs ?? null,
      isFreshPass ? effectiveLatest!.checked_at : null,
    );
    if (probeStreak.tripped) {
      probeDecision = {
        down: true,
        firstProblemMs: probeStreak.firstMs,
        trippedAtMs: probeStreak.trippedAtMs,
        reason: "probe_inconclusive",
      };
    }
  }

  let checkDecision: RouteAvailabilityDecision | null = null;
  if (stack) {
    const streak = hasConsecutiveFailedChecks(history, isAttemptCode);
    if (streak.tripped && streak.latestFailSec !== null) {
      const failSec = streak.latestFailSec;
      const firstCheckMs = (streak.firstFailSec ?? failSec) * 1000;
      const latestSuccessMs = summary?.latestSuccessMs ?? null;
      if (latestSuccessMs === null) {
        checkDecision = { down: true, firstProblemMs: firstCheckMs, trippedAtMs: failSec * 1000, reason: "check" };
      } else {
        const latestFailureMs = summary?.latestFailureMs ?? null;
        // If the failed check wrote `latestFailureMs` in the same second, any strictly newer ms success recovers;
        // otherwise require a strictly later whole second so an earlier same-second success cannot mask the check failure.
        const thresholdMs =
          latestFailureMs !== null && Math.floor(latestFailureMs / 1000) === failSec
            ? Math.max(latestFailureMs, failSec * 1000)
            : (failSec + 1) * 1000 - 1;
        if (latestSuccessMs <= thresholdMs) {
          checkDecision = { down: true, firstProblemMs: firstCheckMs, trippedAtMs: failSec * 1000, reason: "check" };
        }
      }
    }
    if (checkDecision !== null && availabilityLapsedForRestrictedRoute(checkDecision.trippedAtMs, nowMs, applyRestrictedLapse)) {
      checkDecision = null;
    }
  }

  const active = [trafficDecision, probeDecision, checkDecision].filter((d): d is RouteAvailabilityDecision => d !== null);
  if (active.length > 0) {
    const combinedFirst = active.reduce<number | null>((acc, d) => minOpt(acc, d.firstProblemMs), null);
    const combinedTripped = active.reduce<number | null>((acc, d) => minOpt(acc, d.trippedAtMs), null);
    const combinedReason: RouteAvailabilityDownReason =
      trafficDecision !== null ? "traffic" : probeDecision !== null ? "probe_inconclusive" : "check";
    // Rule 2.1: a route whose current `(credential_generation, config_fingerprint)` has NEVER passed a genuine
    // Gray check is alert-only (never paused, no 30-minute lapse).
    if (bindingHasPassedCheck === false) {
      return {
        down: false,
        unprobedAlert: true,
        firstProblemMs: combinedFirst,
        trippedAtMs: combinedTripped,
        reason: combinedReason,
      };
    }
    return {
      down: true,
      firstProblemMs: combinedFirst,
      trippedAtMs: combinedTripped,
      reason: combinedReason,
    };
  }
  return {
    down: false,
    firstProblemMs: ws1CheckPending ? ws1FirstProblemMs : null,
    trippedAtMs: ws1CheckPending ? ws1TrippedAtMs : null,
    reason: null,
    ...(ws1CheckPending ? { ws1CheckPending: true as const } : {}),
    ...(trafficLapsedAtMs === undefined ? {} : { lapsedAtMs: trafficLapsedAtMs }),
  };
}

/**
 * Pure reducer maintaining per-route same-hour lapse anchors (`RestrictedRouteLapseState`) for
 * published client-restricted routes across snapshot rebuilds (B3):
 * - seeds a fresh anchor when a restricted route's traffic-down decision lapses (`decision.lapsedAtMs`),
 * - advances `postLapseFirst*Ms` monotonically on the first post-lapse problem observed inside `hourMs`,
 * - clears an anchor on natural traffic recovery (`latestSuccessMs >= lapsedAtMs`), window expiry
 *   (`hourMs < availabilityWindowStart(nowMs)`), or when the route is no longer published/restricted.
 */
export function nextRestrictedRouteLapses(
  previous: ReadonlyMap<string, RestrictedRouteLapseState>,
  evaluated: readonly {
    readonly key: string;
    readonly summary: RouteAvailabilitySummary | undefined;
    readonly decision: RouteAvailabilityDecision;
  }[],
  nowMs: number,
): Map<string, RestrictedRouteLapseState> {
  const windowStart = availabilityWindowStart(nowMs);
  const next = new Map<string, RestrictedRouteLapseState>();
  for (const { key, summary, decision } of evaluated) {
    const prevRaw = previous.get(key);
    const recoveredBySuccess =
      prevRaw !== undefined &&
      summary?.latestSuccessMs !== null &&
      summary?.latestSuccessMs !== undefined &&
      summary.latestSuccessMs >= prevRaw.lapsedAtMs;
    const prev = prevRaw !== undefined && !recoveredBySuccess && prevRaw.hourMs >= windowStart ? prevRaw : undefined;

    if (decision.lapsedAtMs !== undefined && (prev === undefined || decision.lapsedAtMs > prev.lapsedAtMs)) {
      const lapsedAtMs = decision.lapsedAtMs;
      const hourMs = lapsedAtMs - (lapsedAtMs % HOUR_MS);
      if (hourMs >= windowStart) {
        const snap = summary?.lapseHourSnapshots?.[String(hourMs)];
        const baselineRelay4xx: Record<string, number> = {};
        if (snap !== undefined) {
          for (const [status, r4] of Object.entries(snap.relay4xx)) {
            baselineRelay4xx[status] = r4.count;
          }
        }
        next.set(key, {
          lapsedAtMs,
          hourMs,
          baselineCodedFailures: snap?.codedFailures ?? 0,
          baselineDeclines: 0,
          baselineRelay4xx,
          postLapseFirstFailureMs: null,
          postLapseFirstDeclineMs: null,
          postLapseFirstRelay4xxMs: {},
        });
      }
      continue;
    }

    if (prev !== undefined) {
      const snap = summary?.lapseHourSnapshots?.[String(prev.hourMs)];
      let postLapseFirstFailureMs = prev.postLapseFirstFailureMs;
      let postLapseFirstRelay4xxMs = prev.postLapseFirstRelay4xxMs;
      if (snap !== undefined) {
        if (
          postLapseFirstFailureMs === null &&
          snap.codedFailures > prev.baselineCodedFailures &&
          snap.lastFailureMs !== null &&
          snap.lastFailureMs >= prev.lapsedAtMs
        ) {
          postLapseFirstFailureMs = snap.lastFailureMs;
        }
        let clonedRelay4xx: Record<string, number> | null = null;
        for (const [status, r4] of Object.entries(snap.relay4xx)) {
          if (
            postLapseFirstRelay4xxMs[status] === undefined &&
            r4.count > (prev.baselineRelay4xx[status] ?? 0) &&
            r4.lastMs >= prev.lapsedAtMs
          ) {
            clonedRelay4xx ??= { ...postLapseFirstRelay4xxMs };
            clonedRelay4xx[status] = r4.lastMs;
          }
        }
        if (clonedRelay4xx !== null) postLapseFirstRelay4xxMs = clonedRelay4xx;
      }
      next.set(key, {
        ...prev,
        baselineDeclines: 0,
        postLapseFirstFailureMs,
        postLapseFirstDeclineMs: null,
        postLapseFirstRelay4xxMs,
      });
    }
  }
  return next;
}

/** Convenience boolean wrapper over {@link routeAvailabilityDownDetails}. */
export function isRouteAvailabilityDown(input: {
  readonly summary: RouteAvailabilitySummary | undefined;
  readonly latestVerification?: AvailabilityVerification | undefined;
  readonly recentVerifications?: readonly AvailabilityVerification[] | undefined;
  readonly recentProbeReports?: readonly RecentProbeReport[] | undefined;
  readonly bindingHasPassedCheck?: boolean | undefined;
  readonly stack: boolean;
  readonly nowMs?: number;
  readonly isAttemptCode?: (code: string) => boolean;
  readonly restricted?: boolean;
}): boolean {
  return routeAvailabilityDownDetails(input).down;
}

/** Minimal route shape required by Rule 1 `applyLastLiveRouteGuard` (satisfied by `SnapshotRoute`). */
export interface LastLiveRouteCandidate {
  readonly capacityKey: string;
  readonly endpointId: string;
  readonly workspaceId: string;
  readonly config: {
    readonly auth: string;
    readonly base_url: string;
    readonly attested_upstream?: boolean;
  };
  readonly mapping: {
    readonly requested_model: string;
    readonly protocol: Protocol;
  };
  readonly url: string;
  readonly expires: number;
  readonly offer: {
    readonly eligible_until: number;
    readonly terms?: { readonly service_region?: string | null };
  } | null;
  readonly capabilities?: {
    readonly streaming?: boolean;
    readonly streamedOnly?: boolean;
    readonly chat?: Capabilities;
    readonly cacheTtl?: boolean;
  };
  readonly trafficUntilMs?: number;
  readonly availabilityDown?: true;
  readonly availabilityFailing?: true;
  readonly modelCheckHeld?: true;
  readonly decliningSinceMs?: number;
  readonly acceptedClients?: readonly string[];
  readonly reservedFor?: string;
}

/** Per-route metadata recorded when `routeAvailabilityDownDetails` marks a route down (or alert-only). */
export interface RouteAvailabilityEventMeta {
  readonly capacityKey: string;
  readonly endpointId: string;
  readonly workspaceId: string;
  readonly model: string;
  readonly protocol: Protocol;
  readonly reason: RouteAvailabilityDownReason;
  readonly firstProblemMs: number;
  /** Proved capabilities (`tools`, `reasoning`, `vision`, `structured_output`, `cache_ttl`) absent from all surviving backups. */
  readonly missingCapabilities?: readonly string[];
}

export interface LastLiveRouteGuardOptions {
  readonly nowMs: number;
  readonly metaByCapacityKey?: ReadonlyMap<string, Pick<RouteAvailabilityEventMeta, "firstProblemMs" | "reason">>;
  /** True when ConfigDO's `ENTRY_TRANSLATION` is `"off"` (disables confidential-entry cross-protocol backup). */
  readonly entryTranslationOff?: boolean;
  /** Optional main-gateway translation policy check (`true` when `client` can translate onto `upstream` for `model`). */
  readonly canTranslate?: (model: string, client: Protocol, upstream: Protocol) => boolean;
  /** Optional set of reserved endpoint IDs (legacy caller form; treated as excluded from public scope). */
  readonly reservedEndpointIds?: ReadonlySet<string>;
  /**
   * Optional endpointId -> privatePoolId map (when evaluated before `splitReserved` attaches `reservedFor`):
   * scopes Rule 1 independently per private pool so reserved routes never count as public backups AND a
   * private pool's own sole live route is never paused (emitting `route_only_supplier_failing`).
   */
  readonly reservedForByEndpoint?: ReadonlyMap<string, string>;
}

export interface LastLiveRouteGuardResult<R extends LastLiveRouteCandidate> {
  readonly routes: R[];
  /** Routes whose `availabilityDown` was stripped and kept live because no healthy route of the same scope and model can answer their API. */
  readonly heldLive: readonly RouteAvailabilityEventMeta[];
  /** For each paused route whose surviving compatible backups lack one or more proved capabilities, maps `capacityKey` -> sorted missing capability names. */
  readonly pausedMissingCapabilities: ReadonlyMap<string, readonly string[]>;
}

const TRACKED_BACKUP_CHAT_CAPABILITIES = ["tools", "reasoning", "vision", "structured_output"] as const;

function clientsCoveredBy(candidate: LastLiveRouteCandidate, backup: LastLiveRouteCandidate): boolean {
  const backupClients = backup.acceptedClients;
  if (backupClients === undefined || backupClients.length === 0) return true;
  const candClients = candidate.acceptedClients;
  if (candClients === undefined || candClients.length === 0) return false;
  return candClients.every((c) => backupClients.includes(c));
}

/**
 * Keeps streaming/buffered transport compatibility strict (`streamedOnly` backup cannot substitute for a
 * buffered-capable failing route; non-streaming backup cannot substitute for a streaming route).
 * Partial chat/cache capabilities (`tools`, `reasoning`, `vision`, `structured_output`, `cache_ttl`) do NOT
 * block pausing — they are reported in `pausedMissingCapabilities` so the failing route stops anchoring the
 * price floor and 5-minute rechecks bring it back (Option b, 2026-12-23).
 */
function capabilitiesCoveredBy(candidate: LastLiveRouteCandidate, backup: LastLiveRouteCandidate): boolean {
  const c = candidate.capabilities;
  const b = backup.capabilities;
  if (c === undefined || b === undefined) {
    if (b?.streamedOnly === true && c?.streamedOnly !== true) return false;
    return true;
  }
  if (c.streamedOnly !== true && b.streamedOnly === true) return false;
  if (c.streaming === true && b.streaming === false) return false;
  return true;
}

function missingBackupCapabilities(
  candidate: LastLiveRouteCandidate,
  survivingBackups: readonly LastLiveRouteCandidate[],
): readonly string[] {
  const c = candidate.capabilities;
  if (c === undefined || survivingBackups.length === 0) return [];
  const missing: string[] = [];
  if (c.chat !== undefined && survivingBackups.some((b) => b.capabilities?.chat !== undefined)) {
    for (const cap of TRACKED_BACKUP_CHAT_CAPABILITIES) {
      if (c.chat[cap] === true && !survivingBackups.some((b) => b.capabilities?.chat?.[cap] === true)) {
        missing.push(cap);
      }
    }
  }
  if (
    c.cacheTtl === true &&
    survivingBackups.some((b) => b.capabilities?.cacheTtl !== undefined) &&
    !survivingBackups.some((b) => b.capabilities?.cacheTtl === true)
  ) {
    missing.push("cache_ttl");
  }
  return missing;
}

/** A route may back up another only when it is neither down nor failing (unprobed or kept live by this guard). */
function isHealthyBackup(r: LastLiveRouteCandidate): boolean {
  return r.availabilityFailing !== true && r.availabilityDown !== true;
}

function canBackupAnswerRoute(
  candidate: LastLiveRouteCandidate,
  backup: LastLiveRouteCandidate,
  options: Pick<LastLiveRouteGuardOptions, "entryTranslationOff" | "canTranslate">,
): boolean {
  if (backup.mapping.requested_model !== candidate.mapping.requested_model) return false;
  if (!clientsCoveredBy(candidate, backup)) return false;
  if (!capabilitiesCoveredBy(candidate, backup)) return false;
  if (backup.mapping.protocol === candidate.mapping.protocol) return true;
  // Cross-protocol translation backup:
  // 1. Confidential entry translation (`ENTRY_TRANSLATED_APIS` onto non-lane-relay, non-attested endpoint routes).
  if (
    options.entryTranslationOff !== true &&
    ENTRY_TRANSLATED_APIS.includes(candidate.mapping.protocol) &&
    ENTRY_TRANSLATED_APIS.includes(backup.mapping.protocol) &&
    backup.config.auth !== "lane_relay" &&
    backup.config.attested_upstream !== true &&
    entryEndpointRoute({
      auth: backup.config.auth,
      protocol: backup.mapping.protocol,
      baseUrl: backup.config.base_url,
      url: backup.url,
    })
  ) {
    return true;
  }
  // 2. Main-gateway operator translation policy (non-lane-relay targets).
  if (
    options.canTranslate !== undefined &&
    backup.config.auth !== "lane_relay" &&
    options.canTranslate(candidate.mapping.requested_model, candidate.mapping.protocol, backup.mapping.protocol)
  ) {
    return true;
  }
  return false;
}

/**
 * Pure Rule 1 atomic per-(scope, model) last-live-route guard:
 * pauses a down route only when a healthy route can answer its API natively or by translation.
 *
 * Health is read once, from the marks the routes came in with, before anything is paused. A pause therefore never
 * takes away another route's backup, the input order does not matter, and when every route of a model and API fails
 * none of them is paused and each is reported in `heldLive`. A held route comes back marked `availabilityFailing`, so
 * running the guard again on its own output changes nothing.
 *
 * Scopes:
 * - `"public"` routes (neither `reservedFor` nor in `reservedForByEndpoint` / `reservedEndpointIds`) are
 *   evaluated together; private-pool routes never count as public backups.
 * - Each private pool (`r.reservedFor ?? reservedForByEndpoint.get(r.endpointId)`) is evaluated independently
 *   within its own pool so a private pool's sole live route is also never paused and emits `route_only_supplier_failing`.
 *
 * Backup compatibility requires:
 * - same model, healthy (`availabilityDown` and `availabilityFailing` both unset), native or allowed translation
 *   target (excluding `lane_relay` & `attested_upstream` for entry translation),
 * - `acceptedClients` superset,
 * - streaming/buffered mode compatibility (`streamedOnly` backup cannot replace a buffered-capable route;
 *   non-streaming backup cannot replace a streaming route).
 *
 * Deliberate limits:
 * - Partial chat/cache capabilities (`tools`, `reasoning`, `vision`, `structured_output`, `cache_ttl`) do NOT
 *   block pausing; any capability lost relative to surviving backups is returned in `pausedMissingCapabilities`
 *   and surfaced on the pause alert.
 * - Main-gateway limit: a live `lane_relay` route on the same API counts as a backup for a direct route
 *   (0 customer requests on main gateway in 7d; holding broken direct routes online for main-only traffic would
 *   block auto-pause on direct+stack models). Cross-protocol translation still excludes `lane_relay`.
 * - `service_region` (`offer.terms.service_region`) is NOT required to match so global customer traffic can fail over
 *   across regions when one region's supplier is down; strictly region-pinned workspaces are an accepted limit.
 * - `verifiable` (confidential-only) preference on a `lane_relay` route is not separated from direct lane backups
 *   so standard lane traffic still fails over to healthy direct backups.
 */
export function applyLastLiveRouteGuard<R extends LastLiveRouteCandidate>(
  routes: readonly R[],
  options: LastLiveRouteGuardOptions,
): LastLiveRouteGuardResult<R> {
  const scopeOf = (r: R): string | null => {
    const poolId = r.reservedFor ?? options.reservedForByEndpoint?.get(r.endpointId);
    if (poolId !== undefined) return `pool:${poolId}`;
    if (options.reservedEndpointIds?.has(r.endpointId) === true) return null;
    return "public";
  };
  const takesTraffic = (r: R): boolean =>
    r.trafficUntilMs !== 0 &&
    r.offer !== null &&
    routeTakesTraffic(Math.min(r.expires, r.offer.eligible_until) * 1000, r.trafficUntilMs, options.nowMs) &&
    r.modelCheckHeld !== true &&
    r.decliningSinceMs === undefined;

  const byScopeModel = new Map<string, { readonly model: string; readonly routes: R[] }>();
  for (const r of routes) {
    const scope = scopeOf(r);
    if (scope === null || !takesTraffic(r)) continue;
    const groupKey = `${scope}\u0000${r.mapping.requested_model}`;
    const entry = byScopeModel.get(groupKey);
    if (entry === undefined) byScopeModel.set(groupKey, { model: r.mapping.requested_model, routes: [r] });
    else entry.routes.push(r);
  }

  const heldKeys = new Set<string>();
  const heldLive: RouteAvailabilityEventMeta[] = [];
  const pausedMissingCapabilities = new Map<string, readonly string[]>();

  for (const [, { model, routes: modelRoutes }] of [...byScopeModel.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const failing = modelRoutes
      .filter((r) => r.availabilityDown === true)
      .sort((a, b) => {
        const aMs = options.metaByCapacityKey?.get(a.capacityKey)?.firstProblemMs ?? options.nowMs;
        const bMs = options.metaByCapacityKey?.get(b.capacityKey)?.firstProblemMs ?? options.nowMs;
        if (aMs !== bMs) return aMs - bMs;
        return a.capacityKey < b.capacityKey ? -1 : a.capacityKey > b.capacityKey ? 1 : 0;
      });
    if (failing.length === 0) continue;

    const healthy = modelRoutes.filter(isHealthyBackup);
    for (const candidate of failing) {
      const backups = healthy.filter((other) => canBackupAnswerRoute(candidate, other, options));
      if (backups.length > 0) {
        const missing = missingBackupCapabilities(candidate, backups);
        if (missing.length > 0) pausedMissingCapabilities.set(candidate.capacityKey, missing);
      } else {
        heldKeys.add(candidate.capacityKey);
        const meta = options.metaByCapacityKey?.get(candidate.capacityKey);
        heldLive.push({
          capacityKey: candidate.capacityKey,
          endpointId: candidate.endpointId,
          workspaceId: candidate.workspaceId,
          model,
          protocol: candidate.mapping.protocol,
          reason: meta?.reason ?? "traffic",
          firstProblemMs: meta?.firstProblemMs ?? options.nowMs,
        });
      }
    }
  }

  if (heldKeys.size === 0) return { routes: [...routes], heldLive: [], pausedMissingCapabilities };
  const nextRoutes = routes.map((r) => {
    if (!heldKeys.has(r.capacityKey) || r.availabilityDown !== true) return r;
    const { availabilityDown: _keptLive, ...rest } = r;
    return { ...rest, availabilityFailing: true } as R;
  });
  return { routes: nextRoutes, heldLive, pausedMissingCapabilities };
}

/** One tripped stack route evaluated by the N1 mass-outage correlation guard. */
export interface StackCorrelationCandidate {
  /** Stable route key (`capacityKey`) so suppression affects ONLY routes in the 10-minute cluster. */
  readonly routeKey: string;
  readonly endpointId: string;
  readonly workspaceId: string;
  readonly relayId: string;
  /** Timestamp when this route's active outage first started (never `latestFailureMs`). */
  readonly firstProblemMs: number;
}

/** Cluster metadata when the N1 stack correlation guard detects a multi-workspace, multi-relay mass outage. */
export interface StackMassUnavailableIncident {
  readonly clusterRelays: number;
  readonly clusterWorkspaces: number;
  readonly clusterRoutes: number;
  readonly totalStackRelays: number;
  readonly totalStackRoutes: number;
  readonly windowStartMs: number;
  readonly windowEndMs: number;
  readonly endpointIds: readonly string[];
  /** Exact `routeKey`s in the 10-minute cluster (ONLY these routes are suppressed; earlier routes stay hidden). */
  readonly suppressedRouteKeys: readonly string[];
}

/** Persisted `ConfigDO` incident state for N1/N7 state-change-only alerting and the 2-hour suppression cap. */
export interface StackMassUnavailableState {
  readonly activeSinceMs: number;
  readonly alertedAtMs: number;
  readonly capExceededAtMs: number | null;
  readonly clusterStartMs: number;
  readonly clusterEndMs: number;
}

export type StackCorrelationAlert =
  | {
      readonly event: "lane_stack_mass_unavailable";
      readonly incident: StackMassUnavailableIncident;
      readonly activeSinceMs: number;
    }
  | {
      readonly event: "lane_stack_mass_unavailable_cap_exceeded";
      readonly incident: StackMassUnavailableIncident;
      readonly activeSinceMs: number;
      readonly suppressedMs: number;
    };

export interface StackCorrelationTransition {
  /** Next state to persist in `ConfigDO` storage (`null` clears the incident on recovery). */
  readonly nextState: StackMassUnavailableState | null;
  /** Exact route keys whose `availabilityDown` flag must be suppressed in this snapshot (empty once 2h cap expires or no incident). */
  readonly suppressedRouteKeys: ReadonlySet<string>;
  /** State-change alert to emit once on onset or once on 2h cap expiry (`null` on steady-state rebuilds). */
  readonly alert: StackCorrelationAlert | null;
}

const EMPTY_SUPPRESSED: ReadonlySet<string> = new Set();

/**
 * Multi-workspace, multi-relay mass-outage correlation guard (N1):
 * - Counts ONLY routes whose `firstProblemMs` started inside the same 10-minute window.
 * - Requires at least `STACK_CORRELATION_MIN_WORKSPACES` (3) distinct supplier workspaces AND
 *   `STACK_CORRELATION_MIN_RELAYS` (2) distinct stack relays in the cluster, affecting either >= 3 routes,
 *   > half of active stack relays, or > half of active stack routes.
 * - Returns ONLY the `suppressedRouteKeys` inside the winning 10-minute cluster, NEVER every stack route:
 *   any pre-existing route whose `firstProblemMs` started outside the cluster stays hidden.
 */
export function evaluateStackCorrelationGuard(input: {
  readonly trippedStackRoutes: readonly StackCorrelationCandidate[];
  readonly totalActiveStackRelays: number;
  readonly totalActiveStackRoutes: number;
  readonly windowMs?: number;
}): { readonly suppressed: false } | { readonly suppressed: true; readonly incident: StackMassUnavailableIncident } {
  const windowMs = input.windowMs ?? ROUTE_AVAILABILITY_HYSTERESIS_MS;
  if (input.trippedStackRoutes.length < STACK_CORRELATION_MIN_WORKSPACES) return { suppressed: false };
  const sorted = [...input.trippedStackRoutes].sort((a, b) => a.firstProblemMs - b.firstProblemMs);
  let best: StackMassUnavailableIncident | null = null;
  for (let i = 0; i < sorted.length; i++) {
    const startMs = sorted[i]!.firstProblemMs;
    const relays = new Set<string>();
    const workspaces = new Set<string>();
    const endpoints = new Set<string>();
    const routeKeys: string[] = [];
    let endMs = startMs;
    for (let j = i; j < sorted.length && sorted[j]!.firstProblemMs - startMs <= windowMs; j++) {
      const c = sorted[j]!;
      relays.add(c.relayId);
      workspaces.add(c.workspaceId);
      endpoints.add(c.endpointId);
      routeKeys.push(c.routeKey);
      endMs = c.firstProblemMs;
    }
    const count = routeKeys.length;
    const clusterRelays = relays.size;
    const clusterWorkspaces = workspaces.size;
    const trips =
      clusterWorkspaces >= STACK_CORRELATION_MIN_WORKSPACES &&
      clusterRelays >= STACK_CORRELATION_MIN_RELAYS &&
      (count >= STACK_CORRELATION_MIN_ROUTES ||
        clusterRelays * 2 > input.totalActiveStackRelays ||
        count * 2 > input.totalActiveStackRoutes);
    if (
      trips &&
      (best === null ||
        clusterWorkspaces > best.clusterWorkspaces ||
        (clusterWorkspaces === best.clusterWorkspaces && count > best.clusterRoutes) ||
        (clusterWorkspaces === best.clusterWorkspaces && count === best.clusterRoutes && clusterRelays > best.clusterRelays) ||
        (clusterWorkspaces === best.clusterWorkspaces &&
          count === best.clusterRoutes &&
          clusterRelays === best.clusterRelays &&
          endMs > best.windowEndMs))
    ) {
      best = {
        clusterRelays,
        clusterWorkspaces,
        clusterRoutes: count,
        totalStackRelays: input.totalActiveStackRelays,
        totalStackRoutes: input.totalActiveStackRoutes,
        windowStartMs: startMs,
        windowEndMs: endMs,
        endpointIds: [...endpoints].sort(),
        suppressedRouteKeys: routeKeys.sort(),
      };
    }
  }
  return best === null ? { suppressed: false } : { suppressed: true, incident: best };
}

/**
 * Pure state-machine reducer for `ConfigDO`'s stack mass-unavailable correlation guard (N1 + N7):
 * - Onset (`prev === null`, `incident !== null`): persist state, suppress ONLY `incident.suppressedRouteKeys`,
 *   emit `lane_stack_mass_unavailable` ONCE.
 * - Active within 2h cap (`nowMs - prev.activeSinceMs < maxSuppressionMs`): keep suppressing ONLY
 *   `incident.suppressedRouteKeys`, emit NO repeat alert.
 * - 2h cap reached/exceeded (`nowMs - prev.activeSinceMs >= maxSuppressionMs`, not yet expired): STOP suppressing
 *   (return empty `suppressedRouteKeys` so cluster routes hide), persist `capExceededAtMs`, and page ONCE
 *   with `lane_stack_mass_unavailable_cap_exceeded`.
 * - Subsequent rebuilds after cap expiry while cluster stays broken: keep routes hidden, emit NO repeat alert.
 * - Recovery (`incident === null`): clear persisted state (`nextState = null`) so any future incident alerts fresh.
 */
export function nextStackCorrelationState(
  prev: StackMassUnavailableState | null,
  incident: StackMassUnavailableIncident | null,
  nowMs: number,
  maxSuppressionMs: number = STACK_CORRELATION_MAX_SUPPRESSION_MS,
): StackCorrelationTransition {
  if (incident === null) {
    return { nextState: null, suppressedRouteKeys: EMPTY_SUPPRESSED, alert: null };
  }
  if (prev === null) {
    const nextState: StackMassUnavailableState = {
      activeSinceMs: nowMs,
      alertedAtMs: nowMs,
      capExceededAtMs: null,
      clusterStartMs: incident.windowStartMs,
      clusterEndMs: incident.windowEndMs,
    };
    return {
      nextState,
      suppressedRouteKeys: new Set(incident.suppressedRouteKeys),
      alert: { event: "lane_stack_mass_unavailable", incident, activeSinceMs: nowMs },
    };
  }
  if (prev.capExceededAtMs !== null) {
    return {
      nextState: prev,
      suppressedRouteKeys: EMPTY_SUPPRESSED,
      alert: null,
    };
  }
  const suppressedMs = Math.max(0, nowMs - prev.activeSinceMs);
  if (suppressedMs >= maxSuppressionMs) {
    const nextState: StackMassUnavailableState = {
      ...prev,
      capExceededAtMs: nowMs,
      clusterStartMs: incident.windowStartMs,
      clusterEndMs: incident.windowEndMs,
    };
    return {
      nextState,
      suppressedRouteKeys: EMPTY_SUPPRESSED,
      alert: {
        event: "lane_stack_mass_unavailable_cap_exceeded",
        incident,
        activeSinceMs: prev.activeSinceMs,
        suppressedMs,
      },
    };
  }
  return {
    nextState: prev,
    suppressedRouteKeys: new Set(incident.suppressedRouteKeys),
    alert: null,
  };
}

/** Persisted `ConfigDO` incident state for R1 state-change-only `lane_stack_check_readiness_stale` alerting. */
export interface StackCheckReadinessStaleState {
  readonly activeSinceMs: number;
  /** Timestamp when `lane_stack_check_readiness_stale` was emitted, or `null` while waiting in the missing-row grace window. */
  readonly alertedAtMs: number | null;
}

export interface StackCheckReadinessStaleAlert {
  readonly event: "lane_stack_check_readiness_stale";
  readonly activeSinceMs: number;
  readonly updatedAtMs: number | null;
  readonly ageMs: number | null;
  readonly lastReady: boolean | null;
  readonly lastReason: string | null;
}

export interface StackCheckReadinessStaleTransition {
  /** Next state to persist in `ConfigDO` storage (`null` clears the incident when a fresh row arrives). */
  readonly nextState: StackCheckReadinessStaleState | null;
  /** State-change alert emitted ONCE when an existing row goes stale or a missing row exceeds the grace window (`null` during grace, steady-state rebuilds, or recovery). */
  readonly alert: StackCheckReadinessStaleAlert | null;
}

export interface StackCheckReadinessStaleOptions {
  readonly missingGraceMs?: number;
  readonly startedAtMs?: number;
}

/**
 * Pure state-machine reducer for `ConfigDO`'s stack-check readiness staleness guard (R1):
 * - Recovery (`stale === false`): clear persisted state (`nextState = null`) so any future staleness or missingness starts fresh.
 * - Already alerted (`prev !== null && prev.alertedAtMs !== null`): preserve state, emit NO repeat alert.
 * - Missing row (`readiness === null`): persist `{ activeSinceMs: sinceMs, alertedAtMs: null }` without paging while
 *   `nowMs - sinceMs < missingGraceMs` (default `STACK_CHECK_READINESS_MISSING_GRACE_MS`, 10 minutes), anchored at
 *   `prev.activeSinceMs` when persisted, else `Math.min(options.startedAtMs, nowMs)` when provided and finite, else `nowMs`.
 *   Once `nowMs - sinceMs >= missingGraceMs`, persist `alertedAtMs: nowMs` and emit `lane_stack_check_readiness_stale` ONCE.
 * - Existing row gone stale (`readiness !== null`): emit `lane_stack_check_readiness_stale` immediately (no grace delay)
 *   and persist `{ activeSinceMs: nowMs, alertedAtMs: nowMs }`.
 */
export function nextStackCheckReadinessStaleState(
  prev: StackCheckReadinessStaleState | null,
  stale: boolean,
  nowMs: number,
  readiness: { readonly ready: boolean; readonly reason: string | null; readonly updatedAtMs: number } | null,
  options?: StackCheckReadinessStaleOptions,
): StackCheckReadinessStaleTransition {
  if (!stale) {
    return { nextState: null, alert: null };
  }
  if (prev !== null && prev.alertedAtMs !== null) {
    return { nextState: prev, alert: null };
  }
  if (readiness === null) {
    const sinceMs =
      prev !== null
        ? prev.activeSinceMs
        : options?.startedAtMs !== undefined && Number.isFinite(options.startedAtMs)
          ? Math.min(options.startedAtMs, nowMs)
          : nowMs;
    const graceMs = options?.missingGraceMs ?? STACK_CHECK_READINESS_MISSING_GRACE_MS;
    const elapsedMs = nowMs - sinceMs;
    if (elapsedMs < graceMs) {
      return {
        nextState: { activeSinceMs: sinceMs, alertedAtMs: null },
        alert: null,
      };
    }
    const ageMs = Math.max(0, elapsedMs);
    return {
      nextState: { activeSinceMs: sinceMs, alertedAtMs: nowMs },
      alert: {
        event: "lane_stack_check_readiness_stale",
        activeSinceMs: sinceMs,
        updatedAtMs: null,
        ageMs,
        lastReady: null,
        lastReason: null,
      },
    };
  }
  const updatedAtMs = Number.isFinite(readiness.updatedAtMs) ? readiness.updatedAtMs : null;
  const ageMs = updatedAtMs === null ? null : Math.max(0, nowMs - updatedAtMs);
  return {
    nextState: { activeSinceMs: nowMs, alertedAtMs: nowMs },
    alert: {
      event: "lane_stack_check_readiness_stale",
      activeSinceMs: nowMs,
      updatedAtMs,
      ageMs,
      lastReady: readiness.ready,
      lastReason: readiness.reason,
    },
  };
}
