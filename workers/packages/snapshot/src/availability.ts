import {
  hasConsecutiveFailedChecks,
  ROUTE_CHECK_FAILURE_MIN_COUNT,
  ROUTE_CHECK_FAILURE_MIN_SPAN_SECONDS,
  STACK_DAILY_CHECK_CODED_PREFIX,
  STACK_DAILY_CHECK_VERSION,
  stackCheckAttemptCode,
  type CheckFailureStreak,
} from "@gray/control/standing";
import type { Protocol } from "@gray/protocol";
import type { VerificationOutcome } from "./control.ts";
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
/** Minimum failures (or declines / same-4xx statuses) to trip availability-down. */
export const ROUTE_AVAILABILITY_MIN_FAILURES = 5;
/** Minimum distinct customer workspaces required before traffic failures, declines, or same-4xx can take a route down. */
export const ROUTE_AVAILABILITY_MIN_WORKSPACES = 2;
/** Minimum sustained zero-success failure/decline/4xx span before tripping down, and minimum stay-up hold after recovery (10 minutes). */
export const ROUTE_AVAILABILITY_HYSTERESIS_MS = 10 * 60_000;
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
  readonly baselineDeclines: number;
  readonly baselineRelay4xx: Readonly<Record<string, number>>;
  readonly postLapseFirstFailureMs: number | null;
  readonly postLapseFirstDeclineMs: number | null;
  readonly postLapseFirstRelay4xxMs: Readonly<Record<string, number>>;
}

/** Raw cumulative counts of one `route_performance_hours` hour needed to seed or advance a `RestrictedRouteLapseState`. */
export interface RouteAvailabilityHourSnapshot {
  readonly hourMs: number;
  readonly codedFailures: number;
  readonly declines: number;
  readonly lastFailureMs: number | null;
  readonly lastDeclineMs: number | null;
  readonly relay4xx: Readonly<Record<string, { readonly count: number; readonly lastMs: number }>>;
}

/** Post-lapse traffic-down evaluation for a client-restricted route whose failure chain reset at a 30-min lapse. */
export interface RestrictedAvailabilityAfterLapse {
  readonly trafficDown: boolean;
  readonly latestProblemMs: number | null;
  readonly firstProblemMs: number | null;
  readonly trippedAtMs: number | null;
  readonly nonDeclineTrafficDown: boolean;
  readonly nonDeclineLatestProblemMs: number | null;
  readonly nonDeclineFirstProblemMs: number | null;
  readonly nonDeclineTrippedAtMs: number | null;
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
  "MAX(last_success_ms)::BIGINT AS last_success_ms," +
  "MIN(first_failure_ms)::BIGINT AS first_failure_ms," +
  "MAX(last_failure_ms)::BIGINT AS last_failure_ms," +
  "MIN(first_decline_ms)::BIGINT AS first_decline_ms," +
  "MAX(last_decline_ms)::BIGINT AS last_decline_ms," +
  "ARRAY_REMOVE(ARRAY_AGG(DISTINCT first_failure_workspace) || ARRAY_AGG(DISTINCT second_failure_workspace), NULL) AS failure_workspaces," +
  "ARRAY_REMOVE(ARRAY_AGG(DISTINCT first_decline_workspace) || ARRAY_AGG(DISTINCT second_decline_workspace), NULL) AS decline_workspaces," +
  "JSONB_AGG(relay_4xx) FILTER (WHERE relay_4xx <> '{}'::jsonb) AS relay_4xx_list " +
  "FROM route_performance_hours " +
  "WHERE endpoint_id=ANY($1::TEXT[]) AND hour_ms>=$2::BIGINT AND (s>0 OR f>0 OR coded_failures>0 OR rate_limited_outside>0 OR declines>0 OR relay_4xx<>'{}'::jsonb) " +
  "GROUP BY endpoint_id,model,protocol,hour_ms";

const HOUR_MS = 3_600_000;
const RELAY_4XX_KEY = /^4\d\d$/;

/** First hour (Unix ms) of the live availability window at `nowMs` (matches `uptimeWindowStart`). */
export function availabilityWindowStart(nowMs: number): number {
  return nowMs - (nowMs % HOUR_MS) + HOUR_MS - ROUTE_AVAILABILITY_WINDOW_HOURS * HOUR_MS;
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
  readonly lastSuccessMs: number | null;
  readonly firstFailureMs?: number | null;
  readonly lastFailureMs: number | null;
  readonly failureWorkspaces?: readonly string[];
  readonly firstDeclineMs?: number | null;
  readonly lastDeclineMs?: number | null;
  readonly declineWorkspaces?: readonly string[];
  /** Per-status relay 4xx observations (`"400"`, `"404"`, etc.) for N4 same-4xx multi-workspace detection. */
  readonly relay4xx?: Readonly<Record<string, Relay4xxStatusBucket>>;
}

/** Per-route live traffic availability summary keyed by `offerKey(endpointId, model, protocol)`. */
export interface RouteAvailabilitySummary {
  readonly trafficDown: boolean;
  readonly latestSuccessMs: number | null;
  readonly latestFailureMs: number | null;
  readonly latestDeclineMs: number | null;
  readonly latestRelay4xxMs?: number | null;
  /** Latest timestamp of the tripping failure/decline/same-4xx signal (or latest observed problem when healthy). */
  readonly latestProblemMs: number | null;
  /** Earliest timestamp at which the active outage's first problem started (`firstProblemMs`), or null when healthy. */
  readonly firstProblemMs: number | null;
  /** Earliest timestamp at which the active outage crossed the 10-minute hysteresis threshold (`firstProblemMs + 10m`), or null when healthy. */
  readonly trippedAtMs: number | null;
  /**
   * Non-decline traffic-down evaluation (coded failures + same-4xx only, excluding `relay_declined`).
   * Used for routes declaring non-empty `accepted_clients` so client-policy declines never mark them down.
   */
  readonly nonDeclineTrafficDown?: boolean;
  readonly nonDeclineLatestProblemMs?: number | null;
  readonly nonDeclineFirstProblemMs?: number | null;
  readonly nonDeclineTrippedAtMs?: number | null;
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
  declines: number;
  lastSuccessMs: number | null;
  hasUntimedSuccess: boolean;
  firstFailureMs: number | null;
  lastFailureMs: number | null;
  failureWorkspaces: Set<string>;
  firstDeclineMs: number | null;
  lastDeclineMs: number | null;
  declineWorkspaces: Set<string>;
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
  readonly dec: SignalSlice | null;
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
 * optional persisted same-hour `RestrictedRouteLapseState`), resetting the failure/decline/same-4xx
 * chain at each 30-minute lapse moment (`trippingLastMs + RESTRICTED_ROUTE_AVAILABILITY_LAPSE_MS`)
 * so pre-lapse failures cannot combine with a single post-lapse failure to re-trip immediately.
 */
function evaluateRestrictedChain(
  buckets: readonly MergedHour[],
  latestSuccessMs: number | null,
  latestUntimedSuccessHourMs: number | null,
  inPostSuccessHold: boolean,
  includeDeclines: boolean,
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
    if (buckets[i]!.s > 0) {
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

    const requireAfterSuccess = b.s > 0;
    let fail: SignalSlice | null = null;
    let dec: SignalSlice | null = null;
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
      if (includeDeclines) {
        const deltaDec = Math.max(0, b.declines - activeLapse.baselineDeclines);
        if (
          deltaDec > 0 &&
          b.lastDeclineMs !== null &&
          b.lastDeclineMs >= activeLapse.lapsedAtMs &&
          (!requireAfterSuccess || (latestSuccessMs !== null && b.lastDeclineMs > latestSuccessMs))
        ) {
          const firstMs =
            b.firstDeclineMs !== null && b.firstDeclineMs >= activeLapse.lapsedAtMs
              ? b.firstDeclineMs
              : activeLapse.postLapseFirstDeclineMs !== null
                ? Math.min(activeLapse.postLapseFirstDeclineMs, b.lastDeclineMs)
                : b.lastDeclineMs;
          dec = { count: deltaDec, firstMs, lastMs: b.lastDeclineMs, workspaces: b.declineWorkspaces };
        }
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
      if (
        includeDeclines &&
        b.declines > 0 &&
        b.firstDeclineMs !== null &&
        b.lastDeclineMs !== null &&
        (!requireAfterSuccess || (latestSuccessMs !== null && b.firstDeclineMs > latestSuccessMs))
      ) {
        dec = { count: b.declines, firstMs: b.firstDeclineMs, lastMs: b.lastDeclineMs, workspaces: b.declineWorkspaces };
      }
      for (const [status, entry] of b.relay4xx) {
        if (!requireAfterSuccess || (latestSuccessMs !== null && entry.firstMs > latestSuccessMs)) {
          r4.set(status, { count: entry.count, firstMs: entry.firstMs, lastMs: entry.lastMs, workspaces: entry.workspaces });
        }
      }
    }

    if (fail !== null || dec !== null || r4.size > 0) {
      effectiveBuckets.push({ fail, dec, r4 });
    }
  }

  let failCount = 0;
  let failFirstMs: number | null = null;
  let failLastMs: number | null = null;
  const failWs = new Set<string>();

  let decCount = 0;
  let decFirstMs: number | null = null;
  let decLastMs: number | null = null;
  const decWs = new Set<string>();

  const r4Chain = new Map<string, MutableRelay4xx>();
  let lapseOccurred = activeLapse !== undefined;

  const resetChain = (): void => {
    failCount = 0;
    failFirstMs = null;
    failLastMs = null;
    failWs.clear();
    decCount = 0;
    decFirstMs = null;
    decLastMs = null;
    decWs.clear();
    r4Chain.clear();
  };

  const evaluateCurrent = () => {
    const failTripped =
      failCount >= ROUTE_AVAILABILITY_MIN_FAILURES &&
      failWs.size >= ROUTE_AVAILABILITY_MIN_WORKSPACES &&
      failFirstMs !== null &&
      failLastMs !== null &&
      (latestSuccessMs === null || failFirstMs > latestSuccessMs) &&
      failLastMs - failFirstMs >= ROUTE_AVAILABILITY_HYSTERESIS_MS;
    const decTripped =
      includeDeclines &&
      decCount >= ROUTE_AVAILABILITY_MIN_FAILURES &&
      decWs.size >= ROUTE_AVAILABILITY_MIN_WORKSPACES &&
      decFirstMs !== null &&
      decLastMs !== null &&
      (latestSuccessMs === null || decFirstMs > latestSuccessMs) &&
      decLastMs - decFirstMs >= ROUTE_AVAILABILITY_HYSTERESIS_MS;
    let r4TripLastMs: number | null = null;
    let r4FirstMs: number | null = null;
    let r4TrippedAtMs: number | null = null;
    const r4TrippedStatuses = new Set<string>();
    for (const [status, entry] of r4Chain) {
      if (
        entry.count >= ROUTE_AVAILABILITY_MIN_FAILURES &&
        entry.workspaces.size >= ROUTE_AVAILABILITY_MIN_WORKSPACES &&
        (latestSuccessMs === null || entry.firstMs > latestSuccessMs) &&
        entry.lastMs - entry.firstMs >= ROUTE_AVAILABILITY_HYSTERESIS_MS
      ) {
        r4TrippedStatuses.add(status);
        r4TripLastMs = maxOpt(r4TripLastMs, entry.lastMs);
        r4FirstMs = minOpt(r4FirstMs, entry.firstMs);
        r4TrippedAtMs = minOpt(r4TrippedAtMs, entry.firstMs + ROUTE_AVAILABILITY_HYSTERESIS_MS);
      }
    }
    const trippingLastMs = maxOpt(
      maxOpt(failTripped ? failLastMs : null, decTripped ? decLastMs : null),
      r4TripLastMs,
    );
    const firstProblemMs = minOpt(
      minOpt(failTripped ? failFirstMs : null, decTripped ? decFirstMs : null),
      r4FirstMs,
    );
    const trippedAtMs = minOpt(
      minOpt(
        failTripped && failFirstMs !== null ? failFirstMs + ROUTE_AVAILABILITY_HYSTERESIS_MS : null,
        decTripped && decFirstMs !== null ? decFirstMs + ROUTE_AVAILABILITY_HYSTERESIS_MS : null,
      ),
      r4TrippedAtMs,
    );
    return { failTripped, decTripped, r4TrippedStatuses, trippingLastMs, firstProblemMs, trippedAtMs };
  };

  const foldBucket = (eb: EffectiveRestrictedBucket, minFirstMs: number | null): void => {
    if (eb.fail !== null && (minFirstMs === null || eb.fail.firstMs >= minFirstMs)) {
      failCount += eb.fail.count;
      failFirstMs = minOpt(failFirstMs, eb.fail.firstMs);
      failLastMs = maxOpt(failLastMs, eb.fail.lastMs);
      for (const w of eb.fail.workspaces) failWs.add(w);
    }
    if (eb.dec !== null && (minFirstMs === null || eb.dec.firstMs >= minFirstMs)) {
      decCount += eb.dec.count;
      decFirstMs = minOpt(decFirstMs, eb.dec.firstMs);
      decLastMs = maxOpt(decLastMs, eb.dec.lastMs);
      for (const w of eb.dec.workspaces) decWs.add(w);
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
        (cur.decTripped && eb.dec !== null && eb.dec.firstMs < lapseAtMs) ||
        [...cur.r4TrippedStatuses].some((status) => {
          const entry = eb.r4.get(status);
          return entry !== undefined && entry.firstMs < lapseAtMs;
        });
      const hasAtOrAfterLapse =
        (eb.fail !== null && eb.fail.firstMs >= lapseAtMs) ||
        (eb.dec !== null && eb.dec.firstMs >= lapseAtMs) ||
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
    declines: b.declines,
    lastFailureMs: b.lastFailureMs,
    lastDeclineMs: b.lastDeclineMs,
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
 *   >= 10 minutes and strictly zero successes in the span counts toward traffic-down. Differing 4xx statuses
 *   or a single workspace never trip.
 * - Both coded traffic failures, sustained `relay_declined`, and same-4xx require >= 5 events, >= 2 distinct
 *   customer workspaces, and a sustained post-success span of >= 10 minutes with zero successes inside it.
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
    const declines = h.declines ?? 0;
    const codedFailures = h.codedFailures ?? 0;
    const hasRelay4xx = h.relay4xx !== undefined && Object.keys(h.relay4xx).length > 0;
    if (h.s <= 0 && h.f <= 0 && codedFailures <= 0 && h.rateLimitedOutside <= 0 && declines <= 0 && !hasRelay4xx) continue;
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
        declines: 0,
        lastSuccessMs: null,
        hasUntimedSuccess: false,
        firstFailureMs: null,
        lastFailureMs: null,
        failureWorkspaces: new Set(),
        firstDeclineMs: null,
        lastDeclineMs: null,
        declineWorkspaces: new Set(),
        relay4xx: new Map(),
      };
      routeHoursMap.set(h.hourMs, bucket);
    }
    bucket.s += h.s;
    bucket.f += h.f;
    bucket.codedFailures += codedFailures;
    bucket.rateLimitedOutside += h.rateLimitedOutside;
    bucket.declines += declines;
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
    const firstDec = h.firstDeclineMs ?? null;
    const lastDec = h.lastDeclineMs ?? null;
    if (firstDec !== null) bucket.firstDeclineMs = minOpt(bucket.firstDeclineMs, firstDec);
    if (lastDec !== null) bucket.lastDeclineMs = maxOpt(bucket.lastDeclineMs, lastDec);
    if (h.declineWorkspaces !== undefined) {
      for (const w of h.declineWorkspaces) if (w.length > 0) bucket.declineWorkspaces.add(w);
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
    let latestDeclineMs: number | null = null;
    let latestRelay4xxMs: number | null = null;
    const seenRelay4xxStatuses = new Set<string>();
    for (const b of buckets) {
      latestSuccessMs = maxOpt(latestSuccessMs, b.lastSuccessMs);
      if (b.hasUntimedSuccess) latestUntimedSuccessHourMs = maxOpt(latestUntimedSuccessHourMs, b.hourMs);
      latestFailureMs = maxOpt(latestFailureMs, b.lastFailureMs);
      latestDeclineMs = maxOpt(latestDeclineMs, b.lastDeclineMs);
      for (const [status, r4] of b.relay4xx) {
        seenRelay4xxStatuses.add(status);
        latestRelay4xxMs = maxOpt(latestRelay4xxMs, r4.lastMs);
      }
    }

    const inPostSuccessHold =
      latestSuccessMs !== null &&
      nowMs !== undefined &&
      nowMs - latestSuccessMs < ROUTE_AVAILABILITY_HYSTERESIS_MS;

    // 1. Coded traffic failure check (N3 attempt code required + two-workspace + 10-minute continuous zero-success span).
    let failureTripLastMs: number | null = null;
    let failureFirstProblemMs: number | null = null;
    let failureTrippedAtMs: number | null = null;
    if (!inPostSuccessHold && latestFailureMs !== null && (latestSuccessMs === null || latestFailureMs > latestSuccessMs)) {
      let trailFail = 0;
      let trailFirstFailMs: number | null = null;
      let trailLastFailMs: number | null = null;
      const trailWorkspaces = new Set<string>();
      for (let i = buckets.length - 1; i >= 0; i--) {
        const b = buckets[i]!;
        if (latestUntimedSuccessHourMs !== null && b.hourMs <= latestUntimedSuccessHourMs) break;
        if (b.s > 0) {
          if (
            b.codedFailures > 0 &&
            b.firstFailureMs !== null &&
            b.lastFailureMs !== null &&
            latestSuccessMs !== null &&
            b.firstFailureMs > latestSuccessMs
          ) {
            trailFail += b.codedFailures;
            trailFirstFailMs = minOpt(trailFirstFailMs, b.firstFailureMs);
            trailLastFailMs = maxOpt(trailLastFailMs, b.lastFailureMs);
            for (const w of b.failureWorkspaces) trailWorkspaces.add(w);
          }
          break;
        }
        if (b.codedFailures > 0 && b.firstFailureMs !== null && b.lastFailureMs !== null) {
          trailFail += b.codedFailures;
          trailFirstFailMs = minOpt(trailFirstFailMs, b.firstFailureMs);
          trailLastFailMs = maxOpt(trailLastFailMs, b.lastFailureMs);
          for (const w of b.failureWorkspaces) trailWorkspaces.add(w);
        }
      }
      if (
        trailFail >= ROUTE_AVAILABILITY_MIN_FAILURES &&
        trailWorkspaces.size >= ROUTE_AVAILABILITY_MIN_WORKSPACES &&
        trailFirstFailMs !== null &&
        trailLastFailMs !== null &&
        (latestSuccessMs === null || trailFirstFailMs > latestSuccessMs) &&
        trailLastFailMs - trailFirstFailMs >= ROUTE_AVAILABILITY_HYSTERESIS_MS
      ) {
        failureTripLastMs = trailLastFailMs;
        failureFirstProblemMs = trailFirstFailMs;
        failureTrippedAtMs = trailFirstFailMs + ROUTE_AVAILABILITY_HYSTERESIS_MS;
      }
    }

    // 2. Sustained `relay_declined` check: strictly zero successes in the active decline span,
    //    >= 5 declines, >= 2 distinct customer workspaces, sustained >= 10 minutes.
    let declineTripLastMs: number | null = null;
    let declineFirstProblemMs: number | null = null;
    let declineTrippedAtMs: number | null = null;
    if (!inPostSuccessHold && latestDeclineMs !== null && (latestSuccessMs === null || latestDeclineMs > latestSuccessMs)) {
      let trailDeclines = 0;
      let trailFirstDeclineMs: number | null = null;
      let trailLastDeclineMs: number | null = null;
      const trailDeclineWorkspaces = new Set<string>();
      for (let i = buckets.length - 1; i >= 0; i--) {
        const b = buckets[i]!;
        if (latestUntimedSuccessHourMs !== null && b.hourMs <= latestUntimedSuccessHourMs) break;
        if (b.s > 0) {
          if (
            b.declines > 0 &&
            b.firstDeclineMs !== null &&
            b.lastDeclineMs !== null &&
            latestSuccessMs !== null &&
            b.firstDeclineMs > latestSuccessMs
          ) {
            trailDeclines += b.declines;
            trailFirstDeclineMs = minOpt(trailFirstDeclineMs, b.firstDeclineMs);
            trailLastDeclineMs = maxOpt(trailLastDeclineMs, b.lastDeclineMs);
            for (const w of b.declineWorkspaces) trailDeclineWorkspaces.add(w);
          }
          break;
        }
        if (b.declines > 0 && b.firstDeclineMs !== null && b.lastDeclineMs !== null) {
          trailDeclines += b.declines;
          trailFirstDeclineMs = minOpt(trailFirstDeclineMs, b.firstDeclineMs);
          trailLastDeclineMs = maxOpt(trailLastDeclineMs, b.lastDeclineMs);
          for (const w of b.declineWorkspaces) trailDeclineWorkspaces.add(w);
        }
      }
      if (
        trailDeclines >= ROUTE_AVAILABILITY_MIN_FAILURES &&
        trailDeclineWorkspaces.size >= ROUTE_AVAILABILITY_MIN_WORKSPACES &&
        trailFirstDeclineMs !== null &&
        trailLastDeclineMs !== null &&
        (latestSuccessMs === null || trailFirstDeclineMs > latestSuccessMs) &&
        trailLastDeclineMs - trailFirstDeclineMs >= ROUTE_AVAILABILITY_HYSTERESIS_MS
      ) {
        declineTripLastMs = trailLastDeclineMs;
        declineFirstProblemMs = trailFirstDeclineMs;
        declineTrippedAtMs = trailFirstDeclineMs + ROUTE_AVAILABILITY_HYSTERESIS_MS;
      }
    }

    // 3. Sustained same-4xx relay error status check (N4): evaluated per HTTP 4xx status independently so
    //    differing 4xxs across workspaces never combine, while the SAME 4xx from >= 2 workspaces with zero
    //    successes in span (>= 5 occurrences, >= 10 minutes) takes the route down.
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
          if (b.s > 0) {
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
          trailLastMs - trailFirstMs >= ROUTE_AVAILABILITY_HYSTERESIS_MS
        ) {
          relay4xxTripLastMs = maxOpt(relay4xxTripLastMs, trailLastMs);
          relay4xxFirstProblemMs = minOpt(relay4xxFirstProblemMs, trailFirstMs);
          relay4xxTrippedAtMs = minOpt(relay4xxTrippedAtMs, trailFirstMs + ROUTE_AVAILABILITY_HYSTERESIS_MS);
        }
      }
    }

    const trippingProblemMs = maxOpt(maxOpt(failureTripLastMs, declineTripLastMs), relay4xxTripLastMs);
    const firstProblemMs = minOpt(minOpt(failureFirstProblemMs, declineFirstProblemMs), relay4xxFirstProblemMs);
    const trippedAtMs = minOpt(minOpt(failureTrippedAtMs, declineTrippedAtMs), relay4xxTrippedAtMs);
    const trafficDown = trippingProblemMs !== null;
    const nonDeclineTrippingMs = maxOpt(failureTripLastMs, relay4xxTripLastMs);
    const nonDeclineFirstProblemMs = minOpt(failureFirstProblemMs, relay4xxFirstProblemMs);
    const nonDeclineTrippedAtMs = minOpt(failureTrippedAtMs, relay4xxTrippedAtMs);
    const nonDeclineTrafficDown = nonDeclineTrippingMs !== null;

    const persistedLapse = options?.restrictedLapses?.get(key);
    const restrictedWithDeclines = evaluateRestrictedChain(
      buckets,
      latestSuccessMs,
      latestUntimedSuccessHourMs,
      inPostSuccessHold,
      true,
      persistedLapse,
    );
    const restrictedNonDecline = evaluateRestrictedChain(
      buckets,
      latestSuccessMs,
      latestUntimedSuccessHourMs,
      inPostSuccessHold,
      false,
      persistedLapse,
    );
    const restrictedAfterLapse: RestrictedAvailabilityAfterLapse | undefined =
      restrictedWithDeclines.lapseOccurred || restrictedNonDecline.lapseOccurred
        ? {
            trafficDown: restrictedWithDeclines.down,
            latestProblemMs: restrictedWithDeclines.latestProblemMs,
            firstProblemMs: restrictedWithDeclines.firstProblemMs,
            trippedAtMs: restrictedWithDeclines.trippedAtMs,
            nonDeclineTrafficDown: restrictedNonDecline.down,
            nonDeclineLatestProblemMs: restrictedNonDecline.latestProblemMs,
            nonDeclineFirstProblemMs: restrictedNonDecline.firstProblemMs,
            nonDeclineTrippedAtMs: restrictedNonDecline.trippedAtMs,
          }
        : undefined;

    let lapseHourSnapshots: Record<string, RouteAvailabilityHourSnapshot> | undefined;
    if (options?.restrictedLapses !== undefined) {
      const candidateHours = new Set<number>();
      if (persistedLapse !== undefined) candidateHours.add(persistedLapse.hourMs);
      for (const probMs of [
        trippingProblemMs,
        nonDeclineTrippingMs,
        restrictedWithDeclines.latestProblemMs,
        restrictedNonDecline.latestProblemMs,
      ]) {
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
      latestDeclineMs,
      ...(latestRelay4xxMs === null ? {} : { latestRelay4xxMs }),
      latestProblemMs: trafficDown ? trippingProblemMs : maxOpt(maxOpt(latestFailureMs, latestDeclineMs), latestRelay4xxMs),
      firstProblemMs: trafficDown ? firstProblemMs : null,
      trippedAtMs: trafficDown ? trippedAtMs : null,
      nonDeclineTrafficDown,
      nonDeclineLatestProblemMs: nonDeclineTrafficDown ? nonDeclineTrippingMs : maxOpt(latestFailureMs, latestRelay4xxMs),
      nonDeclineFirstProblemMs: nonDeclineTrafficDown ? nonDeclineFirstProblemMs : null,
      nonDeclineTrippedAtMs: nonDeclineTrafficDown ? nonDeclineTrippedAtMs : null,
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

export interface RouteAvailabilityDecision {
  readonly down: boolean;
  /** Timestamp when the route's active outage first started (for N1 correlation clustering). */
  readonly firstProblemMs: number | null;
  readonly trippedAtMs: number | null;
  readonly reason: "traffic" | "check" | null;
  /** Present when a client-restricted route's traffic-down state lapsed at `problemMs + 30 min` (B3). */
  readonly lapsedAtMs?: number;
}

/**
 * Evaluates whether a route is currently availability-down, when its first problem started, and when it
 * tripped, given its traffic summary and recent verification records for the current endpoint binding.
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
  readonly stack: boolean;
  readonly nowMs?: number;
  readonly isAttemptCode?: (code: string) => boolean;
  /** True when all `relay_declined` observations in the summary should be excluded from traffic-down while preserving coded failures and same-4xx. */
  readonly ignoreDeclines?: boolean;
  /**
   * When set (Unix ms, `lane_stack_routes.accepted_clients_updated_ms` for a restricted route), excludes
   * `relay_declined` observations when every decline in the lookback window occurred at or before this
   * policy-effective timestamp (pre-policy declines before `accepted_clients` took effect). Visibility
   * Hide/Show toggles do not advance this timestamp, and fresh post-policy admitted declines still count (B2).
   */
  readonly ignoreDeclinesBeforeMs?: number | null;
  /** True for routes declaring non-empty `accepted_clients`: applies the 30-minute bounded lapse (B3) so unavailability cannot deadlock for 168 h. */
  readonly restricted?: boolean;
}): RouteAvailabilityDecision {
  const {
    summary,
    latestVerification,
    recentVerifications,
    stack,
    nowMs,
    isAttemptCode,
    ignoreDeclines,
    ignoreDeclinesBeforeMs,
    restricted = false,
  } = input;
  const history = recentVerifications !== undefined ? recentVerifications : latestVerification !== undefined ? [latestVerification] : [];
  const effectiveLatest = history[0] ?? latestVerification;

  const dropDeclines =
    ignoreDeclines === true ||
    (ignoreDeclinesBeforeMs !== undefined &&
      ignoreDeclinesBeforeMs !== null &&
      summary?.latestDeclineMs !== null &&
      summary?.latestDeclineMs !== undefined &&
      summary.latestDeclineMs <= ignoreDeclinesBeforeMs);

  let trafficDecision: RouteAvailabilityDecision | null = null;
  let trafficLapsedAtMs: number | undefined;
  const restrictedView = restricted ? summary?.restrictedAfterLapse : undefined;
  const hasNonDeclineFields = restrictedView !== undefined || summary?.nonDeclineTrafficDown !== undefined;
  const effectiveTrafficDown =
    summary === undefined
      ? false
      : restrictedView !== undefined
        ? dropDeclines
          ? restrictedView.nonDeclineTrafficDown
          : restrictedView.trafficDown
        : dropDeclines
          ? hasNonDeclineFields
            ? summary.nonDeclineTrafficDown === true
            : summary.trafficDown === true && (summary.latestFailureMs !== null || (summary.latestRelay4xxMs ?? null) !== null)
          : summary.trafficDown === true;
  if (summary !== undefined && effectiveTrafficDown) {
    const problemMs =
      restrictedView !== undefined
        ? dropDeclines
          ? restrictedView.nonDeclineLatestProblemMs
          : restrictedView.latestProblemMs
        : dropDeclines
          ? hasNonDeclineFields
            ? (summary.nonDeclineLatestProblemMs ?? summary.latestFailureMs ?? summary.latestRelay4xxMs ?? null)
            : (maxOpt(summary.latestFailureMs, summary.latestRelay4xxMs ?? null) ?? summary.latestProblemMs)
          : (summary.latestProblemMs ?? summary.latestFailureMs ?? summary.latestDeclineMs ?? summary.latestRelay4xxMs ?? null);
    const firstProblemMs =
      restrictedView !== undefined
        ? (dropDeclines ? restrictedView.nonDeclineFirstProblemMs : restrictedView.firstProblemMs) ?? problemMs ?? nowMs ?? null
        : dropDeclines && hasNonDeclineFields
          ? (summary.nonDeclineFirstProblemMs ?? problemMs ?? nowMs ?? null)
          : (summary.firstProblemMs ?? problemMs ?? nowMs ?? null);
    const trippedAtMs =
      restrictedView !== undefined
        ? (dropDeclines ? restrictedView.nonDeclineTrippedAtMs : restrictedView.trippedAtMs) ?? problemMs ?? nowMs ?? null
        : dropDeclines && hasNonDeclineFields
          ? (summary.nonDeclineTrippedAtMs ?? problemMs ?? nowMs ?? null)
          : (summary.trippedAtMs ?? problemMs ?? nowMs ?? null);
    const latestProblemSec = problemMs === null ? null : Math.floor(problemMs / 1000);
    const version = effectiveLatest?.evaluator_version ?? "";
    // Only a genuine fresh passing probe recovers a traffic-down route: synthetic carried/held passes
    // (`inconclusive-hold-v1/`, `budget-deferral-v1/`, `account-block-deferral-v1/`, `traffic-renewal-v1/`)
    // never mask a broken route or cancel recovery backoff.
    const isFreshPass =
      effectiveLatest?.outcome === "pass" &&
      !isHold(version) &&
      !carriedByDeferral(version) &&
      !version.startsWith(TRAFFIC_RENEWAL_PREFIX);
    if (isFreshPass) {
      const passSec = effectiveLatest.checked_at;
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
    if (trafficDecision !== null && availabilityLapsedForRestrictedRoute(problemMs, nowMs, restricted)) {
      trafficDecision = null;
      if (problemMs !== null) trafficLapsedAtMs = problemMs + RESTRICTED_ROUTE_AVAILABILITY_LAPSE_MS;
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
    if (checkDecision !== null && availabilityLapsedForRestrictedRoute(checkDecision.trippedAtMs, nowMs, restricted)) {
      checkDecision = null;
    }
  }

  if (trafficDecision !== null && checkDecision !== null) {
    return {
      down: true,
      firstProblemMs: minOpt(trafficDecision.firstProblemMs, checkDecision.firstProblemMs),
      trippedAtMs: minOpt(trafficDecision.trippedAtMs, checkDecision.trippedAtMs),
      reason: "traffic",
    };
  }
  if (trafficDecision !== null) return trafficDecision;
  if (checkDecision !== null) return checkDecision;
  return {
    down: false,
    firstProblemMs: null,
    trippedAtMs: null,
    reason: null,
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
          baselineDeclines: snap?.declines ?? 0,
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
      let postLapseFirstDeclineMs = prev.postLapseFirstDeclineMs;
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
        if (
          postLapseFirstDeclineMs === null &&
          snap.declines > prev.baselineDeclines &&
          snap.lastDeclineMs !== null &&
          snap.lastDeclineMs >= prev.lapsedAtMs
        ) {
          postLapseFirstDeclineMs = snap.lastDeclineMs;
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
        postLapseFirstFailureMs,
        postLapseFirstDeclineMs,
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
  readonly stack: boolean;
  readonly nowMs?: number;
  readonly isAttemptCode?: (code: string) => boolean;
  readonly ignoreDeclines?: boolean;
  readonly ignoreDeclinesBeforeMs?: number | null;
  readonly restricted?: boolean;
}): boolean {
  return routeAvailabilityDownDetails(input).down;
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
