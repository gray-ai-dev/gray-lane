import { parsePlain } from "@gray/json";
import { NOT_A_TOKEN_COUNT_SQL } from "./count-paths.ts";

/**
 * A route whose relay declines every request for its model (ruled 2026-12-12: a relay may turn away traffic it does
 * not want, which is not the same as not serving a model at all). A relay's bare pre-dial `relay_declined` is its capacity: it may turn away
 * traffic it does not want, and that never rests, cools or excludes its route (the owner's 12-08 rule). A relay that
 * declines EVERY request for a model, for hours, is not serving the model at all. The listing then stops offering it:
 * `/v1/models`, the Playground and the public catalog drop the route, and a model left with no listed route shows as
 * unavailable with reason `declining`. Routing is unchanged: the dispatcher still sends the route its fast pre-dial
 * try, and only a served attempt or a passing Gray check lists it again. A quiet spell never does (Brief 10 S2-b,
 * 2026-12-14: a 6 h lapse listed broken models again after hours nobody asked them). Console maintenance checks every
 * declining route within DECLINING_RECOVERY_CEILING_MS, so a route that serves again is listed again within it. A
 * client-restricted route has no check, so its own rule is `DecliningRestriction`.
 *
 * The one owner of the rule. Pure: the jobs rebuild reads each route's decline run from `request_logs` and asks here.
 */

/** Where the rule's numbers come from (@gray/config `DECLINING_*`), with the defaults ruled on 2026-12-12. */
export interface DecliningRule {
  /** Bare declines the run must reach (`DECLINING_MIN_DECLINES`, default 5). */
  readonly minDeclines: number;
  /** How long before now the run's first decline must lie (`DECLINING_MIN_AGE_MS`, default 6 h). */
  readonly minAgeMs: number;
}

export const DECLINING_RULE_DEFAULTS: DecliningRule = { minDeclines: 5, minAgeMs: 6 * 3_600_000 };

/** One contiguous cluster of customer declines whose consecutive gaps are all strictly below the lapse interval. */
export interface DeclineRunSegment {
  readonly declines: number;
  readonly firstMs: number;
  readonly lastMs: number;
}

/**
 * One route's run of bare `relay_declined` attempts since the route's last attempt that was anything else (served, or
 * any other outcome): a served attempt or a dialed one ends a run, so a relay that serves the traffic it wants never
 * has one long enough. `declines` counts them; `firstMs` and `lastMs` are the first and the last. Per route
 * (endpoint, model, protocol): never summed across endpoints.
 */
export interface DeclineRun {
  readonly endpointId: string;
  readonly model: string;
  readonly protocol: string;
  readonly declines: number;
  readonly firstMs: number;
  readonly lastMs: number;
  /**
   * The run's declines of requests that were not Gray's own model checks (the check workspace, `DECLINE_RUNS_SQL` $3):
   * their count and first and last time, or null when every decline of the run was a check. Absent (a reader without
   * the split): every decline counts as a customer's. Only a client-restricted route is judged by it (`decliningVerdict`).
   * When `segments` is present (populated by `readDeclineRuns`), `decliningVerdict` folds them with
   * `foldRestrictedDeclineSegments` so a lapsed episode never resurrects on a later decline.
   */
  readonly customers?: {
    readonly declines: number;
    readonly firstMs: number;
    readonly lastMs: number;
    readonly segments?: readonly DeclineRunSegment[];
  } | null;
}

/** The rule's answer for a route: listed, or declining since the run's first decline. */
export type DecliningVerdict = { readonly declining: false } | { readonly declining: true; readonly sinceMs: number };

/**
 * How a client-restricted route is judged (one whose relay serves named clients only: `accepted_clients`, declared on the
 * route or in the relay's own settings, accepted-clients.ts). Gray sends it only the clients it accepts and never checks
 * it (console maintenance skips restricted routes: its checks are not a client they accept). So:
 * - Gray's own checks never count toward its run: a check the relay declined is a client it does not accept, not a sign
 *   that it serves nobody (production 2026-12-14: 20 checks declined in a row held a Claude Code only relay's route);
 * - nothing can check it back, so its verdict lapses `lapseMs` after the run's last counted decline (DECLINING_RECOVERY_
 *   CEILING_MS, the bound an unrestricted declining route waits for its check). Once a customer decline episode has
 *   reached `minDeclines` and then gone quiet for at least `lapseMs`, or any stub has gone quiet for at least
 *   `max(minAgeMs, lapseMs)`, that episode ends and a later decline starts a fresh episode instead of resurrecting the
 *   stale `firstMs` and count (2026-12-23: a post-lapse burst reopened an alert seconds later with a pre-lapse timestamp).
 *   Routing never read the verdict; the lapse lists the route again, and a genuinely ongoing post-lapse run trips again
 *   once it reaches `minDeclines` and `minAgeMs` on its own.
 */
export interface DecliningRestriction {
  readonly lapseMs: number;
}

/**
 * Folds chronologically ordered customer-decline segments of a client-restricted route into the single active episode at
 * the tail of the run (pure, zero I/O).
 *
 * A segment starts a fresh episode when either:
 * 1. the current episode already reached `rule.minDeclines` and the quiet gap before the next segment is `>= lapseMs`
 *    (so an episode that tripped and lapsed, or a burst that went quiet for `lapseMs` before maturing, cannot be
 *    resurrected by a single later decline), or
 * 2. the quiet gap is `>= max(rule.minAgeMs, lapseMs)` (so a pre-threshold stub cannot span hours/days of silence and
 *    then trip immediately on one later decline).
 *
 * Because `DECLINE_RUNS_SQL` splits segments at every consecutive customer-decline gap `>= lapseMs`, neither reset
 * condition can fire strictly inside a segment; folding the bounded segments produces the exact same tail episode as
 * folding every raw timestamp.
 */
export function foldRestrictedDeclineSegments(
  segments: readonly DeclineRunSegment[],
  rule: DecliningRule,
  lapseMs: number,
): DeclineRunSegment | null {
  if (segments.length === 0) return null;
  let ordered = true;
  for (let i = 1; i < segments.length; i++) {
    const prev = segments[i - 1]!;
    const cur = segments[i]!;
    if (cur.firstMs < prev.firstMs || (cur.firstMs === prev.firstMs && cur.lastMs < prev.lastMs)) {
      ordered = false;
      break;
    }
  }
  const sorted = ordered
    ? segments
    : [...segments].sort((a, b) => a.firstMs - b.firstMs || a.lastMs - b.lastMs);
  const staleGapMs = Math.max(rule.minAgeMs, lapseMs);
  let active: { declines: number; firstMs: number; lastMs: number } | null = null;
  for (const seg of sorted) {
    if (!(seg.declines > 0) || !Number.isFinite(seg.firstMs) || !Number.isFinite(seg.lastMs)) continue;
    if (active === null) {
      active = { declines: seg.declines, firstMs: seg.firstMs, lastMs: seg.lastMs };
      continue;
    }
    const gapMs = seg.firstMs - active.lastMs;
    const resetAfterThreshold = active.declines >= rule.minDeclines && gapMs >= lapseMs;
    const resetAfterStaleGap = gapMs >= staleGapMs;
    if (resetAfterThreshold || resetAfterStaleGap) {
      active = { declines: seg.declines, firstMs: seg.firstMs, lastMs: seg.lastMs };
    } else {
      active = {
        declines: active.declines + seg.declines,
        firstMs: Math.min(active.firstMs, seg.firstMs),
        lastMs: Math.max(active.lastMs, seg.lastMs),
      };
    }
  }
  return active;
}

/**
 * Whether the route is declining at `nowMs`: its run reached `minDeclines` and its first decline is at least `minAgeMs`
 * old. No run (`null`: its last attempt was served or dialed), or a short or young run: listed. How long ago the run's
 * last decline came does not matter for unrestricted routes: only an attempt that is not a decline ends a run
 * (`DECLINE_RUNS_SQL`). A client-restricted route (`restricted`) is judged by its active post-lapse customer episode
 * (`foldRestrictedDeclineSegments` when segments are present) and lapses `lapseMs` after its last counted decline.
 */
export function decliningVerdict(
  run: DeclineRun | null,
  nowMs: number,
  rule: DecliningRule = DECLINING_RULE_DEFAULTS,
  restricted?: DecliningRestriction,
): DecliningVerdict {
  if (run === null) return { declining: false };
  const counted =
    restricted === undefined || run.customers === undefined
      ? run
      : run.customers === null
        ? null
        : run.customers.segments !== undefined
          ? foldRestrictedDeclineSegments(run.customers.segments, rule, restricted.lapseMs)
          : run.customers;
  if (counted === null || counted.declines < rule.minDeclines) return { declining: false };
  if (nowMs - counted.firstMs < rule.minAgeMs) return { declining: false };
  if (restricted !== undefined && nowMs - counted.lastMs >= restricted.lapseMs) return { declining: false };
  return { declining: true, sinceMs: counted.firstMs };
}

/**
 * Whether the model listings offer a route: not while its relay declines every request for its model
 * (`decliningSinceMs`, set by the jobs rebuild from `decliningVerdict`). The one reader of the flag for every listing:
 * gateway catalog.ts `listedIn` (`/v1/models`, the Playground), gray-jobs catalog.ts `catalogRoutes` (the console's
 * catalog) and `laneOffersOf` (what the agent setups offer at the confidential entry). Routing never reads it: a
 * declining route still gets its pre-dial try, and `laneServedOf`, which the entry routes on, keeps it.
 */
export function listsRoute(route: { readonly decliningSinceMs?: number }): boolean {
  return route.decliningSinceMs === undefined;
}

/** The key a route's run is found by: the snapshot's `offerKey` order (endpoint, model, protocol). */
export const declineRunKey = (endpointId: string, model: string, protocol: string): string => `${endpointId}\u0000${model}\u0000${protocol}`;

/** The runs by `declineRunKey`; a second run for one key (a reader fault) keeps the one with more declines. */
export function declineRunsByKey(runs: readonly DeclineRun[]): ReadonlyMap<string, DeclineRun> {
  const out = new Map<string, DeclineRun>();
  for (const run of runs) {
    const key = declineRunKey(run.endpointId, run.model, run.protocol);
    const held = out.get(key);
    if (held === undefined || run.declines > held.declines) out.set(key, run);
  }
  return out;
}

/**
 * Each route's run of bare `relay_declined` attempts since its last attempt that was anything else (served, or any other
 * outcome), over the attempts of requests since $1 (Unix ms), of the endpoints $2 names (null: every one): per (endpoint, model, protocol), the run's count and its
 * first and last time (the request's `created_ms`). A route whose last attempt was not a decline has no run.
 *
 * A decline counts in its 503 `relay_declined` form, and when egress held every account of the route for the model
 * (#2084, `end.decline_held`). Its 429 `stack_account_cooling` form (`decline_status` 429 on the attempt) is accounts
 * cooling: a capacity state that clears by itself, answered by failover and 503 with Retry-After, never by unlisting.
 * It is no decline here, and like a pacing decline (`relay_pacing_declined`) it ends a run: the
 * relay has accounts for the model. An attempt of a gateway before `decline_status` has none and counts as a decline.
 *
 * Each run also gives its declines outside the workspace $3 names (Gray's model checks, @gray/model-check
 * `MODEL_CHECK_WORKSPACE_ID`): `customer_declines`, their first and last time (null with none), and `customer_segments`
 * (chronologically ordered JSONB clusters split at every consecutive customer-decline gap `>= $4` ms, after deduplicating
 * equal timestamps into `ct` so `ORDER BY t` is total). A check's decline is still a decline for the run's bounds, and a
 * check that is anything else still ends a run. Not so an attempt exempt from its route's health (@gray/request-index
 * `healthExempt`, a ModelTrace fingerprint probe's or customer-pinned request's) or a customer request pinned/steered
 * to explicit routes (`routing.preference_summary.pinned === true`, or backward-compatible `only_len > 0` /
 * `order_len > 0` or legacy `routing.preference.only` / `order`, anti-griefing 2026-12-23): neither adds declines nor
 * ends a run. Gray's own checks (`workspace_id = $3`) pin by `only` and stay included here so unrestricted recovery
 * checks still count and clear runs. A token count neither adds a decline nor ends a run (`NOT_A_TOKEN_COUNT_SQL`).
 */
export const DECLINE_RUNS_SQL =
  "WITH s AS (SELECT x->>'endpoint_id' AS endpoint_id,x->>'model' AS model,x->>'protocol' AS protocol," +
  "max(r.created_ms) FILTER (WHERE NOT ((x->>'code'='relay_declined' AND (x->>'decline_status') IS DISTINCT FROM '429') IS TRUE)) AS last_other," +
  "array_agg(r.created_ms) FILTER (WHERE (x->>'code'='relay_declined' AND (x->>'decline_status') IS DISTINCT FROM '429') IS TRUE) AS all_dec," +
  "array_agg(r.created_ms) FILTER (WHERE (x->>'code'='relay_declined' AND (x->>'decline_status') IS DISTINCT FROM '429') IS TRUE AND r.workspace_id IS DISTINCT FROM $3::TEXT) AS cust_dec " +
  "FROM request_logs r CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(r.route_attempts)='array' THEN r.route_attempts ELSE '[]'::jsonb END) x " +
  `WHERE r.created_ms>=$1 AND jsonb_typeof(r.route_attempts)='array' AND r.route_attempts<>'[]'::jsonb AND ${NOT_A_TOKEN_COUNT_SQL} ` +
  "AND ($2::TEXT[] IS NULL OR x->>'endpoint_id'=ANY($2::TEXT[])) AND (x->>'health_exempt') IS DISTINCT FROM 'true' " +
  "AND (r.workspace_id IS NOT DISTINCT FROM $3::TEXT OR NOT COALESCE(" +
  "(r.routing->'preference_summary'->>'pinned')='true' " +
  "OR (r.routing->'preference_summary'->>'only_len') ~ '^[1-9][0-9]*$' " +
  "OR (r.routing->'preference_summary'->>'order_len') ~ '^[1-9][0-9]*$' " +
  "OR (jsonb_typeof(r.routing->'preference'->'only')='array' AND jsonb_array_length(r.routing->'preference'->'only')>0) " +
  "OR (jsonb_typeof(r.routing->'preference'->'order')='array' AND jsonb_array_length(r.routing->'preference'->'order')>0),FALSE)) " +
  "AND x->>'endpoint_id' IS NOT NULL AND x->>'model' IS NOT NULL AND x->>'protocol' IS NOT NULL " +
  "GROUP BY 1,2,3 HAVING count(*) FILTER (WHERE (x->>'code'='relay_declined' AND (x->>'decline_status') IS DISTINCT FROM '429') IS TRUE)>0), " +
  "g AS (SELECT s.endpoint_id,s.model,s.protocol,a.declines,a.first_ms,a.last_ms,s.last_other,s.cust_dec " +
  "FROM s CROSS JOIN LATERAL (SELECT count(*)::BIGINT AS declines,min(t) AS first_ms,max(t) AS last_ms FROM unnest(s.all_dec) AS t WHERE t>COALESCE(s.last_other,-1)) a " +
  "WHERE a.declines>0), " +
  "ct AS (SELECT g.endpoint_id,g.model,g.protocol,u.t,count(*)::BIGINT AS n " +
  "FROM g CROSS JOIN LATERAL unnest(COALESCE(g.cust_dec,ARRAY[]::BIGINT[])) AS u(t) WHERE u.t>COALESCE(g.last_other,-1) GROUP BY 1,2,3,4), " +
  "cs AS (SELECT endpoint_id,model,protocol,t,n,SUM(CASE WHEN prev_t IS NULL OR t-prev_t>=$4::BIGINT THEN 1 ELSE 0 END) " +
  "OVER (PARTITION BY endpoint_id,model,protocol ORDER BY t) AS seg " +
  "FROM (SELECT endpoint_id,model,protocol,t,n,LAG(t) OVER (PARTITION BY endpoint_id,model,protocol ORDER BY t) AS prev_t FROM ct) c), " +
  "cg AS (SELECT endpoint_id,model,protocol,sum(cnt)::BIGINT AS customer_declines,min(f) AS customer_first_ms,max(l) AS customer_last_ms," +
  "jsonb_agg(jsonb_build_object('declines',cnt,'first_ms',f,'last_ms',l) ORDER BY seg) AS customer_segments " +
  "FROM (SELECT endpoint_id,model,protocol,seg,sum(n)::BIGINT AS cnt,min(t) AS f,max(t) AS l FROM cs GROUP BY 1,2,3,4) x GROUP BY 1,2,3) " +
  "SELECT g.endpoint_id,g.model,g.protocol,g.declines,g.first_ms,g.last_ms," +
  "COALESCE(cg.customer_declines,0::BIGINT) AS customer_declines,cg.customer_first_ms,cg.customer_last_ms,cg.customer_segments " +
  "FROM g LEFT JOIN cg USING (endpoint_id,model,protocol) ORDER BY 1,2,3";

/**
 * How often a reader that keeps the decline runs across its rounds reads them again: gray-jobs' snapshot rebuilds (ConfigDO)
 * and console maintenance's scans (MaintenanceDO). The single-pass query scans `DECLINING_WINDOW_MS` of request_logs
 * (~320 ms on production for 7 days at ~262k rows with the pinned-request filter, 2026-12-23, well under the 5 s
 * timeout), and full-scan time still scales with traffic until a dedicated rollup table lands; both readers judge the
 * kept runs at their own round's time. Both read at this one interval, so maintenance checks the routes the listing
 * calls declining.
 */
export const DECLINE_RUNS_REFRESH_MS = 5 * 60_000;

/**
 * The most a `DECLINE_RUNS_SQL` read may take (`statement_timeout`, set for it alone): ~320 ms over 7 days on
 * production at ~262k rows (2026-12-23; full-scan time scales with traffic until a rollup table lands). A read past this
 * fails, and the caller keeps what it had (the rebuild its cached runs, the provider page no notice).
 */
export const DECLINE_RUNS_TIMEOUT_MS = 5_000;

/** Workers KV key on `SNAPSHOT_KV` sharing the 5-minute `DECLINE_RUNS_SQL` scan across `jobs` and `console`. */
export const DECLINE_RUNS_KV_KEY = "decline-runs:v1";
/** KV object TTL (seconds): 2x `DECLINE_RUNS_REFRESH_MS` (10 min) so stale entries auto-expire. */
export const DECLINE_RUNS_KV_TTL_SECONDS = Math.ceil((DECLINE_RUNS_REFRESH_MS * 2) / 1000);
/** Safety byte cap on serialized `decline-runs:v1` KV payloads (2 MiB). */
export const DECLINE_RUNS_KV_MAX_BYTES = 2 * 1024 * 1024;
/** Small forward clock-skew tolerance (10 s) when comparing a KV entry written by another Worker isolate. */
export const DECLINE_RUNS_KV_CLOCK_SKEW_MS = 10_000;

/** Strictly-validated envelope stored in `SNAPSHOT_KV` under `DECLINE_RUNS_KV_KEY`. */
export interface CachedDeclineRunsEnvelope {
  readonly v: 1;
  readonly readAtMs: number;
  readonly windowMs: number;
  readonly lapseMs: number;
  readonly runs: readonly DeclineRun[];
}

function isFiniteNonNegInt(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function isFinitePosInt(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v > 0;
}

function parseCachedDeclineRun(raw: unknown): DeclineRun | null {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (
    typeof r.endpointId !== "string" ||
    typeof r.model !== "string" ||
    typeof r.protocol !== "string" ||
    !isFinitePosInt(r.declines) ||
    !isFiniteNonNegInt(r.firstMs) ||
    !isFiniteNonNegInt(r.lastMs)
  ) {
    return null;
  }
  let customers: DeclineRun["customers"];
  if (r.customers === null) {
    customers = null;
  } else if (r.customers !== undefined) {
    if (typeof r.customers !== "object" || Array.isArray(r.customers)) return null;
    const c = r.customers as Record<string, unknown>;
    if (!isFinitePosInt(c.declines) || !isFiniteNonNegInt(c.firstMs) || !isFiniteNonNegInt(c.lastMs)) return null;
    let segments: DeclineRunSegment[] | undefined;
    if (c.segments !== undefined) {
      if (!Array.isArray(c.segments)) return null;
      segments = [];
      for (const s of c.segments) {
        if (s === null || typeof s !== "object" || Array.isArray(s)) return null;
        const seg = s as Record<string, unknown>;
        if (!isFinitePosInt(seg.declines) || !isFiniteNonNegInt(seg.firstMs) || !isFiniteNonNegInt(seg.lastMs)) return null;
        segments.push({ declines: seg.declines, firstMs: seg.firstMs, lastMs: seg.lastMs });
      }
    }
    customers = {
      declines: c.declines,
      firstMs: c.firstMs,
      lastMs: c.lastMs,
      ...(segments === undefined ? {} : { segments }),
    };
  }
  return {
    endpointId: r.endpointId,
    model: r.model,
    protocol: r.protocol,
    declines: r.declines,
    firstMs: r.firstMs,
    lastMs: r.lastMs,
    ...(customers === undefined ? {} : { customers }),
  };
}

/**
 * Serializes a `CachedDeclineRunsEnvelope` for `SNAPSHOT_KV`. Returns `null` when metadata is invalid
 * or the serialized UTF-8 payload exceeds `DECLINE_RUNS_KV_MAX_BYTES`.
 */
export function serializeCachedDeclineRuns(envelope: CachedDeclineRunsEnvelope): string | null {
  if (
    envelope.v !== 1 ||
    !isFiniteNonNegInt(envelope.readAtMs) ||
    !isFinitePosInt(envelope.windowMs) ||
    !isFinitePosInt(envelope.lapseMs)
  ) {
    return null;
  }
  const text = JSON.stringify({
    v: 1,
    readAtMs: envelope.readAtMs,
    windowMs: envelope.windowMs,
    lapseMs: envelope.lapseMs,
    runs: envelope.runs,
  });
  if (new TextEncoder().encode(text).byteLength > DECLINE_RUNS_KV_MAX_BYTES) return null;
  return text;
}

/** Strictly decodes a `DECLINE_RUNS_KV_KEY` JSON payload; returns `null` on any schema or parse error. */
export function parseCachedDeclineRuns(raw: string): CachedDeclineRunsEnvelope | null {
  let parsed: unknown;
  try {
    parsed = parsePlain(raw);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const obj = parsed as Record<string, unknown>;
  if (
    obj.v !== 1 ||
    !isFiniteNonNegInt(obj.readAtMs) ||
    !isFinitePosInt(obj.windowMs) ||
    !isFinitePosInt(obj.lapseMs) ||
    !Array.isArray(obj.runs)
  ) {
    return null;
  }
  const runs: DeclineRun[] = [];
  for (const item of obj.runs) {
    const run = parseCachedDeclineRun(item);
    if (run === null) return null;
    runs.push(run);
  }
  return {
    v: 1,
    readAtMs: obj.readAtMs,
    windowMs: obj.windowMs,
    lapseMs: obj.lapseMs,
    runs,
  };
}

/**
 * Whether `envelope` matches the caller's `(windowMs, lapseMs)` parameters and was read from PostgreSQL
 * within `maxAgeMs` (default `DECLINE_RUNS_REFRESH_MS`), allowing up to `DECLINE_RUNS_KV_CLOCK_SKEW_MS`
 * of forward clock skew between Worker isolates.
 */
export function isCachedDeclineRunsFresh(
  envelope: CachedDeclineRunsEnvelope,
  nowMs: number,
  windowMs: number,
  lapseMs: number,
  maxAgeMs: number = DECLINE_RUNS_REFRESH_MS,
): boolean {
  if (!Number.isFinite(nowMs) || !Number.isFinite(maxAgeMs) || maxAgeMs <= 0) return false;
  return (
    envelope.windowMs === windowMs &&
    envelope.lapseMs === lapseMs &&
    nowMs - envelope.readAtMs < maxAgeMs &&
    envelope.readAtMs - nowMs <= DECLINE_RUNS_KV_CLOCK_SKEW_MS
  );
}

/** The savepoint `readDeclineRuns` reads under. */
const DECLINE_RUNS_SAVEPOINT = "decline_runs";

function parseCustomerSegments(raw: unknown): readonly DeclineRunSegment[] | undefined {
  if (raw === null || raw === undefined) return undefined;
  let parsed: unknown = raw;
  if (typeof parsed === "string") {
    try {
      parsed = parsePlain(parsed);
    } catch {
      return undefined;
    }
  }
  if (!Array.isArray(parsed) || parsed.length === 0) return undefined;
  const out: DeclineRunSegment[] = [];
  for (const item of parsed) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    const declines = Number(rec.declines);
    const firstMs = Number(rec.first_ms);
    const lastMs = Number(rec.last_ms);
    if (Number.isFinite(declines) && declines > 0 && Number.isFinite(firstMs) && Number.isFinite(lastMs)) {
      out.push({ declines, firstMs, lastMs });
    }
  }
  return out.length > 0 ? out : undefined;
}

/**
 * The decline runs of a `DECLINE_RUNS_SQL` read, under its own `statement_timeout` (`DECLINE_RUNS_TIMEOUT_MS`), the
 * transaction's own restored after it. `db` must be a transaction: the timeout is `SET LOCAL`. The read runs under its
 * own savepoint: a read that fails (past its timeout, or any other error) is rolled back to it, which restores the
 * timeout too, and the error is thrown with the caller's transaction still usable. The jobs rebuild reads in the
 * snapshot's own transaction, and a slow read must never stop a snapshot. `checkWorkspaceId` is Gray's model-check
 * workspace (@gray/model-check `MODEL_CHECK_WORKSPACE_ID`, passed by the callers, which depend on that package).
 * `lapseMs` is the required positive gap (Unix ms) at which customer declines are split into segments
 * (`DECLINING_RECOVERY_CEILING_MS`). Fails closed with `RangeError` if non-finite or `<= 0`.
 */
export async function readDeclineRuns(
  db: { query(sql: string, params?: readonly unknown[]): Promise<readonly object[]> },
  sinceMs: number,
  endpointIds: readonly string[] | null,
  checkWorkspaceId: string,
  lapseMs: number,
): Promise<DeclineRun[]> {
  if (!Number.isFinite(lapseMs) || lapseMs <= 0) {
    throw new RangeError(`readDeclineRuns: lapseMs must be a positive finite number, got ${lapseMs}`);
  }
  const segmentGapMs = Math.trunc(lapseMs);
  if (segmentGapMs <= 0) {
    throw new RangeError(`readDeclineRuns: lapseMs must be at least 1 ms, got ${lapseMs}`);
  }
  await db.query(`SAVEPOINT ${DECLINE_RUNS_SAVEPOINT}`);
  let read: readonly object[];
  try {
    const [held] = (await db.query("SELECT current_setting('statement_timeout') AS t")) as readonly { readonly t: string }[];
    await db.query("SELECT set_config('statement_timeout', $1, true)", [String(DECLINE_RUNS_TIMEOUT_MS)]);
    read = await db.query(DECLINE_RUNS_SQL, [sinceMs, endpointIds === null ? null : [...endpointIds], checkWorkspaceId, segmentGapMs]);
    await db.query("SELECT set_config('statement_timeout', $1, true)", [held?.t ?? "0"]);
    await db.query(`RELEASE SAVEPOINT ${DECLINE_RUNS_SAVEPOINT}`);
  } catch (error) {
    await db.query(`ROLLBACK TO SAVEPOINT ${DECLINE_RUNS_SAVEPOINT}`);
    await db.query(`RELEASE SAVEPOINT ${DECLINE_RUNS_SAVEPOINT}`);
    throw error;
  }
  const rows = read as readonly {
    readonly endpoint_id: string;
    readonly model: string;
    readonly protocol: string;
    readonly declines: string | number;
    readonly first_ms: string | number;
    readonly last_ms: string | number;
    readonly customer_declines: string | number;
    readonly customer_first_ms: string | number | null;
    readonly customer_last_ms: string | number | null;
    readonly customer_segments?: unknown;
  }[];
  return rows.map((r) => {
    const segments = parseCustomerSegments(r.customer_segments);
    return {
      endpointId: r.endpoint_id,
      model: r.model,
      protocol: r.protocol,
      declines: Number(r.declines),
      firstMs: Number(r.first_ms),
      lastMs: Number(r.last_ms),
      customers:
        Number(r.customer_declines) > 0 && r.customer_first_ms !== null && r.customer_last_ms !== null
          ? {
              declines: Number(r.customer_declines),
              firstMs: Number(r.customer_first_ms),
              lastMs: Number(r.customer_last_ms),
              ...(segments === undefined ? {} : { segments }),
            }
          : null,
    };
  });
}
