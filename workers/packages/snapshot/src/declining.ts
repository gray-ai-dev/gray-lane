/**
 * A route whose relay declines every request for its model (ruled 2026-12-12: a relay may turn away traffic it does
 * not want, which is not the same as not serving a model at all). A relay's bare pre-dial `relay_declined` is its capacity: it may turn away
 * traffic it does not want, and that never rests, cools or excludes its route (the owner's 12-08 rule). A relay that
 * declines EVERY request for a model, for hours, is not serving the model at all. The listing then stops offering it:
 * `/v1/models`, the Playground and the public catalog drop the route, and a model left with no listed route shows as
 * unavailable with reason `declining`. Routing is unchanged: the dispatcher still sends the route its fast pre-dial
 * try, and only a served attempt or a passing Gray check lists it again. A quiet spell never does (Brief 10 S2-b,
 * 2026-12-14: a 6 h lapse listed broken models again after hours nobody asked them). Console maintenance checks every
 * declining route within DECLINING_RECOVERY_CEILING_MS, so a route that serves again is listed again within it.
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
}

/** The rule's answer for a route: listed, or declining since the run's first decline. */
export type DecliningVerdict = { readonly declining: false } | { readonly declining: true; readonly sinceMs: number };

/**
 * Whether the route is declining at `nowMs`: its run reached `minDeclines` and its first decline is at least `minAgeMs`
 * old. No run (`null`: its last attempt was served or dialed), or a short or young run: listed. How long ago the run's
 * last decline came does not matter: only an attempt that is not a decline ends a run (`DECLINE_RUNS_SQL`).
 */
export function decliningVerdict(run: DeclineRun | null, nowMs: number, rule: DecliningRule = DECLINING_RULE_DEFAULTS): DecliningVerdict {
  if (run === null || run.declines < rule.minDeclines) return { declining: false };
  if (nowMs - run.firstMs < rule.minAgeMs) return { declining: false };
  return { declining: true, sinceMs: run.firstMs };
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
 */
export const DECLINE_RUNS_SQL =
  "WITH a AS (SELECT r.created_ms AS t,x->>'endpoint_id' AS endpoint_id,x->>'model' AS model,x->>'protocol' AS protocol," +
  "(x->>'code'='relay_declined' AND (x->>'decline_status') IS DISTINCT FROM '429') IS TRUE AS dec " +
  "FROM request_logs r CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(r.route_attempts)='array' THEN r.route_attempts ELSE '[]'::jsonb END) x " +
  "WHERE r.created_ms>=$1 AND ($2::TEXT[] IS NULL OR x->>'endpoint_id'=ANY($2::TEXT[]))), " +
  "o AS (SELECT endpoint_id,model,protocol,max(t) FILTER (WHERE NOT dec) AS last_other FROM a GROUP BY 1,2,3) " +
  "SELECT a.endpoint_id,a.model,a.protocol,count(*)::BIGINT AS declines,min(a.t) AS first_ms,max(a.t) AS last_ms FROM a JOIN o USING (endpoint_id,model,protocol) " +
  "WHERE a.dec AND a.endpoint_id IS NOT NULL AND a.model IS NOT NULL AND a.protocol IS NOT NULL AND a.t>COALESCE(o.last_other,-1) " +
  "GROUP BY 1,2,3 ORDER BY 1,2,3";

/**
 * The most a `DECLINE_RUNS_SQL` read may take (`statement_timeout`, set for it alone): 93 ms over 7 days on production
 * (2026-12-12); a read past this fails, and the caller keeps what it had (the rebuild its cached runs, the provider page
 * no notice).
 */
export const DECLINE_RUNS_TIMEOUT_MS = 5_000;

/** The savepoint `readDeclineRuns` reads under. */
const DECLINE_RUNS_SAVEPOINT = "decline_runs";

/**
 * The decline runs of a `DECLINE_RUNS_SQL` read, under its own `statement_timeout` (`DECLINE_RUNS_TIMEOUT_MS`), the
 * transaction's own restored after it. `db` must be a transaction: the timeout is `SET LOCAL`. The read runs under its
 * own savepoint: a read that fails (past its timeout, or any other error) is rolled back to it, which restores the
 * timeout too, and the error is thrown with the caller's transaction still usable. The jobs rebuild reads in the
 * snapshot's own transaction, and a slow read must never stop a snapshot.
 */
export async function readDeclineRuns(
  db: { query(sql: string, params?: readonly unknown[]): Promise<readonly object[]> },
  sinceMs: number,
  endpointIds: readonly string[] | null = null,
): Promise<DeclineRun[]> {
  await db.query(`SAVEPOINT ${DECLINE_RUNS_SAVEPOINT}`);
  let read: readonly object[];
  try {
    const [held] = (await db.query("SELECT current_setting('statement_timeout') AS t")) as readonly { readonly t: string }[];
    await db.query("SELECT set_config('statement_timeout', $1, true)", [String(DECLINE_RUNS_TIMEOUT_MS)]);
    read = await db.query(DECLINE_RUNS_SQL, [sinceMs, endpointIds === null ? null : [...endpointIds]]);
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
  }[];
  return rows.map((r) => ({
    endpointId: r.endpoint_id,
    model: r.model,
    protocol: r.protocol,
    declines: Number(r.declines),
    firstMs: Number(r.first_ms),
    lastMs: Number(r.last_ms),
  }));
}
