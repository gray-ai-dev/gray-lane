/**
 * The early probe after a relay's decline. On 2026-12-13 a confidential relay declined requests whose
 * client it does not serve while the model's other route cooled down after two connection resets: its circuit was open,
 * so ranking left it out, and the request was answered 503 though that route might well have served it.
 *
 * Once a relay declined the request before any vendor call (`declined`) and the refit after it ranked no route, the
 * request may ask one route left out by its circuit to take its key's probe before the cooldown ends. The endpoint root
 * grants that early probe once per cooldown per key across every request (@gray/endpoint circuit.ts `earlyProbe`), so a
 * failing route is asked at most once a cooldown more than before; a request asks at most once (`spent`). A route a
 * rest covers is never asked: its upstream said rate, quota, credit, auth or restricted, and would say it again. The
 * routes offered are the refit's candidates, which already passed the request's constraints, its price cap and the
 * admitted bound's screening; hidden or uncovered routes never reach them.
 */

/** What the guard reads of a request's refit. */
export interface EarlyProbeAsk<R> {
  /** A relay declined the request before any vendor call (`Dispatcher.tried.declinedAttempts > 0`). */
  readonly declined: boolean;
  /** The request already asked for its one early probe. */
  readonly spent: boolean;
  /** The refit's candidates, in their order. */
  readonly remaining: readonly R[];
  /** Whether a rest in force covers the route (the shard would refuse it `resting`). */
  readonly resting: (route: R) => boolean;
}

/** The route the request asks for its early probe, or null: none may be asked. Pure. */
export function earlyProbeRoute<R>(ask: EarlyProbeAsk<R>): R | null {
  if (!ask.declined || ask.spent) return null;
  return ask.remaining.find((r) => !ask.resting(r)) ?? null;
}

/** The candidate reason the record gives the route a request asked for its early probe (sinks.ts `CANDIDATE_REASONS_ADDED`). */
export const EARLY_PROBE_REASON = "early_probe_after_decline";

/**
 * Whether the request's one attempt past a relay was its early probe, granted at `earlyEndpoint`, and every other
 * attempt was a relay's decline before any vendor call. Such a request, its early probe failed, is answered as the
 * declines would have answered it (2026-12-13): 503 with a Retry-After no later than the cooldown's
 * scheduled end, which the failure does not move (@gray/endpoint circuit.ts `record`). Pure.
 */
export function onlyEarlyProbeFailed(attempts: readonly { readonly endpointId: string; readonly outcome: string }[], earlyEndpoint: string | null): boolean {
  if (earlyEndpoint === null) return false;
  let early = 0;
  for (const a of attempts) {
    if (a.outcome === "relay_declined" || a.outcome === "relay_pacing_declined") continue;
    if (a.endpointId !== earlyEndpoint || a.outcome === "success") return false;
    early += 1;
  }
  return early === 1;
}
