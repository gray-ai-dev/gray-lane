/**
 * A relay's recent pre-dial declines lower its route's draw weight a little (docs/utility-routing.md "Draw and order",
 * the rule of 2026-12-08: a decline needs no cooldown; at most it lowers the route's weight a little, and never stops
 * the route from getting traffic). A decline is the relay's
 * choice not to take a request before any vendor call (`relay_declined`, `relay_pacing_declined`): it never counts as a
 * failure, never touches availability, the breaker or a rest, and never excludes the route. Here it only scales the
 * route's weight in the draw (`UtilityInput.drawFactors`): never below `DECLINE_WEIGHT_FLOOR`, and back to 1 once
 * `DECLINE_WEIGHT_WINDOW_MS` passed since the last decline.
 *
 * The one owner of the rule. `declineDrawFactor` is pure; `DeclineMemory` holds an isolate's recent declines, bounded,
 * with the caller's clock.
 */

/** The lowest draw factor declines bring a route to. */
export const DECLINE_WEIGHT_FLOOR = 0.5;
/** How long one decline weighs on its route, ms: its part falls linearly to none over this span. */
export const DECLINE_WEIGHT_WINDOW_MS = 15 * 60_000;
/** What one decline at this instant takes off the factor; five at once reach the floor. */
export const DECLINE_WEIGHT_STEP = 0.1;
/** The declines a route keeps, its latest: past five fresh ones the factor is at its floor already. */
export const DECLINE_MEMORY_PER_ROUTE = 16;
/** The routes a memory holds; past it the one written longest ago goes. */
export const DECLINE_MEMORY_ROUTES = 4096;

/**
 * The draw factor of a route whose relay declined at `declinesAtMs` (Unix ms, any order), at `nowMs`: `1 − STEP × Σ
 * (1 − age / WINDOW)` over the declines younger than the window, held to `[FLOOR, 1]`. A decline dated after `nowMs` (a
 * clock that stepped back) weighs as one at `nowMs`. Exactly 1 with no decline in the window.
 */
export function declineDrawFactor(declinesAtMs: readonly number[], nowMs: number): number {
  let load = 0;
  for (const at of declinesAtMs) {
    const age = nowMs - at;
    if (!Number.isFinite(age) || age >= DECLINE_WEIGHT_WINDOW_MS) continue;
    load += age <= 0 ? 1 : 1 - age / DECLINE_WEIGHT_WINDOW_MS;
  }
  if (load === 0) return 1;
  return Math.max(DECLINE_WEIGHT_FLOOR, 1 - DECLINE_WEIGHT_STEP * load);
}

/** The key a route's declines are held by: its endpoint and model. */
const routeKey = (endpointId: string, model: string): string => `${endpointId}\u0000${model}`;

/**
 * An isolate's recent pre-dial declines per route (endpoint, model), for its rankings' draw factors. Each route keeps
 * its latest `DECLINE_MEMORY_PER_ROUTE` declines younger than the window; at most `DECLINE_MEMORY_ROUTES` routes, the
 * one written longest ago leaving first. A decline is said once per attempt (`declined`); a ranking reads the factors
 * of its routes (`factors`).
 */
export class DeclineMemory {
  private readonly held = new Map<string, number[]>();
  private readonly maxRoutes: number;

  constructor(maxRoutes = DECLINE_MEMORY_ROUTES) {
    this.maxRoutes = maxRoutes;
  }

  /** The relay of `endpointId` declined a request for `model` at `atMs`. */
  declined(endpointId: string, model: string, atMs: number): void {
    const key = routeKey(endpointId, model);
    const kept = (this.held.get(key) ?? []).filter((t) => atMs - t < DECLINE_WEIGHT_WINDOW_MS);
    kept.push(atMs);
    if (kept.length > DECLINE_MEMORY_PER_ROUTE) kept.splice(0, kept.length - DECLINE_MEMORY_PER_ROUTE);
    // Written again: it moves to the end of the map's order, the newest.
    this.held.delete(key);
    this.held.set(key, kept);
    while (this.held.size > this.maxRoutes) {
      const oldest = this.held.keys().next().value;
      if (oldest === undefined) break;
      this.held.delete(oldest);
    }
  }

  /** The draw factor of the route of `endpointId` for `model` at `nowMs` (`declineDrawFactor`); 1 for none held. */
  factor(endpointId: string, model: string, nowMs: number): number {
    const declines = this.held.get(routeKey(endpointId, model));
    return declines === undefined ? 1 : declineDrawFactor(declines, nowMs);
  }

  /** The draw factors below 1 of `routes` at `nowMs`, by endpoint id (`UtilityInput.drawFactors`); null when none is. */
  factors(routes: Iterable<{ readonly endpointId: string; readonly model: string }>, nowMs: number): ReadonlyMap<string, number> | null {
    let out: Map<string, number> | null = null;
    for (const r of routes) {
      const f = this.factor(r.endpointId, r.model, nowMs);
      if (f < 1) (out ??= new Map()).set(r.endpointId, f);
    }
    return out;
  }

  /** How many routes it holds (tests, bounds). */
  get size(): number {
    return this.held.size;
  }
}
