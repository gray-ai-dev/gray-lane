import { emitStructuredLog } from "@gray/config/wide-log";
import type { PermitToken } from "@gray/endpoint";
import { routeTakesTraffic } from "@gray/snapshot";

// The transport can check a permit without importing the ranking engine, pricing or
// the complete gateway snapshot. Callers retain the full type of their own routes.
interface Target {
  readonly record: {
    readonly capacityKey: string;
    readonly expiresAt: number;
    readonly trafficUntil?: number;
  };
}

export interface AdmissionSnapshot {
  readonly version: number;
}

// This capability never crosses an RPC boundary. A refit replaces the set even when the
// request key and snapshot have not changed. Never mark a cached record or mutate a Route.
declare const admission: unique symbol;
export type AdmittedRoute<T extends Target = Target> = T & { readonly [admission]: "dispatch" };
export type CountRoute<T extends Target = Target> = T & { readonly [admission]: "count" };

interface Scope {
  readonly snapshot: AdmissionSnapshot;
  readonly version: number;
  readonly kind: "dispatch" | "count";
  readonly routes: ReadonlySet<Target>;
}

const current = new WeakMap<object, Scope>();
const permits = new WeakMap<PermitToken, AdmittedRoute>();

function belongs(owner: object, snapshot: AdmissionSnapshot | null, route: Target, kind: Scope["kind"]): boolean {
  const scope = current.get(owner);
  return scope?.kind === kind && scope.snapshot === snapshot && scope.version === snapshot.version && scope.routes.has(route);
}

export function admitted(owner: object, snapshot: AdmissionSnapshot | null, route: Target): route is AdmittedRoute {
  return belongs(owner, snapshot, route, "dispatch");
}

/** Dispatcher re-rank and retry decisions carry plain routes. Only the current plan can narrow them. */
export function dispatchRoute(owner: object, snapshot: AdmissionSnapshot | null, route: Target): route is AdmittedRoute {
  if (admitted(owner, snapshot, route)) return true;
  // No provider, pool, client or request details on the confidential path.
  emitStructuredLog({ level: "alert", event: "route_outside_admission" }, { stream: "error" });
  return false;
}

export function countable(owner: object, snapshot: AdmissionSnapshot | null, route: Target): route is CountRoute {
  return belongs(owner, snapshot, route, "count");
}

export function admitDispatch<T extends Target>(owner: object, snapshot: AdmissionSnapshot, candidates: readonly T[], kept: readonly T[]): AdmittedRoute<T>[] {
  const passed = new Set(kept);
  const routes = new Set(candidates.filter((r) => passed.has(r)).map((r) => ({ ...r })));
  current.set(owner, { snapshot, version: snapshot.version, kind: "dispatch", routes });
  return [...routes].filter((r): r is AdmittedRoute<T> => admitted(owner, snapshot, r));
}

/** Counts have their own read-only circuit order. They can never acquire endpoint permits. */
export function admitCounts(owner: object, snapshot: AdmissionSnapshot, routes: readonly Target[]): void {
  current.set(owner, { snapshot, version: snapshot.version, kind: "count", routes: new Set(routes) });
}

export function stillLive(route: AdmittedRoute | CountRoute, now: number): boolean {
  return routeTakesTraffic(route.record.expiresAt, route.record.trafficUntil, now);
}

/** One successful shard call creates one local token object, including for same-route retries. */
export function bindPermit(route: AdmittedRoute, permit: PermitToken): void {
  permits.set(permit, route);
}

export function consumePermit(owner: object, snapshot: AdmissionSnapshot | null, route: Target, permit: PermitToken, now: number): route is AdmittedRoute {
  if (permits.get(permit) !== route) return false;
  permits.delete(permit);
  return admitted(owner, snapshot, route) && stillLive(route, now);
}
