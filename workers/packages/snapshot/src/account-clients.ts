import { RELAY_CLAUDE_CODE_ONLY_CLIENTS } from "./accepted-clients.ts";

/**
 * The clients one account of a relay stack takes on one route: the one owner of how the account's saved value, the
 * route's list and the relay's own setting combine. The console works it out for `stack.config`, gray-jobs for the
 * snapshot; the VM and the entry get results and repeat none of it.
 */

/** A client list: null takes every client, an unknown one too; empty takes none. */
export type ClientList = readonly string[] | null;

export interface AccountRouteClientsInput {
  /** The relay's software setting `claude_code_only` holds on this route (`routeInheritsClaudeCodeOnly`). */
  readonly settingsClaudeCodeOnly: boolean;
  /** The route's own list (`lane_stack_routes.accepted_clients`), null without one. */
  readonly route: ClientList;
  /** The account's value (`lane_stack_accounts.accepted_clients`): null none of its own, empty open to every client. */
  readonly account: ClientList;
}

/**
 * - The account's own value wins over the route's list; without one the route's holds.
 * - The relay's setting only narrows either: its software declines every other client whatever Gray stores.
 */
export function resolveAccountRouteAcceptedClients(input: AccountRouteClientsInput): ClientList {
  const own = input.account === null ? (input.route === null || input.route.length === 0 ? null : input.route) : input.account.length === 0 ? null : input.account;
  if (!input.settingsClaudeCodeOnly) return own === null ? null : canonical(own);
  return own === null ? RELAY_CLAUDE_CODE_ONLY_CLIENTS : RELAY_CLAUDE_CODE_ONLY_CLIENTS.filter((id) => own.includes(id));
}

/** Sorted, each once: the order the lane's wire takes. */
const canonical = (ids: readonly string[]): readonly string[] => [...new Set(ids)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

const same = (a: ClientList, b: ClientList): boolean => (a === null || b === null ? a === b : a.length === b.length && a.every((id, i) => id === b[i]));

/** A route an account serves, as far as its clients go. */
export interface AccountClientRoute {
  readonly protocol: string;
  readonly requested_model: string;
  /** The relay's setting holds on this route. */
  readonly settingsClaudeCodeOnly: boolean;
  readonly route: ClientList;
}

/** An account's lists as `stack.config` carries them (@gray/lane-wire `StackConfigAccount`). */
export interface AccountClientLists {
  readonly accepted_clients: ClientList;
  readonly route_accepted_clients?: readonly { readonly protocol: string; readonly requested_model: string; readonly accepted_clients: ClientList }[];
}

/**
 * The lists of an account over the `routes` it serves. `accepted_clients` is what all of them take, and
 * `route_accepted_clients` names the routes that take more: a reader that forgets the routes refuses a client, and never
 * lets one through. Two endpoints of the relay may map one protocol and model: only what both take is taken there.
 */
export function accountClientLists(account: ClientList, routes: readonly AccountClientRoute[]): AccountClientLists {
  const byRoute = new Map<string, { protocol: string; requested_model: string; accepted_clients: ClientList }>();
  for (const r of routes) {
    const list = resolveAccountRouteAcceptedClients({ settingsClaudeCodeOnly: r.settingsClaudeCodeOnly, route: r.route, account });
    const key = `${r.protocol}\0${r.requested_model}`;
    const held = byRoute.get(key);
    byRoute.set(key, { protocol: r.protocol, requested_model: r.requested_model, accepted_clients: held === undefined ? list : bothTake(held.accepted_clients, list) });
  }
  const rows = [...byRoute.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, row]) => row);
  if (rows.length === 0) return { accepted_clients: resolveAccountRouteAcceptedClients({ settingsClaudeCodeOnly: false, route: null, account }) };
  const base = rows.map((row) => row.accepted_clients).reduce(bothTake);
  const others = rows.filter((row) => !same(row.accepted_clients, base));
  return { accepted_clients: base, ...(others.length === 0 ? {} : { route_accepted_clients: others }) };
}

/** What two lists both take. */
export function bothTake(a: ClientList, b: ClientList): ClientList {
  return a === null ? b : b === null ? a : a.filter((id) => b.includes(id));
}

/** What at least one of two lists takes. */
export function eitherTakes(a: ClientList, b: ClientList): ClientList {
  return a === null || b === null ? null : canonical([...a, ...b]);
}

/** A client list on the snapshot: `open` takes every client, an unknown one too. */
export type ClientSet = { readonly open: true } | { readonly open: false; readonly clients: readonly string[] };
export const clientSetOf = (list: ClientList): ClientSet => (list === null ? { open: true } : { open: false, clients: canonical(list) });

/** Which clients a relay stack's route may be sent, from its accounts' lists. No account is named. */
export interface StackRouteClientCoverage {
  /**
   * What at least one account that serves the route takes, a resting one too (`stackRouteCovered`), while the VM's egress
   * is known to hold the relay's current lists; else `unupgradedAdmits`.
   */
  readonly live: ClientSet;
  /** What every active account of the route takes: safe at a VM that enforces no list, whichever account it picks. */
  readonly unupgradedAdmits: ClientSet;
}

/**
 * The snapshot's `stackRouteClientCoverage`, for the entries alone (`LANE_SNAPSHOT_FIELD_RULES`). A relay without a saved
 * value on any account is not in it: its routes are judged by `SnapshotRoute.acceptedClients`, as before. A route of a
 * relay in `relaysWithPolicy` that `routes` does not name is sent to no client.
 */
export interface StackClientCoverage {
  readonly relaysWithPolicy: readonly string[];
  /** By `offerKey(endpointId, requestedModel, protocol)`. */
  readonly routes: Readonly<Record<string, StackRouteClientCoverage>>;
}

/** One route of a relay whose accounts have lists of their own, as the snapshot and the console read it. */
export interface StackRouteClients extends StackRouteClientCoverage {
  /** What at least one active account takes, whatever its state now: the listings' and the refusals' words. Never empty. */
  readonly configured: ClientList;
  /** When the lists that make `configured` last changed (Unix ms), or null. */
  readonly effectiveAtMs: number | null;
}

/** The relays with a saved value on an account, and their routes' clients. */
export interface StackClientPolicy {
  readonly relays: ReadonlySet<string>;
  /** Null for a relay not in `relays`. */
  route(input: { readonly relayId: string; readonly endpointId: string; readonly baseUrl: string; readonly requestedModel: string; readonly upstreamModel: string; readonly protocol: string }): StackRouteClients | null;
}
