import { clientAdmitted, isConfirmedClientAppId } from "@gray/client-apps";
import { UNKNOWN_CLIENT_CLASS } from "@gray/lane-wire";
import type { ClientSet, StackRouteClientCoverage } from "@gray/snapshot";

/**
 * Whether a request's client may use a route: the one place the gateway and the entry ask it. Two questions, which
 * differ on a relay stack whose accounts have lists of their own (docs/confidential-lane-stack-routing.md):
 *
 * - `clientMaySend`: may the request be sent there now. For such a relay it depends on the VM asked: one whose egress
 *   enforces the accounts' lists is sent what any of its accounts takes, another only what every account takes.
 * - `clientServedByRoute`: does the route serve this client at all, by what the relay has saved. A refusal's words and a
 *   price anchor read this one, so an account's state or a VM's release never shows in them.
 */
export interface ClientRoute {
  readonly acceptedClients?: readonly string[];
  /** The entry's view of a stack route whose relay has lists on its accounts (`GatewayRouteRecord.clientCoverage`). */
  readonly clientCoverage?: StackRouteClientCoverage;
}

/** A VM of the route's relay, as far as clients go: whether it advertised that it enforces the accounts' lists. */
export interface ClientPeer {
  readonly acceptsClients: boolean;
}

export function clientServedByRoute(client: string | null, route: ClientRoute): boolean {
  return clientAdmitted(client, route.acceptedClients);
}

/** `peers`: the usable VMs of the route's relay; none for a route that is not sent over the peer hop. */
export function clientMaySend(client: string | null, route: ClientRoute, peers: readonly ClientPeer[]): boolean {
  return route.clientCoverage === undefined ? clientServedByRoute(client, route) : peers.some((peer) => clientMaySendTo(client, route, peer));
}

/** Whether the request may go to this VM of the route's relay. */
export function clientMaySendTo(client: string | null, route: ClientRoute, peer: ClientPeer): boolean {
  const coverage = route.clientCoverage;
  return coverage === undefined || takes(peer.acceptsClients ? coverage.live : coverage.unupgradedAdmits, clientClassOf(client));
}

const takes = (set: ClientSet, client: string): boolean => set.open || set.clients.includes(client);

/**
 * The class of the request's client as a relay's VM is told it: a confirmed application's id, else `unknown`. An SDK, a
 * product read off a User-Agent and an application that did not confirm itself are all `unknown`.
 */
export function clientClassOf(client: string | null): string {
  return client !== null && isConfirmedClientAppId(client) ? client : UNKNOWN_CLIENT_CLASS;
}
