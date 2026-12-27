import type { AppendedText, LaneProtocol, LaneStackVendor, Position } from "@gray/lane";
import type { StackViolationCode, StackViolationKind } from "@gray/lane-wire";

/** A non-compliant change a call shows (`StackCall.violation`, docs/design/relay-ejection.md): the report's words. */
export interface StackViolationFound {
  readonly kind: StackViolationKind;
  readonly code: StackViolationCode;
  /** The kept member (`/model`), closed URL-bearing tool tag (`/tools/mcp`, `/tools/web_fetch`), or the header a request violation names; null for an answer. */
  readonly field: string | null;
  /** True when egress classified URL-bearing kept tools under `/tools` for this refusal (`feedRefused.tools_url_subfields`). */
  readonly toolsUrlSubfields?: true;
}

/**
 * The relay config a stack lane serves its relay's container, as the request path reads it
 * (docs/confidential-lane-supply-implementation.md S23, S28, section 8). Types only: the entry's
 * config service (C2-config) builds it; the stack request path (C2-run) reads it through
 * {@link StackRelayConfigProvider} to call the relay and to register each rid with egress (S15).
 *
 * Naming: the members the request path copies into egress's registration (S15 `RewriteSpec`,
 * `attempts_max`) keep their wire spelling, so a registration is built from them without renaming;
 * the rest is camelCase like the lane's other seams.
 *
 * One value is one served version: every member is the one the relay's container was (or will be)
 * served under `version`, so a request never mixes two versions' routes, appends or token.
 */

/** A stack account's vendor (section 8), the egress account table's and `@gray/relay-connector`'s (`@gray/lane` LANE_STACK_VENDORS). */
export type StackVendor = LaneStackVendor;

/**
 * One template the relay may append, as S18's `RewriteSpec.append` entry names it: the section 8
 * append's `id`, its position (`@gray/attest` `RELAY_APPEND_POSITIONS`), the lower-hex SHA-256 of its
 * text's UTF-8 bytes and that byte length.
 */
export interface StackRelayAppend {
  readonly template_id: string;
  readonly position: Position;
  readonly sha256: string;
  readonly bytes: number;
}

/**
 * The output cap a relay may write on a route (S18 `RewriteSpec.cap`): the protocol's cap member and
 * the most it may hold. The request path registers exactly this value: the relay can obey only what
 * its config said, and the entry rewrites nothing in stack mode.
 */
export interface StackRelayCap {
  readonly field: string;
  readonly max: number;
}

/** One route of section 8: a requested model of one of the relay's stack endpoints, with its cap. */
export interface StackRelayRoute {
  readonly requested_model: string;
  readonly upstream_model: string;
  readonly vendor: StackVendor;
  readonly protocol: LaneProtocol;
  readonly visible: boolean;
  readonly cap: StackRelayCap | null;
}

/** Section 8 `limits`: what egress enforces per rid (S15 `attempts_max`). */
export interface StackRelayLimits {
  readonly attempts_max: number;
}

/** One active served account of a stack configuration, for Path B pacing-status lookup (no secrets). */
export interface StackRelayAccount {
  readonly id: string;
  readonly vendor: StackVendor;
  readonly models: readonly string[];
  /** The client applications the account takes, null or absent for every client; `routeAcceptedClients` goes before it. */
  readonly acceptedClients?: readonly string[] | null;
  /** The routes with another limit than the account's own (`stack.config` `route_accepted_clients`). */
  readonly routeAcceptedClients?: readonly { readonly protocol: string; readonly requested_model: string; readonly accepted_clients: readonly string[] | null }[];
  /**
   * The account has a usage window. The relay's software counts it from the configuration's use, egress not at all (tokens)
   * or from its own start (requests), so the software may be right to leave alone an account that egress calls free.
   */
  readonly windowed?: true;
}

/** A request as the accounts' client limits read it. */
export interface StackCaller {
  readonly clientClass: string;
  readonly protocol: LaneProtocol;
  readonly requestedModel: string;
}

/** Whether the account takes the caller, as egress decides it (stack_clients.go `takes`): the route's own limit, else the account's. */
export function stackAccountTakes(account: StackRelayAccount, caller: StackCaller): boolean {
  const own = account.routeAcceptedClients?.find((route) => route.protocol === caller.protocol && route.requested_model === caller.requestedModel);
  const limit = own === undefined ? account.acceptedClients : own.accepted_clients;
  return limit === null || limit === undefined || limit.includes(caller.clientClass);
}

/** The relay config of one served version. */
export interface StackRelayConfig {
  readonly relayId: string;
  /**
   * The served routing `version`: a u64 in decimal text, as `GET /v1/relay/config/version` answers it. A
   * credential-only change never moves it (relay standard v1.7 §1).
   */
  readonly version: string;
  /** The credentials version the container holds (`credentials_version`, u64 decimal text). */
  readonly credentialsVersion: string;
  /**
   * The panel's `appends_by` (relay standard v1.7 §2): `gray` when the entry inserts the appends (the
   * document then serves `appends: []`), `relay` when the container does. `appends` lists the registered
   * appends either way.
   */
  readonly appendsBy: "relay" | "gray";
  /** The per-boot bearer token the entry sends the relay's container (`authorization: Bearer <token>`, S23). */
  readonly inboundToken: string;
  readonly routes: readonly StackRelayRoute[];
  readonly appends: readonly StackRelayAppend[];
  /**
   * The registered appends' texts, in `appends`' order (`@gray/lane` `appendTemplates`' input), whatever
   * `appendsBy` says: the entry inserts them when it is `gray`. Kept apart from `appends`, whose entries go
   * into egress's registration as they are: egress matches an append by its digest and never gets its text.
   */
  readonly appendTexts: readonly AppendedText[];
  readonly limits: StackRelayLimits;
  /** Active served accounts in this served version (absent in older test fixtures). */
  readonly accounts?: readonly StackRelayAccount[];
}

/** Active served account ids that serve `(vendor, upstreamModel)` under `config` (matching `stackRouteAccount`), of those that take `caller` when one is given. */
export function stackRouteAccountIds(config: StackRelayConfig, vendor: StackVendor, upstreamModel: string, caller?: StackCaller): readonly string[] {
  return (config.accounts ?? []).filter((account) => account.vendor === vendor && account.models.includes(upstreamModel) && (caller === undefined || stackAccountTakes(account, caller))).map((account) => account.id);
}

/**
 * The accounts a decline of the relay's own may have passed over: those of the route that take the caller and have a client
 * limit, on this route or another, since software may stop using such an account after a refusal. One with a usage window
 * is left out: the software may be holding it to that.
 */
export function stackLimitedAccountIds(config: StackRelayConfig, vendor: StackVendor, upstreamModel: string, caller: StackCaller): readonly string[] {
  const takes = new Set(stackRouteAccountIds(config, vendor, upstreamModel, caller));
  const limited = (account: StackRelayAccount) => (account.acceptedClients ?? null) !== null || (account.routeAcceptedClients ?? []).some((route) => route.accepted_clients !== null);
  return (config.accounts ?? []).filter((account) => takes.has(account.id) && account.windowed !== true && limited(account)).map((account) => account.id);
}

/**
 * Where the request path reads the current config: `LaneDeps.stackConfig`, present on every lane
 * request (and `LaneProcessState.stackConfig`, the same object).
 *
 * `current` never waits on the bridge or egress. It answers the version the relay's container last
 * fetched (its routes, appends and limits are what the container applies), and null while there is
 * none: outside the stack layout, and until the container fetched a document, which it is given only
 * after egress acknowledged that version's account table (S15: the relay's calls would fail closed,
 * so the request path should not start one). When `ctx` is given and the config is due for a refresh, the
 * refresh runs in `ctx.waitUntil`, so a stack relay whose container never polls still has its panel
 * changes (a paused or removed account) reach egress with client traffic.
 */
export interface StackRelayConfigProvider {
  /**
   * The relay this VM is laid out for, fixed per boot: the measured `LANE_STACK_RELAY_ID` literal
   * (x-gray-relay's `relay_id`); null outside the stack layout. Known whether or not a version is ready.
   */
  readonly relayId: string | null;
  /**
   * S52/S55: the image the relay chose for this boot, as pre-launch measured it (`gray-relay-image`, read by the
   * entrypoint into LANE_STACK_RELAY_IMAGE); every receipt of the boot names it. Null or absent outside the stack layout.
   */
  readonly relayImage?: string | null;
  current(ctx?: { waitUntil(promise: Promise<unknown>): void }): StackRelayConfig | null;
  /**
   * A closed call showed a non-compliant change (docs/design/relay-ejection.md): reported to the console, which decides
   * whether it takes the relay out of routing (LANE_STACK_EJECTION). `requestId` is Gray's request id, or null.
   */
  violation?(found: StackViolationFound, requestId: string | null, ctx?: { waitUntil(promise: Promise<unknown>): void }): void;
  /** The relay's software declined a request without asking egress while these accounts take its client, were free and were unused
   * since they refused another. */
  passedOver?(accountIds: readonly string[]): void;
}
