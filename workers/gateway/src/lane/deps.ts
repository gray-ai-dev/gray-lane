import { lowerHexBytes } from "@gray/attest";
import type { DeployEnv, GatewayConfig, LocationHint } from "@gray/config/gateway";
import type { ShardCountTable } from "@gray/account";
import { checkOfficialUpstream, OPENAI_COMPATIBLE_VENDORS, type OfficialVendor } from "@gray/lane";
import { newRequestId } from "@gray/ledger-keys";
import type { EntryReplica } from "@gray/request-index";
import { DegradedAdmissions } from "../admission.ts";
import { ENTRY_INVENTORIES, teeEntry } from "../entry-location.ts";
import { ContentState, keylessLimits } from "../content.ts";
import { EndpointCounts, endpointShards } from "../endpoints.ts";
import type { GatewayEnv } from "../env.ts";
import type { GatewayDeps } from "../inference/types.ts";
import type { ContentBucket } from "../outbound.ts";
import type { Sinks } from "../sinks.ts";
import { IsolateLoad } from "../sinks.ts";
import { snapshots } from "../snapshot.ts";
import { requestRegion } from "../region.ts";
import { IsolateTables } from "../tables.ts";
import { trustGate } from "../trust.ts";
import { BridgeCallError, sanitizeBridgeRequestId, type BridgeClientOptions } from "./remote/client.ts";
import { remoteEndpointLocator, remoteEndpointRootLocator } from "./remote/endpoint.ts";
import { remoteHoldRaiser, remoteKeyRevoked, remoteShardLocator } from "./remote/account.ts";
import { laneAlerts } from "./remote/alerts.ts";
import { remoteSinks } from "./remote/sinks.ts";
import { RemoteSnapshotSource } from "./remote/snapshot.ts";
import { remoteModelCheckTickets } from "./remote/tickets.ts";
import { laneDebtModeReader } from "./remote/debt-mode.ts";
import { remoteContinuation } from "./remote/continuation.ts";
import { LaneFetchRefusal } from "./fetch-refusal.ts";
import { gatedUpstreamAuth } from "./kms-lease.ts";
import { endpointRowsOfSnapshot, type EntryEndpointRoutes } from "./endpoint-routes.ts";
import type { LaneAttestedUpstreams, LaneDeps, LaneFidesUpstreams, LaneGatewayDeps, LanePeers, LaneVideos, StackTransport } from "./types.ts";
import type { EntryRefusalRecorder } from "./observability.ts";
import type { LaneProcessState } from "./state.ts";

/**
 * `laneGatewayDeps` (design v2 section C/§D's table): the gateway's dependency set with every
 * Cloudflare-only member replaced by its bridge client, plus `lane`.
 *
 * | field | main lane | lane |
 * | --- | --- | --- |
 * | `source` | `replicaSource` (ConfigReplicaDO/ConfigDO) | `RemoteSnapshotSource` (one signed GET) |
 * | `accounts` | `accountShards` (DO namespace) | `remoteShardLocator` (signed `account.*`) |
 * | `endpoints` | `endpointShards` (DO namespace) | `remoteEndpointLocator` (signed `endpoint.*`; r16: the attempt's rank key, measures and rests) |
 * | `endpointRoots` | `endpointRoots` (ENDPOINT_ROOT, ENDPOINT_ROOT_LOCATION_HINT) | `remoteEndpointRootLocator` (signed `endpoint.file_rest`, r16) |
 * | `sinks` | `bindingSinks` (Queue/Pipeline/AE) | `remoteSinks` (signed `records.*`, flushed in `waitUntil`) |
 * | `continuation` | `continuationStores` | unused: the lane's record of which endpoint issued a reply is `lane.continuation` (`remoteContinuation`: signed `continuation.pin|bind`, each id hashed in the VM first), so the locator throws if anything reaches it |
 * | `toolCallIds` | `toolCallIdShards` | `undefined` (off; the lane refuses `gtc1_` handles, M25) |
 * | `debtMode` | `debtModeReader` (ConfigReplicaDO `debtMode`), DEBT_MODE auto only; the switch is the Worker's own | `laneDebtModeReader` (signed `debt.mode`, the process's `LaneDebtMode`), always; the switch is lane-bridge's |
 * | `env.CONTENT` | R2 | a stub whose every method throws `lane_content_disabled` (content capture is off) |
 * | `keyless` | RateLimit bindings | `null` (a lane request always has a key) |
 * | `master` | `MASTER_KEY` | `async () => null`: the lane opens no Gray-sealed credential; an entry's endpoint route takes its provider's key from `lane.endpointCredentials` (`endpoint.credential`, sealed to the entry) |
 * | `fetch` | global `fetch` | `laneFetch`: maps every official origin to the one `EGRESS` sidecar route and refuses anything `checkOfficialUpstream` refuses; names the type of the Codex backend's untyped stream (D126). An entry's endpoint route's attempt uses its own fetch instead, `lane.endpointFetch` (egress's `/route/` kind, `endpoint-routes.ts`) |
 * | `region` | `request.cf` | the CVM's region from configuration (workerd has no `request.cf`) |
 *
 * Everything else is the same code as the main lane: `cfg`, `gate`, `shardCounts`, `endpointCounts`,
 * `shardRests` (r16: the rests the shards said they hold, which ranking reads), `clock`, `service`, `load`, `degraded`,
 * `content`, `fingerprintKey`, `meter`. The tables, the load and the content state are the lane process's
 * singletons (the gateway's `index.ts` keeps its own private, and moving them would change the main lane's code;
 * the lane's behaviour is identical because they are the same classes with the same bounds).
 */

/** The lane's egress binding (`EGRESS`): one `external` service on the sidecar's unix socket. */
export interface LaneEgressBinding {
  readonly fetch: (input: string, init: RequestInit) => Promise<Response>;
}

/**
 * The sidecar route prefix for each official origin (design v3 addendum E1, D18). The URL given to
 * the `EGRESS` binding keeps the official host — the sidecar refuses any other `Host` — and moves the
 * vendor's path under `/<vendor>/`. The scheme is `http`: workerd must not TLS-wrap the unix socket;
 * the sidecar originates and verifies the `https` connection to the vendor.
 */
export const EGRESS_ROUTES: Readonly<Record<OfficialVendor, string>> = Object.freeze({
  anthropic: "/anthropic",
  openai: "/openai",
  chatgpt: "/chatgpt",
  // An OpenAI-compatible vendor's route is its id (egress vendors.go).
  ...Object.fromEntries(OPENAI_COMPATIBLE_VENDORS.map((v) => [v.id, `/${v.id}`])),
} as Record<OfficialVendor, string>);

export { LaneFetchRefusal } from "./fetch-refusal.ts";

/**
 * Map one official URL to the sidecar's route, preserving the path and query byte for byte (E1 §4):
 * `https://api.anthropic.com/v1/messages?x=%2F` becomes
 * `http://api.anthropic.com/anthropic/v1/messages?x=%2F`.
 *
 * `checkOfficialUpstream` runs first (defence in depth: the URL was already checked when the route
 * was loaded), and the host and prefix come from its answer, never from the input text. The path is
 * sliced out of the original string rather than rebuilt through `URL`, so an escape that survived
 * the route check is not decoded and re-encoded here.
 */
export function egressUrlOf(officialUrl: string): string {
  return egressTarget(officialUrl).url;
}

function egressTarget(officialUrl: string): { readonly url: string; readonly vendor: keyof typeof EGRESS_ROUTES } {
  const checked = checkOfficialUpstream(officialUrl);
  if (checked.ok !== true) throw new LaneFetchRefusal(checked.code);
  const pathStart = officialUrl.indexOf("/", "https://".length);
  if (pathStart < 0) throw new LaneFetchRefusal("path");
  return { url: `http://${checked.host}${EGRESS_ROUTES[checked.vendor]}${officialUrl.slice(pathStart)}`, vendor: checked.vendor };
}

/**
 * D126: ChatGPT's Codex backend takes only a streamed `/responses` request (a non-streamed one is
 * refused `400 {"detail":"Stream must be set to true"}`) and answers it with an SSE body and no
 * `content-type` header at all (both measured against chatgpt.com/backend-api/codex/responses on
 * 2026-10-22). The stream reader takes only a `text/event-stream` answer (`relay.ts` `eventStream`),
 * so a successful chatgpt answer with no type is named `text/event-stream`. Every other answer (one
 * that names a type, an error, another vendor's) is returned as it came, and the SSE decoder still
 * checks every frame of the named one.
 */
export function chatgptStreamTyped(response: Response): Response {
  if (response.status < 200 || response.status > 299 || response.body === null || response.headers.has("content-type")) return response;
  const headers = new Headers(response.headers);
  headers.set("content-type", "text/event-stream");
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

/**
 * The lane's `fetch` (design v2 section D, M23; v3 E1/D18): every vendor request leaves through the
 * one `EGRESS` sidecar binding, so the process has no other vendor network path. The URL is mapped to
 * the sidecar's route, and an attempt that declares an egress proxy has already put it in the
 * `x-gray-egress` header (`send`, `egressHeader`).
 *
 * A URL that fails the origin rule is a `LaneFetchRefusal` (a thrown error, which `Outbound` and the
 * attempt's failure handling see as a transport failure), never a silent skip.
 */
export function laneFetch(binding: Partial<LaneEgressBinding> | undefined): (input: string, init: RequestInit) => Promise<Response> {
  return async (input, init) => {
    const target = egressTarget(input);
    if (binding === undefined || typeof binding.fetch !== "function") throw new LaneFetchRefusal("no_binding");
    const response = await binding.fetch(target.url, init);
    return target.vendor === "chatgpt" ? chatgptStreamTyped(response) : response;
  };
}

const DISABLED_BUCKET = Symbol("gray.lane.disabled_bucket");

/** The content bucket stub: every method throws, and the lane is asserted never to reach it (B3). */
export class LaneContentDisabled extends Error {
  override readonly name = "LaneContentDisabled";
  readonly code = "lane_content_disabled";

  constructor() {
    super("content capture is disabled in the confidential lane");
  }
}

/** Whether `bucket` is the lane's disabled content bucket stub (no spool storage is available). */
export function isDisabledBucket(bucket: ContentBucket | undefined): boolean {
  return bucket !== undefined && (bucket as unknown as Record<symbol, unknown>)[DISABLED_BUCKET] === true;
}

export function disabledBucket(): ContentBucket {
  const refuse = (): never => {
    throw new LaneContentDisabled();
  };
  return { [DISABLED_BUCKET]: true, get: refuse, head: refuse, put: refuse, delete: refuse, createMultipartUpload: refuse } as unknown as ContentBucket;
}

/** The members of a lane request that outlive no request: the lane process's singletons. */
export interface LaneRequestState {
  readonly cfg: GatewayConfig;
  readonly env: GatewayEnv;
  /** The boot state (keys, stores, registry, clock); `lane` below is built from it. */
  readonly state: LaneProcessState;
  readonly bridge: BridgeClientOptions;
  /** An entry's peer client when LANE_PEERS is on (`peer-client.ts`); absent otherwise. */
  readonly peers?: LanePeers;
  /**
   * An entry's endpoint routes (`endpoint-routes.ts`, docs/design/lane-provider-routes.md section 5): the default
   * layout's; absent on a relay stack VM, whose egress has no `/route/` kind, and then an endpoint route is passed over.
   */
  readonly endpointRoutes?: EntryEndpointRoutes;
  /** Attested upstream coordinator (`c8s/attest-lb/v1`); absent on stack VMs or without release keys. */
  readonly attestedUpstreams?: LaneAttestedUpstreams;
  /** `fides-cvm/v1` attested upstreams; present only on an entry with `LANE_FIDES_UPSTREAMS` on. */
  readonly fidesUpstreams?: LaneFidesUpstreams;
  /**
   * An entry's video jobs (`video-jobs.ts`, docs/design/standard-media-at-entry.md section 2.7): the job store behind
   * the bridge and this replica's lease index. Beside `endpointRoutes`; absent on a relay stack VM.
   */
  readonly videos?: LaneVideos;
  /**
   * docs/design/one-address.md: `gray_api` when the request carries a valid mark of the API Worker (`api-arrival.ts`):
   * it reached this VM through Gray's API. Absent for a client's own connection.
   */
  readonly arrival?: "gray_api";
  /**
   * The entry replica's index, 1 to 16, as the boot validated it (entry-role.ts `laneReplicaIndex`, LANE_REPLICA): its
   * rows name it (`tee:<n>`, 0110). Null for an entry without one, whose rows name `tee:single`. Required, so a new
   * constructor that forgets it fails the type check rather than recording `tee:single`.
   */
  readonly entryReplica: EntryReplica | null;
  /** Per-request once-guarded refusal recorder so a request cannot count twice if `serveLane` catches after `record`. */
  readonly refusals?: EntryRefusalRecorder;
}

/** The process's per-isolate tables and load, bounded as the main lane bounds them. */
export interface LaneIsolate {
  tables(max: number): IsolateTables;
  load: IsolateLoad;
  content(maxBytes: number): ContentState;
  identity: { readonly instance: string; readonly startedAt: number };
}

/** The lane's isolate singletons: the same classes and bounds as the main lane's (`index.ts`). */
export function laneIsolate(): LaneIsolate {
  let tables: IsolateTables | null = null;
  let content: ContentState | null = null;
  let identity: { readonly instance: string; readonly startedAt: number } | null = null;
  const load = new IsolateLoad();
  return {
    tables(max) {
      if (tables === null || tables.max !== max) tables = new IsolateTables(max);
      return tables;
    },
    load,
    content(max) {
      if (content === null || content.budget.max !== max) content = new ContentState(max);
      return content;
    },
    get identity() {
      // Workers refuses a random value in the module scope; the first request is the earliest this
      // isolate can name itself, exactly as `gatewayDeps` does (index.ts `isolateIdentity`).
      identity ??= { instance: crypto.randomUUID(), startedAt: Date.now() };
      return identity;
    },
  };
}

/** The region a lane process reports: the CVM's, from configuration (workerd has no `request.cf`). */
export function laneRegion(cfg: Pick<GatewayConfig, "gatewayFallbackRegion">): LocationHint {
  return cfg.gatewayFallbackRegion;
}

/**
 * The lane's dependency set for one request. `state` is the boot's (receipts, credentials,
 * policies, schedulers, registry); `bridge` is the connection to the bridge; `isolate` is the
 * process's tables, load and content state.
 *
 * The sinks the request uses are the returned `GatewayDeps.sinks` (a `RemoteSinks`), and the entry
 * flushes them in `ctx.waitUntil` at request end (`remote/sinks.ts` `flushSinks`). `waitUntil`: the request's own, for
 * the alert lines sent behind it.
 */
export function laneGatewayDeps(request: Request, env: LaneEnv, state: LaneRequestState, isolate: LaneIsolate, egressBinding: Partial<LaneEgressBinding> | undefined, waitUntil: (work: Promise<unknown>) => void): LaneGatewayDeps {
  const cfg = state.cfg;
  const learned = isolate.tables(cfg.isolateTableEntries);
  // The region: workerd has no `request.cf` unless the deployment's front end supplies a cf blob, so in
  // the CVM this is the configured fallback region; when a proxy does supply one, the request's own
  // location wins, which is what the main lane's `gatewayDeps` does (`requestRegion`).
  const region = requestRegion(request.cf as { continent?: string; country?: string; longitude?: string } | undefined, laneRegion(cfg));
  // Per-request x-request-id propagation across gateway/entry -> lane-bridge remote calls.
  // Always mint a fresh lane-generated UUIDv7 and never read untrusted client request headers,
  // so zero customer bytes leave the TEE lane to `lane-bridge`. Run constructors replace this
  // with their canonical lane-minted `newRequestId` via `lane.setRequestId`.
  let activeRequestId: string = newRequestId(Math.floor(state.state.now()));
  const bridge: BridgeClientOptions = {
    ...state.bridge,
    requestId: () => activeRequestId,
  };
  // The process clock: `Date.now` in production, a fixed one in tests. Every bridge call signs its
  // timestamp with it, so a test's fake bridge and the client agree on "now".
  // The registry the snapshot names, refreshed on the request path as well as on the intake routes:
  // a refresh clears every relay the snapshot dropped from every store (§C.2).
  const source = new RemoteSnapshotSource({
    ...bridge,
    now: state.state.now,
    privatePools: cfg.lanePrivatePools === "on",
    // The request path's source: the snapshot cache asks it for the ranking feed (r16).
    ranking: true,
    onSnapshot: (snapshot) => {
      state.state.registry.refresh(snapshot);
      // The endpoint routes of the version the request reads: its attempts find their rows.
      const endpointRows = endpointRowsOfSnapshot(snapshot);
      state.endpointRoutes?.sync(snapshot.version, endpointRows);
      state.attestedUpstreams?.sync?.(snapshot.version, endpointRows);
      state.fidesUpstreams?.syncSnapshot?.(snapshot);
    },
  });
  const sinks = remoteSinks(bridge);
  const deps: GatewayDeps = {
    cfg,
    // The content bucket is present structurally and throws on every call: the lane's snapshots carry
    // no content recipients and `openContent` short-circuits on `deps.lane`, so it must never be reached.
    env: { CONTENT: disabledBucket() },
    snapshots,
    source,
    sinks,
    gate: trustGate(cfg),
    accounts: remoteShardLocator(bridge, cfg.laneBridgeAnswerMarginMs, state.state.bridgeReads),
    keyRevoked: remoteKeyRevoked({ ...bridge, now: state.state.now }),
    shardCounts: learned.shardCounts,
    // The endpoint ops over the bridge, and the roots a failure's rest is filed at (r16); the rests the shards said they
    // hold, which ranking reads, as the main gateway's index.ts wires them.
    endpoints: remoteEndpointLocator(bridge),
    endpointCounts: learned.endpointCounts,
    endpointRoots: remoteEndpointRootLocator(bridge),
    shardRests: learned.shardRests,
    continuation: laneContinuation(),
    // Off: the lane refuses a body carrying a `gtc1_` handle (documents not resolved, M25).
    toolCallIds: undefined,
    // The lane VMs' one record of the model-check tickets used, the only one (the main gateway keeps none): the bridge op
    // `ticket.use` (remote/tickets.ts).
    modelCheckTickets: remoteModelCheckTickets(bridge),
    // Debt mode's switch and breaker reading over the bridge (`debt.mode`): always, since the switch is lane-bridge's and
    // only its answer can say it is on; this VM's own DEBT_MODE and DEBT_MODE_WORKSPACES decide nothing. With the bridge's
    // switch off that is one call per CONFIG_VERSION_CHECK_MS, which asks no replica.
    debtMode: laneDebtModeReader(bridge, cfg, state.state.debtMode),
    clock: Date.now,
    fetch: laneFetch(egressBinding),
    // The lane opens no Gray-sealed credential: a lane route's auth headers come from the relay's store, an endpoint
    // route's key from `lane.endpointCredentials`.
    master: async () => null,
    region,
    // The replica serving the request (0110), from the boot and never from the request: not its cf blob, which a front
    // end may forward and which names the client's region above, nor GATEWAY_FALLBACK_REGION.
    entry: teeEntry(state.entryReplica, ENTRY_INVENTORIES[cfg.deployEnv].tee),
    service: { env: cfg.deployEnv, ...isolate.identity, version: laneServiceVersion(env) },
    load: isolate.load,
    degraded: learned.degraded,
    content: isolate.content(cfg.contentIsolateMaxBytes),
    keyless: null,
    // The lane has no fingerprints to key: `details(record)` (which reads this) is never called for a lane
    // record (the record has no headers or query).
    fingerprintKey: null,
    // TEE lanes never carry the hosted uniform-tariff extension; uniform-tariff pools fail closed here while
    // Stage 1 rate-overlay pools continue running directly inside `workers/gateway`.
    privatePricing: null,
    // A rate-overlay pool's admit names its pool, so a committed pool's request draws its commitment: the shards behind
    // lane-bridge run the settlement policy, and the remote client sends the pool only to a bridge that reads it.
    overlayPoolAdmit: true,
    holdRaise: remoteHoldRaiser(bridge, cfg.laneBridgeAnswerMarginMs, state.state.bridgeReads),
    billedPrefixes: { mode: () => state.state.bridgeReads.billedPrefix, store: state.state.billedPrefixes },
  };
  // The seam's per-request view of the same boot state: the stores and clients the hooks call.
  const lane: LaneDeps = {
    state: state.state,
    // P2c-2: with a KMS lease, an account's auth headers leave the store only while the lease serves (`kms-lease.ts`).
    credentials: gatedUpstreamAuth(state.state.credentials, state.state.kmsLease),
    schedulers: state.state.scheduler,
    policies: state.state.policySource,
    policyAdmission: state.state.policyAdmission,
    timing: state.state.timing,
    stackConfig: state.state.stackConfig,
    // Which endpoint issued a Responses reply, shared with the other lane VMs that admit requests (the entry's replicas).
    continuation: remoteContinuation(bridge),
    alerts: laneAlerts(bridge, waitUntil),
    ...stackTransportOf(env.RELAY, egressBinding),
    ...(state.peers === undefined ? {} : { peers: state.peers }),
    ...endpointRouteDeps(state.endpointRoutes),
    ...(state.attestedUpstreams === undefined ? {} : { attestedUpstreams: state.attestedUpstreams }),
    ...(state.fidesUpstreams === undefined ? {} : { fidesUpstreams: state.fidesUpstreams }),
    ...(state.videos === undefined ? {} : { videos: state.videos }),
    ...(state.arrival === undefined ? {} : { arrival: state.arrival }),
    ...(state.refusals === undefined ? {} : { refusals: state.refusals }),
    setRequestId: (requestId: string) => {
      const clean = sanitizeBridgeRequestId(requestId);
      if (clean !== undefined) activeRequestId = clean;
    },
  };
  return { ...deps, lane };
}

/** The request path's view of an entry's endpoint routes: the keys and each attempt's fetch (none without the table). */
export function endpointRouteDeps(routes: EntryEndpointRoutes | undefined): Pick<LaneDeps, "endpointCredentials" | "endpointFetch"> {
  if (routes === undefined) return {};
  return {
    endpointCredentials: {
      credential: (endpointId, generation, budgetMs) => routes.credential(endpointId, generation, budgetMs),
      commitmentSalt: (endpointId, generation) => routes.commitmentSalt(endpointId, generation),
    },
    endpointFetch: (route) => routes.fetchFor(route),
  };
}

/**
 * The transport of a stack relay's calls (S23): the relay's container on `RELAY` (an `external`
 * service to 10.231.10.3:3000, bound in the stack layout only) and egress's control API on the same
 * `EGRESS` unix socket the vendor calls use (S14). Nothing when `RELAY` is not bound: such a lane
 * attempts no stack route.
 */
export function stackTransportOf(relay: Partial<LaneEgressBinding> | undefined, egress: Partial<LaneEgressBinding> | undefined): { readonly stackTransport?: StackTransport } {
  if (relay === undefined || typeof relay.fetch !== "function" || egress === undefined || typeof egress.fetch !== "function") return {};
  const toRelay = relay.fetch.bind(relay);
  const toEgress = egress.fetch.bind(egress);
  return { stackTransport: { relay: (input, init) => toRelay(input, init), egress: (input, init) => toEgress(input, init) } };
}

/**
 * The continuation locator of a lane request: the gateway's own stores are not the lane's. A lane pins and binds a
 * Responses continuation through `lane.continuation` (one signed bridge call each, `remote/continuation.ts`), so nothing
 * may reach this locator. Throwing here rather than stubbing a promise makes a path that forgot it a test failure, not
 * a silent WAN call.
 */
function laneContinuation() {
  const refuse = (): never => {
    throw new Error("a lane request never reaches the gateway's continuation stores (its record is lane.continuation)");
  };
  return () => ({ lookup: refuse, bind: refuse });
}

/**
 * The bridge's transport: one `external` service in the image (design v2 section D, M23). A build
 * that binds none may use the platform's `fetch` **only** in `local` (a test): everywhere else the
 * process has no other network path, and falling back to global `fetch` would silently open one and
 * send a signed lane call over the internet.
 */
export type LaneBridgeBinding = { readonly fetch: (input: string, init: RequestInit) => Promise<Response> };

/** A lane process started in a deployed environment without a binding it must have (design v2 §D, M23). */
export class LaneMisconfigured extends Error {
  override readonly name = "LaneMisconfigured";
  /** The binding names that are missing, never a value. */
  readonly bindings: readonly string[];

  constructor(bindings: readonly string[]) {
    super(`the lane is missing ${bindings.join(", ")}`);
    this.bindings = bindings;
  }
}

/**
 * The `fetch` a lane bridge call uses: the binding when the deployment bound one; the platform's
 * `fetch` when `deployEnv` is `local`; a throw when a deployed process has neither.
 *
 * The throw is lazy (the returned function throws when called, not when built) so the entry can boot
 * its keyset and answer `lane_misconfigured` instead of failing without an identity; the entry checks
 * the same bindings first (`missingLaneBindings`), so a request never reaches it.
 */
export function bridgeFetch(binding: LaneBridgeBinding | undefined, deployEnv: DeployEnv): (input: string, init: RequestInit) => Promise<Response> {
  if (binding !== undefined && typeof binding.fetch === "function") return (input, init) => binding.fetch(input, init);
  if (deployEnv === "local") return (input, init) => fetch(input, init);
  const error = new LaneMisconfigured(["LANE_BRIDGE"]);
  return () => {
    throw error;
  };
}

/**
 * The bindings a deployed lane must have, as one list (design v2 section D, M23; v3 E1/D18): the
 * bridge service, one egress sidecar service for every vendor request, and the dstack guest agent
 * (entry-8). The seed is checked beside the list because it is a secret, not a binding
 * (`laneBridgeKeySeed`).
 */
export const LANE_REQUIRED_BINDINGS = Object.freeze(["LANE_BRIDGE", "EGRESS", "GUEST_AGENT"] as const);

/**
 * The bindings a deployed lane must have (design v2 section D, M23). `local` may go without them (the
 * tests use an in-process fake bridge); every other environment answers `lane_misconfigured` when one
 * is missing.
 */
export function missingLaneBindings(env: LaneEnv): readonly string[] {
  const missing: string[] = [];
  for (const name of LANE_REQUIRED_BINDINGS) {
    if (!usableBinding(env[name])) missing.push(name);
  }
  // D17: every deployed lane signs its bridge calls with the provisioned lane key (the secret binding
  // LANE_BRIDGE_KEY_SEED, paired with LANE_KEY_ID). A missing or unusable seed is the same fixed
  // misconfiguration, never a boot that falls back to a key the bridge does not know.
  if (laneBridgeKeySeed(env.LANE_BRIDGE_KEY_SEED) === null) missing.push("LANE_BRIDGE_KEY_SEED");
  return missing;
}

function usableBinding(binding: { readonly fetch?: unknown } | undefined): boolean {
  return binding !== undefined && typeof binding.fetch === "function";
}

/**
 * The provisioned lane bridge key seed (D17): the secret binding `LANE_BRIDGE_KEY_SEED`, 32 bytes as
 * 64 lowercase hex characters. Null when it is absent or unusable; the caller decides whether that is
 * a misconfiguration (a deployed lane) or the local fallback (`boot`).
 */
export function laneBridgeKeySeed(value: unknown): Uint8Array | null {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) return null;
  const bytes = lowerHexBytes(value);
  return bytes !== null && bytes.length === 32 ? bytes : null;
}

/** The environment the lane entry reads: the bridge URL, the key id and the vendor bindings. */
export interface LaneEnv extends GatewayEnv {
  /** The bridge's `external` service (`deploy/tee/workerd/lane.capnp`); absent in a test. */
  readonly LANE_BRIDGE?: LaneBridgeBinding;
  /**
   * The provisioned lane bridge key seed (D17): a secret binding of 64 lowercase hex characters, sealed
   * to the boot by dstack's encrypted env. Never a var and never in a config file; `local` may omit it
   * (the test bridge then learns the per-boot key, `boot`).
   */
  readonly LANE_BRIDGE_KEY_SEED?: unknown;
  /** The bridge's base URL (a var). */
  readonly LANE_BRIDGE_URL?: string;
  /** The lane signing key id (a var). */
  readonly LANE_KEY_ID?: string;
  /** The per-boot receipt key id: an optional override; random per boot when unset (D11). */
  readonly LANE_RECEIPT_KEY_ID?: string;
  /** A service binding (or external service) to the dstack guest agent (the attestation route's quotes). */
  readonly GUEST_AGENT?: Fetcher;
  /** The egress sidecar (`deploy/tee/workerd/lane.capnp`): every vendor request goes through it. */
  readonly EGRESS?: Fetcher;
  /**
   * The relay's container (S23): the relay-stack layout's `relay` external service, plain HTTP on its
   * relay_in address (10.231.10.3:3000). Absent in the default layout.
   */
  readonly RELAY?: Fetcher;
  /**
   * P2e (docs/design/relay-no-always-on-host.md §3.1): the supervisor's vault disk, a unix socket on the lane container's
   * own tmpfs (deploy/tee/bin/vault-disk.mjs). Rendered only for a relay stack VM with a KMS lease; absent otherwise.
   */
  readonly LANE_VAULT_DISK?: Fetcher;
  /** TEE image git commit written by `deploy/tee/build.sh` into `/etc/lane/build.env` and rendered by `entrypoint.mjs`. */
  readonly SOURCE_REPO_COMMIT?: unknown;
  /** TEE container image digest rendered by `entrypoint.mjs` from `/etc/lane/build.env`. */
  readonly SOURCE_IMAGE_DIGEST?: unknown;
}

/**
 * Resolves the TEE lane's `service_version` for wide events and failover logs: prefers CF version metadata when bound,
 * then the measured TEE image commit (`SOURCE_REPO_COMMIT`) or digest (`SOURCE_IMAGE_DIGEST`), and falls back to `"tee"`
 * so confidential-lane telemetry never reports the Cloudflare-edge sentinel `"cf"`.
 */
export function laneServiceVersion(env: Pick<LaneEnv, "CF_VERSION_METADATA" | "SOURCE_REPO_COMMIT" | "SOURCE_IMAGE_DIGEST">): string {
  const cfId = env.CF_VERSION_METADATA?.id?.trim();
  if (cfId !== undefined && cfId !== "") return cfId.slice(0, 128);
  if (typeof env.SOURCE_REPO_COMMIT === "string") {
    const commit = env.SOURCE_REPO_COMMIT.trim();
    if (commit !== "") return commit.slice(0, 64);
  }
  if (typeof env.SOURCE_IMAGE_DIGEST === "string") {
    const digest = env.SOURCE_IMAGE_DIGEST.trim();
    if (digest !== "") return digest.slice(0, 128);
  }
  return "tee";
}

/** The egress binding the lane needs, or a boot error naming the missing one. */
export function egressBindingOf(env: LaneEnv): LaneEgressBinding {
  const binding = env.EGRESS;
  if (binding === undefined) throw new Error("the lane needs EGRESS (the egress sidecar's external service)");
  return binding;
}

/** The error a bridge call throws, re-exported so a caller can branch on it without a deep import. */
export { BridgeCallError };
