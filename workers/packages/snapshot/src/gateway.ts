import type { StackRouteClientCoverage } from "./account-clients.ts";
import type { HostEligibility } from "./verified-host.ts";
import { LANE_PROTOCOLS, type LaneEndpoint, type UpstreamAuth } from "@gray/control";
import { modelPublisher, officialFor, trustedHostOf } from "@gray/lane/trusted-hosts";
import type { Protocol } from "@gray/protocol";
import { capabilityWords, type Capabilities } from "./capabilities.ts";
import { ENTRY_ENDPOINT_PROTOCOLS, entryEndpointRoute } from "./endpoint-route.ts";
import { listsRoute } from "./declining.ts";
import { trafficEnds } from "./expiry.ts";
import type { ModelFacts, ModelLimits } from "./facts.ts";
import {
  HOSTED_TOOL_NAMES,
  INPUT_MEDIA_PRICE_KINDS,
  offerKey,
  SERVICE_TIER_NAMES,
  type HostedToolName,
  type InputMediaPriceKind,
  type OfferInputUnitPrices,
  type OfferInputVideoSecondPrices,
  type OfferLongContextTerms,
  type OfferServiceTierTerms,
  type OfferTimeWindow,
  type RouteTag,
  type ServiceTierName,
  type VideoPricingVersion,
} from "./offers.ts";
import type { PrivatePoolOverlay } from "./rate-overlay.ts";
import { assertSnapshotPreferencesLoaded, routeAvailabilityEnforced, snapshotRoutes, stackRouteNamesOnly, stackSupplyObservationAt, type Snapshot, type SnapshotRoute, type SnapshotRouting } from "./snapshot.ts";

/** A recipient record as the gateway reads it (@gray/content `RecipientRecord`). */
export interface GatewayRecipient {
  readonly scope: string;
  readonly day: number;
  readonly generation: number;
  readonly recipient: string;
  readonly sigKeyId: string;
  /** Base64 of the Ed25519 signature. */
  readonly sig: string;
}

/**
 * The snapshot as the gateway's request path reads it: keys by token hash, routes flattened with
 * their quote, each customer workspace's region. The shape is the gateway's `GatewaySnapshot`
 * (workers/gateway/src/snapshot.ts on the gateway line), so a ConfigReplicaDO stub serves its
 * `SnapshotSource` directly (`version()`, `gatewaySnapshot()`), plus two fields the gateway needs
 * from the jobs side: a route's `capacityKey` (the endpoint root and shards its permits come from,
 * one per endpoint, model and protocol as the server keys capacity).
 *
 * `models`: the limits a hold is sized by, of each routed model a source states one for
 * (`Snapshot.modelLimits`), and `largestWindow`, the reference catalog's largest window, which a model no
 * source states limits for is measured against (`Snapshot.largestWindow`). Left empty here, filled by the
 * line that owns it: `ranking` (the endpoint roots' observations). `facts`: what the model listings publish
 * of each routed model (`Snapshot.modelFacts`); it bounds no hold. `contentRecipients`: the content
 * identities' signed recipients by scope (docs/cloudflare-native/content.md 2.6).
 */

/**
 * Which lane a gateway snapshot is for (design v2 section B, module L3): `main` is Gray's public
 * gateway, which never serves a `lane_relay` route; `lane` is the confidential lane inside the CVM,
 * which serves only those, translates nothing and keeps no content.
 */
export type GatewayMode = "main" | "lane";

/** The two modes, in the order their names are declared. */
export const GATEWAY_MODES: readonly GatewayMode[] = ["main", "lane"];

/** Whether `mode` is one of {@link GATEWAY_MODES}. */
export function isGatewayMode(mode: unknown): mode is GatewayMode {
  return mode === "main" || mode === "lane";
}

export interface GatewayKeyRecord {
  readonly keyId: string;
  readonly workspaceId: string;
  readonly userId: string;
  /** The key's holder is a Viewer of its workspace (Viewers cannot use API keys). */
  readonly viewer: boolean;
  readonly revoked: boolean;
  readonly disabled: boolean;
  /** Unix seconds; null: never. */
  readonly expiresAt: number | null;
  /** The models the key may call; empty: every model. */
  readonly models: readonly string[];
  readonly limitMicrousd: number | null;
  readonly limitPeriod: string | null;
  /** The key's routing default as stated (`SnapshotKey.routing`, stored JSON the gateway parses); null: none. */
  readonly routing: string | null;
}

/**
 * The image, audio and unit prices of an offer (provider_offers.rs `OfferMediaTerms`): micro-USD per
 * million image or audio tokens, null where the offer sets none (the text rate applies), and per
 * million billing units keyed by the request's selector (`1024x1024:hd`, `*` the fallback). A route
 * with any unit price bills units, not tokens (the model APIs, docs/cloudflare-native/media.md 2.1).
 */
export interface GatewayMediaTerms {
  readonly imageInput: number | null;
  readonly audioInput: number | null;
  readonly imageOutput: number | null;
  readonly audioOutput: number | null;
  readonly unitPrices: Readonly<Record<string, number>>;
  /** Optional additive input-media surcharges on `open_ai_videos` (micro-USD per image or input second); omitted when unset. */
  readonly inputUnitPrices?: OfferInputUnitPrices;
  /** Optional opt-in video pricing version (`"2.5"` enables strict v2.5 `size<->resolution` & modality matching); omitted on v2.4 offers. */
  readonly pricingVersion?: VideoPricingVersion;
  /** Micro-USD per second of reference video by the output's resolution; omitted when unset. */
  readonly inputVideoSecondPrices?: OfferInputVideoSecondPrices;
  /** How many reference images of a request are free; omitted when unset. */
  readonly inputImagesFree?: number;
}

export interface GatewayLongContextQuote {
  readonly thresholdInputTokens: number;
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number | null;
  readonly cacheWrite: number | null;
  readonly cacheWrite1h: number | null;
}

export interface GatewayServiceTierQuote {
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number | null;
  readonly cacheWrite: number | null;
  readonly cacheWrite1h: number | null;
  readonly longContext?: GatewayLongContextQuote;
}

export interface GatewayTimeWindow {
  readonly utcDays: readonly number[];
  readonly utcStartMinute: number;
  readonly utcEndMinute: number;
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number | null;
  readonly cacheWrite: number | null;
  readonly cacheWrite1h: number | null;
  readonly longContext?: GatewayLongContextQuote;
}

export interface GatewayQuote {
  readonly offerId: string;
  readonly version: number;
  /** Micro-USD per million tokens. */
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number | null;
  readonly cacheWrite: number | null;
  readonly cacheWrite1h: number | null;
  readonly media: GatewayMediaTerms;
  /** Optional long-context tiered token rates; omitted when not configured on the offer. */
  readonly longContext?: GatewayLongContextQuote;
  /** Optional accelerated service-tier rate tables (`fast`, `priority`); omitted when not configured. */
  readonly serviceTiers?: Readonly<Partial<Record<ServiceTierName, GatewayServiceTierQuote>>>;
  /** Optional per-call hosted tool prices (micro-USD per call); omitted when not configured. */
  readonly toolPrices?: Readonly<Partial<Record<HostedToolName, number>>>;
  /** Optional UTC weekly time-of-day token rate windows; omitted when not configured. */
  readonly timeWindows?: readonly GatewayTimeWindow[];
}

/**
 * A lane relay's record as the lane gateway reads it (design v2 section B): the relay it belongs to, the
 * relay's Ed25519 key (it signs policy bundles and the scheduler's answers), and the relay's scheduler with
 * the key that signs the scheduler's answers. It is the snapshot's copy of the endpoint's `lane` record.
 */
interface GatewayLaneRecord {
  readonly relayId: string;
  /** The relay's Ed25519 public key, lowercase hex, 32 bytes. */
  readonly signingPublicKey: string;
}
/** A sealed-credential relay: its scheduler picks the account. */
export interface GatewaySealedLaneRelay extends GatewayLaneRecord {
  readonly schedulerUrl: string;
  /** The scheduler's Ed25519 public key, lowercase hex, 32 bytes. */
  readonly schedulerPublicKey: string;
  readonly mode?: undefined;
}
/** A relay stack (S22): its own software runs in the VM; it may have no scheduler. */
export interface GatewayStackLaneRelay extends GatewayLaneRecord {
  readonly schedulerUrl?: string;
  readonly schedulerPublicKey?: string;
  readonly mode: "stack";
}
export type GatewayLaneRelay = GatewaySealedLaneRelay | GatewayStackLaneRelay;

/**
 * The lane relay a route belongs to, from its endpoint's `lane` record; null for a direct route.
 *
 * `undefined` is treated as null as well: a snapshot a hand-built fixture or an older writer produced may
 * omit the field, and a view that threw on one would leave every route of the snapshot unusable.
 */
export function laneRelayOf(lane: LaneEndpoint | null | undefined): GatewayLaneRelay | null {
  if (lane === null || lane === undefined) return null;
  if (lane.mode === undefined) return { relayId: lane.relay_id, signingPublicKey: lane.signing_public_key, schedulerUrl: lane.scheduler_url, schedulerPublicKey: lane.scheduler_public_key };
  return {
    relayId: lane.relay_id,
    signingPublicKey: lane.signing_public_key,
    ...(lane.scheduler_url === undefined ? {} : { schedulerUrl: lane.scheduler_url }),
    ...(lane.scheduler_public_key === undefined ? {} : { schedulerPublicKey: lane.scheduler_public_key }),
    mode: lane.mode,
  };
}

/** The chat capabilities a route proved in one mode, as the gateway's `capable` reads them. */
export interface GatewayModeCapabilities {
  readonly tools: boolean;
  readonly vision: boolean;
  readonly reasoning: boolean;
  readonly structuredOutput: boolean;
}

/**
 * What the gateway may send a route (inference.rs `RouteCapabilities`): the flat chat capabilities are those the
 * report verified in every mode the route serves; `streamedOnly`, `buffered` and `streamed` say per mode (decision
 * (a) of 2026-10-23): the route serves streamed requests only, and the chat capabilities each mode proved. They are
 * absent in a view of a snapshot stored before them: the flat values then serve both modes, `streamedOnly` false.
 */
export interface GatewayRouteCapabilities extends GatewayModeCapabilities {
  readonly streaming: boolean;
  readonly streamedOnly?: boolean;
  readonly buffered?: GatewayModeCapabilities;
  readonly streamed?: GatewayModeCapabilities;
}

/** One mode's chat capabilities of a route, as the gateway reads them. */
function modeCapabilities(c: Capabilities): GatewayModeCapabilities {
  return { tools: c.tools, vision: c.vision, reasoning: c.reasoning, structuredOutput: c.structured_output };
}

export interface GatewayRouteRecord {
  readonly endpointId: string;
  /**
   * The endpoint's credential generation and configuration fingerprint: with the mapping's model and API, the
   * binding customer traffic is evidence about (traffic_evidence.rs `Binding`), which a rotation or an edit replaces.
   */
  readonly credentialGeneration: number;
  readonly configFingerprint: string;
  readonly name: string;
  readonly baseUrl: string;
  /** The supplier workspace that runs the endpoint. */
  readonly operator: string;
  readonly model: string;
  readonly upstreamModel: string;
  readonly protocol: Protocol;
  readonly url: string;
  /**
   * The trusted-host registry's id of the host `url` reaches (@gray/lane `trustedHostOf`: `official` for an official
   * vendor host, else a specialist host's id), or null for a host on no row or a URL rule A would not compare. Derived
   * from `url` alone when the view is made, never from a name or string a provider states; nothing stores it.
   */
  readonly trustedHostId: string | null;
  /**
   * Whether `url` reaches an official host of the publisher of `model` (@gray/lane `officialFor`, the publisher the
   * model ID's prefix): an official OpenAI host routed for an Anthropic model has `trustedHostId` `official` and this false.
   */
  readonly officialHost: boolean;
  /**
   * `protocol_native`, `bearer`, or the confidential lane's `lane_relay`. A lane route's stored
   * credential is the sentinel `lane:<relay_id>` sealed under the master key (ciphertext); the lane
   * reads its relay from `lane`, never from the credential (D107).
   */
  readonly auth: UpstreamAuth;
  /** base64 of nonce (12 bytes) || AES-256-GCM ciphertext under the master key, the endpoint id as associated data. */
  readonly credential: string;
  readonly capabilities: GatewayRouteCapabilities;
  readonly promptOverheadTokens: number | null;
  readonly outputOverheadTokens: number | null;
  /**
   * The most output a request that states no limit is sent with on this route (its mapping's `max_output_tokens`).
   * Absent: the mapping declares none.
   */
  readonly maxOutputTokens?: number;
  /**
   * The endpoint bills a cache write at the lifetime asked for only: its provider declared it
   * (`cache_ttl_as_requested`) and the cache lifetime check of its current verification passed. Otherwise
   * an Anthropic request is held at the 1-hour cache-write price.
   */
  readonly cacheTtlAsRequested: boolean;
  /** Single Chat Completions output-cap field proved when the route honors only one of the two (Clause 2.4). Absent when both proved or non-Chat. */
  readonly chatCapField?: "max_tokens" | "max_completion_tokens";
  readonly quote: GatewayQuote;
  readonly serviceRegion: string | null;
  /** Unix ms: the earliest of the signed snapshot's, the verification's and the offer's end. */
  readonly expiresAt: number;
  /** The name of the endpoint root and shards this route's permits come from (@gray/snapshot `capacityKey`). */
  readonly capacityKey: string;
  /** The capabilities the endpoint states (its configuration's `capabilities`: `timed_transcripts`, `embedding_base64`, ...), which a model API prefers routes by. */
  readonly claims: readonly string[];
  /** What the route's probe report proved of those claims for its API, as claim words (`catalog::capability_words`). */
  readonly proved: readonly string[];
  /**
   * What the route's current report withdrew after confirming the failure, as claim words, its evidence lasting past
   * the rebuild (`SnapshotRoute.recovering`), and when that evidence ends (`recoveringUntil`, Unix ms), which the next
   * rebuild after it judges: only configs a client keeps read the words. Absent: none.
   */
  readonly recovering?: readonly string[];
  readonly recoveringUntil?: number;
  /** The thinkings of the coding-agent passes of the route's current binding (`SnapshotRoute.codingAgentPasses`). Absent: none. */
  readonly codingAgent?: readonly string[];
  /** ModelTrace's routing weight of the route's binding (`SnapshotRoute.behavioralScore`), which ranking multiplies by. Absent: none (1). */
  readonly behavioralScore?: number;
  /**
   * The relay the route belongs to, for a confidential-lane route (`auth: "lane_relay"`); null for a
   * direct route. A lane route's credential is the sentinel `lane:<relay_id>` sealed under the master
   * key; the lane never opens it and a lane's auth headers come from the relay's credential store,
   * never from this record (design v2 section C.6, D107).
   */
  readonly lane: GatewayLaneRelay | null;
  /** A relay stack's route: until when (Unix ms) it takes traffic (`SnapshotRoute.trafficUntilMs`). Absent: no limit. */
  readonly trafficUntil?: number;
  /** The tag of a route whose supplier workspace has a public handle (`SnapshotRoute.tag`). Absent: an anonymous supplier's route. */
  readonly tag?: RouteTag;
  /** Handle-free opt-in route tier (`SnapshotRoute.tier` / `offer.terms.tier`). Absent for standard untiered routes. */
  readonly tier?: string;
  /**
   * True when live route availability marks this route down (`SnapshotRoute.availabilityDown`, while
   * ROUTE_AVAILABILITY_ENFORCE is on) or its model check holds it (`SnapshotRoute.modelCheckHeld`, always): either way
   * customer traffic skips it and pinned model checks still reach it.
   */
  readonly availabilityDown?: true;
  /**
   * True when live route availability judges the route failing but keeps it serving (`SnapshotRoute.availabilityFailing`
   * without `availabilityDown`), while ROUTE_AVAILABILITY_ENFORCE is on. Routing does not read it; the default price
   * guard does not take its price floor from such a route while a healthy one can anchor it. Absent: not failing, the
   * switch is off, or the snapshot is older than the mark.
   */
  readonly availabilityFailing?: true;
  /**
   * True when the route's model check holds it (`SnapshotRoute.modelCheckHeld`), which also sets `availabilityDown`:
   * it names why a request skipped the route (`model_check_held` rather than `route_availability_down`).
   */
  readonly modelCheckHeld?: true;
  /** Optional diagnostic evidence. Consumers must call stackSupplyObservationAt on each read. */
  readonly stackSupplyObservation?: SnapshotRoute["stackSupplyObservation"];
  /**
   * Since when its relay has declined every request for the model (`SnapshotRoute.decliningSinceMs`): the model
   * listings leave the route out; routing does not read it.
   */
  readonly decliningSinceMs?: number;
  /** Confirmed `@gray/client-apps` application ids admitted on this route; absent allows all clients. */
  readonly acceptedClients?: readonly string[];
  /**
   * Which clients the route may be sent, in the lane mode, on a route of a relay with lists on its accounts
   * (`Snapshot.stackRouteClientCoverage`, which only an entry's key gets). Absent: `acceptedClients` alone.
   */
  readonly clientCoverage?: StackRouteClientCoverage;
  /**
   * `SnapshotRoute.hostEligibility`, on a Bedrock route: the state the gateway's `trustedRoute` reads with its own clock
   * (verified-host.ts `eligibleAt`). Absent: the route serves no request kept to trusted hosts.
   */
  readonly hostEligibility?: HostEligibility;
  /** `SnapshotRoute.reservedFor`: set on a route of `GatewayView.poolRoutes` alone, which `poolRoutesOf` reads. */
  readonly reservedFor?: string;
  /** Gray ops-only marker for an attested upstream; omitted when unset. */
  readonly attestedUpstream?: true;
}

/** A workspace row of the gateway's view (`GatewayView.workspaces`). */
export interface GatewayWorkspace {
  /** The workspace's routing region preference (control_preferences.region, `any` when it stated none). */
  readonly region: string;
  /** Its home region, a Durable Object location hint: where its account root is (@gray/account AdmitInput.home). */
  readonly home: string;
}

/**
 * A model's limits as the gateway's request path reads them (`ModelInfo` in workers/gateway/src/snapshot.ts,
 * model_metadata.rs `ModelLimits`): each unset where no source states it.
 */
export interface GatewayModelLimits {
  readonly window?: number;
  readonly maxOutput?: number;
  readonly longestOutput?: number;
  readonly longContextThreshold?: number;
}

/** `limits` as the gateway reads them: the stated ones, nothing for the rest. */
export function gatewayModelLimits(limits: ModelLimits): GatewayModelLimits {
  return {
    ...(limits.window === null ? {} : { window: limits.window }),
    ...(limits.maxOutput === null ? {} : { maxOutput: limits.maxOutput }),
    ...(limits.longestOutput === null ? {} : { longestOutput: limits.longestOutput }),
    ...(limits.longContextThreshold == null ? {} : { longContextThreshold: limits.longContextThreshold }),
  };
}

export interface GatewayView {
  readonly version: number;
  readonly keys: Readonly<Record<string, GatewayKeyRecord>>;
  /** Sorted workspace IDs whose API keys are frozen (`SnapshotContent.frozenWorkspaces`, Step 2 of P1-091). Absent in Step 1. */
  readonly frozenWorkspaces?: readonly string[];
  readonly routes: readonly GatewayRouteRecord[];
  /**
   * The limits of each routed model a source states one for (`Snapshot.modelLimits`), by model; a model
   * absent is one no source states limits for. Both modes carry every routed model's: the lane holds a
   * request as the main gateway does.
   */
  readonly models: Readonly<Record<string, GatewayModelLimits>>;
  /** The reference catalog's largest context window (`Snapshot.largestWindow`); unset where the snapshot has none. */
  readonly largestWindow?: number;
  /**
   * Each workspace a key of the snapshot belongs to: its routing region preference (`any` without
   * preferences) and its home region (`SnapshotContent.workspaces`), where its account root is.
   */
  readonly workspaces: Readonly<Record<string, GatewayWorkspace>>;
  readonly ranking: null;
  /** The signed content recipients by scope, each scope's by day (content.md 2.6). */
  readonly contentRecipients: Readonly<Record<string, readonly GatewayRecipient[]>>;
  /** When ConfigDO built this version (ms); not part of the gateway's type. */
  readonly builtAt: number;
  /** The operator's translation policy document (`Snapshot.translation`); unset while none is stored. */
  readonly translation?: string;
  /** `off` when the confidential entry does not translate (`Snapshot.entryTranslation`); absent while it does. */
  readonly entryTranslation?: "off";
  /** `off` when unified mixed-protocol utility ranking is rolled back (`Snapshot.entryMixedRanking`); absent while on. */
  readonly entryMixedRanking?: "off";
  /** The replay key, sealed (`Snapshot.replayKey`); unset while none is stored. */
  readonly replayKey?: string;
  /** The (model, API) pairs the enabled endpoints map, verified or not (`Snapshot.mapped`). */
  readonly mapped: readonly { readonly model: string; readonly protocol: Protocol }[];
  /** What Gray knows about each routed model besides its routes, by model (`Snapshot.modelFacts`, facts.ts). */
  readonly facts: Readonly<Record<string, ModelFacts>>;
  /**
   * The lane relays of the routes this view serves, deduplicated by relay id and in relay id order: the
   * lane's registry (`workers/gateway/src/lane/types.ts` `LaneRelayRegistry`). Empty in the main mode and
   * for a snapshot with no lane route.
   */
  readonly laneRelays: readonly GatewayLaneRelay[];
  /** Each workspace's stated routing default, by workspace id (`Snapshot.routingDefaults`; inference.rs `Snapshot.routing_defaults`). */
  readonly routingDefaults: Readonly<Record<string, string>>;
  /** The workspace-limit bucket of each text model (`Snapshot.limitBuckets`); absent from a snapshot before it. */
  readonly limitBuckets?: Readonly<Record<string, string>>;
  /** Whether the snapshot writer loaded workspace preferences and routing defaults cleanly (P0-13). */
  readonly preferencesLoaded?: boolean;
  /** Every reference naming a registered endpoint, published or not (`Snapshot.registered`, routing::registered_refs). */
  readonly registered: readonly string[];
  /** Every registered public handle with its supplier workspace id (`SnapshotContent.handles`). Absent: none registered. */
  readonly handles?: Readonly<Record<string, string>>;
  /**
   * The operator's routing policy as stored and the routed models' reference prices (`SnapshotContent.routing`), in both
   * modes: the lane entry ranks by the same policy as the main gateway. Absent: a snapshot without it (the defaults).
   */
  readonly routing?: SnapshotRouting;
  /**
   * Every route of the snapshot in this view's mode as its (route, supplier) references, with `true` third and the
   * tier name fourth when it has a tier (slot 2 stays `true` for older gateway readers; slot 3 carries the tier name
   * so newer readers check tier-specific opt-in), priced or not and whatever its expiry (inference.rs `layered_over`
   * reads `snapshot.routes` so): what tells a name in a customer's order that still orders something from one whose
   * routes left or whose routes only carry tiers the request did not opt into (routing.rs `Preference::layered`).
   */
  readonly published: readonly (readonly [provider: string, supplier: string, tiered?: true, tier?: string])[];
  /**
   * The (model, API) pairs a `lane_relay` route serves at Gray's confidential VM, each with when the last of them stops
   * serving (ms), by `laneServedKey` (`laneServedOf`): in the main mode only, empty in the lane mode. No route of this
   * view: a `verifiable` request the main gateway leaves nothing is told where verifiable routes are served only when
   * one serves a model it lists on its API (workers/gateway preference.ts `laneServes`).
   */
  readonly laneServed: Readonly<Record<string, number>>;
  /**
   * What the agent setups offer of each `lane_relay` route at Gray's confidential VM (`laneOffersOf`): its price, its
   * capabilities and its output allowance, without the route. In the main mode only, and only when a lane relay route
   * is priced; absent otherwise, and from a writer older than the field (the setups then offer the pairs bare).
   */
  readonly laneOffers?: readonly GatewayLaneOffer[];
  /**
   * Normalized private rate overlays (`SnapshotContent.privatePools`). Omitted (`undefined`)
   * when no rate overlay pools exist.
   */
  readonly privatePools?: readonly PrivatePoolOverlay[];
  /**
   * The routes of `SnapshotContent.poolRoutes` this mode serves (`routeInMode`), each with its `reservedFor`. Read only
   * through `poolRoutesOf`; never part of `routes`, `published`, `mapped`, `laneServed` or `laneOffers`. Absent while none.
   */
  readonly poolRoutes?: readonly GatewayRouteRecord[];
}

/**
 * The routes of `view` reserved for the group `poolId` (`GatewayView.poolRoutes`), in their order: what a request the
 * gateway resolved into that group may be served by besides the public routes. Empty for an empty or unknown id.
 */
export function poolRoutesOf<R extends { readonly reservedFor?: string }>(view: { readonly poolRoutes?: readonly R[] }, poolId: string): R[] {
  if (poolId === "" || view.poolRoutes === undefined) return [];
  return view.poolRoutes.filter((r) => r.reservedFor === poolId);
}

/**
 * One `lane_relay` route as the agent setups offer it at Gray's confidential VM (`laneOffersOf`; inference.rs
 * `Snapshot.lane_offers`): its (model, API), when it stops getting traffic (Unix ms, `laneOffersOf`), its
 * approved quote (the gateway adds its platform fee, as for every route), what the lane serves its requests on and the
 * claim words that comes to, and its output allowance. Gray's checks do not run on a lane relay, so the capabilities
 * are those the lane admits a request on: its endpoint's claims for the API (`laneRouteCapabilities`), streamed and
 * buffered alike. No endpoint, URL, credential or relay: the main gateway never sends to one.
 */
export interface GatewayLaneOffer {
  readonly model: string;
  readonly protocol: Protocol;
  readonly expiresAt: number;
  readonly quote: GatewayQuote;
  readonly streaming: boolean;
  readonly tools: boolean;
  readonly reasoning: boolean;
  /** The claim words of its capabilities (`GatewayRouteRecord.proved` of the lane's route). */
  readonly capabilities: readonly string[];
  readonly outputOverheadTokens: number | null;
  /** The clients the relay's route serves (`GatewayRouteRecord.acceptedClients`, Brief 10 T2.3); absent: every client. */
  readonly acceptedClients?: readonly string[];
}

function gatewayLongContext(lc: OfferLongContextTerms | null | undefined): GatewayLongContextQuote | undefined {
  if (lc == null) return undefined;
  return {
    thresholdInputTokens: lc.threshold_input_tokens,
    input: lc.input_microusd_per_million,
    output: lc.output_microusd_per_million,
    cacheRead: lc.cache_read_microusd_per_million,
    cacheWrite: lc.cache_write_microusd_per_million,
    cacheWrite1h: lc.cache_write_1h_microusd_per_million,
  };
}

function gatewayServiceTiers(tiers: Readonly<Partial<Record<ServiceTierName, OfferServiceTierTerms>>> | null | undefined): Readonly<Partial<Record<ServiceTierName, GatewayServiceTierQuote>>> | undefined {
  if (tiers == null) return undefined;
  const out: Partial<Record<ServiceTierName, GatewayServiceTierQuote>> = {};
  for (const name of SERVICE_TIER_NAMES) {
    const t = tiers[name];
    if (t == null) continue;
    const lc = gatewayLongContext(t.long_context);
    out[name] = {
      input: t.input_microusd_per_million,
      output: t.output_microusd_per_million,
      cacheRead: t.cache_read_microusd_per_million,
      cacheWrite: t.cache_write_microusd_per_million,
      cacheWrite1h: t.cache_write_1h_microusd_per_million,
      ...(lc === undefined ? {} : { longContext: lc }),
    };
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function gatewayToolPrices(prices: Readonly<Partial<Record<HostedToolName, number>>> | null | undefined): Readonly<Partial<Record<HostedToolName, number>>> | undefined {
  if (prices == null) return undefined;
  const out: Partial<Record<HostedToolName, number>> = {};
  for (const name of HOSTED_TOOL_NAMES) {
    const p = prices[name];
    if (p != null) out[name] = p;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function gatewayTimeWindows(windows: readonly OfferTimeWindow[] | null | undefined): readonly GatewayTimeWindow[] | undefined {
  if (windows == null || windows.length === 0) return undefined;
  return windows.map((w) => {
    const lc = gatewayLongContext(w.long_context);
    return {
      utcDays: [...w.utc_days],
      utcStartMinute: w.utc_start_minute,
      utcEndMinute: w.utc_end_minute,
      input: w.input_microusd_per_million,
      output: w.output_microusd_per_million,
      cacheRead: w.cache_read_microusd_per_million,
      cacheWrite: w.cache_write_microusd_per_million,
      cacheWrite1h: w.cache_write_1h_microusd_per_million,
      ...(lc === undefined ? {} : { longContext: lc }),
    };
  });
}

function gatewayInputUnitPrices(prices: OfferInputUnitPrices | null | undefined): OfferInputUnitPrices | undefined {
  if (prices == null) return undefined;
  const out: Partial<Record<InputMediaPriceKind, number>> = {};
  for (const name of INPUT_MEDIA_PRICE_KINDS) {
    const p = prices[name];
    if (p != null) out[name] = p;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/**
 * The opt-in tier of a route (for example `"fast"` or `"priority"`), read independently of any supplier handle or
 * `RouteTag`: prefers the handle-free `tier` field, then `offer.terms.tier` (for pre-upgrade persisted snapshots),
 * then legacy `tag.tier`. Returns `null` for standard untiered routes.
 */
export function routeTierOf(route: {
  readonly tier?: string | null;
  readonly offer?: { readonly terms: { readonly tier?: string | null } } | null;
  readonly tag?: { readonly tier: string | null } | null;
}): string | null {
  return route.tier ?? route.offer?.terms.tier ?? route.tag?.tier ?? null;
}

function routeRecord(r: SnapshotRoute, enforceAvailability = true, builtAt?: number): GatewayRouteRecord | null {
  // A route without an approved price serves only non-production fixtures in the server
  // (inference.rs UNQUOTED_CONCURRENCY); the gateway prices every route from its quote.
  const offer = r.offer;
  if (offer === null) return null;
  const t = offer.terms;
  const tier = routeTierOf(r);
  const expiresAt = Math.min(r.expires, offer.eligible_until) * 1000;
  const observation = builtAt !== undefined && r.reservedFor === undefined && r.config.lane?.mode === "stack" && r.stackSupplyObservation
    ? stackSupplyObservationAt(r.stackSupplyObservation, builtAt, Math.min(expiresAt, r.trafficUntilMs ?? Infinity))
    : undefined;
  return {
    endpointId: r.endpointId,
    credentialGeneration: r.credentialGeneration,
    configFingerprint: r.configFingerprint,
    name: r.config.name,
    baseUrl: r.config.base_url,
    operator: r.workspaceId,
    model: r.mapping.requested_model,
    upstreamModel: r.mapping.upstream_model,
    protocol: r.mapping.protocol,
    url: r.url,
    trustedHostId: trustedHostOf(r.url)?.hostId ?? null,
    officialHost: officialFor(modelPublisher(r.mapping.requested_model) ?? "", r.url),
    auth: r.config.auth,
    credential: r.credential,
    capabilities: {
      streaming: r.capabilities.streaming,
      ...modeCapabilities(r.capabilities.chat),
      // A snapshot stored before the modes has none: the flat values serve both modes.
      ...(r.capabilities.modes === undefined
        ? {}
        : { streamedOnly: r.capabilities.streamedOnly === true, buffered: modeCapabilities(r.capabilities.modes.buffered), streamed: modeCapabilities(r.capabilities.modes.streamed) }),
    },
    promptOverheadTokens: r.config.prompt_overhead_tokens,
    outputOverheadTokens: r.config.output_overhead_tokens,
    ...(r.mapping.max_output_tokens === undefined ? {} : { maxOutputTokens: r.mapping.max_output_tokens }),
    // Declared, and confirmed by the cache lifetime check of the current verification (inference.rs
    // `bills_ttl_as_requested`): a route whose check failed still serves, held at the 1-hour write price.
    cacheTtlAsRequested: r.config.cache_ttl_as_requested && r.capabilities.cacheTtl,
    ...(r.capabilities.chatCapField === undefined ? {} : { chatCapField: r.capabilities.chatCapField }),
    quote: {
      offerId: offer.offer_id,
      version: offer.version,
      input: t.input_microusd_per_million,
      output: t.output_microusd_per_million,
      cacheRead: t.cache_read_microusd_per_million,
      cacheWrite: t.cache_write_microusd_per_million,
      cacheWrite1h: t.cache_write_1h_microusd_per_million,
      media: {
        imageInput: t.media.image_input_microusd_per_million,
        audioInput: t.media.audio_input_microusd_per_million,
        imageOutput: t.media.image_output_microusd_per_million,
        audioOutput: t.media.audio_output_microusd_per_million,
        unitPrices: { ...t.media.unit_prices },
        ...((ip) => (ip === undefined ? {} : { inputUnitPrices: ip }))(gatewayInputUnitPrices(t.media.input_unit_prices)),
        ...(t.media.pricing_version === "2.5" ? { pricingVersion: "2.5" as const } : {}),
        ...(t.media.input_video_second_prices == null ? {} : { inputVideoSecondPrices: { ...t.media.input_video_second_prices } }),
        ...(t.media.input_images_free == null ? {} : { inputImagesFree: t.media.input_images_free }),
      },
      ...((lc) => (lc === undefined ? {} : { longContext: lc }))(gatewayLongContext(t.long_context)),
      ...((st) => (st === undefined ? {} : { serviceTiers: st }))(gatewayServiceTiers(t.service_tiers)),
      ...((tp) => (tp === undefined ? {} : { toolPrices: tp }))(gatewayToolPrices(t.tool_prices)),
      ...((tw) => (tw === undefined ? {} : { timeWindows: tw }))(gatewayTimeWindows(t.time_windows)),
    },
    serviceRegion: t.service_region,
    // The server drops a quote past its eligibility (inference.rs `quote`: eligible_until > now).
    expiresAt,
    capacityKey: r.capacityKey,
    claims: [...r.config.capabilities],
    proved: capabilityWords(r.capabilities.chat),
    ...(r.recovering == null ? {} : { recovering: [...r.recovering.words], recoveringUntil: r.recovering.untilMs }),
    ...(r.codingAgentPasses === undefined || r.codingAgentPasses.length === 0 ? {} : { codingAgent: [...r.codingAgentPasses] }),
    ...(r.behavioralScore === null ? {} : { behavioralScore: r.behavioralScore }),
    lane: laneRelayOf(r.config.lane),
    ...(r.trafficUntilMs === undefined ? {} : { trafficUntil: r.trafficUntilMs }),
    ...(observation ? { stackSupplyObservation: observation } : {}),
    ...(tier === null ? {} : { tier }),
    // A model check's hold rides the availability flag so every customer path that skips a down route (native,
    // translated, listings) skips a held one too, with no second filter to keep in step. It does not wait for
    // ROUTE_AVAILABILITY_ENFORCE: that switch gates live-traffic availability, a heuristic still in rollout, while an
    // adverse model check is a confirmed finding (2026-12-15).
    ...((enforceAvailability && r.availabilityDown === true) || r.modelCheckHeld === true ? { availabilityDown: true as const } : {}),
    ...(enforceAvailability && r.availabilityFailing === true && r.availabilityDown !== true ? { availabilityFailing: true as const } : {}),
    ...(r.modelCheckHeld === true ? { modelCheckHeld: true as const } : {}),
    ...(r.decliningSinceMs === undefined ? {} : { decliningSinceMs: r.decliningSinceMs }),
    ...(r.acceptedClients === undefined || r.acceptedClients.length === 0 ? {} : { acceptedClients: [...r.acceptedClients] }),
    ...(r.hostEligibility === undefined ? {} : { hostEligibility: r.hostEligibility }),
    ...(r.reservedFor === undefined ? {} : { reservedFor: r.reservedFor }),
    ...(r.config.attested_upstream === true ? { attestedUpstream: true as const } : {}),
  };
}

/**
 * Whether a route of `snapshot` belongs to the lane whose mode is `mode`. The main mode: every route but a
 * `lane_relay` one, so Gray's public gateway never sends to a relay (design v2 section B). The lane mode: every
 * `lane_relay` route, and the endpoint routes the lane's entry serves (docs/design/lane-provider-routes.md section 2,
 * `entryEndpointRoute`: `bearer` or `protocol_native` on one of ENTRY_ENDPOINT_PROTOCOLS, a base URL egress's
 * `/route/` kind carries). An endpoint route is in both modes: the `api` address keeps serving it.
 *
 * Which routes are confidential is not this: the catalog marks `lane_relay` routes alone (gray-jobs src/catalog.ts
 * `catalogRoutes`), since the provider of an endpoint route reads every request it is sent.
 */
export function routeInMode(r: SnapshotRoute, mode: GatewayMode): boolean {
  if (r.config.auth === "lane_relay") return mode === "lane";
  if (r.config.attested_upstream === true) {
    return mode === "lane" && entryEndpointRoute({ auth: r.config.auth, protocol: r.mapping.protocol, baseUrl: r.config.base_url, url: r.url });
  }
  return mode === "main" || entryEndpointRoute({ auth: r.config.auth, protocol: r.mapping.protocol, baseUrl: r.config.base_url, url: r.url });
}

/** A (model, API) pair's key in `GatewayView.laneServed`. */
export function laneServedKey(model: string, protocol: Protocol): string {
  return `${model}\u0000${protocol}`;
}

/**
 * The (model, API) pairs the `lane_relay` routes of `snapshot` serve at Gray's confidential VM, by `laneServedKey`, each
 * with when the last of them stops getting traffic (ms): a route the lane routes (priced, on an API the lane serves,
 * `LANE_PROTOCOLS`) until its `GatewayRouteRecord.expiresAt` or its traffic limit, whichever is first (expiry.ts
 * `trafficEnds`, the rule the lane's own routing and lists read); one that only names its relay never gets any and is
 * left out, and so is one its model check holds (`modelCheckHeld`), whose requests the entry refuses whatever
 * ROUTE_AVAILABILITY_ENFORCE says. These are the verifiable routes (the `verifiable` preference); the main view carries
 * the pairs alone, never the routes (inference.rs `Snapshot.lane_served`).
 */
export function laneServedOf(snapshot: Pick<Snapshot, "routes" | "streamedOnlyRoutes" | "routeAvailabilityEnforce">): Record<string, number> {
  const enforceAvailability = routeAvailabilityEnforced(snapshot);
  const served: Record<string, number> = {};
  for (const r of snapshotRoutes(snapshot)) {
    if (r.config.auth !== "lane_relay" || r.offer === null || !LANE_PROTOCOLS.includes(r.mapping.protocol) || stackRouteNamesOnly(r) || r.modelCheckHeld === true || (enforceAvailability && r.availabilityDown === true)) continue;
    const key = laneServedKey(r.mapping.requested_model, r.mapping.protocol);
    served[key] = Math.max(served[key] ?? 0, trafficEnds(Math.min(r.expires, r.offer.eligible_until) * 1000, r.trafficUntilMs));
  }
  return served;
}

/**
 * The `lane_relay` routes of `snapshot` as the agent setups offer them (`GatewayView.laneOffers`), those `laneServedOf`
 * counts (priced, on an API the lane serves), in the snapshot's route order: each as the lane's own view records it
 * (`routeRecord`), its price, capabilities and output allowance alone, offered until it stops getting traffic
 * (`expiresAt`: expiry.ts `trafficEnds`). A listing, read by the setup catalog alone: a route whose relay declines every
 * request for its model is not offered (`listsRoute`), as `/v1/models` does not list it (2026-12-14: opencode.json
 * offered 28 models where `/v1/models` listed 20).
 */
export function laneOffersOf(snapshot: Pick<Snapshot, "routes" | "streamedOnlyRoutes" | "routeAvailabilityEnforce">): GatewayLaneOffer[] {
  const enforceAvailability = routeAvailabilityEnforced(snapshot);
  const offers: GatewayLaneOffer[] = [];
  for (const r of snapshotRoutes(snapshot)) {
    if (r.config.auth !== "lane_relay" || !LANE_PROTOCOLS.includes(r.mapping.protocol) || stackRouteNamesOnly(r) || r.modelCheckHeld === true || (enforceAvailability && r.availabilityDown === true) || !listsRoute(r) || routeTierOf(r) !== null) continue;
    const record = routeRecord(r, enforceAvailability);
    if (record === null) continue;
    offers.push({
      model: record.model,
      protocol: record.protocol,
      expiresAt: trafficEnds(record.expiresAt, r.trafficUntilMs),
      quote: record.quote,
      streaming: record.capabilities.streaming,
      tools: record.capabilities.tools,
      reasoning: record.capabilities.reasoning,
      capabilities: record.proved,
      outputOverheadTokens: record.outputOverheadTokens,
      ...(record.acceptedClients === undefined ? {} : { acceptedClients: [...record.acceptedClients] }),
    });
  }
  return offers;
}

/**
 * The gateway's view of `snapshot` for `mode` (design v2 sections B and E, module L3).
 *
 * `main`: every route except a confidential-lane one, so Gray's public gateway never sends to a relay. Its
 * `mapped` list drops the lane endpoints' mappings too: a model that only a lane relay maps is not a model
 * the main lane knows (its request is a 404 there, not a 503).
 *
 * `lane`: the lane's routes (`routeInMode`: the lane relays' and the endpoint routes its entry serves);
 * `translation` unset (the entry's translations follow its own rule, `entryTranslationTargets`, never an operator's
 * policy); `contentRecipients` empty (the lane captures no
 * content); `mapped` the lane relays' mappings and the direct mappings on a protocol the entry speaks (the lane answers
 * 503 for a known model with no live route). A pair carries no base URL, so a direct pair is kept by its
 * protocol alone: a model only an endpoint the entry cannot carry maps answers 503 there rather than 404. Every other
 * field is a normal snapshot's: `keys` authenticate the customer, `workspaces` carry the region preference.
 *
 * The lane mode's invariants are asserted by {@link assertLaneView}: a lane view carrying a route its entry does not
 * serve, a translation policy or content recipients is a boot error, not a runtime surprise.
 */
export function gatewayView(snapshot: Snapshot, mode: GatewayMode = "main"): GatewayView {
  assertSnapshotPreferencesLoaded(snapshot);
  const keys: Record<string, GatewayKeyRecord> = {};
  for (const k of snapshot.keys) {
    keys[k.tokenHash] = {
      keyId: k.keyId,
      workspaceId: k.workspaceId,
      userId: k.userId,
      viewer: k.role === "viewer",
      revoked: k.revoked,
      disabled: k.disabled,
      expiresAt: k.expiresAt,
      models: k.models,
      limitMicrousd: k.limitMicrousd,
      limitPeriod: k.limitPeriod,
      routing: k.routing ?? null,
    };
  }
  const enforceAvailability = routeAvailabilityEnforced(snapshot);
  const routes: GatewayRouteRecord[] = [];
  const published: (readonly [string, string, true?, string?])[] = [];
  // The routes that serve streamed requests only too: this gateway serves them in that mode alone.
  for (const r of snapshotRoutes(snapshot)) {
    if (!routeInMode(r, mode)) continue;
    const tier = routeTierOf(r);
    published.push(tier === null ? [r.providerRef, r.supplierRef] : [r.providerRef, r.supplierRef, true, tier]);
    const record = routeRecord(r, enforceAvailability, snapshot.builtAt);
    if (record !== null) routes.push(record);
  }
  // A snapshot stored before the defaults and the references travelled with it has none.
  const routingDefaults: Record<string, string> = {};
  for (const d of snapshot.routingDefaults ?? []) routingDefaults[d.workspaceId] = d.routing;
  const regions = new Map(snapshot.preferences.map((p) => [p.workspaceId, p.region]));
  const workspaces: Record<string, GatewayWorkspace> = {};
  // A snapshot stored before the workspace rows travelled with it (ConfigDO's, until its next rebuild) has none.
  for (const w of snapshot.workspaces ?? []) workspaces[w.workspaceId] = { region: regions.get(w.workspaceId) ?? "any", home: w.home };
  // A snapshot stored before the policy travelled with it has no field: none stored. The lane reads no operator
  // policy: its entry translates by its own rule onto endpoint routes alone (endpoint-route.ts `entryTranslationTargets`),
  // which `entryTranslation` turns off.
  const translation = mode === "lane" ? null : (snapshot.translation ?? null);
  const replayKey = snapshot.replayKey ?? null;
  // A snapshot stored before the pairs travelled with it has none. A lane mode view keeps the pairs a lane
  // endpoint maps and the direct ones on a protocol the entry speaks; the main mode keeps only those no lane
  // endpoint maps. A pair both kinds map appears twice in the snapshot (once per kind), so the view keeps one
  // entry per pair.
  const mapped: { readonly model: string; readonly protocol: Protocol }[] = [];
  const seenPairs = new Set<string>();
  for (const m of snapshot.mapped ?? []) {
    const isLane = m.lane === true;
    if (mode === "lane" ? !isLane && !ENTRY_ENDPOINT_PROTOCOLS.includes(m.protocol) : isLane) continue;
    const key = `${m.model}\u0000${m.protocol}`;
    if (seenPairs.has(key)) continue;
    seenPairs.add(key);
    mapped.push({ model: m.model, protocol: m.protocol });
  }
  const contentRecipients: Record<string, GatewayRecipient[]> = {};
  // A snapshot stored before recipients travelled with it has none. The lane keeps no content, so it reads none.
  if (mode === "main") {
    for (const r of snapshot.contentRecipients ?? []) {
      (contentRecipients[r.scope] ??= []).push({ scope: r.scope, day: r.day, generation: r.generation, recipient: r.recipient, sigKeyId: r.sigKeyId, sig: r.signature });
    }
  }
  // A snapshot stored before the facts and the limits travelled with it has none.
  const facts: Record<string, ModelFacts> = {};
  for (const { model, ...rest } of snapshot.modelFacts ?? []) facts[model] = rest;
  const models: Record<string, GatewayModelLimits> = {};
  for (const { model, ...limits } of snapshot.modelLimits ?? []) models[model] = gatewayModelLimits(limits);
  const frozenWorkspaces = Array.isArray(snapshot.frozenWorkspaces)
    ? [...new Set(snapshot.frozenWorkspaces.filter((w): w is string => typeof w === "string" && w.length > 0))].sort()
    : [];
  return {
    version: snapshot.version,
    keys,
    ...(frozenWorkspaces.length === 0 ? {} : { frozenWorkspaces }),
    routes: withClientCoverage(routes, snapshot, mode),
    models,
    ...(snapshot.largestWindow === undefined ? {} : { largestWindow: snapshot.largestWindow }),
    workspaces,
    ranking: null,
    contentRecipients,
    builtAt: snapshot.builtAt,
    ...(translation === null ? {} : { translation }),
    ...(snapshot.entryTranslation === "off" ? { entryTranslation: "off" as const } : {}),
    ...(snapshot.entryMixedRanking === "off" ? { entryMixedRanking: "off" as const } : {}),
    ...(replayKey === null ? {} : { replayKey }),
    mapped,
    facts,
    laneRelays: mode === "lane" ? dedupedLaneRelays(routes.map((r) => r.lane)) : [],
    routingDefaults,
    ...(snapshot.limitBuckets === undefined ? {} : { limitBuckets: snapshot.limitBuckets }),
    ...(snapshot.preferencesLoaded === undefined ? {} : { preferencesLoaded: snapshot.preferencesLoaded }),
    registered: snapshot.registered ?? [],
    published,
    // A snapshot stored before the policy travelled with it has none: the defaults.
    ...(snapshot.routing === undefined ? {} : { routing: snapshot.routing }),
    laneServed: mode === "main" ? laneServedOf(snapshot) : {},
    ...((offers) => (offers.length === 0 ? {} : { laneOffers: offers }))(mode === "main" ? laneOffersOf(snapshot) : []),
    ...(snapshot.privatePools === undefined || snapshot.privatePools.length === 0 ? {} : { privatePools: snapshot.privatePools }),
    ...((pool) => (pool.length === 0 ? {} : { poolRoutes: withClientCoverage(pool, snapshot, mode) }))(poolRouteRecords(snapshot, mode, enforceAvailability)),
  };
}

/**
 * The reserved routes of `snapshot` this mode serves, as records (`GatewayView.poolRoutes`). A route without
 * `reservedFor` here is a writer fault and is dropped, as is a priced-less one (`routeRecord`).
 */
function poolRouteRecords(snapshot: Pick<Snapshot, "poolRoutes">, mode: GatewayMode, enforceAvailability: boolean): GatewayRouteRecord[] {
  const out: GatewayRouteRecord[] = [];
  for (const r of snapshot.poolRoutes ?? []) {
    if (typeof r.reservedFor !== "string" || r.reservedFor === "" || !routeInMode(r, mode)) continue;
    const record = routeRecord(r, enforceAvailability);
    if (record !== null) out.push(record);
  }
  return out;
}

/** No client: a route of a relay with lists on its accounts that the coverage does not name. */
const NO_CLIENT_COVERAGE: StackRouteClientCoverage = Object.freeze({ live: { open: false, clients: [] }, unupgradedAdmits: { open: false, clients: [] } });

/** The lane mode's `routes` with the clients their relays' accounts take; a relay `relaysWithPolicy` does not name is as before. */
function withClientCoverage(routes: GatewayRouteRecord[], snapshot: Pick<Snapshot, "stackRouteClientCoverage">, mode: GatewayMode): GatewayRouteRecord[] {
  const coverage = snapshot.stackRouteClientCoverage;
  if (mode !== "lane" || coverage === undefined) return routes;
  const relays = new Set(coverage.relaysWithPolicy);
  return routes.map((r) => {
    if (r.lane === undefined || r.lane === null || r.lane.mode !== "stack" || !relays.has(r.lane.relayId)) return r;
    const key = offerKey(r.endpointId, r.model, r.protocol);
    return { ...r, clientCoverage: Object.hasOwn(coverage.routes, key) ? coverage.routes[key]! : NO_CLIENT_COVERAGE };
  });
}

/** Whether two records of one relay id are the same lane record (D13). */
function sameLaneRelay(a: GatewayLaneRelay, b: GatewayLaneRelay): boolean {
  return a.signingPublicKey === b.signingPublicKey && a.schedulerUrl === b.schedulerUrl && a.schedulerPublicKey === b.schedulerPublicKey && a.mode === b.mode;
}

/**
 * The lane relays of a snapshot, one per relay id, in relay id order (D8).
 *
 * This is the one place a relay registry is computed: the gateway's `laneRelaysOf` (the CVM's
 * registry) and `GatewayView.laneRelays` both call it. Two records for one relay id that differ mean
 * the snapshot is inconsistent; the relay is **dropped** from the result and an error line names it,
 * so the rest of the snapshot is still served. The first record wins only when every record for that
 * id is identical.
 */
export function dedupedLaneRelays(relays: readonly (GatewayLaneRelay | null | undefined)[]): GatewayLaneRelay[] {
  const byId = new Map<string, GatewayLaneRelay>();
  const conflicted = new Set<string>();
  for (const relay of relays) {
    if (relay === null || relay === undefined || conflicted.has(relay.relayId)) continue;
    const existing = byId.get(relay.relayId);
    if (existing === undefined) {
      byId.set(relay.relayId, relay);
      continue;
    }
    if (sameLaneRelay(existing, relay)) continue;
    byId.delete(relay.relayId);
    conflicted.add(relay.relayId);
    console.error(JSON.stringify({ level: "error", event: "lane_relay_inconsistent", relay_id: relay.relayId }));
  }
  return [...byId.values()].sort((a, b) => (a.relayId < b.relayId ? -1 : a.relayId > b.relayId ? 1 : 0));
}

/** Why a lane view is not one the lane may serve (`assertLaneView`'s cases). */
export class LaneViewError extends Error {
  constructor(what: string) {
    super(what);
    this.name = "LaneViewError";
  }
}

/**
 * `assert_lane_view`: the lane snapshot's invariants (design v2 section B): every route is a `lane_relay`
 * route or an endpoint route the entry serves (`entryEndpointRoute`, docs/design/lane-provider-routes.md section
 * 2), it carries no operator translation policy (the entry translates by its own rule, `entryTranslationTargets`), no
 * content recipient travels, and every lane relay's route carries its relay record.
 * A violation is a boot error: the lane must fail closed rather than serve a route its egress cannot carry, or
 * one whose relay it does not know.
 *
 * This is a hand-built view's assertion; the CVM maps the raw snapshot with `mapSnapshot`, whose
 * `assertLaneSnapshot` does not read the lane record. A `lane_relay` route without one stays in that
 * view and the lane's request path passes it over as unusable, with no scheduler or upstream asked
 * (D107, `relayOf`).
 */
export function assertLaneView(view: GatewayView): void {
  if (view.translation !== undefined) throw new LaneViewError("a lane snapshot carries no translation policy");
  if (Object.keys(view.contentRecipients).length > 0) throw new LaneViewError("a lane snapshot carries no content recipients");
  for (const r of view.routes) {
    if (r.auth !== "lane_relay") {
      if (!entryEndpointRoute(r)) throw new LaneViewError(`a lane snapshot carries no ${r.auth} route its entry does not serve (endpoint ${r.endpointId})`);
      continue;
    }
    if (r.lane === null) throw new LaneViewError(`a lane route without its relay record (endpoint ${r.endpointId})`);
  }
}
