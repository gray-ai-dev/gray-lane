import { LANE_SNAPSHOT_KV_READ_MS } from "@gray/lane-wire";
import { retryOnceIfRetryable, type GatewayConfig, type LocationHint } from "@gray/config/gateway";
import { emitStructuredLog } from "@gray/config/wide-log";
import { REFERENCE_LARGEST_WINDOW } from "@gray/holds";
import type { Protocol } from "@gray/protocol";
import type { StackRouteClientCoverage } from "@gray/snapshot";
import { type AgeJudgement, type CheckTimers, type CurrentAnswer, type GatewayLaneOffer, type GatewayLaneRelay, type GatewayLongContextQuote, type GatewayMode, type GatewayRecipient, type GatewayServiceTierQuote, type GatewayTimeWindow, type HostedToolName, type ModelFacts, type OfferInputUnitPrices, type OfferInputVideoSecondPrices, type PrivatePoolOverlay, type ServiceTierName, SNAPSHOT_SOURCES, STORED_SNAPSHOT_KEY, type Snapshot, type SnapshotAlert, type VideoPricingVersion, WithinTimeout, assertSnapshotPreferencesLoaded, confirmedAtOf, currentFor, gatewayView, readStoredSnapshot, replicaNames, routeServes, routeTakesTraffic, stackRouteNamesOnly, snapshotAlertKey, within, type HostEligibility } from "@gray/snapshot";

// The age rule lives in `@gray/snapshot` so the bridge's `snapshot.current` and the CVM's sources
// judge an answer by the same function (bridge-3); the gateway's own importers keep the old names.
export { confirmedAtOf, currentFor, routeServes, type AgeJudgement };
export type { GatewayRecipient, GatewayTimeWindow };

/** A published name can support model resolution without being an offer. */
export function namesOnly(route: Pick<RouteRecord, "trafficUntil">): boolean {
  return stackRouteNamesOnly(route.trafficUntil === undefined ? {} : { trafficUntilMs: route.trafficUntil });
}

/**
 * Whether `route` may get traffic at `nowMs` (@gray/snapshot `routeTakesTraffic`, the one rule): it serves and its
 * traffic limit has not passed. What routing sends to and what the model lists list.
 */
export function takesTraffic(route: { readonly expiresAt: number; readonly trafficUntil?: number; readonly availabilityDown?: boolean }, nowMs: number): boolean {
  return route.availabilityDown !== true && routeTakesTraffic(route.expiresAt, route.trafficUntil, nowMs);
}
import { gatewayNow } from "./clock.ts";
import type { GatewayEnv } from "./env.ts";
import type { FeedAnswer, FeedHave, GatewayRouting, RankingConfig, RouteTag } from "@gray/routing";
import { endpointSettings, rankingConfigOf } from "@gray/endpoint";
import { RankingBase } from "./ranking-base.ts";
import { gatewayRoutingOf } from "./routing-policy.ts";
import { rankingCheckPoint } from "./ranking-points.ts";

/**
 * The key and route snapshot the gateway reads on the request path (docs/cloudflare-native.md 4.1):
 * written by ConfigDO, copied by each region's ConfigReplicaDO, cached per isolate by version. The
 * snapshot only finds a key's workspace and the routes of a model: every decision that moves money
 * or capacity is made in a Durable Object (section 2.3, rule 2), so a snapshot a few seconds old is
 * safe. A revoked key is refused by its account shard whatever the snapshot says.
 *
 * Regional ConfigReplicaDO copies are bound from gray-jobs by `script_name`, and the ConfigDO
 * fallback goes through gray-jobs' narrow `GatewayConfigEntrypoint` (`GATEWAY_CONFIG`, GW-33):
 * `ReplicaSource` asks them and maps their snapshot (@gray/snapshot `Snapshot`) onto the gateway's
 * shape. Tests publish to a `LocalSnapshotSource`.
 */

/** An API key as the snapshot holds it, under the lowercase hex SHA-256 of its token. */
export interface KeyRecord {
  readonly keyId: string;
  readonly workspaceId: string;
  readonly userId: string;
  /** The key's owner has the Viewer role in its workspace (Viewers cannot use API keys). */
  readonly viewer: boolean;
  readonly revoked: boolean;
  readonly disabled: boolean;
  /** Unix seconds; null: never. */
  readonly expiresAt: number | null;
  /** The models the key may call; empty: every model. */
  readonly models: readonly string[];
  /** The key's spend limit as its record states it, for the refusal's wording; the account shard enforces it. */
  readonly limitMicrousd: number | null;
  readonly limitPeriod: string | null;
  /**
   * The key's routing default as stated (inference.rs `GatewayAuthRecord.routing`), which the request's own
   * preference is layered over (preference.ts `layeredOver`); absent or null: none.
   */
  readonly routing?: string | null;
}

/**
 * A quote's image, audio and unit prices (provider_offers.rs `OfferMediaTerms`; @gray/snapshot
 * `GatewayMediaTerms`): micro-USD per million image or audio tokens, null where unset (the text rate
 * applies), and per million billing units by request selector, `*` the fallback. A route whose price
 * for a request has a unit price bills units (money.ts `customerRateOf`).
 */
export interface MediaTerms {
  readonly imageInput: number | null;
  readonly audioInput: number | null;
  readonly imageOutput: number | null;
  readonly audioOutput: number | null;
  readonly unitPrices: Readonly<Record<string, number>>;
  readonly inputUnitPrices?: OfferInputUnitPrices;
  readonly pricingVersion?: VideoPricingVersion;
  readonly inputVideoSecondPrices?: OfferInputVideoSecondPrices;
  readonly inputImagesFree?: number;
}

/** No image, audio or unit price: a text offer. */
export const NO_MEDIA_TERMS: MediaTerms = { imageInput: null, audioInput: null, imageOutput: null, audioOutput: null, unitPrices: {} };

/**
 * Whether video offer media terms declare Video Protocol v2.5 pricing features (`pricingVersion: "2.5"`
 * or non-empty `inputUnitPrices`), matching console's `hasVideoV25OfferTerms`.
 */
export function hasVideoV25MediaTerms(media: Pick<MediaTerms, "inputUnitPrices" | "pricingVersion">): boolean {
  if (media.pricingVersion === "2.5") return true;
  const inputPrices = media.inputUnitPrices;
  return inputPrices !== undefined && Object.values(inputPrices).some((v) => v !== undefined && v !== null);
}

/** Whether an offer prices reference video by resolution or takes some images free: terms a job's record says with `input_images_uploaded`. */
export function hasVideoInputTerms(media: Pick<MediaTerms, "inputVideoSecondPrices" | "inputImagesFree">): boolean {
  return media.inputVideoSecondPrices !== undefined || media.inputImagesFree !== undefined;
}

/**
 * Canonical entry route-eligibility predicate for Video Protocol v2.5 offers (F2 flag-disagreement guard).
 *
 * While `LANE_VIDEO_V25_WIRE` is `"off"`, any `open_ai_videos` offer carrying non-empty `inputUnitPrices`
 * or `pricingVersion === "2.5"` is unroutable so entry never holds input surcharges or routes v2.5 offers
 * that settlement cannot bill over the v2.4 wire (preventing silent under-billing if `VIDEO_V25_OFFERS_ENABLED`
 * is enabled before every entry replica turns `LANE_VIDEO_V25_WIRE` on). An offer with input terms of its own
 * (`hasVideoInputTerms`) needs `input_terms`: below it the record could not say how many images were sent, and the
 * job would settle by the older rule.
 */
export function isVideoOfferRoutable(
  offer: { readonly protocol: Protocol; readonly quote: { readonly media: Pick<MediaTerms, "inputUnitPrices" | "pricingVersion" | "inputVideoSecondPrices" | "inputImagesFree"> } },
  opts: { readonly laneVideoV25Wire: GatewayConfig["laneVideoV25Wire"] },
): boolean {
  if (offer.protocol !== "open_ai_videos") return true;
  if (hasVideoInputTerms(offer.quote.media)) return opts.laneVideoV25Wire === "input_terms";
  if (opts.laneVideoV25Wire !== "off") return true;
  return !hasVideoV25MediaTerms(offer.quote.media);
}

/** A supplier's approved quote, micro-USD per million tokens; an unset cache rate falls back as gray-ledger's `TokenRates::with_cache`. */
export interface SupplierQuote {
  readonly offerId: string;
  readonly version: number;
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number | null;
  readonly cacheWrite: number | null;
  readonly cacheWrite1h: number | null;
  readonly media: MediaTerms;
  /** Optional long-context tiered token rates; absent when unset on the offer. */
  readonly longContext?: GatewayLongContextQuote;
  /** Optional accelerated service-tier rates (`fast`, `priority`); absent when unset on the offer. */
  readonly serviceTiers?: Readonly<Partial<Record<ServiceTierName, GatewayServiceTierQuote>>>;
  /** Optional per-call hosted tool prices (micro-USD per call); absent when unset on the offer. */
  readonly toolPrices?: Readonly<Partial<Record<HostedToolName, number>>>;
  /** Optional UTC weekly time-of-day token rate windows; absent when unset on the offer. */
  readonly timeWindows?: readonly GatewayTimeWindow[];
}

/** The chat capabilities a route proved in one mode (inference.rs `RouteCapabilities::chat_for`). */
export interface ModeCapabilities {
  readonly tools: boolean;
  readonly vision: boolean;
  readonly reasoning: boolean;
  readonly structuredOutput: boolean;
}

/**
 * What a route proved (inference.rs `RouteCapabilities`, @gray/snapshot `GatewayRouteCapabilities`). The flat chat
 * capabilities are those its report verified in every mode it serves: what a client config lists, the catalog and
 * image billing read. `streamedOnly`, `buffered` and `streamed` are per mode (decision (a) of 2026-10-23): the route
 * serves streamed requests only, and the chat capabilities each mode proved, which a request in that mode needs
 * (`chatFor`). Absent in a snapshot older than them: the flat values serve both modes and `streamedOnly` is false,
 * as the `proved?` field reads an older snapshot.
 */
export interface RouteCapabilities extends ModeCapabilities {
  readonly streaming: boolean;
  readonly streamedOnly?: boolean;
  readonly buffered?: ModeCapabilities;
  readonly streamed?: ModeCapabilities;
}

/**
 * `RouteCapabilities::chat_for`: the chat capabilities the route proved for a request that streams (`stream`) or
 * not; a request keeps its mode for its whole life, translated or not. A snapshot without the modes: the flat ones.
 */
export function chatFor(caps: RouteCapabilities, stream: boolean): ModeCapabilities {
  return (stream ? caps.streamed : caps.buffered) ?? caps;
}

/** One verified model mapping of one endpoint (the server's `Route`). */
export interface RouteRecord {
  /** The route's public tag (routing.rs `RouteTag`), when its supplier sells under its own name; absent: none. */
  readonly tag?: RouteTag;
  /** Handle-free opt-in route tier (`"fast"`, `"priority"`, etc.) from the active offer; absent for standard routes. */
  readonly tier?: string;
  readonly endpointId: string;
  /**
   * The endpoint's credential generation and configuration fingerprint: with the mapping's model and API, the
   * binding customer traffic is evidence about (traffic-evidence.ts), which a rotation or an edit replaces.
   */
  readonly credentialGeneration: number;
  readonly configFingerprint: string;
  /** The endpoint's name and base URL, which a provider's message may echo (@gray/errors `clean` removes them). */
  readonly name: string;
  readonly baseUrl: string;
  /** The supplier workspace that runs the endpoint (D3's operator). */
  readonly operator: string;
  /** The model clients ask for. */
  readonly model: string;
  /** The model the upstream is sent (from the administrator-reviewed mapping). */
  readonly upstreamModel: string;
  readonly protocol: Protocol;
  /** The upstream URL of the mapping's native path: https, a host name, never Gray's own zone (docs/cloudflare-native.md 7). */
  readonly url: string;
  /**
   * `protocol_native`: Anthropic's `x-api-key`; `bearer`: `Authorization: Bearer` (gray-protocol
   * `UpstreamAuth`); `lane_relay`: the confidential lane's, whose relay is `lane` and whose auth
   * headers come from the relay's credential store (design v2 §C.6). A lane route's `credential` is
   * never opened or read for its relay (D107).
   */
  readonly auth: "protocol_native" | "bearer" | "lane_relay";
  /**
   * The verified host eligibility of the route's endpoint (@gray/snapshot `GatewayRouteRecord.hostEligibility`), on an
   * AWS Bedrock route alone: `trustedRoute` lets the route serve a request kept to trusted hosts only while `eligibleAt`
   * says so by this gateway's clock. Absent: it serves none.
   */
  readonly hostEligibility?: HostEligibility;
  /**
   * The relay a lane route belongs to: the snapshot's copy of the endpoint's `lane` record, which is
   * where the lane reads its relay id (`relayOf`, D107). Null or absent on a direct route, and on a
   * lane route whose snapshot carries no lane record, which the lane passes over.
   */
  readonly lane?: GatewayLaneRelay | null;
  /**
   * A relay stack's route: until when (Unix ms) it takes traffic (@gray/snapshot `GatewayRouteRecord.trafficUntil`): the
   * close of its release traffic window, while the relay's VM serves an older release than one Gray proposed since, or 0
   * for a route published only to name its relay. Absent: no limit. Read through `takesTraffic` and routes.ts
   * `releaseOutdated` alone.
   */
  readonly trafficUntil?: number;
  /** True when live route availability marks this route down, or its model check holds it (`GatewayRouteRecord.availabilityDown`). */
  readonly availabilityDown?: true;
  /** True when the route is failing but kept serving (`GatewayRouteRecord.availabilityFailing`); only `healthyPriceAnchors` reads it. */
  readonly availabilityFailing?: true;
  /** True when the route's model check holds it (`GatewayRouteRecord.modelCheckHeld`); `availabilityDown` is then set too. */
  readonly modelCheckHeld?: true;
  /**
   * Since when its relay has declined every request for the model (`GatewayRouteRecord.decliningSinceMs`): listings drop
   * it, routing still tries it, and a model whose every eligible route carries it is told it is unavailable without a
   * Retry-After (dispatcher.ts `unavailableAnswer`, Brief 10 S2-d).
   */
  readonly decliningSinceMs?: number;
  /** Confirmed `@gray/client-apps` application ids admitted on this route (`GatewayRouteRecord.acceptedClients`); absent allows all clients. */
  readonly acceptedClients?: readonly string[];
  /** On an entry, the clients a stack route may be sent (`GatewayRouteRecord.clientCoverage`), read by route-clients.ts alone. */
  readonly clientCoverage?: StackRouteClientCoverage;
  /**
   * The supplier credential, sealed: base64 of nonce (12 bytes) || AES-256-GCM ciphertext under the
   * master key, with the endpoint id as associated data, as the server stores credentials
   * (crates/gray-control/src/lib.rs `encrypt`). The gateway opens it with its MASTER_KEY secret. A
   * lane route's value is ciphertext the lane never opens: it holds no master key (D107).
   */
  readonly credential: string;
  readonly capabilities: RouteCapabilities;
  /** Prompt tokens the provider may add (declared); null: the reserved default. */
  readonly promptOverheadTokens: number | null;
  /** Output tokens past the request's limit the provider may bill (declared); null: none. */
  readonly outputOverheadTokens: number | null;
  /**
   * The most output a request that states no limit is sent with on this route (@gray/snapshot
   * `GatewayRouteRecord.maxOutputTokens`, the mapping's `max_output_tokens`). Absent: none declared.
   */
  readonly maxOutputTokens?: number;
  /** The endpoint bills a cache write for the lifetime asked for only (`cache_ttl_as_requested`). */
  readonly cacheTtlAsRequested: boolean;
  /** Single Chat Completions output-cap field proved when the route honors only one of the two (Clause 2.4). Absent when both proved or non-Chat. */
  readonly chatCapField?: "max_tokens" | "max_completion_tokens";
  readonly quote: SupplierQuote;
  /** The offer's service region (`provider_offers::region_matches`); null: any. */
  readonly serviceRegion: string | null;
  /** Unix ms: the verification the route stands on expires. */
  readonly expiresAt: number;
  /**
   * The name of the endpoint root and shards this route's permits come from (@gray/snapshot
   * `capacityKey`: one per endpoint, model and protocol, as the server keys capacity). ConfigDO
   * configures each root under it, so a permit is asked for under it, never under the endpoint id.
   */
  readonly capacityKey: string;
  /** The capabilities the endpoint states (its configuration's `capabilities`), which a model API reads with what was proved (@gray/media `preferProvingAll`). */
  readonly claims: readonly string[];
  /**
   * What the route's probe report proved of those claims for its API, as claim words
   * (`catalog::capability_words`: `vision`, `embedding_base64`, `timed_transcripts`, ...): a model API
   * request in an option shape goes to a route that proved it (@gray/media `preferProvingAll`). Absent
   * in a snapshot older than the field: nothing proved.
   */
  readonly proved?: readonly string[];
  /**
   * What the route's current report withdrew after confirming a failed check, as claim words, as the rebuild found
   * them in force (@gray/snapshot `GatewayRouteRecord.recovering`, `routeRecovering`), and when the report's evidence
   * ends (`recoveringUntil`, Unix ms), which the next rebuild judges: only the setup configs read the words
   * (catalog.ts `Listed.recovering`). Absent: none.
   */
  readonly recovering?: readonly string[];
  readonly recoveringUntil?: number;
  /** The thinkings of the coding-agent passes of the route's current binding (@gray/snapshot `codingAgentPasses`). Absent: none. */
  readonly codingAgent?: readonly string[];
  /**
   * ModelTrace's routing weight of the route's binding (@gray/snapshot `GatewayRouteRecord.behavioralScore`), in
   * 0.05..=1: what ranking multiplies the route's score by. Absent: none, ranked at 1.
   */
  readonly behavioralScore?: number;
  /**
   * The membership group the route is reserved for (@gray/snapshot `GatewayRouteRecord.reservedFor`): set on a route of
   * `GatewaySnapshot.poolRoutes` alone. A public read that meets one drops it (routes.ts `nativeRoutes`).
   */
  readonly reservedFor?: string;
  /**
   * True when the endpoint is explicitly marked as an attested upstream (`EndpointConfig.attested_upstream === true`,
   * `@gray/snapshot` `GatewayRouteRecord.attestedUpstream`). Such routes fail closed on unpinned `/route/` forwarding,
   * cross-protocol translation, and direct dispatch even when the attested registry is disabled or release anchors are
   * unavailable.
   */
  readonly attestedUpstream?: true;
}

/**
 * A model's limits as its sources state them (`model_metadata::ModelLimits`, `Snapshot.modelLimits` through
 * @gray/snapshot `gatewayModelLimits`) and an operator's cap.
 */
export interface ModelInfo {
  readonly window?: number;
  readonly maxOutput?: number;
  readonly longestOutput?: number;
  /** An operator's per-request cap for the model, micro-USD (`max_request_microusd`). */
  readonly maxRequestMicrousd?: number;
  /** Input token threshold above which the vendor applies long-context tiered pricing. */
  readonly longContextThreshold?: number;
}

export interface GatewaySnapshot {
  readonly version: number;
  readonly keys: Readonly<Record<string, KeyRecord>>;
  /** Workspaces whose API keys are frozen (`SnapshotContent.frozenWorkspaces`, Step 2 of P1-091). Absent in Step 1. */
  readonly frozenWorkspaces?: ReadonlySet<string>;
  readonly routes: readonly RouteRecord[];
  readonly models: Readonly<Record<string, ModelInfo>>;
  /** A workspace's region preference (`any` or an offer region), by workspace id. */
  /** Each workspace of a key: its routing region preference and its home region (@gray/snapshot GatewayWorkspace). */
  readonly workspaces: Readonly<Record<string, { readonly region: string; readonly home: string }>>;
  /**
   * What ranking reads of the endpoint roots' samples: the isolate's ranking base (ranking-base.ts, taken from the ranking
   * feed with the snapshot check; the cache puts it on every copy it holds, `SnapshotCache.take`), or the JSON text of a
   * @gray/routing checkpoint (version 1; a test's own snapshot, read with @gray/json so its integers keep their exact
   * value); null: none (every route unmeasured).
   */
  readonly ranking: string | RankingBase | null;
  /**
   * The content identities' recipients, signed by the content Worker, by scope label: the newest
   * generation of today's and tomorrow's (and in the first hour of a day yesterday's), which the gateway
   * verifies before it seals to one (docs/cloudflare-native/content.md 2.6, content.ts RecipientBook).
   */
  readonly contentRecipients: Readonly<Record<string, readonly GatewayRecipient[]>>;
  /**
   * The largest context window of any model of the reference catalog (`model_metadata::largest_window`,
   * `Snapshot.largestWindow`), which a request to a model no source states limits for is measured against;
   * `gatewaySnapshotOf` always sets it. Unset (a test's own snapshot): unknown, and such a request is sent
   * every cap its hold pays for.
   */
  readonly largestWindow?: number;
  /**
   * The operator's translation policy, the JSON document of the server's `translation_policy`
   * (@gray/translation `TranslationPolicy.parse`); unset: nothing is translated (translate.ts).
   */
  readonly translation?: string;
  /** `off` when the confidential entry does not translate (@gray/snapshot `Snapshot.entryTranslation`, ConfigDO's ENTRY_TRANSLATION); absent while it does. */
  readonly entryTranslation?: "off";
  /** `off` when unified mixed-protocol utility ranking is rolled back (@gray/snapshot `Snapshot.entryMixedRanking`, ConfigDO's ENTRY_MIXED_RANKING); absent while on. */
  readonly entryMixedRanking?: "off";
  /**
   * The operator's routing policy and the routed models' reference prices (r17, docs/utility-routing.md
   * "Configuration"), parsed once per snapshot version; unset: the code's defaults (@gray/routing
   * `DEFAULT_ROUTING_POLICY`) and no reference prices.
   */
  readonly routing?: GatewayRouting;
  /**
   * The control database's replay key, sealed under the master key (@gray/snapshot
   * `Snapshot.replayKey`): the tool-call id keys derive from it (tool-ids.ts). Unset: no handle can be
   * issued or restored.
   */
  readonly replayKey?: string;
  /**
   * The (model, API) pairs the enabled endpoints map, verified or not (inference.rs `Snapshot.mapped`):
   * a model mapped on an API without a live route there is known and momentarily unserved (503
   * `no_available_provider`), not one served elsewhere. Absent in a snapshot older than the field: only the routes it holds say what is mapped (resolution.ts).
   */
  readonly mapped?: readonly { readonly model: string; readonly protocol: Protocol }[];
  /**
   * What Gray knows about each routed model besides its routes, by model (@gray/snapshot `ModelFacts`:
   * its metadata record completed by the reference catalog, model_metadata.rs `facts`), which the model
   * listings publish (catalog.ts). It bounds no hold (`models` does). Absent in a snapshot older than
   * the field: no model has facts.
   */
  readonly facts?: Readonly<Record<string, ModelFacts>>;
  /**
   * Each workspace's stated routing default, by workspace id (inference.rs `Snapshot.routing_defaults`); absent
   * (a test's own snapshot): none.
   */
  readonly routingDefaults?: Readonly<Record<string, string>>;
  /** The workspace-limit bucket of each text model (@gray/config `requestBucket` reads it); absent: no admission names one but media's. */
  readonly limitBuckets?: Readonly<Record<string, string>>;
  /**
   * Whether the snapshot's writer loaded workspace preferences and routing defaults cleanly (P0-13).
   * Step 1 accepts `undefined` (pre-Step-1 snapshots) and `true`; explicit `false` (or non-boolean) is
   * rejected at snapshot load time.
   */
  readonly preferencesLoaded?: boolean;
  /**
   * Every reference naming a registered endpoint, published or not (inference.rs `Snapshot.registered`): it
   * tells a reference a request mistyped from one whose routes left. Absent (a test's own snapshot): the
   * references of the routes' endpoints (preference.ts `registeredOf`).
   */
  readonly registered?: ReadonlySet<string>;
  /**
   * Every route of the snapshot as its (route, supplier) references and whether it has a tier, priced or not
   * (@gray/snapshot `GatewayView.published`), which customer orders are settled against (preference.ts
   * `layeredOver`). Absent (a test's own snapshot): the routes' own.
   */
  readonly published?: readonly (readonly [provider: string, supplier: string, tiered?: string | boolean, tier?: string | null])[];
  /**
   * The (model, API) pairs a `lane_relay` route serves at Gray's confidential VM, with when the last of them stops
   * serving (ms), by @gray/snapshot `laneServedKey` (`GatewayView.laneServed`; inference.rs `Snapshot.lane_served`): the
   * main gateway's only, no route of it. Absent (a test's own snapshot, the lane's): none.
   */
  readonly laneServed?: Readonly<Record<string, number>>;
  /**
   * What the agent setups offer of each lane relay route at the confidential VM (@gray/snapshot `GatewayView.laneOffers`):
   * its price, capabilities and output allowance, without the route. Absent: none, or a writer older than the field.
   */
  readonly laneOffers?: readonly GatewayLaneOffer[];
  /**
   * Every registered public handle with its supplier's workspace id, with a live route or not (inference.rs
   * `Snapshot.handles`): what a tag pattern's handle is looked up in (preference.ts `layeredOver`). Absent: none.
   */
  readonly handles?: Readonly<Record<string, string>>;
  /**
   * The public keys a model-check ticket verifies under, kid to 64 lower hex digits (@gray/snapshot
   * `Snapshot.modelCheckKeys`, model-check.ts; docs/model-authenticity-workflow.md, "Probes are not billed"). Absent:
   * none, and no request is a model check.
   */
  readonly modelCheckKeys?: Readonly<Record<string, string>>;
  /**
   * Normalized private rate overlays (`GatewayView.privatePools`). Omitted when no rate overlay pools exist.
   */
  readonly privatePools?: readonly PrivatePoolOverlay[];
  /**
   * The routes reserved for one membership group each (@gray/snapshot `GatewayView.poolRoutes`), this gateway's mode's.
   * Read only through `poolRoutesOf` (routes.ts `nativeRoutesForPool`, the pool branch of serve-model.ts). Absent: none.
   */
  readonly poolRoutes?: readonly RouteRecord[];
}

/**
 * What a snapshot source answers: the shape of `ConfigReplicaDO.current(have)` on the jobs line
 * (cf2/jobs, @gray/snapshot `CurrentAnswer`), so the replica's stub can take the local source's place.
 */
export interface SnapshotAnswer {
  /** The newest version the source holds; 0: none yet. */
  readonly version: number;
  /**
   * When the snapshot's writer last completed a rebuild from the database (epoch ms), changed or
   * not; 0: never. The age the gateway refuses past is counted from here, so a replica that still
   * answers while its writer cannot rebuild ages like the server's snapshot does.
   */
  readonly refreshedAt: number;
  /**
   * When the source last confirmed that `version` is the writer's current one (epoch ms; @gray/snapshot
   * `CurrentAnswer.confirmedAt`): ConfigDO answers its clock, a replica the end of its last sync. A
   * source that does not say (a gray-jobs older than the field) counts as confirmed at `refreshedAt`,
   * the latest time it is known to have heard from the writer.
   */
  readonly confirmedAt?: number;
  /** The snapshot, when the caller's version is behind; else null. */
  readonly snapshot: GatewaySnapshot | null;
  /**
   * The ranking feed's changes since what the caller holds (`FeedAnswer`), when it asked for them and the source has a
   * copy of the collector (a replica of a gray-jobs that keeps one); absent otherwise.
   */
  readonly ranking?: FeedAnswer;
  /**
   * Since when the source's syncs with the ranking collector fail (null: they work), from a source that has a collector
   * (gray-jobs ConfigReplicaDO `RankingWord`), in every answer; absent from one that keeps no copy of the collector, which
   * the isolate's alert says nothing of (design T8) and which it does not ask right after its first snapshot (D7).
   */
  readonly rankingFailingSince?: number | null;
  /**
   * The replica that answered (its name, `region/index`), from a `ReplicaSource`; absent from other sources. The soak reads
   * it on the `ranking_check` point (a fallback to another replica, a replica's restart) and the base's span for (b1)
   * counts only checks one replica answered (ranking-base.ts `spanAt`).
   */
  readonly source?: string;
}

/** Runs one outbound call for the request that asks (outbound.ts `Outbound.run`); by default the call itself. */
export type Runner = <T>(call: () => Promise<T>) => Promise<T>;

/** Where an isolate gets the snapshot: the region's ConfigReplicaDO copies and ConfigDO (`ReplicaSource`), or a `LocalSnapshotSource` in tests. */
export interface SnapshotSource {
  /**
   * The current version, its freshness, and the snapshot when `have` is behind it; each call to
   * another object goes through `run`. `confirmedAfter`: the caller needs an answer whose version was
   * confirmed current at or after this time (`SnapshotCache.confirm`); a source that has several
   * places to ask (`ReplicaSource`) passes over the ones that cannot say so. `judge`: the caller will
   * act on the answer's age (an alert or a refusal), so a source with several places to ask passes
   * over an answer whose age is its own source's lag (`currentFor`). `ranking`: what the caller holds of the ranking feed
   * (null: nothing); given, the answer carries the feed's changes since then when the source has them.
   */
  current(have: number, run?: Runner, confirmedAfter?: number, judge?: AgeJudgement, ranking?: FeedHave | null): Promise<SnapshotAnswer>;
  /**
   * The writer's last-known-good copy (Workers KV, written by ConfigDO: @gray/snapshot `STORED_SNAPSHOT_KEY`), read
   * through `run`; null when the source keeps none, KV holds none, or holds one this build cannot read. Its snapshot
   * only when newer than `have`. A source without it (a test's, the lane's) has nothing to read before its checks.
   */
  stored?(have: number, run?: Runner): Promise<SnapshotAnswer | null>;
}

/** The part of a Workers KV namespace (`KVNamespace`) the gateway reads the writer's copy with. */
export interface SnapshotStore {
  getWithMetadata(key: string, options: { readonly type: "arrayBuffer" }): Promise<{ readonly value: ArrayBuffer | null; readonly metadata: unknown }>;
}

/** A source holding one snapshot in memory: the local stand-in for ConfigDO, and what tests publish to. */
export class LocalSnapshotSource implements SnapshotSource {
  private latest: GatewaySnapshot | null = null;
  private refreshed = 0;
  private confirmed: number | null = null;
  private away = false;
  private feedSource: ((have: FeedHave | null) => FeedAnswer | undefined) | null = null;
  private feedFailingSince: number | null = null;

  /** What the source answers of the ranking feed (a test's copy of the collector), or null for none (the default). */
  feed(source: ((have: FeedHave | null) => FeedAnswer | undefined) | null): void {
    this.feedSource = source;
  }

  /** Since when the source's syncs with the collector fail, as a replica says it (`SnapshotAnswer.rankingFailingSince`); null: they work. */
  rankingFailing(since: number | null): void {
    this.feedFailingSince = since;
  }

  /** Publishes `snapshot` at the next version, as rebuilt at `refreshedAt`; returns it. */
  publish(snapshot: Omit<GatewaySnapshot, "version">, refreshedAt = Date.now()): GatewaySnapshot {
    const next = { ...snapshot, version: (this.latest?.version ?? 0) + 1 };
    this.latest = next;
    this.refreshed = refreshedAt;
    return next;
  }

  /** A rebuild that found nothing new: the same version, refreshed at `at`. */
  refresh(at = Date.now()): void {
    this.refreshed = at;
  }

  /**
   * When the answers say their version was last confirmed (`SnapshotAnswer.confirmedAt`); null (the
   * default): at the last rebuild, as a source that cannot reach its writer would say.
   */
  confirmedAt(at: number | null): void {
    this.confirmed = at;
  }

  /** Makes every call fail (the replica unreachable), or answer again. */
  unreachable(away: boolean): void {
    this.away = away;
  }

  clear(): void {
    this.latest = null;
    this.refreshed = 0;
    this.confirmed = null;
    this.away = false;
  }

  async current(have: number, _run?: Runner, _confirmedAfter?: number, _judge?: AgeJudgement, ranking?: FeedHave | null): Promise<SnapshotAnswer> {
    if (this.away) throw new Error("the snapshot source is unreachable");
    const version = this.latest?.version ?? 0;
    const kept = this.feedSource !== null;
    const feed = kept && ranking !== undefined ? this.feedSource!(ranking) : undefined;
    return {
      version,
      refreshedAt: this.refreshed,
      confirmedAt: this.confirmed ?? this.refreshed,
      snapshot: this.latest !== null && version > have ? this.latest : null,
      ...(feed === undefined ? {} : { ranking: feed }),
      ...(kept ? { rankingFailingSince: this.feedFailingSince } : {}),
    };
  }
}

/**
 * What ConfigReplicaDO and ConfigDO answer (gray-jobs, workers/jobs/src/objects/; @gray/snapshot
 * `CurrentAnswer`), `confirmedAt` optional: a gray-jobs deployed before it answers without one.
 */
export type ReplicaAnswer = Omit<CurrentAnswer, "confirmedAt"> & { readonly confirmedAt?: number; readonly ranking?: FeedAnswer; readonly rankingFailingSince?: number | null };

export interface ReplicaRpc {
  /** `ranking` (a replica's third argument; ConfigDO takes none): what the isolate holds of the ranking feed. */
  current(have: number, confirmedAfter?: number, ranking?: FeedHave | null): Promise<ReplicaAnswer>;
}

/** ConfigDO's one name (workers/jobs/src/objects/config-replica.ts `CONFIG_NAME`). */
export const CONFIG_NAME = "config";

/**
 * How long before a route's expiry the writer already holds its renewal (`SnapshotCache.ahead`): a provider workspace's
 * signed snapshot lasts `MAINTENANCE_SNAPSHOT_TTL_SECONDS` (600 s, renewed from 225 s on, giving a 375 s safety margin;
 * legacy 300 s snapshots renewed at three quarters with a 75 s margin, `@gray/snapshot` `expiry.ts`). Keeping the lead
 * at 75 s proactively refreshes routes ahead of expiry across both 300 s and 600 s snapshots without changing signed-image
 * timing.
 */
export const RENEWAL_LEAD_MS = 75_000;

/**
 * Maximum time an isolate serves a cached snapshot without waiting for a confirmation check (`SnapshotCache.read`):
 * 300 s. With signed workspace snapshots valid for 600 s (`MAINTENANCE_SNAPSHOT_TTL_SECONDS`), an idle isolate's cached
 * routes stay unexpired for up to 600 s; waiting synchronously once confirmation age exceeds 300 s keeps offline and
 * withdrawal propagation to cold isolates bounded to <= 300 s, while still falling back to serving the unexpired cached
 * copy (up to `expiresAt`) if the refresh fails or times out.
 */
export const UNCONFIRMED_RECHECK_MS = 300_000;

/**
 * Maximum time a request waits synchronously for an `UNCONFIRMED_RECHECK_MS`-only refresh when the cached copy is
 * still usable and has no lapsed route: 1 s (matching `CONFIG_HEDGE_MS`, leaving the rest of `REQUEST_PRE_BUDGET_MS`
 * for account admission and permit acquisition so a hung control plane never turns an unexpired 600 s snapshot into
 * `503 billing_admission_unavailable`).
 */
export const UNCONFIRMED_RECHECK_WAIT_MS = 1_000;

/**
 * gray-jobs' snapshot as the gateway reads it: keys by token hash, routes with their quotes and capacity keys, workspace regions.
 * `mode` picks the routes (`@gray/snapshot` `gatewayView`): the main gateway never sees a confidential-lane route,
 * and the lane sees only those, with no translation policy and no content recipients.
 */
export function gatewaySnapshotOf(snapshot: Snapshot, mode: GatewayMode = "main"): GatewaySnapshot {
  const view = gatewayView(snapshot, mode);
  // The ranking is empty in gray-jobs' snapshot until the line that owns it fills it (docs/cloudflare-native/
  // jobs.md section 9 item 3). Each routed model's limits and the catalog's largest window travel with it
  // (`Snapshot.modelLimits`, `Snapshot.largestWindow`), as do the operator's translation policy and the
  // content recipients (`Snapshot.translation`, `Snapshot.contentRecipients`). A snapshot without the
  // largest window (one stored before it travelled, or written without the catalog) is measured against the
  // catalog's as @gray/holds pins it: the server always knows it, and a request to a model no source states
  // limits for must never be sent a larger output cap than the server would send it.
  return {
    version: view.version,
    keys: view.keys,
    ...(view.frozenWorkspaces === undefined || view.frozenWorkspaces.length === 0 ? {} : { frozenWorkspaces: new Set(view.frozenWorkspaces) }),
    routes: view.routes,
    models: view.models,
    largestWindow: view.largestWindow ?? Number(REFERENCE_LARGEST_WINDOW),
    workspaces: view.workspaces,
    ranking: null,
    contentRecipients: view.contentRecipients,
    ...(view.translation === undefined ? {} : { translation: view.translation }),
    ...(view.entryTranslation === undefined ? {} : { entryTranslation: view.entryTranslation }),
    ...(view.entryMixedRanking === undefined ? {} : { entryMixedRanking: view.entryMixedRanking }),
    ...(view.replayKey === undefined ? {} : { replayKey: view.replayKey }),
    mapped: view.mapped,
    facts: view.facts,
    routingDefaults: view.routingDefaults,
    ...(view.limitBuckets === undefined ? {} : { limitBuckets: view.limitBuckets }),
    ...(view.preferencesLoaded === undefined ? {} : { preferencesLoaded: view.preferencesLoaded }),
    // A set once per version (this mapping is cached by version): every request naming a reference asks it.
    registered: new Set(view.registered),
    published: view.published,
    ...(view.handles === undefined ? {} : { handles: view.handles }),
    // The operator's routing policy, parsed here once per version, and the routed models' reference prices (r17); a
    // snapshot without them (an earlier gray-jobs) routes by the code's defaults.
    ...(view.routing === undefined ? {} : { routing: gatewayRoutingOf(view.routing, view.version) }),
    ...(Object.keys(view.laneServed).length === 0 ? {} : { laneServed: view.laneServed }),
    ...(view.laneOffers === undefined ? {} : { laneOffers: view.laneOffers }),
    // The model-check tickets' keys, the main gateway's and the lane entry's alike (both map through here).
    ...(snapshot.modelCheckKeys === undefined || snapshot.modelCheckKeys.length === 0 ? {} : { modelCheckKeys: modelCheckKeysOf(snapshot.modelCheckKeys) }),
    ...(view.privatePools === undefined || view.privatePools.length === 0 ? {} : { privatePools: view.privatePools }),
    ...(view.poolRoutes === undefined || view.poolRoutes.length === 0 ? {} : { poolRoutes: view.poolRoutes }),
  };
}

/** The snapshot's model-check keys by kid: only the forms the ticket's codec reads (a kid `v<n>`, 64 lower hex digits), the first of a kid twice. */
function modelCheckKeysOf(keys: readonly { readonly kid: string; readonly publicKey: string }[]): Readonly<Record<string, string>> {
  const out: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const { kid, publicKey } of keys) {
    if (typeof kid !== "string" || typeof publicKey !== "string" || !/^v[1-9][0-9]*$/.test(kid) || !/^[0-9a-f]{64}$/.test(publicKey) || Object.hasOwn(out, kid)) continue;
    out[kid] = publicKey;
  }
  return out;
}

/**
 * The snapshot from gray-jobs (docs/cloudflare-native/jobs.md 1.2, 7): this isolate's replica of its
 * region, then the region's next one, then ConfigDO itself, hedged (docs/request-path-availability.md
 * 4.2, M4): the replica first, the next one too once CONFIG_HEDGE_MS passed without an answer that serves
 * the check, ConfigDO once twice that passed, and a source that fails or answers what cannot serve the
 * check is followed by the next one at once; the first answer that serves takes the check. Each call is
 * given CONFIG_CALL_TIMEOUT_MS (a call given up then is not a failure: CONFIG_HEDGE_MS, at most that long
 * by a cross check, has brought the next source in already). No replica is a single point: one that is
 * down or hung costs a check one CONFIG_HEDGE_MS (before the hedging, one CONFIG_CALL_TIMEOUT_MS: 5 s,
 * and 15 s with every source hung), and the replica that answered is asked first from then on (ConfigDO
 * never becomes the first choice). A healthy replica answers well within CONFIG_HEDGE_MS (its source), so
 * a check of a healthy region asks one object, as before. Without a hedge (`hedgeMs` at the call timeout)
 * the sources are asked in turn. The jobs snapshot is mapped onto `GatewaySnapshot` once per version.
 *
 * An answer that cannot serve the check goes on to the next source: one without a snapshot at all
 * (version 0, a replica whose first sync with ConfigDO has not come through); when the check asks for
 * a version confirmed after some time (`confirmedAfter`), one confirmed earlier or behind the caller's
 * copy (a replica answering from an old copy while its sync is slow); and when the caller will act on
 * the answer's age (`judge`: its own copy is past the age it alerts or refuses at), one whose age is
 * its replica's lag rather than the writer's (`currentFor`: a region nobody asked for hours keeps an
 * hours-old copy, and a replica whose sync is slower than half the call timeout answers from it;
 * review 2026-10-19). ConfigDO is then asked, so an isolate says a copy is stale or refuses it while
 * ConfigDO rebuilds fine only when it cannot reach ConfigDO either (jobs.md 1.4). When no source can
 * serve the check, the best answer seen is returned (the newest version, then the latest
 * confirmation), and the cache keeps what it says; with no answer at all the check fails.
 *
 * A confirmation goes to ConfigDO itself only when no replica answered with a copy by its turn (each
 * failed, hung or had none yet). A replica that answered from its copy unconfirmed did ask ConfigDO for
 * one (it syncs first when asked, workers/jobs ConfigReplicaDO `current`) and found it slower than half
 * the call timeout: asking ConfigDO directly would only add every isolate's confirmations to a writer
 * already slow, and an unknown key is something anyone can send (any well-formed random key starts one
 * per isolate per CONFIG_VERSION_CHECK_MS). The isolate refuses from the replica's answer instead, and
 * the replica's sync goes on, so the next interval's confirmation finds it.
 *
 * With a `store` (Workers KV, M5) it also reads the writer's last-known-good copy (`stored`), which the
 * cache reads before it waits for a check (`SnapshotCache.read`); the checks themselves never read it.
 */
export class ReplicaSource implements SnapshotSource {
  private preferred = 0;
  private mapped: GatewaySnapshot | null = null;
  private readonly sources: readonly (() => ReplicaRpc)[];
  private readonly callTimeoutMs: number;
  /** Each source's name (a replica's `region/index`, ConfigDO's name), which an answer carries (`SnapshotAnswer.source`). */
  private readonly names: readonly string[];
  /** The timers each call's CONFIG_CALL_TIMEOUT_MS and the hedges run on: the platform's when absent (production); a fault test's held clock. */
  private readonly timers: CheckTimers | undefined;
  private readonly clock: () => number;
  /** CONFIG_HEDGE_MS; the call timeout when not given: the sources in turn. */
  private readonly hedgeMs: number;
  private readonly store: SnapshotStore | null;

  constructor(sources: readonly (() => ReplicaRpc)[], callTimeoutMs: number, names: readonly string[] = [], timers?: CheckTimers, options: { readonly hedgeMs?: number; readonly store?: SnapshotStore | null; readonly clock?: () => number } = {}) {
    if (sources.length < 1) throw new RangeError("a replica source needs a source");
    this.sources = sources;
    this.callTimeoutMs = callTimeoutMs;
    this.names = names;
    this.timers = timers;
    const timerClock = timers !== undefined && "now" in timers && typeof (timers as { now?: unknown }).now === "function" ? () => (timers as { now(): number }).now() : undefined;
    this.clock = options.clock ?? timerClock ?? gatewayNow;
    this.hedgeMs = Math.min(options.hedgeMs ?? callTimeoutMs, callTimeoutMs);
    this.store = options.store ?? null;
  }

  /** The sources in the order a check asks them: the preferred replica, the other replicas, ConfigDO last. */
  private order(): number[] {
    const n = this.sources.length;
    if (n === 1) return [0];
    const replicas = Array.from({ length: n - 1 }, (_, i) => (this.preferred + i) % (n - 1));
    return [...replicas, n - 1];
  }

  current(have: number, run: Runner = (call) => call(), confirmedAfter?: number, judge?: AgeJudgement, ranking?: FeedHave | null): Promise<SnapshotAnswer> {
    const n = this.sources.length;
    const order = this.order();
    const timers = this.timers;
    return new Promise<SnapshotAnswer>((resolve, reject) => {
      let best: { readonly answer: ReplicaAnswer; readonly index: number } | null = null;
      let lastInvalid: unknown = null;
      /** A replica answered from a copy it could not confirm (its sync with ConfigDO is slow). */
      let replicaUnconfirmed = false;
      /** The place in `order` of the next source to ask; the calls asked and not settled. */
      let next = 0;
      let open = 0;
      let done = false;
      let hedge: unknown = null;
      const stopHedge = () => {
        if (hedge === null) return;
        if (timers === undefined) clearTimeout(hedge as ReturnType<typeof setTimeout>);
        else timers.clearTimeout(hedge);
        hedge = null;
      };
      const end = () => {
        done = true;
        stopHedge();
        if (best !== null) resolve(this.answerOf(best.answer, best.index));
        else reject(lastInvalid ?? new Error("no snapshot source answered"));
      };
      /**
       * `step` run from a timer or a call's settlement, where nothing awaits what it throws: a throw (an answer whose
       * snapshot cannot be mapped) ends the check with it as its rejection, as the sequential check's `await` did, never
       * as an error of the timer or an unhandled rejection of the settlement's chain.
       */
      const guarded = (step: () => void) => (): void => {
        try {
          step();
        } catch (error) {
          done = true;
          stopHedge();
          reject(error);
        }
      };
      const ask = (): void => {
        stopHedge();
        if (done) return;
        if (next >= order.length) {
          if (open === 0) end();
          return;
        }
        const index = order[next++]!;
        if (confirmedAfter !== undefined && replicaUnconfirmed && n > 1 && index === n - 1) {
          emitStructuredLog({ level: "warn", event: "snapshot_confirm_from_replica", version: best?.answer.version ?? 0, have, confirmed_at: best === null ? null : confirmedAtOf(best.answer), confirmed_after: confirmedAfter }, { stream: "warn" });
          next = order.length;
          if (open === 0) end();
          return;
        }
        open += 1;
        const isFinal = next >= order.length;
        if (!isFinal) hedge = timers === undefined ? setTimeout(guarded(ask), this.hedgeMs) : timers.setTimeout(guarded(ask), this.hedgeMs);
        // A call that throws as it is made (its stub, its runner) is that source's failure, as one that rejects.
        // Non-final sources fail over immediately to the next replica; the final/sole source retries once on a fresh
        // stub when the error is `durableObjectRetryable` within its single `callTimeoutMs` deadline.
        const deadline = this.clock() + this.callTimeoutMs;
        const invoke = (): Promise<ReplicaAnswer> => {
          const left = deadline - this.clock();
          if (left <= 0) return Promise.reject(new WithinTimeout(`a snapshot check took longer than ${this.callTimeoutMs} ms`));
          let call: Promise<ReplicaAnswer>;
          try {
            // The replicas keep the ranking feed's copy (ConfigDO, the last source, keeps none and is not asked for it).
            call = run(() => (ranking !== undefined && (index < n - 1 || n === 1) ? this.sources[index]!().current(have, confirmedAfter, ranking) : confirmedAfter === undefined ? this.sources[index]!().current(have) : this.sources[index]!().current(have, confirmedAfter)));
          } catch (error) {
            call = Promise.reject(error);
          }
          return within(call, left, "a snapshot check", timers);
        };
        const attempt = isFinal ? retryOnceIfRetryable(invoke, () => (done ? 0 : deadline - this.clock())) : invoke();
        // Both outcomes are taken here, the moment the call is made: a call that settles after another source won the
        // check (a loser's rejection included) is observed, and dropped by `settled`.
        attempt.then(
          (answer) => guarded(() => settled(index, answer, false))(),
          (error: unknown) => {
            guarded(() => {
              emitStructuredLog({ level: "warn", event: "snapshot_source_failed", source: index, version: have, message: error instanceof Error ? error.message : String(error) }, { stream: "warn" });
              settled(index, null, error instanceof WithinTimeout);
            })();
          },
        );
      };
      const settled = (index: number, answer: ReplicaAnswer | null, givenUp: boolean): void => {
        open -= 1;
        if (done) return;
        // A call given up at its timeout: its hedge has brought the next source in already, and the next one's hedge is set.
        if (givenUp && hedge !== null) return;
        if (answer !== null) {
          if (answer.snapshot !== null) {
            try {
              assertSnapshotPreferencesLoaded(answer.snapshot);
            } catch (error) {
              lastInvalid = error;
              emitStructuredLog({ level: "warn", event: "snapshot_source_failed", source: index, version: have, message: error instanceof Error ? error.message : String(error) }, { stream: "warn" });
              ask();
              return;
            }
          }
          const confirmed = confirmedAtOf(answer);
          const confirms = confirmedAfter === undefined || (answer.version >= have && confirmed >= confirmedAfter);
          const lagging = judge !== undefined && !currentFor(answer, judge);
          if (answer.version > 0 && confirms && !lagging) {
            const mapped = this.answerOf(answer, index);
            if (index < n - 1 || n === 1) this.preferred = index;
            done = true;
            stopHedge();
            resolve(mapped);
            return;
          }
          emitStructuredLog({
              level: "warn",
              event: answer.version === 0 ? "snapshot_source_empty" : confirms ? "snapshot_source_lagging" : "snapshot_source_unconfirmed",
              source: index,
              version: answer.version,
              have,
              refreshed_at: answer.refreshedAt,
              confirmed_at: confirmed,
              confirmed_after: confirmedAfter ?? null,
              judged_age_ms: judge?.ageMs ?? null,
            }, { stream: "warn" });
          if (answer.version > 0 && index < n - 1) replicaUnconfirmed = true;
          if (best === null || answer.version > best.answer.version || (answer.version === best.answer.version && confirmed > confirmedAtOf(best.answer))) best = { answer, index };
        }
        // A source that could not serve the check is followed by the next one at once.
        ask();
      };
      guarded(ask)();
    });
  }

  /**
   * The writer's copy in KV (`STORED_SNAPSHOT_KEY`), within CONFIG_CALL_TIMEOUT_MS; null without a store, without a
   * value, or with one of a format this build cannot read (said in a warning: a writer of another format, I6).
   */
  async stored(have: number, run: Runner = (call) => call()): Promise<SnapshotAnswer | null> {
    const store = this.store;
    if (store === null) return null;
    const got = await within(
      run(() => store.getWithMetadata(STORED_SNAPSHOT_KEY, { type: "arrayBuffer" })),
      this.callTimeoutMs,
      "a read of the snapshot's KV copy",
      this.timers,
    );
    const read = readStoredSnapshot(got.value, got.metadata, have);
    if (!read.ok) {
      if (read.reason === "unreadable") emitStructuredLog({ level: "warn", event: "snapshot_kv_unreadable", key: STORED_SNAPSHOT_KEY, detail: read.detail ?? null }, { stream: "warn" });
      return null;
    }
    return { version: read.meta.version, refreshedAt: read.meta.refreshedAt, confirmedAt: read.meta.confirmedAt, snapshot: read.snapshot === null ? null : this.map(read.snapshot), source: STORED_SOURCE };
  }

  private answerOf(answer: ReplicaAnswer, index: number): SnapshotAnswer {
    const source = this.names[index];
    return {
      version: answer.version,
      refreshedAt: answer.refreshedAt,
      confirmedAt: confirmedAtOf(answer),
      snapshot: answer.snapshot === null ? null : this.map(answer.snapshot),
      ...(answer.ranking === undefined ? {} : { ranking: answer.ranking }),
      ...(answer.rankingFailingSince === undefined ? {} : { rankingFailingSince: answer.rankingFailingSince }),
      ...(source === undefined ? {} : { source }),
    };
  }

  private map(snapshot: Snapshot): GatewaySnapshot {
    if (this.mapped === null || this.mapped.version !== snapshot.version) this.mapped = gatewaySnapshotOf(snapshot);
    return this.mapped;
  }
}

/** The name an answer read from the writer's KV copy carries (`SnapshotAnswer.source`). */
export const STORED_SOURCE = "kv";

let replicas: {
  readonly key: string;
  readonly config: GatewayEnv["GATEWAY_CONFIG"];
  readonly replicaNs: GatewayEnv["CONFIG_REPLICA"];
  readonly source: ReplicaSource;
} | null = null;

/**
 * The isolate's source for `region` (its replica drawn once per isolate, @gray/snapshot `replicaNames`).
 * Each replica stub carries the region's location hint (C51); the last fallback reaches `ConfigDO`
 * through `gray-jobs`'s narrow `GatewayConfigEntrypoint` (`GATEWAY_CONFIG`, GW-33), which applies
 * `gray-jobs`'s own `JOBS_LOCATION_HINT` next to the database. With SNAPSHOT_KV bound, the writer's
 * copy there too (M5).
 */
export function replicaSource(
  env: Pick<GatewayEnv, "GATEWAY_CONFIG" | "CONFIG_REPLICA" | "SNAPSHOT_KV">,
  region: LocationHint,
  cfg: Pick<GatewayConfig, "configReplicasPerRegion" | "configCallTimeoutMs" | "configHedgeMs">,
): ReplicaSource {
  const key = `${region}/${cfg.configReplicasPerRegion}/${cfg.configCallTimeoutMs}/${cfg.configHedgeMs}`;
  if (replicas !== null && replicas.key === key && replicas.config === env.GATEWAY_CONFIG && replicas.replicaNs === env.CONFIG_REPLICA) {
    return replicas.source;
  }
  const names = replicaNames(region, cfg.configReplicasPerRegion);
  const sources: (() => ReplicaRpc)[] = [
    ...names.map((name) => () => env.CONFIG_REPLICA.get(env.CONFIG_REPLICA.idFromName(name), { locationHint: region }) as unknown as ReplicaRpc),
    () => ({
      current: (have, confirmedAfter) => (confirmedAfter === undefined ? env.GATEWAY_CONFIG.current(have) : env.GATEWAY_CONFIG.current(have, confirmedAfter)),
    }),
  ];
  replicas = {
    key,
    config: env.GATEWAY_CONFIG,
    replicaNs: env.CONFIG_REPLICA,
    source: new ReplicaSource(sources, cfg.configCallTimeoutMs, [...names, CONFIG_NAME], snapshotTimers, { hedgeMs: cfg.configHedgeMs, store: env.SNAPSHOT_KV ?? null }),
  };
  return replicas.source;
}

let heldSnapshotTimers: CheckTimers | null = null;

/**
 * From now on the isolate's snapshot checks (`replicaSource`: each call's CONFIG_CALL_TIMEOUT_MS, the hedges, the KV
 * read) and a request's wait for one (`snapshotTiming`) run on `timers`; null gives the platform's back. A seam: no
 * production code holds it. A workerd test that is not about those waits holds timers that never fire, as it holds the
 * account shards' (clock.ts `holdAccountCallTimers`); the waits themselves are tested on held clocks
 * (test/snapshot-faults.test.ts).
 */
export function holdSnapshotTimers(timers: CheckTimers | null): void {
  heldSnapshotTimers = timers;
}

const platformCheckTimers: CheckTimers = {
  setTimeout: (handler, ms) => setTimeout(handler, ms),
  clearTimeout: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
};

/** The timers the isolate's checks run on: the held ones, else the platform's; each timer is cleared by the timers that set it. */
const snapshotTimers: CheckTimers = {
  setTimeout: (handler, ms) => {
    const timers = heldSnapshotTimers ?? platformCheckTimers;
    return { timers, handle: timers.setTimeout(handler, ms) };
  },
  clearTimeout: (set) => {
    const { timers, handle } = set as { readonly timers: CheckTimers; readonly handle: unknown };
    timers.clearTimeout(handle);
  },
};

export interface SnapshotTiming {
  /** CONFIG_VERSION_CHECK_MS. */
  readonly checkMs: number;
  /** CONFIG_MAX_AGE_MS: a copy older than this is refused. */
  readonly maxAgeMs: number;
  /** CONFIG_ALERT_AGE_MS: freshness age for `result().stale` and ranking base (untouched 60 s default). */
  readonly alertAgeMs: number;
  /**
   * CONFIG_STALE_PAGE_AGE_MS: copy age past which `snapshot_stale` pages (180 s default via `snapshotTiming`).
   * Absent: falls back to `alertAgeMs` for callers that construct a bare `SnapshotTiming`.
   */
  readonly stalePageAgeMs?: number;
  /**
   * The longest a request waits for the snapshot when its caller does not say (`read`, `confirm`): REQUEST_PRE_BUDGET_MS
   * (`snapshotTiming`), the phase the read and an unknown key's confirmation belong to (docs/request-path-availability.md
   * 3.3); a request with a budget passes what is left of it.
   */
  readonly waitMs: number;
  /**
   * CONFIG_HEDGE_MS: how long a read waits for the writer's KV copy before the check under way, or one it starts,
   * joins it (`read`). Absent: the check is not waited for (a source without a KV copy).
   */
  readonly hedgeMs?: number;
  /**
   * The longest one check runs (`snapshotTiming`: its last source asked twice CONFIG_HEDGE_MS after its first, each
   * given CONFIG_CALL_TIMEOUT_MS): a check not settled by then is given up and the next request starts another.
   * Absent: `waitMs`.
   */
  readonly checkMaxMs?: number;
  /** ALERT_GROUP_MS: a lasting `ranking_stale` is said again every half of it (absent: once per spell). */
  readonly alertGroupMs?: number;
  /** The ranking configuration the isolate's base ranks with (the roots' settings, @gray/endpoint `rankingConfigOf`); absent: the server's defaults. */
  readonly ranking?: RankingConfig;
  /**
   * The timers a request's wait for a check runs on (`waitMs`): the platform's when absent (production). A fault test
   * hands a held clock (`GatewayDeps.waitTimers`), so a request that waited "one whole check" did so on its clock.
   */
  readonly timers?: CheckTimers;
  /** Optional client request signal: aborts this request's wait without cancelling any shared background check. */
  readonly signal?: AbortSignal;
}

/**
 * The cache's timing from the configuration. A request that has to wait for the source (no usable copy, or
 * a key its copy lacks) waits at most REQUEST_PRE_BUDGET_MS, the budget of everything it waits on before its
 * first upstream byte (docs/request-path-availability.md 3.3; before it, one whole check of three sources in
 * turn, 15 s, then up to as long again for a key the copy lacked). A check asks its last source, ConfigDO,
 * twice CONFIG_HEDGE_MS after its first (`ReplicaSource`), within that budget by a cross check, and runs at
 * most that plus one CONFIG_CALL_TIMEOUT_MS: a cold region (replicas with no copy yet, which wait for their
 * own first sync) is served by ConfigDO at twice CONFIG_HEDGE_MS, where one CONFIG_VERSION_CHECK_MS (2 s)
 * once refused it (staging 2026-10-18). A check still running when a request's wait ends goes on, and its
 * answer serves the next request.
 */
export function snapshotTiming(cfg: GatewayConfig, options?: { readonly lane?: boolean; readonly signal?: AbortSignal }): SnapshotTiming {
  let ranking = rankingConfigs.get(cfg);
  if (ranking === undefined) rankingConfigs.set(cfg, (ranking = rankingConfigOf(endpointSettings(cfg))));
  // On the main gateway, `ReplicaSource` hedges across SNAPSHOT_SOURCES replicas/ConfigDO spaced by `configHedgeMs`
  // (2 * 1 s + 5 s = 7 s). On the confidential lane, `lane-bridge` queries the same 3 sources sequentially, then its KV
  // copy (up to 3 * 5 s + 2 s = 17 s inside `LANE_BRIDGE_CALL_MS = 20 s`, `LANE_SNAPSHOT_KV_READ_MS`), so abandoning at 7 s
  // causes duplicate concurrent bridge calls during slow spells (a staging slow spell: `snapshot_check_abandoned after 7211 ms`).
  // Parity assumption: this formula assumes the bridge's `CONFIG_CALL_TIMEOUT_MS` equals the entry's (both default to
  // 5,000 ms in @gray/config); if the bridge is raised above the entry's value, raise the entry's to match so
  // `checkMaxMs` does not abandon an in-flight bridge check early.
  const checkMaxMs =
    options?.lane === true
      ? SNAPSHOT_SOURCES * cfg.configCallTimeoutMs + LANE_SNAPSHOT_KV_READ_MS + 1_000
      : (SNAPSHOT_SOURCES - 1) * cfg.configHedgeMs + cfg.configCallTimeoutMs;
  return {
    checkMs: cfg.configVersionCheckMs,
    maxAgeMs: cfg.configMaxAgeMs,
    alertAgeMs: cfg.configAlertAgeMs,
    stalePageAgeMs: cfg.configStalePageAgeMs,
    waitMs: cfg.requestPreBudgetMs,
    hedgeMs: cfg.configHedgeMs,
    checkMaxMs,
    alertGroupMs: cfg.alertGroupMs,
    ranking,
    ...(heldSnapshotTimers === null ? {} : { timers: heldSnapshotTimers }),
    ...(options?.signal === undefined ? {} : { signal: options.signal }),
  };
}

/** Each configuration's ranking configuration, made once. */
const rankingConfigs = new WeakMap<GatewayConfig, RankingConfig>();

/** A line of the request path's log; an alert is `{"level":"alert",...}` on console.error (Workers Logs), as media.ts `alert` writes it. */
export type SnapshotLog = (event: Record<string, unknown>) => void;

const consoleLog: SnapshotLog = (event) =>
  emitStructuredLog(event, { stream: event.level === "alert" ? "error" : event.level === "info" ? "log" : "warn" });

/**
 * A read of the copy. `stale`: the copy is older than CONFIG_ALERT_AGE_MS (still served); a route
 * that reaches no account shard then checks the key with its account root (listings.ts, `GET /v1/key`).
 */
/**
 * What a request reads. `gapMs` (from `read`): the time since this isolate's previous read, null at its first; a check
 * starts at a read (`read`), so this is the isolate's own wait the soak's criterion (b1) reports (endpoint.md 12.2).
 */
export type SnapshotRead = { readonly ok: true; readonly snapshot: GatewaySnapshot; readonly stale: boolean; readonly gapMs?: number | null } | { readonly ok: false; readonly reason: "no_snapshot" | "stale" };

/**
 * The isolate's copy of the snapshot. A request reads the copy at once while the copy's last
 * complete rebuild (`refreshedAt`) is within CONFIG_MAX_AGE_MS; at most once per
 * CONFIG_VERSION_CHECK_MS a request starts a check in the background (one at a time), which takes a
 * newer version and the copy's newer `refreshedAt`. A request waits for the source only when the
 * isolate has no usable copy, or one whose routes lapsed (below), and at most what its budget leaves
 * (`SnapshotTiming.waitMs`, REQUEST_PRE_BUDGET_MS): a copy still missing or past its age then is
 * `auth_snapshot_expired`.
 *
 * Such a request first reads the writer's last-known-good copy in Workers KV when its source keeps one
 * (`SnapshotSource.stored`, docs/request-path-availability.md 4.2, M5): a gateway deploy starts every
 * isolate without a copy, and each used to wait for a whole check of its region's replicas (up to 15 s).
 * A KV copy that can be read as it is (within CONFIG_MAX_AGE_MS of its own `refreshedAt`, no route lapsed
 * since its writer confirmed it) serves the request at once, and the check starts in the background
 * then; a read not answered within CONFIG_HEDGE_MS, or one that brings nothing that serves, is joined by
 * the check under way or one the request starts, and whichever serves first ends the wait. The KV copy
 * is up to KV's propagation behind the writer (P19: 60 s or more), which the rules below already cover:
 * its age is its own, a key it lacks is confirmed with a source, a route that lapsed since it was written
 * waits for a check. At most one KV read is in flight per isolate, and one that did not serve is not
 * repeated within CONFIG_VERSION_CHECK_MS. The alerts never follow it (a KV copy's age is when its
 * version was written, which says nothing of the writer now): the check after it says the age.
 *
 * The ages (owner, 2026-10-18): while PostgreSQL or Hyperdrive is down, ConfigDO cannot rebuild and
 * the copy ages, and the gateway keeps serving it for hours (CONFIG_MAX_AGE_MS, 6 h). Past
 * CONFIG_ALERT_AGE_MS (the server's REFRESH_TTL of 60 s, inference.rs:120, the age at which it and
 * this gateway refused until then) the isolate says so in a `snapshot_stale` alert, once until a copy
 * within that age arrives again; past CONFIG_MAX_AGE_MS a `snapshot_expired` alert, once, and every
 * request is refused. Revocations and balances do not wait for the snapshot: the account shards ask
 * their roots, which hear of them directly (docs/cloudflare-native.md 2.3, rule 2).
 *
 * A copy served for hours is also a copy that may lack what was made since: an isolate that served
 * nothing for minutes, one whose first copy came from a replica that had not synced, or one that just
 * checked right before `POST /keys` completed holds a copy from before a newly created key existed.
 * So a key the copy lacks is refused only from a copy confirmed at or after the request arrived
 * (`confirm`), subject to single-flight coalescing and a bounded cooldown (`CONFIRM_COOLDOWN_MS`, or
 * full CONFIG_VERSION_CHECK_MS after a failed/unconfirmed check) so unauthenticated random-key floods
 * cannot amplify upstream load. A key made in the database is usable once `ConfigDO.rebuild()` has
 * saved it and a confirmation has seen it.
 *
 * A copy is also not read as it is once either (a) one of its routes reached its expiry after the copy
 * was last confirmed current (`lapsed`; a route's expiry is its provider workspace's signed snapshot's,
 * 600 s after signing, or an earlier one of its pass or quote), or (b) the copy has gone unconfirmed
 * for longer than `UNCONFIRMED_RECHECK_MS` (300 s, `unconfirmedTooLong`): an isolate that served
 * nothing for longer than that may hold routes the writer has since renewed or withdrawn. The read waits
 * for a newer KV copy, the check under way or the one due, as a request without a copy does; the server
 * never meets this, as it refreshes every 2 s in the background whether or not requests come
 * (background.rs `Periods`). A check that answers the same version moves the confirmation forward, so
 * with the database away (or an unchanged version confirmed) subsequent requests serve without waiting
 * again until the next expiry or 300 s confirmation bound; a check that fails or times out leaves the
 * copy as it is, still served within CONFIG_MAX_AGE_MS and each route's `expiresAt`, and is not waited
 * for again within the interval. Active isolates confirmed within 300 s with unexpired routes keep the
 * fast path.
 *
 * No check holds the cache up for longer than one whole check: a check that has not answered within
 * `checkMaxMs` is given up and the next request starts another (its late answer still counts), and a
 * request waits for a check on a timer of its own (the check may belong to another request, whose
 * context can end before it settles). A check a request starts goes to its `background`, so it runs to
 * its end even when the request stops waiting.
 *
 * The alerts follow a check, never a read (review 2026-10-19): the copy of an isolate nobody asked for
 * a minute is a minute old because the isolate did not check, which says nothing of the writer, and
 * its next check is what tells. While the copy is past the age the next alert or the refusal comes at
 * (`judgement`), a check passes that age to the source, which then passes over an answer aged by its
 * own replica's lag and asks on, ConfigDO last (`ReplicaSource`); once an age has been said, the
 * checks take what the replicas answer again, so an unreachable ConfigDO is asked once per age, not on
 * every check of every isolate.
 */
export class SnapshotCache {
  private copy: GatewaySnapshot | null = null;
  /** The copy's route expiries (`RouteRecord.expiresAt`), distinct and ascending (`lapsed`). */
  private expiries: readonly number[] = [];
  private refreshedAt = 0;
  /** When the copy's version was last confirmed current by a source (`confirmedAtOf`); 0: never. */
  private confirmedAt = 0;
  /** Isolate-local timestamp when `confirmedAt` last advanced (guards against a source clock ahead of the isolate). */
  private confirmedLocalAt = 0;
  private checkedAt = -Infinity;
  /** When the last check that asked for the ranking started (`rankAhead`); never before one. */
  private rankingCheckedAt = -Infinity;
  private checking: Promise<void> | null = null;
  /** The check under way asks for the ranking (`readRanked` waits for such a check, never for one of the snapshot alone). */
  private checkingRanks = false;
  /**
   * What the last answer of a check said of the ranking: its source keeps a copy of the collector (it says how its syncs
   * go, `SnapshotAnswer.rankingFailingSince`), or keeps none; null before an answer.
   */
  private keepsFeed: boolean | null = null;
  /** The last answer that said how its source's syncs with the collector go said they fail (`rankingFailingSince` set). */
  private feedFailing = false;
  /** When a request's wait for a ranking base last ended without one (`refreshRanking`); cleared once a check brings one. */
  private rankingGaveUpAt = -Infinity;
  /**
   * When an `unconfirmedTooLong`-only wait ended without confirming the copy (timed out at
   * `UNCONFIRMED_RECHECK_WAIT_MS`, failed, or got an older/unconfirmed copy): suppresses further synchronous
   * waits while background checks continue at `timing.checkMs`, until confirmation advances (`take`) or
   * `UNCONFIRMED_RECHECK_MS` elapses.
   */
  private unconfirmedGaveUpAt = -Infinity;
  /**
   * The collector's word the base held when that wait ended (`RankingBase.heldAsOf`): only a check that brings a later
   * one ends the cooldown. A base that still serves inside a request's margin (`refreshRanking`'s `marginMs`) is not one.
   */
  private rankingGaveUpAsOf = 0;
  /** The confirmation in flight (`confirm`), when the last one started, and its outcome for cooldown vs outage backoff. */
  private confirming: Promise<void> | null = null;
  private confirmStartedAt = -Infinity;
  private confirmOutcome: "none" | "advanced" | "unchanged" | "failed" = "none";
  /** Numbers the checks, so a check given up does not clear the one after it. */
  private checks = 0;
  private checkingId = 0;
  private confirmingId = 0;
  /** Counts the `reset`s, so a check started before one changes nothing after it (`take`). */
  private generation = 0;
  /** What the alerts have said of the copy's age, keyed by the `refreshedAt` paged so a newer copy closes that exact key. */
  private said:
    | { readonly kind: "nothing" }
    | { readonly kind: "stale"; readonly refreshedAt: number }
    | { readonly kind: "expired"; readonly refreshedAt: number; readonly staleSaid: boolean } = { kind: "nothing" };
  private readonly log: SnapshotLog;
  /**
   * The isolate's ranking base (ranking-base.ts): the ranking feed's changes ride the checks no request waits for (r30
   * ranking design 2.6; review r31 finding 5): those a request starts in its background, never the one it waits for (a cold
   * isolate's first, one for a lapsed copy) nor a confirmation, and every copy the cache holds carries it as its `ranking`.
   * Two exceptions wait for a check that asks for the ranking, each bounded by its caller: a routing read
   * (`readRanked`), and a request whose isolate holds no base it can use (`refreshRanking`), which waits at most
   * RANKING_WAIT_MS and never into its admission's share of the pre budget (inference/intake.ts `refreshedRanking`)
   * before it ranks; a source slower than that is given up and the request ranks without the feed, as before. The entry
   * also asks for the ranking behind its own fetches (`rankAhead`), so a base is current when a request comes.
   */
  private base: RankingBase;
  /** Where each ranking check's point goes (`observe`), and the isolate it names; none until the Worker binds it. */
  private metrics: { readonly write: (point: AnalyticsEngineDataPoint) => void; readonly instance: string } | null = null;
  /** When the isolate's last read came (`read`'s `gapMs`); null before its first. */
  private lastReadAt: number | null = null;
  /** The read of the writer's KV copy in flight (`fromStore`), and when the last one started. */
  private storing: Promise<boolean> | null = null;
  private storedAt = -Infinity;

  constructor(log: SnapshotLog = consoleLog) {
    this.log = log;
    this.base = new RankingBase(log);
  }

  /**
   * After each check that asked for the ranking, a `ranking_check` point to `write` (ranking-points.ts; the soak's bytes per
   * check and the base's real size, endpoint.md section 12), naming `instance`, the isolate. The Worker binds it with its
   * Analytics Engine dataset at each request (the same binding each time); a failed write is the next check's.
   */
  observe(write: (point: AnalyticsEngineDataPoint) => void, instance: string): void {
    if (this.metrics?.write !== write || this.metrics.instance !== instance) this.metrics = { write, instance };
  }

  /**
   * What a request reads at `now`. `waitMs`: the most it may wait for a source (what its budget leaves; absent:
   * `timing.waitMs`).
   */
  async read(source: SnapshotSource, timing: SnapshotTiming, now: number, background: (p: Promise<unknown>) => void, run?: Runner, waitMs: number = timing.waitMs): Promise<SnapshotRead> {
    // The isolate's own wait since its previous read (the soak's (b1) reports it on each dispatch).
    const gapMs = this.lastReadAt === null ? null : Math.max(0, now - this.lastReadAt);
    this.lastReadAt = this.lastReadAt === null ? now : Math.max(this.lastReadAt, now);
    const withGap = (r: SnapshotRead): SnapshotRead => (r.ok ? { ...r, gapMs } : r);
    const pending = this.pending(timing, now);
    const due = pending === null && now - this.checkedAt >= timing.checkMs;
    const lapsed = this.lapsed(now);
    const callerWaitMs = Math.max(0, waitMs);
    const recheckCapMs =
      timing.hedgeMs !== undefined && timing.hedgeMs > 0
        ? Math.min(UNCONFIRMED_RECHECK_WAIT_MS, timing.hedgeMs)
        : UNCONFIRMED_RECHECK_WAIT_MS;
    const unconfirmedWaitMs = Math.min(callerWaitMs, recheckCapMs);
    const unconfirmedOnly =
      !lapsed && this.unconfirmedTooLong(now) && !this.unconfirmedGaveUp(now) && unconfirmedWaitMs > 0;
    // A copy with a route lapsed since it was last confirmed (`lapsed`) waits up to the caller's budget;
    // an unexpired copy unconfirmed for > UNCONFIRMED_RECHECK_MS (`unconfirmedOnly`) waits up to the short
    // UNCONFIRMED_RECHECK_WAIT_MS ceiling so a hung control plane cannot exhaust REQUEST_PRE_BUDGET_MS.
    // Once an unconfirmed-only wait misses, subsequent requests serve the unexpired copy immediately while
    // background checks continue until a fresh confirmation clears `unconfirmedGaveUpAt`.
    if (this.usable(timing, now) && !((lapsed || unconfirmedOnly) && (pending !== null || due))) {
      // No request waits for this check: it brings the ranking too.
      if (due) background(this.check(source, now, timing, run, undefined, true));
      return withGap(this.result(timing, now));
    }
    const effectiveWaitMs = unconfirmedOnly ? unconfirmedWaitMs : callerWaitMs;
    await this.awaitCopy(source, timing, now, background, run, effectiveWaitMs, unconfirmedOnly);
    if (unconfirmedOnly && this.unconfirmedTooLong(now) && timing.signal?.aborted !== true) {
      this.unconfirmedGaveUpAt = now;
    }
    return withGap(this.result(timing, now));
  }

  /**
   * What a routing read reads at `now` (docs/utility-routing-reads.md "The route reads"): the snapshot as a request reads
   * it and, when the isolate has no ranking base it can use (only the background checks bring it, and an isolate that
   * takes entrypoint calls alone may have none), the ranking, waited for at most `waitMs`: the check under way when it
   * asks for the ranking (a cold isolate's first check brings the snapshot alone, the one after it the ranking, D7),
   * else one of its own. A replica answers its copy of the collector as it is and refreshes an empty or old one in the
   * background (gray-jobs ConfigReplicaDO `ranking`), so while the source keeps such a copy the read asks again every
   * RANKED_RETRY_MS until a base it can use comes or the wait ends; a source that keeps none has none to give, and the
   * read answers at once. A base that does not come leaves the read without a feed, as requests are.
   */
  async readRanked(source: SnapshotSource, timing: SnapshotTiming, now: number, background: (p: Promise<unknown>) => void, waitMs: number): Promise<SnapshotRead> {
    const read = await this.read(source, timing, now, background);
    if (!read.ok || this.fed(now)) return read;
    await this.awaitFeed(source, timing, now, background, waitMs);
    return this.result(timing, now);
  }

  /**
   * A request's wait for a ranking base it can use (`fed`), before it ranks: the check under way that asks for the ranking
   * or one of its own, asked again as `readRanked` asks, at most `waitMs` on a timer of its own (inference/intake.ts
   * `refreshedRanking` gives it what the request's pre budget can spare). A check still running when the wait ends goes
   * on in `background`; the request ranks with the base as it is then. No wait (`waited` false, no call) when the isolate
   * has a base it can use, or when a wait cannot bring one (`waitsForRanking`). `fed`: the base can serve now.
   *
   * `marginMs` (`rankingMarginMs`): a base that serves at `now` but not at `now + marginMs` (it crosses CONFIG_ALERT_AGE_MS
   * within the request's pre budget) is refreshed as one that cannot serve is, within the same wait and the same rules. A
   * wait that brings none it can use through the margin counts as one that ended without a base (`rankingGaveUpAt`), so
   * the next requests within RANKING_AHEAD_MS do not wait for it again; `fed` stays the verdict at `now`.
   */
  async refreshRanking(source: SnapshotSource, timing: SnapshotTiming, now: number, background: (p: Promise<unknown>) => void, waitMs: number, run?: Runner, marginMs = 0): Promise<{ readonly fed: boolean; readonly waited: boolean }> {
    const through = now + Math.max(0, marginMs);
    if (this.fed(through)) return { fed: true, waited: false };
    const isAborted = (): boolean => timing.signal?.aborted === true;
    if (waitMs <= 0 || isAborted() || !this.waitsForRanking(timing, now)) return { fed: this.fed(now), waited: false };
    await this.awaitFeed(source, timing, now, background, waitMs, run, through);
    if (!this.fed(through) && !isAborted()) {
      this.rankingGaveUpAt = now;
      this.rankingGaveUpAsOf = this.base.heldAsOf();
    }
    return { fed: this.fed(now), waited: true };
  }

  /**
   * Whether a request without a base it can use waits for one (`refreshRanking`). Not when the isolate has no usable copy,
   * nor when a wait cannot bring a base, so a request in an outage asks nothing and goes on at once: its source said it
   * keeps no copy of the collector (`keepsFeed`), or that its syncs with the collector fail (`rankingFailingSince`: its
   * copy will not move); the base's producer carries no roots' records (a source before r17: its next answer has none
   * either); or a request's wait ended without a base within
   * RANKING_AHEAD_MS, which a check that brings one clears. The checks the requests and the entry start on their own
   * interval go on meanwhile and end the outage for the next request.
   */
  private waitsForRanking(timing: SnapshotTiming, now: number): boolean {
    if (!this.usable(timing, now) || this.keepsFeed === false || this.feedFailing) return false;
    if (this.base.have() !== null && !this.base.recordsSupported()) return false;
    return now - this.rankingGaveUpAt >= RANKING_AHEAD_MS;
  }

  /** The wait of `readRanked` and `refreshRanking`, at most `waitMs`, for a base that serves through `through` (`now` by default). */
  private async awaitFeed(source: SnapshotSource, timing: SnapshotTiming, now: number, background: (p: Promise<unknown>) => void, waitMs: number, run?: Runner, through = now): Promise<void> {
    if (timing.signal?.aborted === true) return;
    const deadline = sleep(waitMs, timing.timers, timing.signal);
    try {
      while (!this.fed(through) && !deadline.fired()) {
        const underWay = this.pending(timing, now);
        if (underWay !== null && this.checkingRanks) {
          await Promise.race([
            underWay.catch(() => {
              // `check()` catches all errors; a rejection means workerd dropped its IoContext.
              if (this.checking === underWay) this.checking = null;
            }),
            deadline.done,
          ]);
          continue;
        }
        const asked = this.check(source, now, timing, run, undefined, true, background);
        background(asked);
        await Promise.race([asked, deadline.done]);
        if (this.fed(through) || deadline.fired() || this.keepsFeed !== true) break;
        const pause = sleep(RANKED_RETRY_MS, timing.timers, timing.signal);
        try {
          await Promise.race([pause.done, deadline.done]);
        } finally {
          pause.cancel();
        }
      }
    } finally {
      deadline.cancel();
    }
  }

  /**
   * The copy's ranking can serve a read at `now`: a base it took current with the roots' records (`RankingBase.current`,
   * `recordsSupported`), or a checkpoint of its own. What an entry's `/readyz` waits for at its boot and `/healthz` says
   * (`ranking_fed`), and what a request refreshes before it ranks (`refreshRanking`).
   */
  fed(now: number): boolean {
    if (this.copy !== null && this.copy.ranking !== this.base) return this.copy.ranking !== null;
    return this.base.current(now) !== null && this.base.recordsSupported();
  }

  /**
   * A request's wait for a copy it can read as it is (`ready`), at most `waitMs` on a timer of its own: the writer's KV
   * copy first when the source keeps one (`fromStore`), joined after CONFIG_HEDGE_MS, or at once when it brought
   * nothing that serves, by the check under way or one this request starts (the snapshot alone: no request waits for the
   * ranking, review r31 finding 5). Whichever makes the copy ready first ends the wait; what is still under way then
   * goes on in `background`.
   */
  private async awaitCopy(source: SnapshotSource, timing: SnapshotTiming, now: number, background: (p: Promise<unknown>) => void, run: Runner | undefined, waitMs: number, shortRecheck = false): Promise<void> {
    if (timing.signal?.aborted === true) return;
    const deadline = sleep(waitMs, timing.timers, timing.signal);
    try {
      const stored = this.fromStore(source, timing, now, background, run);
      const safeStored =
        stored === null
          ? null
          : stored.catch(() => {
              if (this.storing === stored) this.storing = null;
              return false;
            });
      if (safeStored !== null) {
        // Under a short unconfirmed-only wait (e.g. 1 s == CONFIG_HEDGE_MS), cap KV's head start to half the
        // wait budget so a hung KV read still leaves room to query live replicas before the short deadline fires.
        const kvHedgeCap = shortRecheck ? Math.floor(waitMs / 2) : waitMs;
        const hedge = sleep(Math.min(timing.hedgeMs ?? 0, kvHedgeCap), timing.timers, timing.signal);
        try {
          if (await Promise.race([safeStored, hedge.done.then(() => false), deadline.done.then(() => false)])) return;
        } finally {
          hedge.cancel();
        }
        if (deadline.fired() || this.ready(timing, now)) return;
      }
      let check = this.pending(timing, now);
      let joinedExisting = check !== null;
      if (check === null) {
        check = this.check(source, now, timing, run, undefined, false, background);
        background(check);
      }
      let checkDropped = false;
      const safeCheck = check.catch(() => {
        checkDropped = true;
        if (this.checking === check) this.checking = null;
      });
      const served = safeStored === null ? NEVER : safeStored.then((ok) => (ok ? undefined : NEVER));
      await Promise.race([safeCheck, served, deadline.done]);
      // If we joined a prior request's check whose workerd IoContext died, retry once immediately
      // in this caller's live context (or join a sibling's live replacement) before returning.
      if (joinedExisting && checkDropped && !deadline.fired() && !this.ready(timing, now)) {
        let retry = this.pending(timing, now);
        if (retry === null || retry === check) {
          if (this.checking === check) this.checking = null;
          retry = this.check(source, now, timing, run, undefined, false, background);
          background(retry);
        }
        await Promise.race([
          retry.catch(() => {
            if (this.checking === retry) this.checking = null;
          }),
          served,
          deadline.done,
        ]);
      }
    } finally {
      deadline.cancel();
    }
  }

  /**
   * The writer's copy in KV (`SnapshotSource.stored`) for a request that cannot read the copy as it is: the read in
   * flight, or a new one unless one started within CONFIG_VERSION_CHECK_MS (null then, and for a source without a
   * copy). Resolves true when what it brought left a copy that serves as it is (`ready`); the check then starts at
   * once in the background (it brings the ranking, and the confirmation and the age the KV copy cannot give).
   */
  private fromStore(source: SnapshotSource, timing: SnapshotTiming, now: number, background: (p: Promise<unknown>) => void, run: Runner | undefined): Promise<boolean> | null {
    if (source.stored === undefined) return null;
    if (this.storing !== null && now - this.storedAt >= (timing.checkMaxMs ?? timing.waitMs)) {
      this.storing = null;
    }
    if (this.storing !== null) return this.storing;
    if (now - this.storedAt < timing.checkMs) return null;
    this.storedAt = now;
    const generation = this.generation;
    const reading = (async () => {
      try {
        // Asked after this function returned, so `storing` is set before it can settle.
        await null;
        const answer = await source.stored!(this.copy?.version ?? 0, run);
        if (answer === null || generation !== this.generation) return false;
        this.take(answer, generation, timing, now);
        if (!this.ready(timing, now)) return false;
        if (this.pending(timing, now) === null) background(this.check(source, now, timing, run, undefined, true));
        return true;
      } catch (error) {
        if (generation === this.generation) this.log({ level: "warn", event: "snapshot_kv_failed", version: this.copy?.version ?? 0, message: error instanceof Error ? error.message : String(error) });
        return false;
      } finally {
        if (generation === this.generation) this.storing = null;
      }
    })();
    this.storing = reading;
    background(reading);
    return reading;
  }

  /** The copy can be read as it is: within CONFIG_MAX_AGE_MS, no route lapsed, and confirmed within UNCONFIRMED_RECHECK_MS. */
  private ready(timing: SnapshotTiming, now: number): boolean {
    return this.usable(timing, now) && !this.lapsed(now) && !this.unconfirmedTooLong(now);
  }

  /** Whether the cached copy was confirmed at or after `arrivedAt` on both source and isolate clocks. */
  private confirmedFor(arrivedAt: number): boolean {
    return this.copy !== null && this.confirmedAt >= arrivedAt && this.confirmedLocalAt >= arrivedAt;
  }

  /**
   * The `confirmedAfter` floor sent upstream on an unknown key: `arrivedAt`, or `this.confirmedAt + 1`
   * when the source's clock was ahead of the isolate's (`confirmedAt >= arrivedAt` while
   * `confirmedLocalAt < arrivedAt`) so `ConfigReplicaDO` does not short-circuit on a stale copy.
   */
  private confirmAfter(arrivedAt: number): number {
    const floor = this.copy !== null && this.confirmedAt >= arrivedAt ? this.confirmedAt + 1 : arrivedAt;
    return Math.max(0, floor);
  }

  /**
   * Cooldown before starting a new confirmation: full `timing.checkMs` after a failed or stale-unconfirmed
   * check (outage backoff), `CONFIRM_COOLDOWN_MS` (capped by `timing.checkMs`) after an unchanged
   * confirmation (bounds random-key floods to <= 4 checks/s per isolate), and 0 after a real version
   * advance (only authenticated control-plane writes advance snapshot versions).
   */
  private confirmCooldownMs(timing: SnapshotTiming): number {
    if (this.confirmOutcome === "failed") return timing.checkMs;
    if (this.confirmOutcome === "unchanged") return Math.min(timing.checkMs, CONFIRM_COOLDOWN_MS);
    return 0;
  }

  /**
   * The copy, confirmed current at or after `arrivedAt` when a source can confirm it within `waitMs`
   * (what the request's budget leaves; absent: `timing.waitMs`): what a request reads before it refuses
   * a key the copy lacks. A copy already confirmed at or after `arrivedAt` is returned as it is;
   * otherwise the request joins the confirmation in flight or starts one (`background` keeps it
   * running), asking each source for a version confirmed since `confirmAfter(arrivedAt)`. Starting a
   * new confirmation is rate-bounded by `confirmCooldownMs` so unauthenticated random-key floods are
   * coalesced in flight and capped once settled.
   */
  async confirm(source: SnapshotSource, timing: SnapshotTiming, arrivedAt: number, background: (p: Promise<unknown>) => void, run?: Runner, waitMs: number = timing.waitMs): Promise<SnapshotRead> {
    if (this.confirmedFor(arrivedAt)) return this.result(timing, arrivedAt);
    const isAborted = (): boolean => timing.signal?.aborted === true;
    if (isAborted()) return this.result(timing, arrivedAt);
    if (this.confirming !== null && arrivedAt - this.confirmStartedAt >= (timing.checkMaxMs ?? timing.waitMs)) {
      this.confirming = null;
    }
    let confirmation = this.confirming;
    const joinedExisting = confirmation !== null;
    if (confirmation === null) {
      const cooldownMs = this.confirmCooldownMs(timing);
      if (cooldownMs > 0 && arrivedAt >= this.confirmStartedAt && arrivedAt - this.confirmStartedAt < cooldownMs) {
        return this.result(timing, arrivedAt);
      }
      const after = this.confirmAfter(arrivedAt);
      confirmation = this.check(source, arrivedAt, timing, run, after, false, background);
      background(confirmation);
    }
    let dropped = false;
    const safeConfirmation = confirmation.catch(() => {
      dropped = true;
      if (this.confirming === confirmation) this.confirming = null;
    });
    const deadline = sleep(Math.max(0, waitMs), timing.timers, timing.signal);
    try {
      await Promise.race([safeConfirmation, deadline.done]);
      // Retry once within the same wait budget when either:
      // - workerd dropped the prior caller's IoContext before settlement (`dropped`), bypassing cooldown; or
      // - the joined in-flight confirmation advanced the snapshot version (`confirmOutcome === "advanced"`)
      //   for an earlier arrival, so a second freshly created key arriving mid-flight is not falsely 401'd.
      if (
        joinedExisting &&
        !deadline.fired() &&
        !isAborted() &&
        !this.confirmedFor(arrivedAt) &&
        (dropped || this.confirmOutcome === "advanced")
      ) {
        const retryAfter = this.confirmAfter(arrivedAt);
        let retry = this.confirming;
        if (retry === null || retry === confirmation) {
          if (this.confirming === confirmation) this.confirming = null;
          retry = this.check(source, arrivedAt, timing, run, retryAfter, false, background);
          background(retry);
        }
        await Promise.race([
          retry.catch(() => {
            if (this.confirming === retry) this.confirming = null;
          }),
          deadline.done,
        ]);
      }
    } finally {
      deadline.cancel();
    }
    return this.result(timing, arrivedAt);
  }

  /**
   * The copy as it is when it is usable, else null; never starts a check nor waits. A request refused
   * before its key is looked up (no key, a malformed one) reads the recipients of the anonymous scope
   * from it (content.md 2.7), and costs the snapshot nothing.
   */
  peek(timing: SnapshotTiming, now: number): GatewaySnapshot | null {
    return this.usable(timing, now) ? this.copy : null;
  }

  /**
   * Fetches the copy ahead of its routes' expiries (docs/request-path-availability.md M15, I1 "local and fetched
   * ahead"): starts a check in `background` when a route of the copy reaches its expiry within RENEWAL_LEAD_MS of `now`
   * (or has reached it since the copy was last confirmed), no check is under way, and none started within
   * CONFIG_VERSION_CHECK_MS. Never waits and is no request's read (its `gapMs` is left alone). True when it started one.
   *
   * The lane calls it on each of its own fetches (its relay's polls, health probes): staging 2026-10-30, a request after
   * 190 s idle found a route of its copy lapsed since the copy was confirmed (`lapsed`) and waited 2.1 s of its 3.1 s
   * before the upstream for a check. A route past its expiry is never served unconfirmed: this only makes the check come
   * before the request does.
   */
  ahead(source: SnapshotSource, timing: SnapshotTiming, now: number, background: (p: Promise<unknown>) => void, run?: Runner): boolean {
    if (!this.usable(timing, now) || this.pending(timing, now) !== null || now - this.checkedAt < timing.checkMs) return false;
    if (!this.lapsesBy(now + RENEWAL_LEAD_MS)) return false;
    background(this.check(source, now, timing, run, undefined, true));
    return true;
  }

  /**
   * Asks for the ranking ahead of the requests (the entry's fetches, lane/entry.ts `warmLane`): starts a check with the
   * ranking in `background` once RANKING_AHEAD_MS passed since the last check that asked for it started, while no check
   * is under way. Never waits. True when it started one.
   *
   * Production lane-bridge, Z16: an entry the load balancer probed every 10 s and no customer reached asked for the
   * ranking only when `ahead` renewed its copy (bursts of reads at each route's renewal), so its base was past
   * CONFIG_ALERT_AGE_MS when a request came (served 98.8 s and 114.9 s old, without the checks that read it). Timed from
   * when the last ranking check started, not from the base's `asOf`: a replica answers its copy as it is and refreshes it
   * in the background, so a check gets the copy of the check before it, and keying on the copy's age would ask twice per
   * cycle.
   *
   * While the base cannot serve (`fed` false: a boot not yet fed, or a fed base gone past CONFIG_ALERT_AGE_MS) it asks
   * every CONFIG_VERSION_CHECK_MS instead, as long as a feed is coming (`feedComing`). Staging
   * Z17: a boot's D7 read found its replica's copy empty (the replica refreshes it in the background of
   * that read), and the base came with the third 20 s check after it, 51.5 s to `/readyz` 200.
   */
  rankAhead(source: SnapshotSource, timing: SnapshotTiming, now: number, background: (p: Promise<unknown>) => void, run?: Runner): boolean {
    const every = !this.fed(now) && this.feedComing(timing, now) ? timing.checkMs : RANKING_AHEAD_MS;
    if (!this.usable(timing, now) || this.pending(timing, now) !== null || now - this.rankingCheckedAt < every) return false;
    background(this.check(source, now, timing, run, undefined, true));
    return true;
  }

  /**
   * The next ranking check may bring a base that serves (`fed`): the source keeps a copy of the collector and says its
   * syncs work (an empty copy of a replica that has just started, or of a collector that is still asking the roots for
   * their keys, gives no failing-since), and the base's producer carries the roots' records, or no answer told yet. A
   * source that keeps no copy, syncs that fail, or a bridge before r17 cannot bring one sooner: `rankAhead` keeps to
   * RANKING_AHEAD_MS for them, as `waitsForRanking` keeps the requests from waiting.
   */
  private feedComing(timing: SnapshotTiming, now: number): boolean {
    if (!this.usable(timing, now) || this.keepsFeed !== true || this.feedFailing) return false;
    return this.base.have() === null || this.base.recordsSupported();
  }

  /** What a request reads: the copy while it is within CONFIG_MAX_AGE_MS. Says nothing (`watch` follows the checks). */
  private result(timing: SnapshotTiming, now: number): SnapshotRead {
    if (this.usable(timing, now)) return { ok: true, snapshot: this.copy!, stale: now - this.refreshedAt > timing.alertAgeMs };
    return { ok: false, reason: this.copy === null ? "no_snapshot" : "stale" };
  }

  /**
   * The age a check is judged by (`AgeJudgement`): the one whose crossing would be said next,
   * CONFIG_STALE_PAGE_AGE_MS (falling back to CONFIG_ALERT_AGE_MS) until the copy was said stale, then
   * CONFIG_MAX_AGE_MS; none once it was said expired (nothing more is said until a newer copy comes),
   * nor while the copy itself is within that age (no answer moves a copy back, `take`, so none could make it be said).
   */
  private judgement(timing: SnapshotTiming, now: number): AgeJudgement | undefined {
    if (this.said.kind === "expired") return undefined;
    const pageAgeMs = timing.stalePageAgeMs ?? timing.alertAgeMs;
    const ageMs = this.said.kind === "stale" ? timing.maxAgeMs : pageAgeMs;
    if (this.copy !== null && now - this.refreshedAt <= ageMs) return undefined;
    return { now, ageMs };
  }

  /**
   * Closes any `snapshot_stale` / `snapshot_expired` alert this isolate raised once it holds a strictly newer copy
   * (`this.refreshedAt > this.said.refreshedAt`), using the exact `alert_key` it paged under.
   */
  private resolveSaidIfNewer(now: number): void {
    if (this.said.kind === "nothing" || this.refreshedAt <= this.said.refreshedAt) return;
    const prevRefreshedAt = this.said.refreshedAt;
    const alerts: readonly ("snapshot_stale" | "snapshot_expired")[] =
      this.said.kind === "stale"
        ? ["snapshot_stale"]
        : this.said.staleSaid
          ? ["snapshot_stale", "snapshot_expired"]
          : ["snapshot_expired"];
    this.said = { kind: "nothing" };
    const staleMs = Math.max(0, now - prevRefreshedAt);
    for (const alert of alerts) {
      this.log({
        level: "info",
        event: `${alert}_resolved`,
        alert_key: snapshotAlertKey(alert, prevRefreshedAt),
        version: this.copy?.version ?? 0,
        refreshed_at: this.refreshedAt,
        stale_ms: staleMs,
      });
    }
  }

  /**
   * The alerts on the copy's age, after a check (never on a read: an idle isolate's copy is old until its
   * next check says otherwise): `snapshot_stale` once it is past CONFIG_STALE_PAGE_AGE_MS (or `alertAgeMs`
   * when omitted) and still served, `snapshot_expired` once it is past CONFIG_MAX_AGE_MS. Each is said once;
   * as soon as a newer copy arrives, this isolate closes the alert key it paged (`resolveSaidIfNewer`), so the
   * incident resolves even when ConfigDO's rebuild succeeded with zero failures.
   */
  private watch(timing: SnapshotTiming, now: number): void {
    if (this.copy === null) return;
    this.resolveSaidIfNewer(now);
    const pageAgeMs = timing.stalePageAgeMs ?? timing.alertAgeMs;
    const age = now - this.refreshedAt;
    const expired = age > timing.maxAgeMs;
    if (!expired && age <= pageAgeMs) return;
    if (this.said.kind === "expired" || (this.said.kind === "stale" && !expired)) return;
    const staleSaid = this.said.kind === "stale";
    this.said = expired
      ? { kind: "expired", refreshedAt: this.refreshedAt, staleSaid }
      : { kind: "stale", refreshedAt: this.refreshedAt };
    const event: SnapshotAlert = expired ? "snapshot_expired" : "snapshot_stale";
    this.log({
      level: "alert",
      event,
      alert_key: snapshotAlertKey(event, this.refreshedAt),
      version: this.copy.version,
      refreshed_at: this.refreshedAt,
      age_ms: age,
      alert_age_ms: pageAgeMs,
      max_age_ms: timing.maxAgeMs,
    });
  }

  private usable(timing: SnapshotTiming, now: number): boolean {
    return this.copy !== null && now - this.refreshedAt <= timing.maxAgeMs;
  }

  /**
   * Whether the cached copy has gone longer than `UNCONFIRMED_RECHECK_MS` (300 s) without confirmation on
   * either the source clock (`confirmedAt`) or the isolate clock (`confirmedLocalAt`). Keeps cold/idle
   * isolates bounded to <= 300 s offline propagation even when signed workspace snapshots last 600 s.
   */
  private unconfirmedTooLong(now: number): boolean {
    return (
      this.copy !== null &&
      (now - this.confirmedAt > UNCONFIRMED_RECHECK_MS || now - this.confirmedLocalAt > UNCONFIRMED_RECHECK_MS)
    );
  }

  /** Whether a prior unconfirmed-only wait already gave up within `UNCONFIRMED_RECHECK_MS` without confirming. */
  private unconfirmedGaveUp(now: number): boolean {
    return now - this.unconfirmedGaveUpAt < UNCONFIRMED_RECHECK_MS;
  }

  /**
   * Whether a route of the copy reached its expiry (`RouteRecord.expiresAt`: its provider workspace's
   * signed snapshot, its pass or its quote ran out) after a source last confirmed the copy's version
   * current: the writer may hold it renewed (the console renews 600 s workspace snapshots from 225 s on,
   * and legacy 300 s snapshots at three quarters), so the copy is not read as it is before a check. A route
   * already past its expiry when the copy was confirmed is the writer's own state (a pass not renewed, the
   * database away and ConfigDO unable to rebuild), which no check changes. A copy with no such route keeps
   * the fast path. A binary search of the copy's distinct expiries (`expiries`), worked out once per copy.
   */
  private lapsed(now: number): boolean {
    const e = this.expiries;
    let lo = 0;
    let hi = e.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (routeServes(e[mid]!, now)) hi = mid;
      else lo = mid + 1;
    }
    // e[lo - 1]: the latest expiry at or before `now`.
    return lo > 0 && e[lo - 1]! > this.confirmedAt;
  }

  /** Whether a route of the copy that served when the copy was last confirmed reaches its expiry at or before `at`. */
  private lapsesBy(at: number): boolean {
    for (const expiry of this.expiries) {
      if (expiry <= this.confirmedAt) continue;
      return expiry <= at;
    }
    return false;
  }

  /** The check under way, unless it has gone one whole check without an answer (then it is given up). */
  private pending(timing: SnapshotTiming, now: number): Promise<void> | null {
    if (this.checking !== null && now - this.checkedAt >= (timing.checkMaxMs ?? timing.waitMs)) {
      this.log({ level: "warn", event: "snapshot_check_abandoned", version: this.copy?.version ?? 0, after_ms: now - this.checkedAt });
      this.checking = null;
    }
    return this.checking;
  }

  /**
   * One check; a failure keeps the copy and its age. With `confirmedAfter` it is a confirmation
   * (`confirm`): it asks for a version confirmed since then and does not count as the interval's check.
   * A check (not a confirmation, which keeps unknown keys off ConfigDO and so may stop at a lagging
   * replica) is judged by the age said next (`judgement`), and says the copy's age once it settled
   * (`watch`): what the sources told it, or, when none answered, the copy it could not refresh.
   * `ranking`: no request waits for it, so it asks for the ranking feed's changes too (a check of a copy the isolate
   * serves from, never a confirmation). A check that brings a new isolate its first copy from a source that keeps the
   * ranking feed (its answer says how its syncs with the collector go) is followed at once by one with the ranking, in
   * `background` (declared D7: the ranking one replica call after the first snapshot; review r31 finding 2), which no
   * request waits for.
   */
  private check(source: SnapshotSource, now: number, timing: SnapshotTiming, via?: Runner, confirmedAfter?: number, ranking = false, background?: (p: Promise<unknown>) => void): Promise<void> {
    const confirming = confirmedAfter !== undefined;
    const id = ++this.checks;
    const generation = this.generation;
    if (confirming) {
      this.confirmStartedAt = now;
      this.confirmingId = id;
    } else {
      this.checkedAt = now;
      this.checkingId = id;
    }
    const judge = confirming ? undefined : this.judgement(timing, now);
    const asked = ranking && !confirming && this.copy !== null ? this.base.ask() : undefined;
    if (asked !== undefined) this.rankingCheckedAt = now;
    const first = this.copy === null;
    /** The source keeps a copy of the ranking collector (it says how its syncs go): only then is the D7 check worth a call. */
    let feedKept = false;
    const run = (async () => {
      try {
        // Asked after this function returned, so the bookkeeping below always follows it.
        await null;
        const prevVersion = this.copy?.version ?? 0;
        const answer = await source.current(prevVersion, via, confirmedAfter, judge, asked);
        feedKept = answer.rankingFailingSince !== undefined;
        if (generation === this.generation) {
          this.keepsFeed = feedKept;
          this.feedFailing = answer.rankingFailingSince !== undefined && answer.rankingFailingSince !== null;
        }
        const took = this.take(answer, generation, timing, now);
        if (confirming && generation === this.generation && this.confirmingId === id) {
          const advanced = (this.copy?.version ?? 0) > prevVersion;
          const staleUnconfirmed = answer.version === 0 || confirmedAtOf(answer) < confirmedAfter! - timing.checkMs;
          this.confirmOutcome = advanced ? "advanced" : staleUnconfirmed ? "failed" : "unchanged";
        }
        // A base the requests can use again, newer than the one the last wait gave up on, ends the requests' cooldown at once
        // (`waitsForRanking`). The same copy again (a slow check that settles after the wait, inside the margin) does not.
        if (generation === this.generation && this.fed(gatewayNow()) && (this.copy?.ranking !== this.base || this.base.heldAsOf() > this.rankingGaveUpAsOf)) this.rankingGaveUpAt = -Infinity;
        if (asked !== undefined && generation === this.generation) {
          const at = gatewayNow();
          // A ranking answer the base took, by the source that gave it: the span of (b1) (ranking-base.ts `spanAt`).
          if (took) this.base.answeredBy(now, answer.source ?? "");
          this.base.checked(at, { alertAgeMs: timing.alertAgeMs, alertGroupMs: timing.alertGroupMs ?? Number.POSITIVE_INFINITY }, answer.rankingFailingSince);
          this.pointOf(answer.ranking, asked, answer.source ?? "", at);
        }
      } catch (error) {
        if (generation === this.generation) {
          if (confirming && this.confirmingId === id) this.confirmOutcome = "failed";
          this.log({ level: "warn", event: confirming ? "snapshot_confirm_failed" : "snapshot_check_failed", version: this.copy?.version ?? 0, message: error instanceof Error ? error.message : String(error) });
        }
      } finally {
        // A check given up meanwhile leaves the newer one in place, and says nothing for it; one from
        // before a `reset` touches nothing (the reset already let it go).
        if (generation === this.generation) {
          if (confirming) {
            if (this.confirmingId === id) this.confirming = null;
          } else if (this.checkingId === id) {
            this.checking = null;
            this.watch(timing, now);
          }
        }
      }
      if (first && this.copy !== null && feedKept && background !== undefined && generation === this.generation) background(this.check(source, now, timing, via, undefined, true));
    })();
    if (confirming) this.confirming = run;
    else {
      this.checking = run;
      this.checkingRanks = asked !== undefined;
    }
    return run;
  }

  /**
   * What an answer changes: a newer version replaces the copy; an answer for the copy's version
   * moves its `refreshedAt` and its confirmation forward. A source behind the copy changes nothing (a
   * replica behind the one read before must not move the copy back, nor confirm it), and neither does
   * an answer to a check started before a `reset` (`generation`): it would put the forgotten copy back.
   */
  private take(answer: SnapshotAnswer, generation: number, timing: SnapshotTiming, localAt: number): boolean {
    if (generation !== this.generation) return false;
    if (answer.snapshot !== null) assertSnapshotPreferencesLoaded(answer.snapshot);
    const confirmed = confirmedAtOf(answer);
    if (answer.snapshot !== null && (this.copy === null || answer.snapshot.version > this.copy.version)) {
      // A copy ranks with the isolate's base, unless it carries a checkpoint of its own (a test's).
      this.copy = answer.snapshot.ranking === null ? { ...answer.snapshot, ranking: this.base } : answer.snapshot;
      this.expiries = [...new Set(answer.snapshot.routes.map((r) => r.expiresAt))].sort((a, b) => a - b);
      this.confirmedAt = confirmed;
      this.confirmedLocalAt = localAt;
      this.refreshedAt = Math.max(this.refreshedAt, answer.refreshedAt);
    } else if (this.copy !== null && answer.version === this.copy.version) {
      this.refreshedAt = Math.max(this.refreshedAt, answer.refreshedAt);
      if (confirmed > this.confirmedAt) {
        this.confirmedAt = confirmed;
        this.confirmedLocalAt = Math.max(this.confirmedLocalAt, localAt);
      }
    }
    // Close any stale/expired alert this isolate raised as soon as it holds a newer copy (from a check, confirm or KV).
    this.resolveSaidIfNewer(localAt);
    // Clear any unconfirmed-recheck give-up backoff once confirmation has moved within UNCONFIRMED_RECHECK_MS.
    if (!this.unconfirmedTooLong(localAt)) this.unconfirmedGaveUpAt = -Infinity;
    // The ranking feed's changes go to the base whatever the snapshot's version says (the base outlives versions), after
    // the snapshot: an answer the base cannot read leaves ranking unmeasured, never the snapshot behind (`apply` never throws).
    // True when it brought a ranking answer the base took.
    return answer.ranking !== undefined && this.base.apply(answer.ranking, gatewayNow(), timing.ranking);
  }

  /**
   * The `ranking_check` point of a check that asked for the ranking with `asked` (`observe`), answered by `source`; never
   * fails the check.
   */
  private pointOf(answer: FeedAnswer | undefined, asked: FeedHave | null, source: string, at: number): void {
    if (this.metrics === null) return;
    try {
      this.metrics.write(rankingCheckPoint(answer, { ...this.base.size(), ageMs: this.base.ageAt(at) }, this.metrics.instance, { source, sameEpoch: asked !== null && answer !== undefined && answer.epoch === asked.epoch }));
    } catch {
      // Operations metrics only: the next check writes again.
    }
  }

  /**
   * A check now, with the ranking (tests: the check a request would start once its interval passed), awaited: what the
   * ranking feed brought since the last is in the base after it.
   */
  async rankingCheck(source: SnapshotSource, timing: SnapshotTiming): Promise<void> {
    if (this.copy === null) return;
    await this.check(source, gatewayNow(), timing, undefined, undefined, true);
  }

  /**
   * Forgets the copy, and the checks under way: their answers, when they come, change nothing
   * (`generation`), so the next read fetches afresh. Tests only; no production code calls it.
   */
  reset(): void {
    this.generation += 1;
    this.base = new RankingBase(this.log);
    this.copy = null;
    this.expiries = [];
    this.refreshedAt = 0;
    this.confirmedAt = 0;
    this.confirmedLocalAt = 0;
    this.checkedAt = -Infinity;
    this.rankingCheckedAt = -Infinity;
    this.checking = null;
    this.checkingRanks = false;
    this.keepsFeed = null;
    this.feedFailing = false;
    this.rankingGaveUpAt = -Infinity;
    this.rankingGaveUpAsOf = 0;
    this.unconfirmedGaveUpAt = -Infinity;
    this.confirming = null;
    this.confirmStartedAt = -Infinity;
    this.confirmOutcome = "none";
    this.storing = null;
    this.storedAt = -Infinity;
    this.said = { kind: "nothing" };
  }
}

/** A promise that never settles: a race's arm that must not end it. */
const NEVER = new Promise<never>(() => {});

/**
 * How long a routing read waits before it asks again a source that keeps a copy of the collector, after an answer that
 * brought no base it can use (`readRanked`): the replica refreshes its copy in the background meanwhile.
 */
const RANKED_RETRY_MS = 150;

/**
 * How often an entry asks for the ranking behind its own fetches (`rankAhead`): a third of CONFIG_ALERT_AGE_MS (60 s),
 * so a base stays current through a replica that answers the copy of the check before (two checks' worth of lag) while
 * only the load balancer's probes reach the entry.
 */
export const RANKING_AHEAD_MS = 20_000;

/**
 * Minimum spacing between unknown-key confirmations (`SnapshotCache.confirm`) after a confirmation
 * found no newer snapshot version. Bounds upstream confirmation load under unauthenticated random-key
 * floods (at most 4 checks/s per isolate) while allowing freshly created keys to confirm immediately
 * after normal periodic checks or once this cooldown passes.
 */
export const CONFIRM_COOLDOWN_MS = 250;

/** The most a request waits for a ranking base before it ranks (`refreshRanking`, inference/intake.ts `refreshedRanking`). */
export const RANKING_WAIT_MS = 500;

/**
 * How far ahead of `now` intake judges its ranking base (inference/intake.ts `refreshedRanking`, `refreshRanking`'s
 * `marginMs`): what the request's pre budget has left (`preLeftMs`), the time it may still spend on Gray's own
 * dependencies before its first upstream byte and so before its ranking, and never more than a sixth of
 * CONFIG_ALERT_AGE_MS (10 s at 60 s), so a large REQUEST_PRE_BUDGET_MS does not have every request refresh a base well
 * within its age. In production (REQUEST_PRE_BUDGET_MS 3 s) it is at most 3 s. gray-jobs' replicas keep an entry's base
 * younger than X + RANKING_AHEAD_MS, 40 s (ConfigReplicaDO `rankingWaitAgeMs`), so in steady state no base is inside
 * the margin and no request waits for one.
 */
export function rankingMarginMs(alertAgeMs: number, preLeftMs: number): number {
  return Math.max(0, Math.min(preLeftMs, Math.floor(alertAgeMs / 6)));
}

/** A wait of `ms` on `timers` (the platform's when absent): `done` resolves then, or when `signal` aborts, unless `cancel` came first. */
function sleep(ms: number, timers?: CheckTimers, signal?: AbortSignal): { readonly done: Promise<void>; fired(): boolean; cancel(): void } {
  let timer: unknown = null;
  let fired = false;
  let onAbort: (() => void) | null = null;
  const done = new Promise<void>((resolve) => {
    const fire = () => {
      if (fired) return;
      fired = true;
      if (timer !== null) {
        if (timers === undefined) clearTimeout(timer as ReturnType<typeof setTimeout>);
        else timers.clearTimeout(timer);
        timer = null;
      }
      if (onAbort !== null) {
        signal?.removeEventListener("abort", onAbort);
        onAbort = null;
      }
      resolve();
    };
    if (signal?.aborted === true) {
      fire();
      return;
    }
    timer = timers === undefined ? setTimeout(fire, ms) : timers.setTimeout(fire, ms);
    if (signal !== undefined) {
      onAbort = fire;
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
  return {
    done,
    fired: () => fired,
    cancel: () => {
      if (fired) return;
      if (timer !== null) {
        if (timers === undefined) clearTimeout(timer as ReturnType<typeof setTimeout>);
        else timers.clearTimeout(timer);
        timer = null;
      }
      if (onAbort !== null) {
        signal?.removeEventListener("abort", onAbort);
        onAbort = null;
      }
    },
  };
}

/** The isolate's cache. */
export const snapshots = new SnapshotCache();
