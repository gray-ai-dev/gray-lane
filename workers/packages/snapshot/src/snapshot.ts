import type { StackClientCoverage, StackClientPolicy, StackRouteClientCoverage } from "./account-clients.ts";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { partitionAcceptedClients } from "@gray/client-apps";
import type { Protocol } from "@gray/protocol";
import { compareUtf8, parsePlain, utf8Length } from "@gray/json";
import { DEFAULT_ROUTING_POLICY, officialReferencePricesOf, referencePricesOf, routingPolicyOfText, type ModelObservedWorkload, type ObservedWorkloadTotals, type OfficialReferencePrice, type OfficialReferencePriceValues, type ReferencePrice, type ReferencePriceValues, type RoutingPolicy } from "@gray/routing";
// The subpath, not the package: the gateway bundles this package, and @gray/control's other modules bring zod.
import { binds, kept, recordFromRow, type CodingAgentRecord, type CodingAgentRow, type OpencodeThinking } from "@gray/control/coding-agent";
import { streamsMedia } from "@gray/control";
import type { StackRouteAcceptedClientsEntry } from "./accepted-clients.ts";
import {
  applyLastLiveRouteGuard,
  evaluateStackCorrelationGuard,
  isGenuinePassVerification,
  nextRestrictedRouteLapses,
  nextStackCheckReadinessStaleState,
  nextStackCorrelationState,
  routeAvailabilityDownDetails,
  STACK_CHECK_READINESS_MAX_AGE_MS,
  type RecentProbeReport,
  type RestrictedRouteLapseState,
  type RouteAvailabilityDecision,
  type RouteAvailabilityEventMeta,
  type RouteAvailabilitySummary,
  type StackCheckReadinessStaleState,
  type StackCheckReadinessStaleTransition,
  type StackCorrelationCandidate,
  type StackCorrelationTransition,
  type StackMassUnavailableIncident,
  type StackMassUnavailableState,
} from "./availability.ts";
import { declineRunKey } from "./declining.ts";
import { bedrockHost } from "./bedrock-host.ts";
import type { HostEligibility } from "./verified-host.ts";
import { both, capabilityWords, CLAIM_WORDS, effectiveMappingCapabilities, fromClaims, mappingCapabilities, NO_CAPABILITIES, type Capabilities } from "./capabilities.ts";
import { endpointRow, parseVerification, providerRef, registeredRefs, supplierRef, type EndpointConfig, type ModelMapping, type ProviderEndpoint, type VerificationRecord } from "./control.ts";
import { parseSignedProbeReport, probeEvidence, type ChatCapField, type ModeCapabilities, type ProbeEvidence } from "./evidence.ts";
import { routeExpires } from "./expiry.ts";
import { modelFacts, modelLimits, noLimits, parseModelRecord, type ModelFacts, type SnapshotModelFacts, type SnapshotModelLimits, type StoredModelRecord } from "./facts.ts";
import { effectiveKeyState, isRole, keyExpiry, keyRefusal, type SnapshotKey } from "./keys.ts";
import type { SnapshotModelCheckKey } from "./model-check-keys.ts";
import {
  billingUnit,
  bindingHolds,
  currentPass,
  LATEST_END_DATE,
  MAX_CONCURRENCY,
  mergeLimits,
  meterShown,
  offerKey,
  parseOfferVersion,
  quotaKey,
  recordBindingHolds,
  validTerms,
  type ActiveOffer,
  type DispatchLimits,
  type OfferTerms,
  type OfferVersion,
  type RouteTag,
} from "./offers.ts";
import { validateRateOverlayPool, type PrivatePoolOverlay } from "./rate-overlay.ts";
import { restEndingChecks, routeRestChecks, type RouteRestChecks } from "./rests.ts";
import { recoverSnapshot, type SnapshotPayload, type VerifyingKeys } from "./signed.ts";

/**
 * The key, route and offer snapshot (docs/cloudflare-native.md section 4.1): what the server's
 * snapshot refresh builds every 2 s (crates/gray-gateway/src/inference.rs `refresh_snapshot`, with
 * `gateway_auth_snapshot`, `gateway_registry`, `probe_evidence`, `registered_endpoints`,
 * `active_offers`, `recover_snapshots`, `credentials_for_gateway`, `preferences_for` and
 * `workspace_routing_defaults` of crates/gray-control and crates/gray-gateway/src/provider_offers.rs),
 * built here by ConfigDO from PostgreSQL and versioned by its content.
 *
 * What differs from the server, by design:
 * - Keys: every key is in it, usable or not. Usability depends on the time (expiry), so the gateway
 *   decides it per request (`keyRefusal`); revocation is enforced by the account shards anyway.
 * - Credentials stay encrypted (nonce || AES-256-GCM, additional data the endpoint id, under the
 *   master key, as ControlStore::encrypt writes them); the gateway decrypts with its MASTER_KEY
 *   (`decryptCredential`). A route whose credential does not decrypt serves nothing, as the server
 *   drops it at refresh.
 * - No upstream clients (the platform connects) and no 4096-entry cap on capacities (a server
 *   memory bound).
 * - A route's `behavioralScore` is null: ranking treats it as neutral, as the server treats a missing score ("A
 *   detector outage or missing score must never remove a valid route"). Model authenticity (@gray/model-check) sets
 *   no weight; the ModelTrace routing weight it replaced is no longer read. Since 2026-12-15 an adverse standing holds
 *   the route back from customers instead (`modelCheckHeld`, `withModelCheckHolds`).
 *
 * The concurrency a route's supplier agreed to is published to the endpoint roots per capacity key
 * (one per endpoint, model and protocol, as the server keys capacity: inference.rs CapacityState),
 * not per endpoint.
 */

export const SNAPSHOT_FORMAT = 1;

/** The concurrency of a route without an approved price, which only non-production fixtures serve (inference.rs UNQUOTED_CONCURRENCY). */
export const UNQUOTED_CONCURRENCY = 2;

/**
 * The most requests at once a route takes, as its endpoint root is told: the one owner of the rule. A direct API's is
 * what its offer agrees to, its only limit. A relay stack's is `MAX_CONCURRENCY`, whatever its offer states (owner,
 * 2026-12-26): each of its accounts has a concurrency and windows of its own, which egress enforces before it dials.
 */
export function effectiveMaxConcurrency(config: Pick<EndpointConfig, "lane">, terms: Pick<OfferTerms, "max_concurrency"> | null): number {
  if (terms === null) return UNQUOTED_CONCURRENCY;
  return config.lane?.mode === "stack" ? MAX_CONCURRENCY : terms.max_concurrency;
}

/**
 * inference.rs `RouteCapabilities`: what serving may send a route. `chat` is what the report verified in every mode
 * the route serves (what a client config lists, the catalog's agent tier and image billing read); `modes` the
 * capabilities the endpoint claims and the report's checks proved in each mode, which serving asks of the route for
 * a request in that mode (`RouteCapabilities::chat_for`); `streamedOnly` that the route serves streamed requests
 * only (decision (a) of 2026-10-23). `streamedOnly` and `modes` are absent in a snapshot stored before them: the
 * flat values serve both modes, as before.
 */
export interface RouteCapabilities {
  readonly streaming: boolean;
  readonly streamedOnly?: boolean;
  readonly chat: Capabilities;
  readonly modes?: ModeCapabilities;
  readonly cacheTtl: boolean;
  /** Single Chat Completions output-cap field proved when the route honors only one of the two (Clause 2.4). Absent when both proved or non-Chat. */
  readonly chatCapField?: ChatCapField;
}

/** One (model, protocol) pair an enabled endpoint maps, and whether it is a confidential-lane endpoint's. */
export interface SnapshotMapped {
  readonly model: string;
  readonly protocol: Protocol;
  /** A confidential-lane endpoint maps the pair. Absent: a direct endpoint's mapping (the historical form). */
  readonly lane?: boolean;
}

/**
 * What a lane relay's route states (design v2 section B): the lane does not probe a relay, so every capability
 * the endpoint claims is taken as claimed — the vendor's API is what the relay resells, and the lane's own
 * admission is what proves the relay. A direct route takes only what its probe report proved.
 *
 * A relay stack's route (`lane.mode` `stack`) sends each request from Gray's VM to the vendor's own API with the model
 * pinned, so its capabilities are the vendor's model's (owner, 2026-11-19): what the reference catalog states of the
 * model (`stated`, `ModelReference.capabilities`), narrowed to what the endpoint declares when it declares any. The
 * console makes a stack endpoint with no declaration (console lane-stack/models.ts `stackEndpointConfig`), so the
 * reference is what its routes serve, are offered in the setups and are listed by. For a model the catalog does not
 * list (`stated` null) the route keeps its endpoint's claims, as every other lane relay's.
 */
export function laneRouteCapabilities(e: ProviderEndpoint, protocol: Protocol, stated: ReadonlySet<string> | null = null): RouteCapabilities {
  let claimed: Capabilities = NO_CAPABILITIES;
  try {
    claimed = fromClaims(e.config.capabilities) ?? NO_CAPABILITIES;
  } catch {
    claimed = NO_CAPABILITIES;
  }
  if (e.config.lane?.mode === "stack" && stated !== null) {
    const vendor = fromClaims([...stated].filter((word) => (CLAIM_WORDS as readonly string[]).includes(word))) ?? NO_CAPABILITIES;
    claimed = capabilityWords(claimed).length === 0 ? vendor : both(claimed, vendor);
  }
  const chat = mappingCapabilities(protocol, claimed);
  // Not probed, so neither mode is narrowed: both serve what the endpoint claims.
  return { streaming: true, streamedOnly: false, chat, modes: { buffered: chat, streamed: chat }, cacheTtl: false };
}

export type { RouteTag } from "./offers.ts";

export interface SnapshotRoute {
  /** The endpoint root's name for this route's permits (EndpointRootDO / EndpointShardDO, `capacityKey`). */
  readonly capacityKey: string;
  readonly endpointId: string;
  readonly workspaceId: string;
  readonly ownerUserId: string;
  readonly credentialGeneration: number;
  readonly configFingerprint: string;
  readonly config: EndpointConfig;
  readonly mapping: ModelMapping;
  /** The upstream URL: the endpoint's base URL with the mapping's native path. */
  readonly url: string;
  /** base64 of the stored credential: nonce || AES-256-GCM ciphertext, additional data the endpoint id. */
  readonly credential: string;
  /** Unix seconds: the earlier of the signed snapshot's and the verification's expiry. */
  readonly expires: number;
  readonly offer: ActiveOffer | null;
  /** The most requests at once the route takes (`effectiveMaxConcurrency`). */
  readonly maxConcurrency: number;
  readonly capabilities: RouteCapabilities;
  readonly evidenceId: string;
  readonly behavioralScore: number | null;
  /** routing::provider_ref and supplier_ref: the pseudonyms customer preferences name. */
  readonly providerRef: string;
  readonly supplierRef: string;
  /**
   * What the route's current report withdrew of what it had proved, after confirming the failure, as claim words,
   * when its own evidence lasted past the rebuild (catalog.rs `recovering_capabilities` at the refresh,
   * `routeRecovering`): OpenCode configs keep tool calling meanwhile. Listed as they are until the next rebuild, as
   * the server lists its catalog's until its next refresh. Absent (a snapshot older than release 4) or null: none.
   */
  readonly recovering?: { readonly words: readonly string[]; readonly untilMs: number } | null;
  /**
   * The thinkings of the passes the coding-agent check, or customers' requests of its shape, found for the route's
   * current binding (model_catalog.rs `proves_opencode` over catalog.rs `CatalogView::coding_agent`): the catalog
   * qualifies a listing for OpenCode's default when one is the thinking OpenCode sends the model now
   * (`withCodingAgentResults`). Absent (a snapshot older than release 4): none.
   */
  readonly codingAgentPasses?: readonly OpencodeThinking[];
  /**
   * A relay stack's route: until when (Unix ms) it takes traffic while the relay's VM serves an older release than one
   * Gray proposed since (@gray/control release-traffic.ts, the release traffic window). Absent: no limit.
   */
  readonly trafficUntilMs?: number;
  /**
   * Retired (owner, 2026-12-22): all providers on Gray stay anonymous, so `buildSnapshot` never emits `tag` on any
   * route even when rows exist in `control_provider_handles`. Kept optional on the type only for reading previously
   * serialized snapshots.
   */
  readonly tag?: RouteTag;
  /**
   * Handle-free opt-in route tier from the active offer (`terms.tier`, for example `"fast"` or `"priority"`), emitted
   * independently of supplier handles and `tag`. Absent for standard untiered routes.
   */
  readonly tier?: string;
  /**
   * True when live availability (`route_performance_hours` failure rule or a failed stack daily check)
   * currently pauses the route. Excluded from customer traffic, `/v1/models`, and serving catalog
   * rows when enforced until the next success; kept in `routes` so relay discovery stays intact and pinned model checks
   * can still probe recovery.
   */
  readonly availabilityDown?: true;
  /**
   * True whenever live availability judged the route failing (whether paused via `availabilityDown`,
   * kept online by Rule 1 as the last live route, or kept online by Rule 2.1 as an unprobed binding;
   * cleared when suppressed by N1 mass-outage correlation). `GatewayRouteRecord` carries it only for a route kept
   * online while enforcement is on, for the price floor alone (routing stays governed strictly by `availabilityDown`);
   * public uptime (`route_uptime_public_v2`),
   * `collectHealthyPartnerRelays`, and `flagshipCounts` still observe the route as failing.
   */
  readonly availabilityFailing?: true;
  /**
   * True when the route's model check stands adverse (`not_model` or `mixed`, @gray/model-check `heldFromCustomers`)
   * by the closed-hour rule the public catalog reads (`withModelCheckHolds`). The gateway sends it no customer request,
   * whatever ROUTE_AVAILABILITY_ENFORCE says (gateway.ts `routeRecord`), while pinned model checks still reach it, so a
   * later round can clear it. Absent: no adverse standing, or a route model checks do not cover.
   */
  readonly modelCheckHeld?: true;
  /**
   * True for a route of an endpoint marked `attested_upstream` that no pass in force covers: only the entry reaches the
   * endpoint, so its check needs the route published first. Always beside `modelCheckHeld`, which keeps customers off it
   * and lets the pinned check through; it carries what the endpoint claims, since the entry sends a check only to a route
   * that has the capability it asks for. A pass opens the route, and it is held again when the pass ends.
   */
  readonly attestedUnchecked?: true;
  /** Opt-in diagnostic only. Never a traffic deadline or an availability decision. */
  readonly stackSupplyObservation?: StackSupplyObservation;
  /**
   * When its relay has declined every request for the route's model since then (src/declining.ts `decliningVerdict`):
   * the listing (`/v1/models`, the Playground, the public catalog) leaves the route out. Routing ignores it: a decline
   * never rests, cools or excludes a route (the owner's 12-08 rule), so the route still gets its pre-dial try.
   */
  readonly decliningSinceMs?: number;
  /**
   * True for a confidential stack route whose current binding holds a passing daily model check
   * (`control_verifications`), so the catalog reports `verification.status: "passed"` instead of `"not_checked"`.
   */
  readonly stackVerified?: true;
  /**
   * Confirmed `@gray/client-apps` application ids admitted on this route (`lane_stack_routes.accepted_clients`).
   * Absent means all clients are admitted.
   */
  readonly acceptedClients?: readonly string[];
  /**
   * The verified host eligibility of the route's endpoint (verified-host.ts), on a route whose base URL is an AWS
   * Bedrock host alone (`bedrockHost`): the checker's stored state, its last pass among it. Whether it is eligible is
   * the reader's to work out with its own clock (`eligibleAt`); nothing here says so. Absent: no state is stored, and
   * the route serves no request kept to trusted hosts.
   */
  readonly hostEligibility?: HostEligibility;
  /**
   * The id of the one membership group this route is reserved for (`SnapshotContent.poolRoutes`). Set on every route
   * of `poolRoutes` and on no route of `routes` or `streamedOnlyRoutes`: a gateway serves a reserved route only to a
   * request resolved into that group, and drops one it finds anywhere else.
   */
  readonly reservedFor?: string;
}

/** Configured provider offer RPM/TPM limits propagated onto a route's capacity record. */
export interface CapacityQuotaLimits {
  readonly requestsPerMinute: number | null;
  readonly tokensPerMinute: number | null;
}

/** One capacity key with the most requests at once it takes (`effectiveMaxConcurrency`); `enabled` while a current pass covers its mapping (inference.rs refresh: CapacityState). */
export interface SnapshotCapacity {
  readonly capacityKey: string;
  readonly endpointId: string;
  readonly model: string;
  readonly protocol: Protocol;
  readonly maxConcurrency: number;
  readonly enabled: boolean;
  /**
   * The checks of the capacity's route that passed, by when they began (`routeRestChecks`), which end the rests its
   * endpoint root holds that began no later. Absent in a snapshot older than the field: none known.
   */
  readonly restChecks?: RouteRestChecks;
  /** Provider offer RPM/TPM limits for saturation monitoring; omitted when neither RPM nor TPM is configured. */
  readonly limits?: CapacityQuotaLimits;
}

/**
 * A content identity's recipient as the snapshot carries it (docs/cloudflare-native/content.md 2.6): the
 * newest generation of each (scope, day) the gateway may seal with, signed by the content Worker; the
 * gateway verifies the signature before it seals to it.
 */
export interface SnapshotRecipient {
  /** `workspace:<id>` or `anonymous`. */
  readonly scope: string;
  /** yyyymmdd, UTC. */
  readonly day: number;
  readonly generation: number;
  /** `age1...`. */
  readonly recipient: string;
  /** Base64 of the Ed25519 signature. */
  readonly signature: string;
  readonly sigKeyId: string;
}

/**
 * How long into a UTC day the snapshot still carries yesterday's recipients (content.md 2.6): the
 * gateway's longest stream, STREAM_TOTAL_SECONDS' default and maximum of an hour.
 */
export const RECIPIENT_YESTERDAY_MS = 3_600_000;

export interface SnapshotContent {
  readonly format: typeof SNAPSHOT_FORMAT;
  /**
   * control_auth_revision when this version's content was built. Not part of the digest (`contentDigest`): a
   * rebuild where only it moved keeps the version, and this value, as they were.
   */
  readonly authRevision: number;
  /** Every key, by token hash. */
  readonly keys: readonly SnapshotKey[];
  /**
   * Workspaces whose API keys are frozen (`workspace_card_controls.keys_frozen_at IS NOT NULL`, P1-091),
   * sorted by workspace id. Kept at the snapshot level rather than on `SnapshotKey` so older strict
   * key-record readers stay compatible.
   *
   * Two-step rollout:
   * - Step 1 (current): gateway and lane readers accept `frozenWorkspaces` and return 403 `card_keys_frozen`
   *   when present; `buildSnapshot` does NOT emit `frozenWorkspaces` yet and folds workspace freeze into
   *   `SnapshotKey.disabled` via `effectiveKeyState(...)` (401 `api_key_disabled` with neutral copy).
   * - Step 2 (after gateways roll out): emit sorted `frozenWorkspaces` from `buildSnapshot` so gateways
   *   distinguish `403 card_keys_frozen` from user-disabled `401 api_key_disabled`.
   */
  readonly frozenWorkspaces?: readonly string[];
  readonly routes: readonly SnapshotRoute[];
  /**
   * The routes that serve streamed requests only (`RouteCapabilities.streamedOnly`, decision (a) of 2026-10-23),
   * kept apart from `routes` so that a gateway older than them, which reads `routes` alone and would send such a
   * route buffered requests, never serves them at all (the route stays absent, as before the decision); a gateway
   * that knows them serves them streamed requests only (`snapshotRoutes`, `gatewayView`). Absent while there is none,
   * and in a snapshot stored before them.
   */
  readonly streamedOnlyRoutes?: readonly SnapshotRoute[];
  readonly capacities: readonly SnapshotCapacity[];
  /** Quota groups of offers with limits (inference.rs `quota_key`, capacity_limits::Limits). */
  readonly quotaLimits: readonly { readonly key: string; readonly limits: DispatchLimits }[];
  /** Each customer workspace's preferences, for the workspaces with usable keys. */
  readonly preferences: readonly { readonly workspaceId: string; readonly region: string; readonly lowBalanceMicrousd: number | null }[];
  /**
   * Whether the snapshot builder loaded workspace preferences (`control_preferences`) and workspace routing
   * defaults (`control_routing_defaults`, including workspace-level `verifiable: true`) cleanly (P0-13).
   * Step 1 writes `true` on every complete build while serving ingress readers accept pre-Step-1 snapshots
   * without the field (`undefined`) and reject explicit `false` (or non-boolean) values. Step 2 will require
   * `preferencesLoaded === true` at serving ingress after Step 1 has run live for at least `CONFIG_MAX_AGE_MS`.
   */
  readonly preferencesLoaded?: boolean;
  /**
   * Each workspace a key of this snapshot belongs to, by id: its home region (control_workspaces.home_region,
   * the region of the request that made it, @gray/config `requestRegion`), a Durable Object location hint.
   * Its account root is created there (C51) and requests under a client's Idempotency-Key are admitted there
   * (@gray/account AdmitInput.home); the gateway and gray-jobs' key publication name it from here.
   */
  readonly workspaces: readonly SnapshotWorkspace[];
  /** Each workspace's stated routing default (stored JSON the gateway parses). */
  readonly routingDefaults: readonly { readonly workspaceId: string; readonly routing: string }[];
  /**
   * The workspace-limit bucket of each published text model, by model id (@gray/config `MODEL_LIMIT_BUCKETS`): the one
   * table the gateway and the entries read an admission's bucket from. Absent from a snapshot of a release before it, and
   * a model it does not list has no bucket.
   */
  readonly limitBuckets?: Readonly<Record<string, string>>;
  /** Every reference naming a registered endpoint, published or not (routing::registered_refs). */
  readonly registered: readonly string[];
  /**
   * The (model, protocol) mappings of the enabled endpoints, verified or not. A pair mapped by a
   * confidential-lane endpoint carries `lane: true`, so a gateway can tell the lane's mappings from the
   * direct ones (design v2 section B, module L3): the main lane drops the lane pairs (a model only a relay
   * maps is a 404 there, not a 503) and the lane drops the direct ones. A pair both kinds map appears twice,
   * once per kind; `lane` absent is a direct mapping, so a snapshot stored before the field reads as before.
   */
  readonly mapped: readonly SnapshotMapped[];
  /**
   * The operator's translation policy as stored: the document of `translation_policy` (id 1), which
   * `PUT /ops/translation` publishes (crates/gray-gateway/src/translation/store.rs); null while none
   * is stored, and nothing is translated. The gateway parses it once per version (workers/gateway/
   * src/translate.ts). The server's seed file (GRAY_TRANSLATION_POLICY_FILE, used while nothing is
   * stored) has no counterpart here: a Worker has no file to read.
   */
  readonly translation: string | null;
  /**
   * `off` when ConfigDO's ENTRY_TRANSLATION is off: the confidential entry then serves each API's own routes only
   * (endpoint-route.ts `entryTranslationTargets`). Absent while it is on, the default, so a snapshot is the one it was
   * before the switch existed; the catalog reads the same value for the Model page.
   */
  readonly entryTranslation?: "off";
  /**
   * `off` when ConfigDO's ENTRY_MIXED_RANKING is off: gateways skip unified cross-protocol utility ranking and stay on
   * the native-only path (keeping outage and price-overflow translation fallbacks). Absent while on (the default).
   */
  readonly entryMixedRanking?: "off";
  /**
   * `on` when ConfigDO's ROUTE_AVAILABILITY_ENFORCE is `on`: `availabilityDown` hides routes and sole-provider models
   * from `/v1/models`, `GET /api/v1/catalog` `models[]` and customer routing. Absent while `off` (default in every
   * environment): availability is still computed, recorded and shown on uptime, but nothing is hidden from serving.
   */
  readonly routeAvailabilityEnforce?: "on";
  /**
   * The control database's replay key as stored (`control_master_key_state.replay_key`): base64 of
   * nonce || AES-256-GCM(master key, the key's 64 hex digits), additional data
   * `gray.endpoint-command.replay-key.v1` (crates/gray-control/src/master_key_rotation.rs). The gateway
   * opens it with its MASTER_KEY and derives the tool-call id keys from it, as the server derives them
   * (`tool_call_id_keys`), so the handles of both are one; it travels sealed, as the credentials do.
   * Null while the database holds none; absent in a snapshot stored before it travelled with it.
   */
  readonly replayKey?: string | null;
  /**
   * The content recipients of every workspace with a usable key and of the anonymous scope, for today,
   * tomorrow and, in the first RECIPIENT_YESTERDAY_MS of a day, yesterday; the newest generation of each
   * (scope, day), by scope then day. A snapshot stored before this field has none.
   */
  readonly contentRecipients: readonly SnapshotRecipient[];
  /**
   * What Gray knows about each model its routes serve besides the routes (facts.ts `ModelFacts`: the
   * model's metadata record completed by the reference catalog, model_metadata.rs `facts`), by model in
   * byte order; a model neither source knows has none. The gateway's model listings read them
   * (`GET /v1/models`, the agent setup's catalog). Absent in a snapshot stored before they travelled
   * with it, and when the writer has no reference catalog to read.
   */
  readonly modelFacts?: readonly SnapshotModelFacts[];
  /**
   * What bounds one request to each model its routes serve (facts.ts `ModelLimits`: model_metadata.rs
   * `limits` of the reference catalog and the model's record), by model in byte order, the models no source
   * states a limit for left out: the hold of a request that states no output limit and the cap it is sent
   * with are sized from them (@gray/holds `sizeReservation`). Lane routes' models are among them: the lane
   * holds as the main gateway does. Absent in a snapshot stored before they travelled with it, and when the
   * writer has neither source.
   */
  readonly modelLimits?: readonly SnapshotModelLimits[];
  /**
   * The largest context window any model of the reference catalog states (model_metadata.rs
   * `largest_window`, 2,000,000 tokens in the snapshot of 2026-10-15): a request to a model no source states
   * limits for is measured against it, and is sent no output cap while its hold covers it. Absent when the
   * writer has no reference catalog, or the catalog states no window, and in a snapshot stored before it
   * travelled with it.
   */
  readonly largestWindow?: number;
  /**
   * The public keys a model-check ticket is verified under (model-check-keys.ts; docs/model-authenticity-workflow.md,
   * "Probes are not billed"): ConfigDO's MODELTRACE_TICKET_KEYS, in its order. Absent (none set, and in a snapshot
   * stored before them): no request is a model check, on the main gateway and the lane entry alike.
   */
  readonly modelCheckKeys?: readonly SnapshotModelCheckKey[];
  /**
   * Retired (owner, 2026-12-22): all providers on Gray stay anonymous, so `buildSnapshot` never emits `handles` even
   * when rows exist in `control_provider_handles`. Kept optional on the type only for reading previously serialized
   * snapshots.
   */
  readonly handles?: Readonly<Record<string, string>>;
  /**
   * Retired (owner, 2026-12-22): all providers on Gray stay anonymous, so `buildSnapshot` never emits `names` even
   * when legacy rows in `control_provider_handles` have `show_name = true`. Kept optional on the type only for
   * reading previously serialized snapshots.
   */
  readonly names?: Readonly<Record<string, string>>;
  /**
   * The operator's routing policy and the routed models' reference prices (r17, docs/utility-routing.md "Configuration",
   * `snapshotRouting`): the stored row's version and document, which each gateway reads once per snapshot version, and
   * each routed model's reference price. Absent in a snapshot stored before it travelled with it (an earlier gray-jobs)
   * and from a reader without the row's read: the code's defaults at version 0, and no reference prices.
   */
  readonly routing?: SnapshotRouting;
  /**
   * Normalized private rate overlays, sorted by pool id. Omitted (`undefined`) whenever
   * no rate overlay pools exist so the serialized snapshot adds 0 bytes while unused.
   */
  readonly privatePools?: readonly PrivatePoolOverlay[];
  /**
   * Routes reserved for one membership group each (`SnapshotRoute.reservedFor`), kept apart from `routes` as
   * `streamedOnlyRoutes` is: a reader older than the field reads `routes` alone and never serves them, and no reader
   * of the public surfaces (`snapshotRoutes`, `mapped`, `registered`, `laneServed`, `laneOffers`, `modelFacts`) sees
   * them. Read only through `poolRoutesOf`. Sorted by capacity key; absent while there is none.
   */
  readonly poolRoutes?: readonly SnapshotRoute[];
  /** The capacities of `poolRoutes`' endpoints, kept apart from `capacities` for the same reason. Absent while none. */
  readonly poolCapacities?: readonly SnapshotCapacity[];
  /** Which clients the routes of a relay with lists on its accounts may be sent (account-clients.ts); absent while no relay has one. */
  readonly stackRouteClientCoverage?: StackClientCoverage;
}

/**
 * What the confidential lane bridge does with each field of a stored snapshot before a lane VM gets it (lane-bridge
 * snapshot-budget.ts `pruneLaneUnusedSnapshotFields`), an explicit allowlist: `keep` passes it as stored; `empty`
 * passes the field with no content (`[]`, or null for `translation`), which every lane view discards
 * (`gatewayView(snapshot, "lane")`); `opt_in` passes it only to a read that asks for it under the bridge's own rules;
 * `entry` passes it to a Gray-operated entry's key alone, never to a relay's VM; `drop` never passes it. A field the bridge does not find here is dropped, and the mapped type makes adding a field to
 * `Snapshot` without a rule here a type error: a new field reaches no lane until someone says it should.
 */
export type LaneSnapshotFieldRule = "keep" | "empty" | "opt_in" | "entry" | "drop";

export const LANE_SNAPSHOT_FIELD_RULES: { readonly [K in keyof Required<Snapshot>]: LaneSnapshotFieldRule } = Object.freeze({
  format: "keep",
  authRevision: "keep",
  keys: "keep",
  frozenWorkspaces: "keep",
  routes: "keep",
  streamedOnlyRoutes: "keep",
  capacities: "keep",
  quotaLimits: "keep",
  preferences: "keep",
  preferencesLoaded: "keep",
  workspaces: "keep",
  routingDefaults: "keep",
  limitBuckets: "keep",
  registered: "keep",
  mapped: "keep",
  translation: "empty",
  entryTranslation: "keep",
  entryMixedRanking: "keep",
  routeAvailabilityEnforce: "keep",
  replayKey: "keep",
  contentRecipients: "empty",
  modelFacts: "keep",
  modelLimits: "keep",
  largestWindow: "keep",
  modelCheckKeys: "keep",
  handles: "keep",
  names: "keep",
  routing: "keep",
  privatePools: "opt_in",
  poolRoutes: "opt_in",
  poolCapacities: "drop",
  stackRouteClientCoverage: "entry",
  version: "keep",
  digest: "keep",
  builtAt: "keep",
});

/** `SnapshotContent.routing`. */
export interface SnapshotRouting {
  /** The stored row's update time in ms; 0: none is stored, the code's defaults. */
  readonly version: number;
  /** The stored document's text, as `translation` travels; null: none is stored. */
  readonly document: string | null;
  /**
   * Each routed model's reference price, micro-USD per million tokens without the platform fee, by model in byte order:
   * the policy's override (`source: override`), else the reference catalog's (`source: catalog`); a model with neither
   * is absent. Conditional catalog prices are not read.
   */
  readonly referencePrices: readonly ReferencePrice[];
  /**
   * Each routed model's strictly first-party official API price, micro-USD per million tokens without the platform fee,
   * by model in byte order (OD-270 Option C): audited Tier 0 policy override (`source: "override"`), else first-party
   * catalog entry (`openrouter_1p_top` or `openrouter_1p_endpoint`); NEVER market `pricing_raw`. Omitted when empty.
   */
  readonly officialPrices?: readonly OfficialReferencePrice[];
  /**
   * Optional rolling per-model observed workload totals (from `route_usage_hours`) used when
   * `policy.adaptive.observedWorkload` is enabled. Omitted when absent or empty.
   */
  readonly observedWorkloads?: readonly ModelObservedWorkload[];
}

/** A published snapshot: the content, its version and when the rebuild that first produced it ran. */
export interface Snapshot extends SnapshotContent {
  readonly version: number;
  /** SHA-256 of the content's JSON: a rebuild that produces the same digest keeps the version. */
  readonly digest: string;
  readonly builtAt: number;
}

// ---------------------------------------------------------------- reading PostgreSQL

/** A row of `gateway_auth_snapshot`'s query (control_keys joined with control_members and the key's routing default). */
export interface AuthRow {
  readonly id: string;
  readonly token_hash: string;
  readonly user_id: string;
  readonly workspace_id: string;
  readonly role: string;
  readonly disabled: number;
  readonly revoked: number;
  readonly limit_microusd: number | null;
  readonly limit_period: string | null;
  readonly routing: string | null;
  /** JSON array text. */
  readonly models: string;
  readonly rpm: number;
  readonly expires_at: number | null;
  /** True when `workspace_card_controls.keys_frozen_at IS NOT NULL` for `workspace_id` (P1-091 single owner). */
  readonly workspace_keys_frozen?: boolean;
  /** `control_keys.owner_kind` ('user' or 'workspace', migration 0200); omitted or any other value reads as 'user'. */
  readonly owner_kind?: string;
}

export interface EndpointRowRaw {
  readonly id: string;
  readonly workspace_id: string;
  readonly owner_user_id: string;
  readonly config: string;
  readonly generation: number;
  readonly enabled: number;
  readonly capabilities_updated_at_ms?: number | null;
}

/** A `control_verifications` row as the registry reads it (`StoredVerification`): the endpoint it is stored under, and the record's JSON text. */
export interface StoredVerification {
  readonly endpoint_id: string;
  readonly record: string;
}

/** Why the rebuild left a routable endpoint or an offer out, or alerted on a malformed route policy (`SkipReason`). */
export type RouteSkipReason =
  | "endpoint_config_unparseable"
  | "verification_record_unparseable"
  | "probe_report_unparseable"
  | "offer_record_unparseable"
  | "unknown_accepted_clients"
  /** A reserved endpoint also in the public registry: kept out of every public field (fail closed). */
  | "reserved_endpoint_also_public"
  /** A reserved route whose group is not in `privatePools` (inactive, or the overlays are off): not published. */
  | "reserved_group_unlisted"
  /** A reserved `lane_relay` route whose group does not price by overlay: the lane cannot settle it, not published. */
  | "reserved_lane_route_unsupported_pricing";

/** Why the rebuild left a key out (`KeySkipReason`): its row does not parse or exceeds the per-key size budget. */
export type KeySkipReason = "key_role_unknown" | "key_models_unparseable" | "key_record_oversized";

/** Defensive UTF-8 byte ceiling (24 KiB) for a single serialized key record (or its models/routing text) in a snapshot (`OPS-06`), above the worst-case Console-accepted `models` + `routing` key while bounding corrupted DB rows well under a single chunk. */
export const SNAPSHOT_KEY_MAX_BYTES = 24_576;

/**
 * A key the rebuild left out (`SkippedKey`): not in the snapshot, so it is refused as an unknown key and never
 * served on terms that could not be read; every other key is built as before.
 */
export interface KeySkip {
  readonly keyId: string;
  readonly workspaceId: string;
  readonly reason: KeySkipReason;
  /** The parse error's text, at most ROUTE_SKIP_DETAIL_CHARS. */
  readonly detail: string;
}

/** What the rebuild left out and went on without: a route (an endpoint or an offer), or a key. */
export type RebuildSkip = RouteSkip | KeySkip;

/**
 * A route the rebuild left out (`SkippedEndpoint`): an endpoint, or the offer of one of its mappings, that serves
 * nothing until the row is repaired, while every other route is built as before.
 */
export interface RouteSkip {
  readonly endpointId: string;
  readonly workspaceId: string;
  readonly reason: RouteSkipReason;
  /** The parse error's text, at most ROUTE_SKIP_DETAIL_CHARS. */
  readonly detail: string;
}

/** The most of a parse error's text a skip keeps (wide_event/work.rs `MAX_ERROR_DETAIL`). */
const ROUTE_SKIP_DETAIL_CHARS = 300;

function routeSkip(endpointId: string, workspaceId: string, reason: RouteSkipReason, error: unknown): RouteSkip {
  const text = error instanceof Error ? error.message : String(error);
  return { endpointId, workspaceId, reason, detail: text.slice(0, ROUTE_SKIP_DETAIL_CHARS) };
}

export interface ProbeReportRow {
  readonly verification_id: string;
  readonly endpoint_id: string;
  readonly generation: number;
  readonly fingerprint: string;
  readonly signed_report: string;
}

/** An offer head's active version as `active_offers` reads it: the offer, its endpoint and workspace, and the record's JSON text. */
export interface StoredOffer {
  readonly offer_id: string;
  readonly endpoint_id: string;
  readonly workspace_id: string;
  readonly record: string;
}

/** What `active_offers` reads, in one read-only transaction (provider_offers::active_offers_of). */
export interface OfferFacts {
  /** The active version of every offer head, by offer id. */
  readonly records: readonly StoredOffer[];
  /** The endpoints those offers name. */
  readonly endpoints: readonly EndpointRowRaw[];
  /** Workspaces whose provider account is active (`approved_providers`). */
  readonly approved: readonly string[];
  /** Per offer head: the newest verification of its pair and, for an API that may bill units, the probe report behind it. */
  readonly latest: readonly { readonly offer_id: string; readonly record: string | null; readonly report: string | null }[];
}

/** A workspace row of the snapshot (`SnapshotContent.workspaces`). */
export interface SnapshotWorkspace {
  readonly workspaceId: string;
  /** A Durable Object location hint (@gray/config LOCATION_HINTS; the column's CHECK holds it to them). */
  readonly home: string;
}

/**
 * Whether a relay stack's `(relay, base_url, upstream_model)` route can serve traffic, is temporarily unable to serve,
 * or is statically absent:
 * - `"serving"`: at least one active covering account can serve the model.
 * - `"temporary"`: at least one panel account declares the model, but none can currently serve (`paused`, `held`,
 *   `waiting_credential`, `not_served`, `config_refused`).
 *   Stays in `snapshot.mapped` (so callers see 503 with Retry-After, never 404) while taking no traffic.
 * - `"absent"`: 0 panel accounts of the relay's vendor declare the upstream model. Excluded from `snapshot.mapped`
 *   while staying in `snapshot.routes` with `STACK_UNCOVERED_TRAFFIC_UNTIL_MS` to preserve relay discovery.
 */
export type StackCoverageStanding = "serving" | "temporary" | "absent";

export const STACK_REPORT_FRESH_MS = 3 * 60_000;

/** A report can remain in a cached snapshot far longer than its evidence is useful. */
export interface StackSupplyObservation {
  readonly reason: "accounts_cooling" | "credential_expired";
  readonly observedAtMs: number;
  readonly evidenceExpiresAtMs: number;
}

/** Read at time of use. Rebuild the allowlisted value rather than forwarding arbitrary signed fields. */
export function stackSupplyObservationAt(
  value: StackSupplyObservation | undefined, nowMs: number, trafficEndMs = Infinity,
): StackSupplyObservation | undefined {
  if (!value || !Number.isSafeInteger(nowMs)) return;
  const { reason, observedAtMs, evidenceExpiresAtMs } = value;
  if (reason !== "accounts_cooling" && reason !== "credential_expired") return;
  if (!Number.isSafeInteger(observedAtMs) || observedAtMs < 1_000_000_000_000 || observedAtMs > nowMs ||
      !Number.isSafeInteger(evidenceExpiresAtMs) || evidenceExpiresAtMs > observedAtMs + STACK_REPORT_FRESH_MS) return;
  const end = Math.min(evidenceExpiresAtMs, trafficEndMs);
  if (Number.isSafeInteger(end) && nowMs < end) return { reason, observedAtMs, evidenceExpiresAtMs: end };
}

/**
 * Predicate of a stack endpoint's relay, base URL and mapping's upstream model at `nowMs`. Boolean return values map
 * `true` to `"serving"` and `false` to `"absent"`.
 */
export interface StackCoveragePredicate {
  (relayId: string, baseUrl: string, upstreamModel: string): boolean | StackCoverageStanding;
  observation?(relayId: string, baseUrl: string, upstreamModel: string): StackSupplyObservation | undefined;
}

/** Shared stack-check readiness published by `MaintenanceDO` (`lane_stack_check_readiness`, N2). */
export interface StackCheckReadiness {
  readonly ready: boolean;
  readonly reason: string | null;
  readonly updatedAtMs: number;
}

/** One active route binding key passed to `recentProbeReports` / `bindingPassedChecks`. */
export interface RouteBindingQuery {
  readonly endpointId: string;
  readonly generation: number;
  readonly fingerprint: string;
  readonly model: string;
  readonly protocol: Protocol;
}

/** Per-rebuild availability evaluation report passed back to `ConfigDO` for Ops alerting & dark observe logs. */
export interface SnapshotAvailabilityReport {
  /** Public routes currently marked `availabilityDown: true` after N1 correlation guard and Rule 1 last-live guard. */
  readonly pausedRoutes: readonly RouteAvailabilityEventMeta[];
  /** Public routes held live by Rule 1 because pausing them would leave `(model, protocol)` with zero live routes. */
  readonly heldLastLive: readonly RouteAvailabilityEventMeta[];
  /** Public routes that tripped Trigger A/B/check while their current binding had never passed a genuine Gray check (Rule 2.1). */
  readonly unprobedRoutes: readonly RouteAvailabilityEventMeta[];
  /** Metadata for every route that tripped availability before Rule 1 (used if `ConfigDO` re-applies Rule 1 after `withModelCheckHolds`). */
  readonly downMetaByCapacityKey: ReadonlyMap<string, Pick<RouteAvailabilityEventMeta, "firstProblemMs" | "reason">>;
}

/** Optional correlation-guard, readiness-staleness, and Rule 1/2/4 availability hooks passed to `buildSnapshot` by `ConfigDO`. */
export interface StackCorrelationOptions {
  /** Persisted `ConfigDO` incident state from previous rebuilds (`null` when no incident is active). */
  readonly previousState?: StackMassUnavailableState | null;
  /** Called with the state transition once correlation has been evaluated (persisted & alerted after read succeeds). */
  readonly onTransition?: (transition: StackCorrelationTransition) => void;
  /** Persisted `ConfigDO` stale-readiness incident state from previous rebuilds (R1). */
  readonly previousReadinessStaleState?: StackCheckReadinessStaleState | null;
  /** Timestamp when the caller (`ConfigDO`) started, anchoring the missing-row grace window before any state is persisted. */
  readonly readinessStartedAtMs?: number;
  /** Called with the stale-readiness state transition once readiness has been checked (R1). */
  readonly onReadinessStaleTransition?: (transition: StackCheckReadinessStaleTransition) => void;
  /** Optional closed-list attempt-code validator (`isRouteAttemptCode`) for stack check failure records (N3 soak). */
  readonly isAttemptCode?: (code: string) => boolean;
  /** Persisted `ConfigDO` per-route same-hour lapse anchors for client-restricted routes (B3). */
  readonly previousRestrictedLapses?: ReadonlyMap<string, RestrictedRouteLapseState>;
  /** Called with the updated per-route lapse anchors once all restricted routes have been evaluated (B3). */
  readonly onRestrictedLapsesChange?: (next: ReadonlyMap<string, RestrictedRouteLapseState>) => void;
  /** True when ConfigDO's `ENTRY_TRANSLATION` is `"off"` (used by Rule 1 last-live-route guard). */
  readonly entryTranslationOff?: boolean;
  /** Optional main-gateway translation policy predicate for Rule 1 last-live-route guard. */
  readonly canTranslate?: (model: string, client: Protocol, upstream: Protocol) => boolean;
  /** Called with the post-N1, post-Rule-1, post-Rule-2.1 availability evaluation report. */
  readonly onAvailabilityReport?: (report: SnapshotAvailabilityReport) => void;
}

export interface SnapshotReader {
  auth(): Promise<{ readonly revision: number; readonly rows: readonly AuthRow[] }>;
  /** The home region of each of `workspaceIds` (control_workspaces.home_region), every one of them answered. */
  homes(workspaceIds: readonly string[]): Promise<readonly { readonly workspace_id: string; readonly home_region: string }[]>;
  /** The routable endpoints and the latest verification row of each binding (LATEST_VERIFICATIONS_SQL), in one read-only transaction. */
  registry(): Promise<{ readonly endpoints: readonly EndpointRowRaw[]; readonly verifications: readonly StoredVerification[] }>;
  probeReports(verificationIds: readonly string[]): Promise<readonly ProbeReportRow[]>;
  registeredEndpoints(): Promise<readonly (readonly [workspaceId: string, endpointId: string])[]>;
  offers(): Promise<OfferFacts>;
  signedSnapshots(workspaces: readonly string[]): Promise<readonly { readonly workspace_id: string; readonly signed: string; readonly sequence: number }[]>;
  /** The stored credentials of (workspace, endpoint, generation), only where the endpoint is enabled and not paused, quarantined or revoked; base64. */
  credentials(bindings: readonly { readonly workspace: string; readonly endpoint: string; readonly generation: number }[]): Promise<readonly { readonly id: string; readonly workspace_id: string; readonly generation: number; readonly credential: string }[]>;
  /**
   * For each holder, in order: its workspace's preferences, or null when the holder is not authorized to read them
   * (`preferences_for`'s Forbidden). A workspace-owned key (`workspace_owned: true`) authorizes against the workspace's
   * active state without requiring its creator to remain in `control_members`.
   */
  preferences(
    holders: readonly { readonly user_id: string; readonly workspace_id: string; readonly workspace_owned?: boolean }[],
  ): Promise<readonly ({ readonly region: string; readonly low_balance_microusd: number | null } | null)[]>;
  routingDefaults(): Promise<readonly { readonly workspace_id: string; readonly routing: string }[]>;
  /** The stored translation policy's document (`translation_policy`, id 1), or null when none is stored. */
  translationPolicy(): Promise<string | null>;
  /** The stored replay key, sealed, base64 (`SnapshotContent.replayKey`); a reader without it reads none. */
  replayKey?(): Promise<string | null>;
  /** The newest generation of each (scope, day) among `scopes` and `days` (control_content_identities, content.md 2.6). */
  contentRecipients(scopes: readonly string[], days: readonly number[]): Promise<readonly SnapshotRecipient[]>;
  /**
   * The stored metadata records of `models` (`model_records`: model, record text and who wrote it last,
   * model_records.rs `records`); a reader without it reads none. A row without `source` reads as a
   * provider's proposal, which bounds no hold.
   */
  modelRecords?(models: readonly string[]): Promise<readonly { readonly model: string; readonly record: string; readonly source?: string }[]>;
  /**
   * Each relay stack's traffic limit (@gray/control release-traffic.ts `trafficUntilByRelay` over STACK_TRAFFIC_SQL), by
   * relay id; a reader without it reads none.
   */
  stackTraffic?(): Promise<ReadonlyMap<string, { readonly untilMs: number }>>;
  /**
   * Which routes of the relay stacks `relayIds` an account of their relay can serve at `nowMs` (`StackCoveragePredicate`,
   * gray-jobs src/snapshot-reader.ts `stackCoverage`). A stack route with `"absent"` or `"temporary"` standing stays in
   * `routes` only to name its relay (`STACK_UNCOVERED_TRAFFIC_UNTIL_MS`) and has `capacities[].enabled = false`; `"absent"`
   * is also excluded from `mapped`, while `"temporary"` stays in `mapped` so callers see 503 rather than 404.
   */
  stackCoverage?(relayIds: readonly string[], nowMs: number): Promise<StackCoveragePredicate>;
  /**
   * What the VM deployments of the relay stacks `relayIds` serve (`StackDeploymentStanding`, @gray/lane-wire
   * `stackDeploymentStanding` over the console's lane_stack_deployments): a relay whose deployment
   * is gone — or has no deployment row at all (fail-closed) — publishes no route, one whose VM is starting or failed
   * publishes its routes to name it alone. A reader that omits `stackDeployments` (minimal unit-test mocks) treats
   * relays as serving and judges them by `stackCoverage` alone.
   */
  stackDeployments?(relayIds: readonly string[]): Promise<ReadonlyMap<string, StackDeploymentStanding>>;
  /**
   * Non-empty `lane_stack_routes.accepted_clients` allowlists for `relayIds`, keyed by
   * `offerKey(endpointId, requestedModel, protocol)`. Absent keys (or omitted method) admit all clients.
   */
  stackRouteAcceptedClients?(
    relayIds: readonly string[],
  ): Promise<ReadonlyMap<string, StackRouteAcceptedClientsEntry | readonly string[]>>;
  /**
   * The clients of the routes of every relay with a list on an account (@gray/lane-wire/stack-supply
   * `readStackClientPolicy`): they replace `stackRouteAcceptedClients`' for that relay's routes. A reader without it, or a
   * relay it does not name: as before.
   */
  stackClientPolicy?(relayIds: readonly string[], nowMs: number): Promise<StackClientPolicy>;
  /** Every registered public handle and its workspace (control_provider_handles); a reader without it reads none. */
  handles?(): Promise<readonly { readonly handle: string; readonly workspace_id: string; readonly show_name?: boolean }[]>;
  /**
   * Live traffic availability summaries from `route_performance_hours` for `endpointIds` over the
   * uptime lookback window, keyed by `offerKey(endpointId, model, protocol)`. A reader without it
   * treats every route as traffic-healthy. When `restrictedLapses` is supplied, the reader forwards
   * same-hour lapse anchors into `routeAvailabilityByKey` (B3).
   */
  routeAvailability?(
    endpointIds: readonly string[],
    nowMs: number,
    restrictedLapses?: ReadonlyMap<string, RestrictedRouteLapseState>,
  ): Promise<ReadonlyMap<string, RouteAvailabilitySummary>>;
  /**
   * The routes of `endpointIds` whose relay declines every request for their model (src/declining.ts), keyed by
   * `declineRunKey(endpointId, model, protocol)`, each with the time it has done so since. A reader without it lists
   * every route. `restricted` holds the keys of the client-restricted routes (`acceptedClients`, the same key), judged
   * by declining.ts `DecliningRestriction`.
   */
  decliningRoutes?(endpointIds: readonly string[], nowMs: number, restricted: ReadonlySet<string>): Promise<ReadonlyMap<string, number>>;
  /**
   * The stored verified host eligibility (verified-host.ts) of those of `endpointIds` that have one, by endpoint id. A
   * reader without it reads none, so no Bedrock route serves a request kept to trusted hosts.
   */
  hostEligibility?(endpointIds: readonly string[]): Promise<ReadonlyMap<string, HostEligibility>>;
  /**
   * Up to 4 recent verification rows per binding (`RECENT_ENDPOINT_VERIFICATIONS_SQL`, newest-first) for
   * `endpointIds`, used for the 2-consecutive-failed-checks availability rule. When omitted, `buildSnapshot`
   * falls back to the single latest row per binding from `registry()`.
   */
  recentVerifications?(endpointIds: readonly string[]): Promise<readonly StoredVerification[]>;
  /**
   * Up to 6 newest `control_probe_reports` summaries per active binding (`RECENT_PROBE_REPORTS_SQL`),
   * keyed by `${endpointId}\u0000${model}\u0000${protocol}\u0000${generation}\u0000${fingerprint}`,
   * for Trigger B (4 consecutive inconclusive probes >= 30m) and Rule 2.3 (`ws = 1` confirming check).
   */
  recentProbeReports?(bindings: readonly RouteBindingQuery[]): Promise<ReadonlyMap<string, readonly RecentProbeReport[]>>;
  /**
   * Set of binding keys (`${endpointId}\u0000${model}\u0000${protocol}\u0000${generation}\u0000${fingerprint}`)
   * that have ever passed a genuine Gray check in `control_verifications` (`BINDING_HAS_PASSED_CHECK_SQL`, Rule 2.1).
   * When omitted (minimal unit-test mocks), Rule 2.1 does not suppress pausing.
   */
  bindingPassedChecks?(bindings: readonly RouteBindingQuery[]): Promise<ReadonlySet<string>>;
  /**
   * Latest stack-check readiness published by `MaintenanceDO` (`lane_stack_check_readiness`, N2 + R1).
   * An omitted method (minimal unit-test readers) treats stack checks as ready. A missing row (`null`) or stale
   * heartbeat (`> STACK_CHECK_READINESS_MAX_AGE_MS`) is treated as not ready (hides no stack routes, traffic-down
   * ones included); a missing row waits `STACK_CHECK_READINESS_MISSING_GRACE_MS` before paging.
   */
  stackCheckReadiness?(): Promise<StackCheckReadiness | null>;
  /**
   * The stored routing policy's row (`routing_policy`, id 1, crates/gray-gateway/src/routing_policy/store.rs `load`), or
   * null when none is stored; a reader without it reads none, and the snapshot carries no `routing`.
   */
  routingPolicy?(): Promise<RoutingPolicyRow | null>;
  /**
   * Per-model rolling observed workload totals (from `route_usage_hours`) for real-workload effective pricing
   * (`adaptive.observed_workload`). Absent in minimal unit-test readers (omits `observedWorkloads` from snapshot).
   */
  observedWorkloads?(models: readonly string[], nowMs: number): Promise<ReadonlyMap<string, ObservedWorkloadTotals>>;
  /**
   * Normalized private rate overlay pools with active route overlays and active member workspaces.
   * Omitted when unused (adds 0 bytes to the snapshot).
   */
  privatePools?(nowMs: number): Promise<readonly PrivatePoolOverlay[]>;
  /**
   * The routable endpoints reserved for one membership group each, with that group's id, read in the transaction
   * `registry()` reads in. `registry()` must not return them; one it returns anyway is kept out of every public field
   * (`reserved_endpoint_also_public`). Their verifications come with `registry()`'s. Absent: none (adds 0 bytes).
   */
  reservedEndpoints?(): Promise<readonly { readonly reservedFor: string; readonly endpoint: EndpointRowRaw }[]>;
}

/** What the reference catalog states about a model (facts.ts), or null when it does not know it. */
export type ReferenceFacts = (model: string) => ModelFacts | null;

/**
 * The reference catalog as the snapshot's writer reads it (model_metadata.rs `reference`): what it states
 * about each model, and the largest context window it states of any (`largest_window`), null when it
 * states none.
 */
export interface ModelReference {
  readonly facts: ReferenceFacts;
  readonly largestWindow: number | null;
  /**
   * The reference price the catalog states for a model, micro-USD per million tokens (model_metadata.rs
   * `reference_price`: @gray/routing `catalogReferencePrice` of its `pricing_raw`), null for none. Absent: no
   * catalog prices; a routed model's reference is then the routing policy's override alone.
   */
  readonly prices?: (model: string) => ReferencePriceValues | null;
  /**
   * Strictly first-party official API price (`official_pricing` + `official_pricing_source` + `official_pricing_as_of`),
   * evaluated at `nowMs` when the catalog entry declares UTC time-of-day overrides, micro-USD per million tokens without
   * Gray's platform fee, null for none (NEVER market `pricing_raw`).
   * Absent: no catalog official prices (only audited Tier 0 overrides may populate `SnapshotRouting.officialPrices`).
   */
  readonly officialPrices?: (model: string, nowMs?: number) => OfficialReferencePriceValues | null;
  /**
   * The capability words (`capabilityWords`) the catalog states of a model by its Gray id, null when it does not list
   * it: a relay stack's routes serve these (`laneRouteCapabilities`). Absent: none stated of any model.
   */
  readonly capabilities?: (model: string) => ReadonlySet<string> | null;
  /** Input token threshold above which the vendor applies long-context tiered pricing; null when flat. */
  readonly longContextThreshold?: (model: string) => number | null;
  /**
   * Whether the vendor has retired `model` (or its `upstreamModel` on `baseUrl`) at `nowMs`
   * (`frontend/src/runtime/vendor-model-name.ts` `VENDOR_RETIRED`). A `lane_relay` mapping for a retired model is
   * excluded from `mapped`, has `capacities[].enabled = false`, and is published in `routes` with
   * `STACK_UNCOVERED_TRAFFIC_UNTIL_MS` so relay discovery never loses its relay while `/v1/models`, `laneOffers`,
   * `/api/v1/catalog`, and customer routing drop it at once. Absent: no model is retired.
   */
  readonly retired?: (model: string, nowMs: number, upstreamModel?: string, baseUrl?: string) => boolean;
}

/** The stored routing policy's row as the snapshot's reader reads it (`routing_policy`, id 1). */
export interface RoutingPolicyRow {
  readonly document: string;
  /** Milliseconds: the policy's version. */
  readonly updated_at: number;
  /** Operator identity (`routing_policy.updated_by`), when loaded by the snapshot reader. */
  readonly updated_by?: string;
  /**
   * True only when `routing_policy` matches a completed `credit_operator_actions` audit row (`who`, `when`, `value`,
   * `reason`). Tier 0 `reference_prices` overrides overlay `SnapshotRouting.officialPrices` only when true.
   */
  readonly audited?: boolean;
  /**
   * Per-model verified check/set timestamp (Unix ms) derived from each override's own `credit_operator_actions` row.
   * Unrelated policy republishes preserve an unchanged override's original timestamp instead of bumping to `updated_at`.
   */
  readonly overrideAsOfMs?: Readonly<Record<string, number>>;
}

/**
 * The snapshot's `routing` (docs/utility-routing.md "Configuration"): the stored row (null: none, the defaults at
 * version 0) as stored, and the reference prices of `models` (@gray/routing `referencePricesOf`): the policy's override,
 * else what `prices` states: the publisher's facts, which every gateway uses as they are. A document this build does not
 * read takes no override; it travels as stored, and the gateways and the roots run the defaults at the row's version
 * (`routingPolicyOfSnapshot`; the gateways say `routing_policy_invalid`).
 */
export function snapshotRouting(
  row: RoutingPolicyRow | null,
  models: Iterable<string>,
  prices: ((model: string) => ReferencePriceValues | null) | undefined,
  officialPrices?: ((model: string, nowMs?: number) => OfficialReferencePriceValues | null) | undefined,
  nowMs?: number,
  observedWorkloads?: ((model: string) => ObservedWorkloadTotals | null) | undefined,
): SnapshotRouting {
  const version = row?.updated_at ?? 0;
  const document = row?.document ?? null;
  const { policy } = routingPolicyOfSnapshot({ version, document, referencePrices: [] });
  const uniqueModels = [...new Set(models)];
  const officialLookup =
    officialPrices === undefined
      ? () => null
      : nowMs === undefined
        ? officialPrices
        : (model: string) => officialPrices(model, nowMs);
  const official = officialReferencePricesOf(policy, uniqueModels, officialLookup, {
    audited: row?.audited === true,
    ...(row?.overrideAsOfMs === undefined ? {} : { asOfMsByModel: row.overrideAsOfMs }),
  });
  const observed: ModelObservedWorkload[] = [];
  if (policy.adaptive?.observedWorkload === true && observedWorkloads !== undefined) {
    for (const model of [...uniqueModels].sort(compareUtf8)) {
      const totals = observedWorkloads(model);
      if (totals !== null && totals.requests > 0) observed.push({ model, ...totals });
    }
  }
  return {
    version,
    document,
    referencePrices: referencePricesOf(policy, uniqueModels, prices ?? (() => null)),
    ...(official.length === 0 ? {} : { officialPrices: official }),
    ...(observed.length === 0 ? {} : { observedWorkloads: observed }),
  };
}

/**
 * The policy a snapshot's `routing` runs (docs/utility-routing.md "Configuration"), the gateways' and the roots' alike: its
 * document's at its version; the code's defaults at version 0 for none (a snapshot without `routing`, or no row); and
 * for a document that does not read the code's defaults at the row's version, `invalid` then saying why: the roots take
 * them too (`recordParams` of that version), and a valid document written later has a higher version.
 */
export function routingPolicyOfSnapshot(routing: SnapshotRouting | undefined): { readonly policy: RoutingPolicy; readonly invalid: string | null } {
  if (routing === undefined) return { policy: DEFAULT_ROUTING_POLICY, invalid: null };
  const read = routingPolicyOfText(routing.document, routing.version);
  return read.ok ? { policy: read.policy, invalid: null } : { policy: { ...DEFAULT_ROUTING_POLICY, version: routing.version }, invalid: read.message };
}

/** A read the server's refresh would fail on: ConfigDO keeps the last snapshot and logs it. */
export class SnapshotError extends Error {
  constructor(what: string, options?: { readonly cause?: unknown }) {
    super(what, options);
    this.name = "SnapshotError";
  }
}

/** Which preferences check failed while building or loading a snapshot (P0-13). */
export type PreferencesLoadSource = "preferences" | "routing_defaults" | "preferences_loaded_false";

/**
 * Raised when workspace preferences or workspace routing defaults fail to load during a snapshot build,
 * or when a snapshot carries `preferencesLoaded: false` (or a non-boolean value). ConfigDO catches this
 * to refuse building or publishing a partial snapshot and emit a structured error while retaining the
 * previous complete snapshot.
 */
export class SnapshotPreferencesError extends SnapshotError {
  readonly source: PreferencesLoadSource;

  constructor(source: PreferencesLoadSource, message: string, options?: { readonly cause?: unknown }) {
    super(message, options);
    this.name = "SnapshotPreferencesError";
    this.source = source;
  }
}

/**
 * Validates the `preferencesLoaded` marker at serving ingress (P0-13 Step 1):
 * - `undefined`: accepted in Step 1 for rolling-deploy compatibility with snapshots built before Step 1.
 * - `true`: accepted (preferences and workspace routing defaults loaded completely).
 * - `false` or any non-boolean value: rejected so a partial or malformed snapshot never replaces the
 *   last known good complete snapshot.
 *
 * Step 2 will tighten this single owner to require `preferencesLoaded === true` once Step 1 has been
 * live for at least `CONFIG_MAX_AGE_MS`.
 */
export function assertSnapshotPreferencesLoaded(snapshot: { readonly preferencesLoaded?: unknown; readonly version?: unknown }): void {
  const loaded = snapshot.preferencesLoaded;
  if (loaded === undefined || loaded === true) return;
  const version = typeof snapshot.version === "number" ? ` ${snapshot.version}` : "";
  throw new SnapshotPreferencesError(
    "preferences_loaded_false",
    loaded === false
      ? `snapshot${version} has preferencesLoaded=false: refusing partial snapshot`
      : `snapshot${version} has invalid preferencesLoaded (${typeof loaded})`,
  );
}

const ENCODER = new TextEncoder();
const sha256Hex = (text: string) => bytesToHex(sha256(ENCODER.encode(text)));

const NAME_PART = /^[A-Za-z0-9._-]{1,64}$/;

/**
 * The endpoint root name of a capacity key (@gray/endpoint `rootName` accepts [A-Za-z0-9._:-]{1,128}):
 * `endpoint:protocol:` and 16 hex digits of the model's SHA-256 (a model id may hold `/`, `@`, `+`).
 * An endpoint id outside [A-Za-z0-9._-]{1,64} is hashed too.
 */
export function capacityKey(endpointId: string, model: string, protocol: Protocol): string {
  const endpoint = NAME_PART.test(endpointId) ? endpointId : `x${sha256Hex(endpointId).slice(0, 32)}`;
  return `${endpoint}:${protocol}:${sha256Hex(model).slice(0, 16)}`;
}

export function parseAuthRow(r: AuthRow): SnapshotKey {
  const read = authRecord(r);
  if ("skipped" in read) throw new SnapshotError(`key ${r.id}: ${read.skipped.detail}`);
  return read.key;
}

/**
 * `gateway_auth_record`: the snapshot key of a stored key row. A key whose row does not parse is left out, so it is
 * refused as an unknown key: it must never authenticate on terms that could not be read, and the other keys are
 * built as before. The role is read first, then the models.
 */
export function authRecord(r: AuthRow): { readonly key: SnapshotKey } | { readonly skipped: KeySkip } {
  const skipped = (reason: KeySkipReason, detail: string) => ({ skipped: { keyId: r.id, workspaceId: r.workspace_id, reason, detail: detail.slice(0, ROUTE_SKIP_DETAIL_CHARS) } });
  if (!isRole(r.role)) return skipped("key_role_unknown", `the role ${JSON.stringify(r.role)} is not one this build knows`);
  const modelsBytes = utf8Length(r.models);
  if (modelsBytes > SNAPSHOT_KEY_MAX_BYTES) return skipped("key_record_oversized", `the models payload is ${modelsBytes} bytes, above ${SNAPSHOT_KEY_MAX_BYTES}`);
  if (r.routing !== null) {
    const routingBytes = utf8Length(r.routing);
    if (routingBytes > SNAPSHOT_KEY_MAX_BYTES) return skipped("key_record_oversized", `the routing payload is ${routingBytes} bytes, above ${SNAPSHOT_KEY_MAX_BYTES}`);
  }
  let models: unknown;
  try {
    models = parsePlain(r.models);
  } catch {
    return skipped("key_models_unparseable", "the models are not JSON");
  }
  if (!Array.isArray(models) || models.some((m) => typeof m !== "string")) return skipped("key_models_unparseable", "the models are not a list of strings");
  const state = effectiveKeyState({
    revoked: r.revoked !== 0 || r.role === "viewer",
    disabled: r.disabled !== 0,
    workspaceKeysFrozen: r.workspace_keys_frozen === true,
  });
  // Step 1 rolling-deploy compatibility (P1-091): fold workspace freeze into `disabled` on `SnapshotKey`
  // until Step 2 begins emitting top-level `SnapshotContent.frozenWorkspaces` after all gateways upgrade.
  const key: SnapshotKey = {
    keyId: r.id,
    tokenHash: r.token_hash,
    workspaceId: r.workspace_id,
    userId: r.user_id,
    role: r.role,
    disabled: r.disabled !== 0 || state === "frozen",
    revoked: state === "revoked",
    limitMicrousd: r.limit_microusd,
    limitPeriod: r.limit_period,
    routing: r.routing,
    models: models as string[],
    // `rpm as u32` in gateway_auth_snapshot: the stored int8 taken modulo 2^32, as Rust's cast does
    // (a negative or huge value is not one the console writes).
    requestsPerMinute: Number(BigInt.asUintN(32, BigInt(r.rpm))),
    expiresAt: keyExpiry(r.expires_at),
  };
  const keyBytes = utf8Length(JSON.stringify(key));
  if (keyBytes > SNAPSHOT_KEY_MAX_BYTES) return skipped("key_record_oversized", `the key record is ${keyBytes} bytes, above ${SNAPSHOT_KEY_MAX_BYTES}`);
  return { key };
}

/** What the gateway routes from (`GatewayRegistry`). */
export interface Registry {
  readonly endpoints: ProviderEndpoint[];
  /** The latest verification of each mapping of their current bindings. */
  readonly evidence: VerificationRecord[];
  /** The routable endpoints left out because a row stored for them does not parse. */
  readonly skipped: RouteSkip[];
}

/**
 * `gateway_registry_of`: the registry from the routable endpoints' rows and every verification row (rowid order).
 * A routable endpoint whose stored configuration does not parse is left out, and so is one with a stored
 * verification record that does not parse, whichever mapping that record was of: which binding's latest it was
 * cannot be told, and an older pass must not stand in for it. Every other endpoint routes as before. Left out:
 * first the configurations, then the records, each in endpoint order; a record of an endpoint that is not routable
 * is ignored.
 */
export function registryOf(rows: readonly EndpointRowRaw[], verifications: readonly StoredVerification[]): Registry {
  const skipped: RouteSkip[] = [];
  const parsed: ProviderEndpoint[] = [];
  for (const row of rows) {
    try {
      parsed.push(endpointRow(row));
    } catch (error) {
      skipped.push(routeSkip(row.id, row.workspace_id, "endpoint_config_unparseable", error));
    }
  }
  const records: VerificationRecord[] = [];
  const unreadable = new Map<string, unknown>();
  for (const row of verifications) {
    try {
      records.push(parseVerification(parsePlain(row.record)));
    } catch (error) {
      if (!unreadable.has(row.endpoint_id)) unreadable.set(row.endpoint_id, error);
    }
  }
  const endpoints = parsed.filter((e) => {
    if (!unreadable.has(e.id)) return true;
    skipped.push(routeSkip(e.id, e.workspace_id, "verification_record_unparseable", unreadable.get(e.id)));
    return false;
  });
  return { endpoints, evidence: latestEvidence(records, endpoints), skipped };
}

/**
 * The newest verification row of each binding (endpoint, model, API) of the endpoints `endpoints` names (a FROM item
 * `e` with a column `id`), read through the index control_verification_pair_latest and nothing else: `extra` adds
 * columns of the binding (`b.m`, `b.p`) to the two the readers take, `endpoint_id` and `record`.
 *
 * - The bindings: each endpoint's first (model, API) in the index's order, then the next one after it, until there is
 *   none (a loose index scan: one probe a binding, however many rows a binding has).
 * - Of each binding the newest `checked_at`, and of a tie the later rowid: the first rows of its range in the index. A
 *   record without a `checked_at` is the newest (NULLS FIRST), so one that does not read still leaves its endpoint
 *   out, as before. Nothing else filters that read: a condition the index does not hold (the record's generation, say)
 *   makes the planner expect to walk far along the range before a row passes and read the binding's every row
 *   instead (measured on production: 263 rows a binding, 99 ms for 64 bindings, against 3.6 ms).
 * - In the order (endpoint, model, API).
 *
 * It read every row before (2026-11-06 to 2026-11-16: DISTINCT ON over the whole table, each record's JSON parsed):
 * production's 16,810 rows for 45 bindings, 103 ms and a 9.5 MB sort on disk, in the route table's rebuild every
 * CONFIG_REBUILD_MS (2 s), growing with every check ever recorded. Now 2 ms, by the number of bindings alone; the two
 * gave the same 45 rows on production and the same 24 on staging (2026-11-16). What differs: the order (it was each
 * binding's oldest row's; no reader depends on it); a row the writers never store, a record without a model or an
 * API, is not read; and a binding is the column's endpoint with the record's model and API (a record that names
 * another endpoint than its column, which the writers never store either, was a binding of its own).
 */
/** Whether `snapshot` enforces `availabilityDown` hiding on `/v1/models`, catalog `models[]`, and customer routing. */
export function routeAvailabilityEnforced(snapshot: Pick<SnapshotContent, "routeAvailabilityEnforce">): boolean {
  return snapshot.routeAvailabilityEnforce === "on";
}

function latestVerificationsSql(endpoints: string, extra = "", limit = 1): string {
  const [model, protocol] = ["((v.record::jsonb #>> '{model}'))", "((v.record::jsonb #>> '{protocol}'))"];
  const next = (after: string) => `SELECT ${model} AS m,${protocol} AS p FROM control_verifications v WHERE v.endpoint_id=${after} ORDER BY ${model},${protocol} LIMIT 1`;
  return (
    `WITH RECURSIVE b(endpoint_id,m,p) AS (SELECT e.id,s.m,s.p FROM ${endpoints} CROSS JOIN LATERAL (${next("e.id")}) s ` +
    `UNION ALL SELECT b.endpoint_id,n.m,n.p FROM b CROSS JOIN LATERAL (${next(`b.endpoint_id AND (${model},${protocol})>(b.m,b.p)`)}) n) ` +
    `SELECT b.endpoint_id,r.record${extra} FROM b CROSS JOIN LATERAL (SELECT v.record FROM control_verifications v WHERE v.endpoint_id=b.endpoint_id AND ${model}=b.m AND ${protocol}=b.p ` +
    `ORDER BY ((v.record::jsonb #>> '{checked_at}')::BIGINT) DESC,v.rowid DESC LIMIT ${limit}) r ORDER BY b.endpoint_id,b.m,b.p`
  );
}

/**
 * The verification rows `registryOf` and `latestEvidence` need (`gateway_registry_read`):
 * the newest row of each binding of every endpoint (`latestVerificationsSql`). The same text as crates/gray-control
 * `LATEST_VERIFICATIONS_SQL`.
 */
export const LATEST_VERIFICATIONS_SQL = latestVerificationsSql("control_endpoints e");

/** Up to 4 newest verification rows per binding (newest-first) across all endpoints for consecutive check-failure rules. */
export const RECENT_VERIFICATIONS_SQL = latestVerificationsSql("control_endpoints e", "", 4);

/**
 * `LATEST_VERIFICATIONS_SQL` of one workspace's endpoints only (`$1`, the workspace ID): the console's onboarding status
 * and a member's checks page read their own workspace's latest record of each binding, never every workspace's
 * (crates/gray-control `LATEST_WORKSPACE_VERIFICATIONS_SQL`, the same text).
 */
export const LATEST_WORKSPACE_VERIFICATIONS_SQL = latestVerificationsSql("(SELECT id FROM control_endpoints WHERE workspace_id=$1) e");

/** `LATEST_VERIFICATIONS_SQL` of the endpoints `$1` lists (a text array), each row with its binding's `model` and `protocol`. */
export const LATEST_ENDPOINT_VERIFICATIONS_SQL = latestVerificationsSql("unnest($1::text[]) AS e(id)", ",b.m AS model,b.p AS protocol");

/** Up to 4 newest verification rows per binding (newest-first) for the endpoints `$1` lists (a text array). */
export const RECENT_ENDPOINT_VERIFICATIONS_SQL = latestVerificationsSql("unnest($1::text[]) AS e(id)", ",b.m AS model,b.p AS protocol", 4);

/**
 * Up to 6 newest `control_probe_reports` rows per active route binding (`control_probe_reports_binding` index):
 * parameters are parallel arrays `($1 endpoint_id, $2 generation, $3 fingerprint, $4 model, $5 protocol)` where
 * `$5` holds unquoted `@gray/protocol` names (matched to `control_probe_reports.protocol` JSON-string column).
 */
/**
 * Lightweight 0.4ms watermark query for `ConfigDO` steady-state caching (`control_probe_reports` &
 * `control_verifications`): uses backward index-only scans on `control_probe_reports_rowid_key` and
 * `control_verifications_rowid_key`, plus per-endpoint `control_probe_reports_endpoint_latest`.
 */
export const AVAILABILITY_PROBES_WATERMARK_SQL =
  "SELECT " +
  "COALESCE((SELECT MAX(rowid) FROM control_probe_reports),0)::BIGINT AS probe_max_rowid," +
  "COALESCE((SELECT MAX(m) FROM unnest($1::text[]) AS e(id) " +
  "LEFT JOIN LATERAL (SELECT p.checked_ms AS m FROM control_probe_reports p WHERE p.endpoint_id=e.id ORDER BY p.checked_ms DESC LIMIT 1) t ON true),0)::BIGINT AS probe_max_checked_ms," +
  "COALESCE((SELECT MAX(rowid) FROM control_verifications),0)::BIGINT AS ver_max_rowid";

/**
 * Up to 6 newest `control_probe_reports` summary fields per active route binding (Trigger B & Rule 2.3):
 * extracts ONLY `status`, `evaluator_version`, and `inconclusive_codes` directly in SQL (never pulling
 * multi-KB `signed_report` JSON blobs over Hyperdrive), using `control_probe_reports_binding`.
 */
export const RECENT_PROBE_REPORTS_SQL =
  "SELECT b.endpoint_id,b.model,b.protocol,b.generation,b.fingerprint,r.checked_ms,r.status,r.evaluator_version,r.inconclusive_codes " +
  "FROM unnest($1::text[],$2::bigint[],$3::text[],$4::text[],$5::text[]) WITH ORDINALITY AS b(endpoint_id,generation,fingerprint,model,protocol,ord) " +
  "CROSS JOIN LATERAL (" +
  "SELECT p.checked_ms," +
  "(doc.j #>> '{report,router_evidence,status}') AS status," +
  "COALESCE(NULLIF(doc.j #>> '{report,evaluator_version}',''),NULLIF(doc.j #>> '{report,router_evidence,evaluator_version}',''),'') AS evaluator_version," +
  "CASE WHEN (doc.j #>> '{report,router_evidence,status}')='inconclusive' THEN " +
  "ARRAY(SELECT DISTINCT c->>'code' FROM jsonb_array_elements(" +
  "CASE WHEN jsonb_typeof(doc.j #> '{report,checks}')='array' THEN doc.j #> '{report,checks}' ELSE '[]'::jsonb END" +
  ") AS c WHERE c->>'status'='inconclusive' AND COALESCE(c->>'code','')<>'') " +
  "ELSE ARRAY[]::text[] END AS inconclusive_codes " +
  "FROM (SELECT p.checked_ms,p.rowid,p.signed_report FROM control_probe_reports p " +
  "WHERE p.endpoint_id=b.endpoint_id AND p.model=b.model AND p.protocol=('\"' || b.protocol || '\"') " +
  "AND p.generation=b.generation AND p.fingerprint=b.fingerprint " +
  "ORDER BY p.checked_ms DESC,p.rowid DESC LIMIT 6) p " +
  "CROSS JOIN LATERAL (SELECT CASE WHEN pg_input_is_valid(p.signed_report,'jsonb') THEN p.signed_report::jsonb END AS j) doc" +
  ") r ORDER BY b.ord,r.checked_ms DESC";

/**
 * Current route bindings that have at least one genuine passing check in `control_verifications` (Rule 2.1),
 * explicitly excluding `operational-withdrawal-v1/*`, `master-key-rotation-v1/*`, `inconclusive-hold-v1/*`,
 * `traffic-renewal-v1/*`, `budget-deferral-v1/*`, and `account-block-deferral-v1/*` (exact parity with
 * `isGenuinePassVerification`). Uses `CROSS JOIN LATERAL (... LIMIT 1)` so PostgreSQL drives an Index Scan
 * on `control_verification_pair_latest` instead of a full-table Parallel Seq Scan.
 */
export const BINDING_HAS_PASSED_CHECK_SQL =
  "SELECT b.endpoint_id,b.model,b.protocol,b.generation,b.fingerprint " +
  "FROM unnest($1::text[],$2::bigint[],$3::text[],$4::text[],$5::text[]) AS b(endpoint_id,generation,fingerprint,model,protocol) " +
  "CROSS JOIN LATERAL (" +
  "SELECT 1 FROM control_verifications v " +
  "WHERE v.endpoint_id=b.endpoint_id " +
  "AND ((v.record::jsonb #>> '{model}'))=b.model " +
  "AND ((v.record::jsonb #>> '{protocol}'))=b.protocol " +
  "AND ((v.record::jsonb #>> '{credential_generation}')::BIGINT)=b.generation " +
  "AND ((v.record::jsonb #>> '{config_fingerprint}'))=b.fingerprint " +
  "AND (v.record::jsonb ->> 'outcome')='pass' " +
  "AND COALESCE(v.record::jsonb ->> 'evaluator_version','') NOT LIKE 'operational-withdrawal-v1/%' " +
  "AND COALESCE(v.record::jsonb ->> 'evaluator_version','') NOT LIKE 'master-key-rotation-v1/%' " +
  "AND COALESCE(v.record::jsonb ->> 'evaluator_version','') NOT LIKE 'inconclusive-hold-v1/%' " +
  "AND COALESCE(v.record::jsonb ->> 'evaluator_version','') NOT LIKE 'traffic-renewal-v1/%' " +
  "AND COALESCE(v.record::jsonb ->> 'evaluator_version','') NOT LIKE 'budget-deferral-v1/%' " +
  "AND COALESCE(v.record::jsonb ->> 'evaluator_version','') NOT LIKE 'account-block-deferral-v1/%' " +
  "ORDER BY ((v.record::jsonb #>> '{checked_at}')::BIGINT) DESC LIMIT 1" +
  ") hit";

/** Stable binding key for `recentProbeReports` and `bindingPassedChecks`. */
export const routeBindingKey = (endpointId: string, model: string, protocol: Protocol, generation: number, fingerprint: string): string =>
  `${endpointId}\u0000${model}\u0000${protocol}\u0000${generation}\u0000${fingerprint}`;

/** `gateway_registry`'s evidence: the newest record per (endpoint, model, protocol), of the endpoint as it is now. */
export function latestEvidence(records: readonly VerificationRecord[], endpoints: readonly ProviderEndpoint[]): VerificationRecord[] {
  const latest = new Map<string, VerificationRecord>();
  for (const v of records) {
    const binding = `${v.endpoint_id}\u0000${v.model}\u0000${v.protocol}`;
    const old = latest.get(binding);
    // Records come in rowid order; a later record with the same checked_at wins (`old.checked_at <= v.checked_at`).
    if (old === undefined || old.checked_at <= v.checked_at) latest.set(binding, v);
  }
  return [...latest.values()].filter((v) => endpoints.some((e) => e.id === v.endpoint_id && e.credential_generation === v.credential_generation && e.config_fingerprint === v.config_fingerprint));
}

/**
 * The quote a route of `e` for `m` is priced by, or null: an active offer (`activeOffers`) whose binding to the endpoint
 * still holds. The writer gives every route this quote, and a route without one is not served (the gateway's route
 * table drops it). The one rule of a priced route: the RFQ timer evaluates it too (`pricedRoutePairs`).
 */
export function routeQuote(offers: ReadonlyMap<string, ActiveOffer>, e: ProviderEndpoint, m: ModelMapping): ActiveOffer | null {
  const offer = offers.get(offerKey(e.id, m.requested_model, m.protocol));
  return offer !== undefined && bindingHolds(e, offer.terms) ? offer : null;
}

/**
 * The (endpoint, model, protocol) pairs (`offerKey`) of `facts`' endpoints whose route is priced at `at` by `routeQuote`,
 * over `activeOffers(facts, at)`: what the console's RFQ timer reads (offer-facts.ts `readOfferFacts`, scoped to a
 * pool's endpoints) before it calls a pool's supply ready.
 */
export function pricedRoutePairs(facts: OfferFacts, at: number): Set<string> {
  const offers = activeOffers(facts, at);
  const priced = new Set<string>();
  for (const row of facts.endpoints) {
    let e: ProviderEndpoint;
    try {
      e = endpointRow(row);
    } catch {
      continue;
    }
    for (const m of e.config.mappings) if (routeQuote(offers, e, m) !== null) priced.add(offerKey(e.id, m.requested_model, m.protocol));
  }
  return priced;
}

/**
 * `active_offers`: approved offers in range, still bound to their endpoint, of an approved provider, with a
 * current pass that shows the offer's meter.
 *
 * A confidential-lane relay's offer is the exception (design v2 section B): it has no console-obtained
 * verification — its accounts are sealed to the TEE and the console cannot probe it — so its approved offer
 * is active on the offer's own terms, and what serves in place of the pass is the lane's attestation of the
 * relay. `validTerms` and the endpoint binding still apply, as to any offer.
 *
 * So is the offer of an endpoint marked `attested_upstream` while no pass is in force: its check goes through the entry,
 * which needs the route, priced, before the first pass. The route is then held from customers (`attestedUnchecked`).
 */
export function activeOffers(facts: OfferFacts, at: number, onSkip: (skip: RouteSkip) => void = () => {}): Map<string, ActiveOffer> {
  const versions: OfferVersion[] = [];
  for (const row of facts.records) {
    // An offer whose record does not parse is left out, said as a skipped route; the other offers are read on.
    let record: OfferVersion;
    try {
      record = parseOfferVersion(row.record);
    } catch (error) {
      onSkip(routeSkip(row.endpoint_id, row.workspace_id, "offer_record_unparseable", `offer ${row.offer_id}: ${error instanceof Error ? error.message : String(error)}`));
      continue;
    }
    if (record.status === "approved" && validTerms(record.terms, at)) versions.push(record);
  }
  // An endpoint whose configuration does not parse is taken as gone: its offers are not active. The registry
  // leaves it out and says so (`registryOf`).
  const endpoints = new Map<string, ProviderEndpoint>();
  for (const row of facts.endpoints) {
    try {
      endpoints.set(row.id, endpointRow(row));
    } catch {
      // Not active, as above.
    }
  }
  const approved = new Set(facts.approved);
  const latest = new Map(facts.latest.map((l) => [l.offer_id, l]));
  const active = new Map<string, ActiveOffer>();
  for (const record of versions) {
    const e = endpoints.get(record.terms.endpoint_id);
    if (!e || !recordBindingHolds(e, record) || !approved.has(e.workspace_id)) continue;
    if (e.config.auth === "lane_relay") {
      const t = record.terms;
      active.set(offerKey(t.endpoint_id, t.model, t.protocol), {
        offer_id: record.offer_id,
        version: record.version,
        terms: t,
        eligible_until: t.valid_until ?? LATEST_END_DATE,
      });
      continue;
    }
    const l = latest.get(record.offer_id);
    // A latest record that does not parse is no pass: the offer is not active, and the others are read on. The
    // registry leaves its endpoint out and says so (`registryOf`).
    let latestRecord: VerificationRecord | null = null;
    try {
      latestRecord = l?.record ? parseVerification(parsePlain(l.record)) : null;
    } catch {
      continue;
    }
    const pass = currentPass(e, record.terms, latestRecord, at);
    if (pass === null && e.config.attested_upstream === true) {
      const t = record.terms;
      active.set(offerKey(t.endpoint_id, t.model, t.protocol), { offer_id: record.offer_id, version: record.version, terms: t, eligible_until: t.valid_until ?? LATEST_END_DATE });
      continue;
    }
    if (pass === null) continue;
    if (billingUnit(record.terms.protocol) !== null && l?.report) {
      const report = parseSignedProbeReport(l.report);
      // A report that does not parse leaves its offer inactive, said as a skipped route (`verified_until_each`).
      if (report === null) {
        onSkip(routeSkip(e.id, e.workspace_id, "probe_report_unparseable", `the probe report behind verification ${pass.id} does not parse`));
        continue;
      }
      if (!meterShown(record.terms, report.cost)) continue;
    }
    const t = record.terms;
    active.set(offerKey(t.endpoint_id, t.model, t.protocol), {
      offer_id: record.offer_id,
      version: record.version,
      terms: t,
      eligible_until: t.valid_until === null ? pass.expires_at : Math.min(pass.expires_at, t.valid_until),
    });
  }
  return active;
}

export { offerKey };

/**
 * The pass a route of `m` on `e` is built on at `at` (Unix seconds), as the server's refresh finds it: the first of
 * `records` of the mapping's current binding that passed, checked by then and not yet expired.
 */
export function routePass(e: ProviderEndpoint, m: ModelMapping, records: readonly VerificationRecord[], at: number): VerificationRecord | undefined {
  return records.find(fresh(e, m, at));
}

/** What a direct route stands on (`routeEvidence`): the signed pass, and when the route ends. */
export interface RouteEvidence {
  readonly pass: VerificationRecord;
  readonly expires: number;
}

/**
 * What a route of `m` on `e` stands on at `at` (inference.rs `route_evidence`), or none. `records` are the registry's
 * (`latestEvidence`), `listed` the verifications of the workspace's signed snapshot, which ends at `snapshotExpiresAt`.
 *
 * - The registry's latest record of the mapping must be a current pass (`routePass`): a newer record that is not a
 *   pass (a failure, a withdrawal) ends the route at once, signed or not.
 * - The route stands on the record of the mapping the signed snapshot lists, when that is itself a current pass of the
 *   binding: the latest record once the snapshot lists it, and until then the earlier pass it still lists. Its id, what
 *   it proved and its recovering words are the route's. So while a newer pass is not listed yet the route is what it
 *   was: a capability that newer pass withdrew is still served until the snapshot lists it, at most one maintenance
 *   scan later.
 * - It ends at the earliest of the snapshot's end, that record's and the latest record's (a deferral copies a pass
 *   under a new id with an earlier end).
 *
 * A re-check that passes writes a new record at once, and the workspace's snapshot is republished after it (by the
 * job's end or the next maintenance scan). The route used to need the newest record listed, so every passing re-check
 * took its model out of the routes until then, and copies of the route table built in that window went on being served
 * after it (production, 2026-11-16: a model that passed at 03:28:47Z came and went four times in the next 30 s).
 */
export function routeEvidence(e: ProviderEndpoint, m: ModelMapping, records: readonly VerificationRecord[], listed: readonly VerificationRecord[], snapshotExpiresAt: number, at: number): RouteEvidence | undefined {
  const latest = routePass(e, m, records, at);
  if (latest === undefined) return undefined;
  const pass = listed.find(fresh(e, m, at));
  return pass === undefined ? undefined : { pass, expires: Math.min(routeExpires(snapshotExpiresAt, pass.expires_at), latest.expires_at) };
}

function fresh(e: ProviderEndpoint, m: ModelMapping, at: number) {
  return (v: VerificationRecord) =>
    v.endpoint_id === e.id &&
    v.model === m.requested_model &&
    v.protocol === m.protocol &&
    v.outcome === "pass" &&
    v.checked_at <= at &&
    v.expires_at > at &&
    v.credential_generation === e.credential_generation &&
    v.config_fingerprint === e.config_fingerprint;
}

/**
 * inference.rs RouteCapabilities::of: what the report behind the route's current pass proved, cut to what the
 * endpoint claims for the route's API; nothing (plain buffered requests) for a pass without a report that binds.
 */
export function routeCapabilities(e: ProviderEndpoint, protocol: Protocol, record: VerificationRecord, evidence: ProbeEvidence | undefined): RouteCapabilities {
  const none: RouteCapabilities = { streaming: false, streamedOnly: false, chat: NO_CAPABILITIES, modes: { buffered: NO_CAPABILITIES, streamed: NO_CAPABILITIES }, cacheTtl: false };
  if (!evidence) return none;
  const matches =
    evidence.passed &&
    evidence.endpoint_id === record.endpoint_id &&
    evidence.report_endpoint_id === record.endpoint_id &&
    evidence.model === record.model &&
    evidence.protocol === record.protocol &&
    evidence.credential_generation === record.credential_generation &&
    evidence.config_fingerprint === record.config_fingerprint &&
    record.endpoint_id === e.id &&
    record.protocol === protocol;
  if (!matches) return none;
  const claimed = fromClaims(e.config.capabilities);
  const proved = (proof: Capabilities) => (claimed === null ? NO_CAPABILITIES : both(effectiveMappingCapabilities(e.config.base_url, protocol, claimed, e.capabilities_updated_at_ms), proof));
  return {
    streaming: evidence.streaming,
    streamedOnly: evidence.streaming && !evidence.buffered,
    cacheTtl: evidence.cache_ttl,
    ...(evidence.chat_cap_field === undefined ? {} : { chatCapField: evidence.chat_cap_field }),
    chat: proved(evidence.verified),
    modes: { buffered: proved(evidence.modes.buffered), streamed: proved(evidence.modes.streamed) },
  };
}

/**
 * The endpoint configuration a route of `mapping` carries in the snapshot (inference.rs `RouteRecord::claims`): the
 * endpoint's own, except that a route of an API with a streamed form (@gray/control `STREAMED_MEDIA_PROTOCOLS`) claims
 * `streaming` exactly when its mapping declared that the model streams (`mappingStreams`) and the report of its current
 * pass proved the streamed form (`capabilities.streaming`, the `streaming_api_contract` check). An endpoint-wide
 * `streaming` or `stream` claim says nothing for such a route, and is left out of its configuration.
 *
 * Every entry sends a streamed request of these APIs only to a route whose configuration claims `streaming` (gateway
 * apis/pure.ts `streams`, which reads the route's `config.capabilities`, in every lane release since the standard
 * APIs), so the rule takes effect with the snapshot, whatever release an entry runs. The route's configuration
 * fingerprint is the endpoint's, computed from what is stored.
 */
export function routeConfig(config: EndpointConfig, mapping: ModelMapping, capabilities: Pick<RouteCapabilities, "streaming">): EndpointConfig {
  if (!streamsMedia(mapping.protocol)) return config;
  const others = config.capabilities.filter((claim) => claim !== "streaming" && claim !== "stream");
  const claims = mapping.streaming === true && capabilities.streaming ? [...others, "streaming"] : others;
  if (claims.length === config.capabilities.length && claims.every((claim, i) => claim === config.capabilities[i])) return config;
  return { ...config, capabilities: claims };
}

/**
 * inference.rs `mode_capabilities`: the chat capabilities a route serves each mode with, null for a mode it does not
 * serve, from what `routeCapabilities` gives serving. A pass without a report serves plain buffered requests.
 */
export function servedModes(c: RouteCapabilities): { readonly buffered: Capabilities | null; readonly streamed: Capabilities | null } {
  const modes = c.modes ?? { buffered: c.chat, streamed: c.chat };
  return { buffered: c.streamedOnly === true ? null : modes.buffered, streamed: c.streaming ? modes.streamed : null };
}

/**
 * catalog.rs `recovering_capabilities`: what a route's report withdrew after confirming the failure
 * (`ProbeEvidence.withdrew`), as claim words, while the report's own evidence lasts (until `untilMs`): nothing for
 * a report that is not the passing one of this binding; of the claims, those the endpoint still makes for the
 * mapping's API (buffered answers, streaming and cache lifetime always). Null when there is nothing.
 */
export function recoveringCapabilities(e: ProviderEndpoint, protocol: Protocol, record: VerificationRecord, evidence: ProbeEvidence | undefined): { words: string[]; untilMs: number } | null {
  if (!evidence) return null;
  const matches =
    evidence.passed &&
    evidence.endpoint_id === record.endpoint_id &&
    evidence.report_endpoint_id === record.endpoint_id &&
    evidence.model === record.model &&
    evidence.protocol === record.protocol &&
    evidence.credential_generation === record.credential_generation &&
    evidence.config_fingerprint === record.config_fingerprint &&
    record.endpoint_id === e.id &&
    record.protocol === protocol;
  if (!matches) return null;
  const claims = fromClaims(e.config.capabilities);
  if (claims === null) return null;
  const claimed = capabilityWords(effectiveMappingCapabilities(e.config.base_url, protocol, claims, e.capabilities_updated_at_ms));
  // Buffered answers, streaming and the cache lifetime no provider claims: they are always among them.
  const words = evidence.withdrew.filter((claim) => claim === "buffered" || claim === "streaming" || claim === "cache_ttl" || claimed.includes(claim));
  return words.length === 0 ? null : { words, untilMs: evidence.expires_at_ms };
}

/**
 * catalog.rs `recovering_capabilities` at `nowMs`, as the server reads it at a refresh: the words of
 * `recoveringCapabilities` while the withdrawing report's evidence lasts, else none (`routeRecovering`).
 */
export function recoveringCapabilitiesAt(e: ProviderEndpoint, protocol: Protocol, record: VerificationRecord, evidence: ProbeEvidence | undefined, nowMs: number): string[] {
  return routeRecovering(e, protocol, record, evidence, nowMs)?.words ?? [];
}

/**
 * What a route's snapshot carries as recovering (`SnapshotRoute.recovering`): `recoveringCapabilities` when the
 * withdrawing report's evidence lasts past `nowMs`, the rebuild's time, as the server's `refresh_catalog` reads
 * catalog.rs `recovering_capabilities` at the refresh; else none. The gateway lists the words as the snapshot carries
 * them until the next rebuild drops them, as the server lists its catalog's until its next refresh (area
 * `scenario-opencode`, `recovering-tools-lapse-between-refreshes`): at most one rebuild late.
 */
export function routeRecovering(e: ProviderEndpoint, protocol: Protocol, record: VerificationRecord, evidence: ProbeEvidence | undefined, nowMs: number): { words: string[]; untilMs: number } | null {
  const found = recoveringCapabilities(e, protocol, record, evidence);
  return found !== null && nowMs < found.untilMs ? found : null;
}

/**
 * catalog.rs `projection`: the words the catalog lists each of `routes` with at `nowMs`, from the pass of its binding
 * among `records` then (`routePass`; the server hands it the records its routes stand on, `routeEvidence`, and the
 * gateway lists the words its routes carry, which `buildSnapshot` takes from the same record) and that pass's report
 * in `proofs`: what the
 * report verified of the endpoint's claims (`routeCapabilities`' chat capabilities, a gateway route's `proved`) and
 * what it withdrew that clients' configs keep (`recoveringCapabilitiesAt`). A route without such a pass has neither.
 */
export function catalogProjection(
  routes: readonly (readonly [ProviderEndpoint, ModelMapping])[],
  records: readonly VerificationRecord[],
  proofs: ReadonlyMap<string, ProbeEvidence>,
  nowMs: number,
): { capabilities: string[]; recovering: string[] }[] {
  const at = Math.floor(nowMs / 1000);
  return routes.map(([e, m]) => {
    const v = routePass(e, m, records, at);
    if (v === undefined) return { capabilities: [], recovering: [] };
    const proof = proofs.get(v.id);
    return { capabilities: capabilityWords(routeCapabilities(e, m.protocol, v, proof).chat), recovering: recoveringCapabilitiesAt(e, m.protocol, v, proof, nowMs) };
  });
}

/**
 * model_catalog.rs `proves_opencode`: whether `found`, a route's coding-agent result, proves that the route of
 * `model` over `protocol` on `endpoint` serves OpenCode's agent turn: a pass, of the route's binding now. A route
 * published under a new credential or configuration is not proven by the old one's pass.
 */
export function provesOpencode(found: CodingAgentRecord, endpoint: { readonly id: string; readonly credential_generation: number; readonly config_fingerprint: string }, model: string, protocol: Protocol): boolean {
  return found.outcome === "passed" && binds(found, endpoint, model, protocol);
}

/**
 * The thinkings of the passes among `found` of `route`'s current binding (model_catalog.rs `proves_opencode`: a
 * pass, of the route's binding now; catalog.rs `findings` keeps the shape this release checks).
 */
export function codingAgentPasses(found: readonly CodingAgentRecord[], route: Pick<SnapshotRoute, "endpointId" | "credentialGeneration" | "configFingerprint" | "mapping">): OpencodeThinking[] {
  const endpoint = { id: route.endpointId, credential_generation: route.credentialGeneration, config_fingerprint: route.configFingerprint };
  return kept(found, endpoint, route.mapping)
    .filter((r) => provesOpencode(r, endpoint, route.mapping.requested_model, route.mapping.protocol))
    .map((r) => r.thinking);
}

/** `url.set_path(native_path)` on the base URL, refused when it would leave the base's host. */
export function routeUrl(baseUrl: string, nativePath: string): string | null {
  let base: URL;
  try {
    base = new URL(baseUrl);
  } catch {
    return null;
  }
  const url = new URL(base.href);
  url.pathname = nativePath;
  return url.host === base.host ? url.href : null;
}

/**
 * The content's digest, which versions the snapshot (ConfigDO): SHA-256 of its JSON (every list is built in a fixed
 * order) without `authRevision`. That counter moves on every write to control_keys, control_members, control_sessions
 * and control_admins (their triggers): each console sign-in, sign-out and workspace switch, and keys the snapshot does
 * not carry. Nothing the gateway is served reads it, so a rebuild where only it moved keeps its version instead of
 * sending every replica and isolate a copy of the same snapshot.
 */
export function contentDigest(content: SnapshotContent): string {
  const { authRevision: _counter, ...served } = content;
  return sha256Hex(JSON.stringify(served));
}

const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** yyyymmdd of `ms`, UTC. */
function utcDay(ms: number): number {
  const d = new Date(ms);
  return d.getUTCFullYear() * 10000 + (d.getUTCMonth() + 1) * 100 + d.getUTCDate();
}

/** The days the snapshot carries recipients for at `nowMs` (content.md 2.6): today, tomorrow, and early in a day yesterday. */
export function recipientDays(nowMs: number): number[] {
  const day = 86_400_000;
  const days = [utcDay(nowMs), utcDay(nowMs + day)];
  if (nowMs % day < RECIPIENT_YESTERDAY_MS) days.unshift(utcDay(nowMs - day));
  return days;
}

/** The auth/key-only subset of `SnapshotReader` required by `buildSnapshotAuth`. */
export type SnapshotAuthReader = Pick<SnapshotReader, "auth" | "homes" | "preferences" | "routingDefaults" | "contentRecipients">;

/**
 * The auth/key-only slice of `SnapshotContent` produced by `buildSnapshotAuth` and overlaid onto an
 * existing snapshot by `ConfigDO.rebuild({ scope: "keys" })`.
 */
export interface SnapshotAuthSlice {
  readonly authRevision: number;
  readonly keys: readonly SnapshotKey[];
  readonly frozenWorkspaces?: readonly string[];
  readonly workspaces: readonly SnapshotWorkspace[];
  readonly preferences: readonly { readonly workspaceId: string; readonly region: string; readonly lowBalanceMicrousd: number | null }[];
  readonly preferencesLoaded: true;
  readonly routingDefaults: readonly { readonly workspaceId: string; readonly routing: string }[];
  readonly contentRecipients: readonly SnapshotRecipient[];
}

/** Strips versioning fields (`version`, `digest`, `builtAt`) from a `Snapshot`, leaving its `SnapshotContent`. */
export function snapshotContentOf(snapshot: Snapshot): SnapshotContent {
  const { version: _v, digest: _d, builtAt: _b, ...content } = snapshot;
  return content;
}

/** Extracts the auth/key slice from an existing `SnapshotContent`. */
export function authSliceOf(content: SnapshotContent): SnapshotAuthSlice {
  return {
    authRevision: content.authRevision,
    keys: content.keys,
    ...(content.frozenWorkspaces === undefined ? {} : { frozenWorkspaces: content.frozenWorkspaces }),
    workspaces: content.workspaces,
    preferences: content.preferences,
    preferencesLoaded: true,
    routingDefaults: content.routingDefaults,
    contentRecipients: content.contentRecipients,
  };
}

/**
 * Replaces the auth/key slice of `base` with `auth`, preserving every route, capacity, pool, and
 * metadata field (and keeping the existing own-property order for deterministic `contentDigest`).
 */
export function mergeSnapshotAuth(base: SnapshotContent, auth: SnapshotAuthSlice): SnapshotContent {
  if (auth.frozenWorkspaces === undefined && base.frozenWorkspaces === undefined) {
    return {
      ...base,
      authRevision: auth.authRevision,
      keys: auth.keys,
      preferences: auth.preferences,
      preferencesLoaded: true,
      workspaces: auth.workspaces,
      routingDefaults: auth.routingDefaults,
      contentRecipients: auth.contentRecipients,
    };
  }
  const { frozenWorkspaces: _prevFrozen, ...rest } = base;
  return {
    ...rest,
    authRevision: auth.authRevision,
    keys: auth.keys,
    ...(auth.frozenWorkspaces === undefined ? {} : { frozenWorkspaces: auth.frozenWorkspaces }),
    preferences: auth.preferences,
    preferencesLoaded: true,
    workspaces: auth.workspaces,
    routingDefaults: auth.routingDefaults,
    contentRecipients: auth.contentRecipients,
  };
}

/**
 * Builds only the auth/key slice of the snapshot (`control_keys`, homes, workspace preferences,
 * workspace routing defaults, and content recipients) using one pipelined wave after `reader.auth()`.
 * Shared by `buildSnapshot` and `ConfigDO`'s fast `scope: "keys"` refresh.
 */
export async function buildSnapshotAuth(
  reader: SnapshotAuthReader,
  now: number | (() => number),
  onSkip: (skip: RebuildSkip) => void = () => {},
): Promise<SnapshotAuthSlice & { readonly nowMs: number }> {
  const auth = await reader.auth();
  // The build's time, read once its first read has answered when `now` is a clock (the server's refresh reads its own
  // after the registry, inference.rs `judged_at`): the reads are one transaction's, whose view is taken at that first
  // read, so every record it sees was stored by then. A time read before the transaction began could be a second
  // behind a pass stored in between, which then counted as checked in the future: no pass, and its route was dropped
  // for one rebuild (review of #720, 2026-11-16).
  const nowMs = typeof now === "function" ? now() : now;
  const at = Math.floor(nowMs / 1000);
  const keys: SnapshotKey[] = [];
  const workspaceOwnedKeys = new WeakSet<SnapshotKey>();
  for (const row of auth.rows) {
    const read = authRecord(row);
    if ("skipped" in read) onSkip(read.skipped);
    else {
      keys.push(read.key);
      if (row.owner_kind === "workspace") workspaceOwnedKeys.add(read.key);
    }
  }
  keys.sort((a, b) => byText(a.tokenHash, b.tokenHash));
  // The workspace row of every key's workspace: its home region, which every caller of its account root names.
  const keyWorkspaces = [...new Set(keys.map((k) => k.workspaceId))].sort(byText);
  // Each customer workspace's preferences, read as the first usable key's holder may read them.
  const holders: { user_id: string; workspace_id: string; workspace_owned?: boolean }[] = [];
  const seen = new Set<string>();
  for (const k of keys) {
    if (keyRefusal(k, at) !== null || seen.has(k.workspaceId)) continue;
    seen.add(k.workspaceId);
    holders.push(
      workspaceOwnedKeys.has(k)
        ? { user_id: k.userId, workspace_id: k.workspaceId, workspace_owned: true }
        : { user_id: k.userId, workspace_id: k.workspaceId },
    );
  }
  // The content recipients of every workspace with a usable key, and of the anonymous scope (content.md 2.6).
  const usable = [...new Set(keys.filter((k) => keyRefusal(k, at) === null).map((k) => `workspace:${k.workspaceId}`))].sort(byText);

  const [homeRows, rawPreferences, rawRoutingDefaults, rawRecipients] = await Promise.all([
    keyWorkspaces.length === 0 ? Promise.resolve([] as readonly { readonly workspace_id: string; readonly home_region: string }[]) : reader.homes(keyWorkspaces),
    holders.length === 0
      ? Promise.resolve([] as readonly ({ readonly region: string; readonly low_balance_microusd: number | null } | null)[])
      : Promise.resolve().then(() => reader.preferences(holders)).catch((err) => {
          throw new SnapshotPreferencesError("preferences", `failed to load workspace preferences: ${err instanceof Error ? err.message : String(err)}`, { cause: err });
        }),
    Promise.resolve().then(() => reader.routingDefaults()).catch((err) => {
      throw new SnapshotPreferencesError("routing_defaults", `failed to load workspace routing defaults: ${err instanceof Error ? err.message : String(err)}`, { cause: err });
    }),
    reader.contentRecipients(["anonymous", ...usable], recipientDays(nowMs)),
  ]);

  const homes = new Map(homeRows.map((r) => [r.workspace_id, r.home_region]));
  const workspaceRows: SnapshotWorkspace[] = keyWorkspaces.map((workspaceId) => {
    const home = homes.get(workspaceId);
    // The reader answers every workspace it is asked about (gray-jobs: the documented default for a workspace
    // without a row, which only a seed or a test writes): a missing answer is a broken read.
    if (home === undefined || home === "") throw new SnapshotError(`no home region for workspace ${workspaceId} of a key`);
    return { workspaceId, home };
  });

  const preferences: { workspaceId: string; region: string; lowBalanceMicrousd: number | null }[] = [];
  if (holders.length > 0) {
    if (!Array.isArray(rawPreferences) || rawPreferences.length !== holders.length) {
      throw new SnapshotPreferencesError("preferences", `preferences query returned ${Array.isArray(rawPreferences) ? rawPreferences.length : typeof rawPreferences} rows for ${holders.length} workspace(s)`);
    }
    holders.forEach((h, i) => {
      const p = rawPreferences[i];
      // `preferences_for` answers Forbidden for a holder without an active membership, and the
      // server's refresh fails on it (`read?`).
      if (p === null || p === undefined || typeof p.region !== "string") {
        throw new SnapshotPreferencesError("preferences", `no active membership behind a usable key of workspace ${h.workspace_id}`);
      }
      preferences.push({ workspaceId: h.workspace_id, region: p.region, lowBalanceMicrousd: p.low_balance_microusd });
    });
  }
  preferences.sort((a, b) => byText(a.workspaceId, b.workspaceId));

  if (!Array.isArray(rawRoutingDefaults)) {
    throw new SnapshotPreferencesError("routing_defaults", "routing defaults query did not return an array");
  }
  const routingDefaults = rawRoutingDefaults
    .map((r) => {
      if (r === null || typeof r !== "object" || typeof r.workspace_id !== "string" || typeof r.routing !== "string") {
        throw new SnapshotPreferencesError("routing_defaults", "routing defaults query returned a malformed row");
      }
      return { workspaceId: r.workspace_id, routing: r.routing };
    })
    .sort((a, b) => byText(a.workspaceId, b.workspaceId));

  const contentRecipients = [...rawRecipients].sort((a, b) => byText(a.scope, b.scope) || a.day - b.day || a.generation - b.generation);

  return {
    authRevision: auth.revision,
    keys,
    workspaces: workspaceRows,
    preferences,
    preferencesLoaded: true,
    routingDefaults,
    contentRecipients,
    nowMs,
  };
}

/**
 * Builds the snapshot content as the server's refresh does at `nowMs`. Throws (SnapshotError, a
 * record that does not parse, a failed read) where the server's refresh would fail; the caller
 * keeps the last snapshot. A route or a key a row stored for which does not parse is left out instead,
 * and told to `onSkip` (`authRecord`, `registryOf`, `activeOffers`): the rest of the snapshot is built
 * as before. The coding-agent passes are not read here: the caller reads them after (`readCodingAgentResults`)
 * and adds them (`withCodingAgentResults`), as the server's `refresh_catalog` reads them after the routes.
 */
export async function buildSnapshot(
  reader: SnapshotReader,
  now: number | (() => number),
  trusted: VerifyingKeys,
  reference?: ModelReference,
  onSkip: (skip: RebuildSkip) => void = () => {},
  stackCorrelation?: StackCorrelationOptions | ((incident: StackMassUnavailableIncident) => void),
): Promise<SnapshotContent> {
  const { authRevision, keys, workspaces: workspaceRows, preferences, routingDefaults, contentRecipients: recipients, nowMs } = await buildSnapshotAuth(reader, now, onSkip);
  const at = Math.floor(nowMs / 1000);

  const [read, reservedRows, rawRegistered, rawOffers, translation, replayKey] = await Promise.all([
    reader.registry(),
    // The reserved endpoints (`poolRoutes`): built as every other route is, then kept out of every public field. An id the
    // public registry returns too is a reader fault: it is reserved, never public (fail closed).
    reader.reservedEndpoints === undefined ? Promise.resolve([]) : reader.reservedEndpoints(),
    reader.registeredEndpoints(),
    reader.offers(),
    reader.translationPolicy(),
    reader.replayKey === undefined ? Promise.resolve(null) : reader.replayKey(),
  ]);
  const reservedFor = new Map<string, string>();
  for (const row of reservedRows) {
    if (typeof row.reservedFor !== "string" || row.reservedFor === "") throw new SnapshotError(`reserved endpoint ${row.endpoint.id} names no group`);
    const prior = reservedFor.get(row.endpoint.id);
    if (prior !== undefined && prior !== row.reservedFor) throw new SnapshotError(`reserved endpoint ${row.endpoint.id} is reserved for two groups`);
    reservedFor.set(row.endpoint.id, row.reservedFor);
  }
  const publicRows = read.endpoints.filter((row) => {
    if (!reservedFor.has(row.id)) return true;
    onSkip(routeSkip(row.id, row.workspace_id, "reserved_endpoint_also_public", "the public registry returned a reserved endpoint"));
    return false;
  });
  const seenReserved = new Set<string>();
  const reservedEndpointRows = reservedRows.flatMap((row) => (seenReserved.has(row.endpoint.id) ? [] : (seenReserved.add(row.endpoint.id), [row.endpoint])));
  const registry = registryOf([...publicRows, ...reservedEndpointRows], read.verifications);
  for (const skip of registry.skipped) onSkip(skip);
  const { endpoints, evidence } = registry;
  const reserved = (endpointId: string): boolean => reservedFor.has(endpointId);
  // Read stack deployments and account coverage across every routable stack relay before building `mapped`,
  // `capacities`, and `routes`:
  // - Static absence (VM deployment "gone", or 0 panel accounts of the relay's vendor declaring `upstream_model`,
  //   including when the VM deployment is "named"): excluded from `mapped`, `capacities[].enabled = false`.
  // - Temporary unservability (accounts declare `upstream_model` but are paused/held/waiting/not_served/config_refused,
  //   or VM is "named" with declared accounts): kept in `mapped` (so callers see 503 with Retry-After, never 404),
  //   `capacities[].enabled = false`, and published in `routes` with `STACK_UNCOVERED_TRAFFIC_UNTIL_MS` so relay discovery never loses the relay.
  const stackRelays = [...new Set(endpoints.flatMap((e) => (e.config.lane?.mode === "stack" ? [e.config.lane.relay_id] : [])))].sort(byText);
  const provenIds = evidence.filter((v) => v.outcome === "pass" && v.expires_at > at).map((v) => v.id);
  const workspaces = [...new Set(endpoints.map((e) => e.workspace_id))].sort(byText);
  const [deployments, routeAcceptedClients, covered, clientPolicy, provenReportRows, signedSnapshotRows] = await Promise.all([
    stackRelays.length > 0 && reader.stackDeployments ? reader.stackDeployments(stackRelays) : Promise.resolve(null),
    stackRelays.length > 0 && reader.stackRouteAcceptedClients
      ? reader.stackRouteAcceptedClients(stackRelays)
      : Promise.resolve(new Map<string, StackRouteAcceptedClientsEntry | readonly string[]>()),
    stackRelays.length > 0 && reader.stackCoverage ? reader.stackCoverage(stackRelays, nowMs) : Promise.resolve(null),
    stackRelays.length > 0 && reader.stackClientPolicy ? reader.stackClientPolicy(stackRelays, nowMs) : Promise.resolve(null),
    provenIds.length > 0 ? reader.probeReports(provenIds) : Promise.resolve([]),
    workspaces.length > 0 ? reader.signedSnapshots(workspaces) : Promise.resolve([]),
  ]);
  const deploymentOf = (relayId: string): StackDeploymentStanding => (deployments === null ? "serving" : (deployments.get(relayId) ?? "gone"));
  const clientCoverage: Record<string, StackRouteClientCoverage> = {};
  const resolvedAcceptedClients = new Map<string, { readonly acceptedClients?: readonly string[]; readonly effectiveAtMs: number | null }>();
  for (const e of endpoints) {
    if (e.config.lane?.mode !== "stack") continue;
    for (const m of e.config.mappings) {
      const key = offerKey(e.id, m.requested_model, m.protocol);
      const byAccounts = clientPolicy?.route({ relayId: e.config.lane.relay_id, endpointId: e.id, baseUrl: e.config.base_url, requestedModel: m.requested_model, upstreamModel: m.upstream_model, protocol: m.protocol }) ?? null;
      if (byAccounts !== null) clientCoverage[key] = { live: byAccounts.live, unupgradedAdmits: byAccounts.unupgradedAdmits };
      const raw = byAccounts === null ? routeAcceptedClients.get(key) : byAccounts.configured === null ? undefined : { acceptedClients: byAccounts.configured, unknownClients: [], effectiveAtMs: byAccounts.effectiveAtMs };
      if (raw === undefined) continue;
      const rawValues = "acceptedClients" in raw ? [...raw.acceptedClients, ...raw.unknownClients] : raw;
      const effectiveAtMs = "acceptedClients" in raw ? raw.effectiveAtMs : null;
      const { valid, unknown } = partitionAcceptedClients(rawValues);
      if (unknown.length > 0) {
        onSkip(
          routeSkip(
            e.id,
            e.workspace_id,
            "unknown_accepted_clients",
            `${valid.length > 0 ? "dropped" : "kept, as the list has no other,"} unknown accepted_clients for ${m.requested_model} (${m.protocol}): ${unknown.join(", ")}`,
          ),
        );
      }
      // A list whose every id is unknown to this release (saved by a newer console) keeps them: dropped, it would leave the
      // route without a list, which is open to every client.
      const listed = valid.length > 0 ? valid : unknown;
      if (listed.length > 0) resolvedAcceptedClients.set(key, { acceptedClients: listed, effectiveAtMs });
    }
  }
  const acceptedClientsEntryOf = (
    e: ProviderEndpoint,
    m: ModelMapping,
  ): { readonly acceptedClients?: readonly string[]; readonly effectiveAtMs: number | null } | undefined => {
    if (e.config.lane?.mode !== "stack") return undefined;
    return resolvedAcceptedClients.get(offerKey(e.id, m.requested_model, m.protocol));
  };
  const coverageOf = (relayId: string, baseUrl: string, upstreamModel: string): StackCoverageStanding => {
    if (covered === null) return "serving";
    const value = covered(relayId, baseUrl, upstreamModel);
    return typeof value === "boolean" ? (value ? "serving" : "absent") : value;
  };
  const stackLive = (e: ProviderEndpoint, m: ModelMapping): boolean => {
    if (e.config.lane?.mode !== "stack") return true;
    const deployment = deploymentOf(e.config.lane.relay_id);
    return deployment === "serving" && coverageOf(e.config.lane.relay_id, e.config.base_url, m.upstream_model) === "serving";
  };
  const laneRetired = (e: ProviderEndpoint, m: ModelMapping): boolean =>
    e.config.auth === "lane_relay" && reference?.retired?.(m.requested_model, nowMs, m.upstream_model, e.config.base_url) === true;

  const mapped = new Map<string, SnapshotMapped>();
  for (const e of endpoints) {
    // A reserved endpoint maps nothing a public reader sees: its model is not known to the public (404, never 503).
    if (reserved(e.id)) continue;
    // A confidential-lane endpoint's pairs are marked, so each gateway mode knows which of them it serves
    // (design v2 section B): the main lane does not claim a model only a relay maps, nor the lane a direct one.
    const lane = e.config.auth === "lane_relay";
    const stackRelay = e.config.lane?.mode === "stack" ? e.config.lane.relay_id : null;
    const deployment = stackRelay === null ? "serving" : deploymentOf(stackRelay);
    if (deployment === "gone") continue;
    for (const m of e.config.mappings) {
      if (laneRetired(e, m)) continue;
      if (stackRelay !== null && coverageOf(stackRelay, e.config.base_url, m.upstream_model) === "absent") continue;
      const pair = (model: string, protocol: Protocol): SnapshotMapped => (lane ? { model, protocol, lane: true } : { model, protocol });
      mapped.set(`${m.requested_model}\u0000${m.protocol}\u0000${lane ? 1 : 0}`, pair(m.requested_model, m.protocol));
    }
  }

  // What the signed probe report behind each current pass proved.
  const proofs = new Map<string, ProbeEvidence>();
  for (const row of provenReportRows) {
    const p = probeEvidence(row);
    if (p) proofs.set(row.verification_id, p);
  }
  const registered = [...registeredRefs(rawRegistered.filter(([, endpointId]) => !reserved(endpointId)))].sort(byText);

  const offers = activeOffers(rawOffers, at, onSkip);
  const quotas = new Map<string, DispatchLimits>();
  // The quota groups of public offers, the ones `quotaLimits` publishes (a key names its endpoint and model).
  const publicQuotaKeys = new Set<string>();
  for (const offer of offers.values()) {
    const e = endpoints.find((x) => x.id === offer.terms.endpoint_id);
    const limits = offer.terms.limits;
    if (!e || !limits) continue;
    const key = quotaKey(e.workspace_id, offer.terms);
    if (key === null) continue;
    if (!reserved(e.id)) publicQuotaKeys.add(key);
    const group: DispatchLimits = { concurrent: limits.shared_max_concurrency, requests_per_minute: limits.requests_per_minute, tokens_per_minute: limits.tokens_per_minute };
    const prior = quotas.get(key);
    quotas.set(key, prior ? mergeLimits(prior, group) : group);
  }

  // A check whose probes were all sent after a rest began ends it (inference.rs refresh, `end_rests_checked`).
  const restChecks = restEndingChecks(evidence, (id) => proofs.get(id)?.started_at_ms, at);
  // Capacities: one per mapping of a routable endpoint, enabled while a current pass covers it.
  const capacities: SnapshotCapacity[] = [];
  const quoteOf = new Map<string, ActiveOffer | null>();
  for (const e of endpoints) {
    for (const m of e.config.mappings) {
      const key = offerKey(e.id, m.requested_model, m.protocol);
      const quote = routeQuote(offers, e, m);
      quoteOf.set(key, quote);
      const qKey = quote ? quotaKey(e.workspace_id, quote.terms) : null;
      const merged = qKey !== null ? quotas.get(qKey) : undefined;
      const rpm = merged?.requests_per_minute ?? null;
      const tpm = merged?.tokens_per_minute ?? null;
      capacities.push({
        capacityKey: capacityKey(e.id, m.requested_model, m.protocol),
        endpointId: e.id,
        model: m.requested_model,
        protocol: m.protocol,
        maxConcurrency: effectiveMaxConcurrency(e.config, quote?.terms ?? null),
        // A lane relay is enabled by its approved offer (and for a stack relay, a live deployment and covering
        // account) while its model is not vendor-retired; a direct endpoint by a current pass (inference.rs refresh: CapacityState).
        // A marked endpoint by its approved offer too: its check, which goes through the entry, needs a permit before the first pass.
        enabled: e.config.auth === "lane_relay" ? !laneRetired(e, m) && quote !== null && stackLive(e, m) : routePass(e, m, evidence, at) !== undefined || (e.config.attested_upstream === true && quote !== null),
        restChecks: routeRestChecks(restChecks, e.id, m.requested_model, m.protocol),
        ...(rpm === null && tpm === null ? {} : { limits: { requestsPerMinute: rpm, tokensPerMinute: tpm } }),
      });
    }
  }

  // Every provider workspace's signed snapshot; an endpoint serves only when it is in a valid one.
  const signed = new Map<string, SnapshotPayload>();
  for (const row of signedSnapshotRows) {
    const payload = await recoverSnapshot(row.workspace_id, row.signed, row.sequence, trusted, at);
    if (payload) signed.set(row.workspace_id, payload);
  }
  const published = endpoints.flatMap((e) => {
    const snapshot = signed.get(e.workspace_id);
    const listed = snapshot?.endpoints.some(
      (x) => x.id === e.id && x.enabled && x.credential_generation === e.credential_generation && x.config_fingerprint === e.config_fingerprint && x.owner_user_id === e.owner_user_id && x.workspace_id === e.workspace_id,
    );
    return snapshot && listed ? [{ e, snapshot }] : [];
  });

  // What each direct route stands on (`routeEvidence`). A pass that is not the registry's latest (a newer one is not
  // listed yet) has its report read too: the route keeps what that pass proved.
  const standing = new Map<string, RouteEvidence>();
  for (const { e, snapshot } of published) {
    if (e.config.auth === "lane_relay") continue;
    for (const m of e.config.mappings) {
      const found = routeEvidence(e, m, evidence, snapshot.verifications, snapshot.expires_at, at);
      if (found !== undefined) standing.set(offerKey(e.id, m.requested_model, m.protocol), found);
    }
  }
  const earlier = [...new Set([...standing.values()].map((found) => found.pass.id))].filter((id) => !provenIds.includes(id));

  // Providers on Gray are anonymous (owner, 2026-12-22): snapshots never carry `handles`, `names`, or per-route `tag`.
  const hasPublishedStack = published.some(({ e }) => e.config.lane?.mode === "stack");
  const correlationOptions: StackCorrelationOptions =
    typeof stackCorrelation === "function"
      ? {
          onTransition: (t) => {
            if (t.alert?.event === "lane_stack_mass_unavailable") stackCorrelation(t.alert.incident);
          },
        }
      : (stackCorrelation ?? {});
  const hasReadinessReader = hasPublishedStack && reader.stackCheckReadiness !== undefined;
  const publishedEndpointIds = published.map(({ e }) => e.id);
  const trackRestrictedLapses =
    correlationOptions.previousRestrictedLapses !== undefined || correlationOptions.onRestrictedLapsesChange !== undefined;
  const previousRestrictedLapses = correlationOptions.previousRestrictedLapses ?? new Map<string, RestrictedRouteLapseState>();

  const publishedBindings: RouteBindingQuery[] = [];
  const seenPublishedBinding = new Set<string>();
  for (const { e } of published) {
    for (const m of e.config.mappings) {
      const key = offerKey(e.id, m.requested_model, m.protocol);
      if (quoteOf.get(key) === null || quoteOf.get(key) === undefined) continue;
      const bKey = routeBindingKey(e.id, m.requested_model, m.protocol, e.credential_generation, e.config_fingerprint);
      if (seenPublishedBinding.has(bKey)) continue;
      seenPublishedBinding.add(bKey);
      publishedBindings.push({
        endpointId: e.id,
        generation: e.credential_generation,
        fingerprint: e.config_fingerprint,
        model: m.requested_model,
        protocol: m.protocol,
      });
    }
  }
  const hasPassedCheckReader = reader.bindingPassedChecks !== undefined;

  // Pipeline the independent pure-SELECT queries; `decliningRoutes` runs alone afterward because `readDeclineRuns`
  // uses SAVEPOINT / SET LOCAL on the same transaction connection.
  const [credentialRows, earlierReportRows, traffic, stackReadiness, routeAvailability, rawRecent, recentProbesByBinding, passedBindings, hostEligibility] = await Promise.all([
    published.length > 0
      ? reader.credentials(published.map(({ e }) => ({ workspace: e.workspace_id, endpoint: e.id, generation: e.credential_generation })))
      : Promise.resolve([]),
    earlier.length > 0 ? reader.probeReports(earlier) : Promise.resolve([]),
    hasPublishedStack && reader.stackTraffic ? reader.stackTraffic() : Promise.resolve(new Map<string, { readonly untilMs: number }>()),
    hasReadinessReader ? reader.stackCheckReadiness!() : Promise.resolve(null),
    publishedEndpointIds.length > 0 && reader.routeAvailability
      ? reader.routeAvailability(publishedEndpointIds, nowMs, trackRestrictedLapses ? previousRestrictedLapses : undefined)
      : Promise.resolve(new Map<string, RouteAvailabilitySummary>()),
    publishedEndpointIds.length > 0 && reader.recentVerifications
      ? reader.recentVerifications(publishedEndpointIds)
      : Promise.resolve([] as readonly { readonly endpoint_id: string; readonly record: string }[]),
    publishedBindings.length > 0 && reader.recentProbeReports
      ? reader.recentProbeReports(publishedBindings)
      : Promise.resolve(new Map<string, readonly RecentProbeReport[]>()),
    publishedBindings.length > 0 && reader.bindingPassedChecks
      ? reader.bindingPassedChecks(publishedBindings)
      : Promise.resolve(new Set<string>()),
    publishedEndpointIds.length > 0 && reader.hostEligibility
      ? reader.hostEligibility(publishedEndpointIds)
      : Promise.resolve(new Map<string, HostEligibility>()),
  ]);

  const credentials = new Map<string, string>();
  for (const r of credentialRows) credentials.set(`${r.id}\u0000${r.workspace_id}\u0000${r.generation}`, r.credential);
  for (const row of earlierReportRows) {
    const p = probeEvidence(row);
    if (p) proofs.set(row.verification_id, p);
  }
  const decliningRoutes =
    publishedEndpointIds.length > 0 && reader.decliningRoutes
      ? await reader.decliningRoutes(publishedEndpointIds, nowMs, new Set(resolvedAcceptedClients.keys()))
      : new Map<string, number>();

  // N2 + R1: when `MaintenanceDO` reports `ready = false`, OR the readiness row is missing (`null`) or older
  // than 5 minutes (`nowMs - updatedAtMs > STACK_CHECK_READINESS_MAX_AGE_MS`, whether `ready = true` or `false`),
  // never hide ANY stack route (traffic-down ones included). An existing row going stale pages immediately once
  // per state change; a missing row waits `STACK_CHECK_READINESS_MISSING_GRACE_MS` (10 min) before paging so a
  // deploy where `jobs` starts before `console` writes its first heartbeat does not false-page. Readers that omit
  // `stackCheckReadiness` entirely (minimal unit-test mocks) stay ready.
  const stackReadinessStale =
    hasReadinessReader &&
    (stackReadiness === null ||
      !Number.isFinite(stackReadiness.updatedAtMs) ||
      nowMs - stackReadiness.updatedAtMs > STACK_CHECK_READINESS_MAX_AGE_MS);
  if (hasReadinessReader) {
    correlationOptions.onReadinessStaleTransition?.(
      nextStackCheckReadinessStaleState(
        correlationOptions.previousReadinessStaleState ?? null,
        stackReadinessStale,
        nowMs,
        stackReadiness,
        correlationOptions.readinessStartedAtMs === undefined ? undefined : { startedAtMs: correlationOptions.readinessStartedAtMs },
      ),
    );
  } else if (correlationOptions.previousReadinessStaleState !== undefined && correlationOptions.previousReadinessStaleState !== null) {
    correlationOptions.onReadinessStaleTransition?.({ nextState: null, alert: null });
  }
  const stackChecksUnavailable = hasReadinessReader && (stackReadinessStale || stackReadiness!.ready === false);
  const restrictedEvaluated: {
    readonly key: string;
    readonly summary: RouteAvailabilitySummary | undefined;
    readonly decision: RouteAvailabilityDecision;
  }[] = [];
  const latestBindingEvidence = new Map<string, VerificationRecord>();
  for (const v of evidence) latestBindingEvidence.set(`${v.endpoint_id}\u0000${v.model}\u0000${v.protocol}\u0000${v.credential_generation}\u0000${v.config_fingerprint}`, v);
  const recentBindingEvidence = new Map<string, VerificationRecord[]>();
  for (const row of rawRecent) {
    let parsed: VerificationRecord;
    try {
      parsed = parseVerification(parsePlain(row.record));
    } catch {
      continue;
    }
    const bKey = `${parsed.endpoint_id}\u0000${parsed.model}\u0000${parsed.protocol}\u0000${parsed.credential_generation}\u0000${parsed.config_fingerprint}`;
    const list = recentBindingEvidence.get(bKey);
    if (list === undefined) recentBindingEvidence.set(bKey, [parsed]);
    else list.push(parsed);
  }
  let routes: SnapshotRoute[] = [];
  const activeStackRelays = new Set<string>();
  let totalActiveStackRoutes = 0;
  const trippedStackRoutes: StackCorrelationCandidate[] = [];
  const downMetaByCapacityKey = new Map<string, Pick<RouteAvailabilityEventMeta, "firstProblemMs" | "reason">>();
  const unprobedRoutes: RouteAvailabilityEventMeta[] = [];
  for (const { e, snapshot } of published) {
    const deployment = e.config.lane?.mode === "stack" ? deploymentOf(e.config.lane.relay_id) : "serving";
    if (deployment === "gone") continue;
    const trafficUntilMs = e.config.lane?.mode === "stack" ? traffic.get(e.config.lane.relay_id)?.untilMs : undefined;
    const credential = credentials.get(`${e.id}\u0000${e.workspace_id}\u0000${e.credential_generation}`);
    if (credential === undefined) continue;
    const config = e.config;
    // A confidential-lane relay has no console verification (its accounts are sealed to the TEE and the
    // console cannot probe it): its route serves on the lane's own attestation, so it needs the signed
    // snapshot listing it and an approved offer, and nothing else (design v2 section B, module L3).
    const lane = e.config.auth === "lane_relay";
    const stack = lane && e.config.lane?.mode === "stack";
    for (const m of e.config.mappings) {
      const key = offerKey(e.id, m.requested_model, m.protocol);
      // A direct route stands on the pass the signed snapshot lists (`routeEvidence`).
      const found = lane ? undefined : standing.get(key);
      // A marked endpoint's route without one is published held, for its check alone (`attestedUnchecked`).
      const unchecked = !lane && found === undefined && e.config.attested_upstream === true;
      if (!lane && found === undefined && !unchecked) continue;
      const v = found?.pass;
      const url = routeUrl(e.config.base_url, m.native_path);
      if (url === null) continue;
      const quote = quoteOf.get(key) ?? null;
      // A lane relay earns its route by an approved offer alone; a direct route also by its current pass.
      if ((lane || unchecked) && quote === null) continue;
      // A relay stack's route takes traffic by an account that can serve it too (and only while its model is not
      // vendor-retired); otherwise it only names its relay so peer discovery never drops the relay.
      const acceptedEntry = acceptedClientsEntryOf(e, m);
      const acceptedClients = acceptedEntry?.acceptedClients;
      const retired = laneRetired(e, m);
      const uncovered = retired || !stackLive(e, m);
      const bKey = routeBindingKey(e.id, m.requested_model, m.protocol, e.credential_generation, e.config_fingerprint);
      const latestV = latestBindingEvidence.get(bKey);
      const recentV = recentBindingEvidence.get(bKey);
      const recentProbes = recentProbesByBinding.get(bKey);
      const bindingHasPassedCheck = hasPassedCheckReader
        ? passedBindings.has(bKey) ||
          (latestV !== undefined && isGenuinePassVerification(latestV)) ||
          (recentV !== undefined && recentV.some((rv) => isGenuinePassVerification(rv))) ||
          (v !== undefined && isGenuinePassVerification(v))
        : undefined;
      const decision: RouteAvailabilityDecision =
        retired || (stack && stackChecksUnavailable)
          ? { down: false as const, firstProblemMs: null, trippedAtMs: null, reason: null }
          : routeAvailabilityDownDetails({
              summary: routeAvailability.get(key),
              latestVerification: latestV,
              ...(recentV === undefined ? {} : { recentVerifications: recentV }),
              ...(recentProbes === undefined || recentProbes.length === 0 ? {} : { recentProbeReports: recentProbes }),
              ...(bindingHasPassedCheck === undefined ? {} : { bindingHasPassedCheck }),
              stack,
              nowMs,
              ...(acceptedClients === undefined ? {} : { restricted: true }),
              ...(correlationOptions.isAttemptCode === undefined ? {} : { isAttemptCode: correlationOptions.isAttemptCode }),
            });
      const availabilityDown = decision.down;
      const availabilityFailing = decision.down || decision.unprobedAlert === true;
      if (trackRestrictedLapses && !retired && acceptedClients !== undefined && bindingHasPassedCheck !== false) {
        restrictedEvaluated.push({ key, summary: routeAvailability.get(key), decision });
      }
      const capKey = capacityKey(e.id, m.requested_model, m.protocol);
      if (decision.down && decision.reason !== null) {
        downMetaByCapacityKey.set(capKey, {
          firstProblemMs: decision.firstProblemMs ?? decision.trippedAtMs ?? nowMs,
          reason: decision.reason,
        });
      }
      if (decision.unprobedAlert === true && !uncovered && !reserved(e.id) && quote !== null) {
        unprobedRoutes.push({
          capacityKey: capKey,
          endpointId: e.id,
          workspaceId: e.workspace_id,
          model: m.requested_model,
          protocol: m.protocol,
          reason: decision.reason ?? "traffic",
          firstProblemMs: decision.firstProblemMs ?? decision.trippedAtMs ?? nowMs,
        });
      }
      if (stack && !uncovered && e.config.lane !== null) {
        activeStackRelays.add(e.config.lane.relay_id);
        totalActiveStackRoutes += 1;
        if (availabilityDown) {
          trippedStackRoutes.push({
            routeKey: capKey,
            endpointId: e.id,
            workspaceId: e.workspace_id,
            relayId: e.config.lane.relay_id,
            firstProblemMs: decision.firstProblemMs ?? decision.trippedAtMs ?? nowMs,
          });
        }
      }
      const stackVerified = stack && routePass(e, m, evidence, at) !== undefined;
      const capabilities = lane ? laneRouteCapabilities(e, m.protocol, reference?.capabilities?.(m.requested_model) ?? null) : unchecked ? laneRouteCapabilities(e, m.protocol) : routeCapabilities(e, m.protocol, v!, proofs.get(v!.id));
      const expires = lane || unchecked ? (quote === null ? 0 : Math.min(snapshot.expires_at, quote.eligible_until)) : found!.expires;
      const observation = !uncovered && !reserved(e.id) && e.config.lane?.mode === "stack" && covered?.observation
        ? stackSupplyObservationAt(covered.observation(e.config.lane.relay_id, e.config.base_url, m.upstream_model),
            nowMs, Math.min(expires * 1000, trafficUntilMs ?? Infinity))
        : undefined;
      routes.push({
        capacityKey: capKey,
        endpointId: e.id,
        workspaceId: e.workspace_id,
        ownerUserId: e.owner_user_id,
        credentialGeneration: e.credential_generation,
        configFingerprint: e.config_fingerprint,
        config: routeConfig(config, m, capabilities),
        mapping: m,
        url,
        credential,
        // A lane relay's route stands on its approved offer's eligibility (there is no verification to
        // expire), but never outlives the signed snapshot that lists it: a rebuild that stops must age the
        // lane's routes out like a direct route's. A direct route also ends with its current pass.
        expires,
        ...(observation ? { stackSupplyObservation: observation } : {}),
        offer: quote,
        maxConcurrency: effectiveMaxConcurrency(e.config, quote?.terms ?? null),
        capabilities,
        evidenceId: lane || unchecked ? "" : v!.id,
        behavioralScore: null,
        providerRef: providerRef(e.workspace_id, e.id),
        supplierRef: supplierRef(e.workspace_id),
        // A lane relay has no verification, so nothing it proved is being checked again.
        ...((recovering) => (recovering === null ? {} : { recovering }))(lane || unchecked ? null : routeRecovering(e, m.protocol, v!, proofs.get(v!.id), nowMs)),
        ...(uncovered ? { trafficUntilMs: STACK_UNCOVERED_TRAFFIC_UNTIL_MS } : trafficUntilMs === undefined ? {} : { trafficUntilMs }),
        ...(quote?.terms.tier == null ? {} : { tier: quote.terms.tier }),
        ...(availabilityDown ? { availabilityDown: true as const } : {}),
        ...(availabilityFailing ? { availabilityFailing: true as const } : {}),
        ...((since) => (since === undefined ? {} : { decliningSinceMs: since }))(decliningRoutes.get(declineRunKey(e.id, m.requested_model, m.protocol))),
        ...(stackVerified ? { stackVerified: true as const } : {}),
        ...(unchecked ? { attestedUnchecked: true as const, modelCheckHeld: true as const } : {}),
        ...(acceptedClients === undefined ? {} : { acceptedClients }),
        ...((eligibility) => (eligibility === undefined ? {} : { hostEligibility: eligibility }))(routeHostEligibility(hostEligibility, e.id, e.config.base_url)),
      });
    }
  }

  if (trackRestrictedLapses) {
    correlationOptions.onRestrictedLapsesChange?.(nextRestrictedRouteLapses(previousRestrictedLapses, restrictedEvaluated, nowMs));
  }

  // N1 mass-outage correlation guard: if tripped stack routes across >= 3 distinct supplier workspaces and >= 2
  // distinct relays have `firstProblemMs` inside the same 10-minute window, suppress ONLY the routes in that
  // 10-minute cluster (never pre-existing earlier outages) up to the 2-hour cap, and notify the caller of any
  // state transition (`lane_stack_mass_unavailable` on onset, `lane_stack_mass_unavailable_cap_exceeded` on 2h cap).
  const correlation = evaluateStackCorrelationGuard({
    trippedStackRoutes,
    totalActiveStackRelays: activeStackRelays.size,
    totalActiveStackRoutes,
  });
  const correlationTransition = nextStackCorrelationState(
    correlationOptions.previousState ?? null,
    correlation.suppressed ? correlation.incident : null,
    nowMs,
  );
  correlationOptions.onTransition?.(correlationTransition);
  if (correlationTransition.suppressedRouteKeys.size > 0) {
    for (let i = 0; i < routes.length; i++) {
      const r = routes[i]!;
      if (
        r.config.auth === "lane_relay" &&
        r.config.lane?.mode === "stack" &&
        r.availabilityDown === true &&
        correlationTransition.suppressedRouteKeys.has(r.capacityKey)
      ) {
        const { availabilityDown: _suppressed, availabilityFailing: _suppressedFail, ...rest } = r;
        routes[i] = rest;
        downMetaByCapacityKey.delete(r.capacityKey);
      }
    }
  }

  // Rule 1 atomic per-(scope, model) last-live-route guard: pause a down route only when a healthy route can answer
  // its API natively or by translation (evaluated independently for public supply and each private pool).
  // Held-live routes keep `availabilityFailing: true` for uptime/partner/flagship visibility while stripping
  // `availabilityDown` so routing keeps them online, and are surfaced in `heldLastLive` for Ops alerting.
  const canTranslate = correlationOptions.canTranslate ?? translationPolicyMatcher(translation);
  const lastLive = applyLastLiveRouteGuard(routes, {
    nowMs,
    metaByCapacityKey: downMetaByCapacityKey,
    ...(correlationOptions.entryTranslationOff === undefined ? {} : { entryTranslationOff: correlationOptions.entryTranslationOff }),
    ...(canTranslate === undefined ? {} : { canTranslate }),
    ...(reservedFor.size === 0 ? {} : { reservedForByEndpoint: reservedFor }),
  });
  routes = lastLive.routes;
  if (correlationOptions.onAvailabilityReport !== undefined) {
    const pausedRoutes: RouteAvailabilityEventMeta[] = [];
    for (const r of routes) {
      if (r.availabilityDown !== true || stackRouteNamesOnly(r) || reserved(r.endpointId) || r.offer === null) continue;
      const meta = downMetaByCapacityKey.get(r.capacityKey);
      const missingCaps = lastLive.pausedMissingCapabilities.get(r.capacityKey);
      pausedRoutes.push({
        capacityKey: r.capacityKey,
        endpointId: r.endpointId,
        workspaceId: r.workspaceId,
        model: r.mapping.requested_model,
        protocol: r.mapping.protocol,
        reason: meta?.reason ?? "traffic",
        firstProblemMs: meta?.firstProblemMs ?? nowMs,
        ...(missingCaps === undefined || missingCaps.length === 0 ? {} : { missingCapabilities: missingCaps }),
      });
    }
    correlationOptions.onAvailabilityReport({
      pausedRoutes,
      heldLastLive: lastLive.heldLive,
      unprobedRoutes,
      downMetaByCapacityKey,
    });
  }


  // Reserved routes name no model to the public: neither facts, limits nor a reference price come from them.
  const liveRoutes = routes.filter((r) => !stackRouteNamesOnly(r) && !reserved(r.endpointId));
  const routedModelNames = [...new Set(liveRoutes.map((r) => r.mapping.requested_model))].sort(byText);
  const [models, rawRoutingPolicy, rawPools] = await Promise.all([
    routedModels(reader, liveRoutes, reference),
    reader.routingPolicy === undefined ? Promise.resolve(undefined) : reader.routingPolicy(),
    reader.privatePools === undefined ? Promise.resolve(undefined) : reader.privatePools(nowMs),
  ]);
  const observedWorkloadEnabled =
    rawRoutingPolicy !== undefined &&
    routingPolicyOfSnapshot({ version: rawRoutingPolicy?.updated_at ?? 0, document: rawRoutingPolicy?.document ?? null, referencePrices: [] }).policy.adaptive?.observedWorkload === true;
  let rawObservedWorkloads: ReadonlyMap<string, ObservedWorkloadTotals> | undefined;
  if (observedWorkloadEnabled && reader.observedWorkloads !== undefined && routedModelNames.length > 0) {
    try {
      rawObservedWorkloads = await reader.observedWorkloads(routedModelNames, nowMs);
    } catch {
      rawObservedWorkloads = undefined;
    }
  }
  // The routing policy as stored, and each routed model's reference, active-window first-party official prices, and rolling observed workload totals.
  const routing =
    rawRoutingPolicy === undefined
      ? undefined
      : snapshotRouting(
          rawRoutingPolicy,
          liveRoutes.map((r) => r.mapping.requested_model),
          reference?.prices,
          reference?.officialPrices,
          nowMs,
          rawObservedWorkloads === undefined ? undefined : (model) => rawObservedWorkloads.get(model) ?? null,
        );
  let privatePools: PrivatePoolOverlay[] | undefined;
  if (rawPools !== undefined && rawPools.length > 0) {
    const normalized: PrivatePoolOverlay[] = [];
    const seenPoolIds = new Set<string>();
    for (const rawPool of rawPools) {
      const checked = validateRateOverlayPool(rawPool);
      if (!checked.ok) {
        const first = checked.errors[0];
        throw new Error(
          `invalid rate overlay pool ${String(rawPool?.id ?? "(unknown)")}: ${first?.field ?? "pool"} (${first?.code ?? "invalid"}): ${first?.message ?? "validation failed"}`,
        );
      }
      if (seenPoolIds.has(checked.value.id)) {
        throw new Error(`duplicate rate overlay pool id in snapshot reader output: ${checked.value.id}`);
      }
      seenPoolIds.add(checked.value.id);
      normalized.push(checked.value);
    }
    normalized.sort((a, b) => byText(a.id, b.id));
    privatePools = normalized;
  }
  const sorted = routes.sort((a, b) => byText(a.capacityKey, b.capacityKey));
  const reservedSplit = splitReserved(sorted, capacities, reservedFor, privatePools, onSkip);
  const publicRoutes = reservedSplit.routes;
  const streamedOnly = publicRoutes.filter((r) => r.capabilities.streamedOnly === true);

  return {
    format: SNAPSHOT_FORMAT,
    authRevision,
    keys,
    routes: publicRoutes.filter((r) => r.capabilities.streamedOnly !== true),
    ...(streamedOnly.length === 0 ? {} : { streamedOnlyRoutes: streamedOnly }),
    capacities: reservedSplit.capacities.sort((a, b) => byText(a.capacityKey, b.capacityKey)),
    quotaLimits: [...quotas].filter(([key]) => publicQuotaKeys.has(key)).map(([key, limits]) => ({ key, limits })).sort((a, b) => byText(a.key, b.key)),
    preferences,
    preferencesLoaded: true,
    workspaces: workspaceRows,
    routingDefaults,
    registered,
    mapped: [...mapped.values()].sort((a, b) => byText(`${a.model}\u0000${a.protocol}\u0000${a.lane === true ? 1 : 0}`, `${b.model}\u0000${b.protocol}\u0000${b.lane === true ? 1 : 0}`)),
    translation,
    replayKey,
    contentRecipients: recipients,
    ...(models === undefined ? {} : { modelFacts: models.facts, modelLimits: models.limits }),
    ...(reference === undefined || reference.largestWindow === null ? {} : { largestWindow: reference.largestWindow }),
    // Step 1 (P1-091): `frozenWorkspaces` is intentionally omitted here while older gateways are still live.
    // Step 2 (follow-up after gateway rollout): emit sorted workspace IDs where `workspace_keys_frozen === true`
    // as `frozenWorkspaces` and keep `SnapshotKey.disabled` to user-set `r.disabled !== 0`.
    ...(routing === undefined ? {} : { routing }),
    ...(privatePools === undefined ? {} : { privatePools }),
    ...(reservedSplit.poolRoutes.length === 0 ? {} : { poolRoutes: reservedSplit.poolRoutes }),
    ...(reservedSplit.poolCapacities.length === 0 ? {} : { poolCapacities: reservedSplit.poolCapacities.sort((a, b) => byText(a.capacityKey, b.capacityKey)) }),
    ...(clientPolicy === null || clientPolicy.relays.size === 0
      ? {}
      : {
          stackRouteClientCoverage: {
            relaysWithPolicy: [...clientPolicy.relays].sort(byText),
            routes: Object.fromEntries(Object.entries(clientCoverage).sort(([a], [b]) => byText(a, b))),
          },
        }),
  };
}

/**
 * Parses a stored `translation_policy` JSON document into a fail-closed `(model, client, upstream) => boolean`
 * matcher for Rule 1's last-live-route guard. Returns `undefined` when null, empty, or malformed.
 */
export function translationPolicyMatcher(document: string | null): ((model: string, client: Protocol, upstream: Protocol) => boolean) | undefined {
  if (document === null) return undefined;
  let parsed: unknown;
  try {
    parsed = parsePlain(document);
  } catch {
    return undefined;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return undefined;
  const rules = (parsed as { readonly rules?: unknown }).rules;
  if (!Array.isArray(rules) || rules.length === 0) return undefined;
  const byKey = new Map<string, Set<string>>();
  for (const raw of rules) {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) continue;
    const rule = raw as { readonly model?: unknown; readonly client?: unknown; readonly upstream?: unknown };
    if (typeof rule.model !== "string" || typeof rule.client !== "string" || !Array.isArray(rule.upstream)) continue;
    const key = `${rule.client}\u0000${rule.model}`;
    let targets = byKey.get(key);
    if (targets === undefined) {
      targets = new Set();
      byKey.set(key, targets);
    }
    for (const u of rule.upstream) {
      if (typeof u === "string") targets.add(u);
    }
  }
  if (byKey.size === 0) return undefined;
  return (model, client, upstream) => byKey.get(`${client}\u0000${model}`)?.has(upstream) === true;
}

/**
 * Splits the built routes and capacities into the public ones and the reserved ones (`poolRoutes`, `poolCapacities`).
 * A reserved route is published only for a group `privatePools` lists, and a reserved `lane_relay` route only for a
 * group priced by overlay: the confidential lane settles no other pricing, so such a route would only fail there. Every
 * reserved route left out is said once to `onSkip` (an alert line at the writer). A reserved endpoint's capacity is
 * reserved too, whether or not its route was published.
 */
function splitReserved(
  routes: readonly SnapshotRoute[],
  capacities: readonly SnapshotCapacity[],
  reservedFor: ReadonlyMap<string, string>,
  pools: readonly PrivatePoolOverlay[] | undefined,
  onSkip: (skip: RebuildSkip) => void,
): { routes: SnapshotRoute[]; poolRoutes: SnapshotRoute[]; capacities: SnapshotCapacity[]; poolCapacities: SnapshotCapacity[] } {
  if (reservedFor.size === 0) return { routes: [...routes], poolRoutes: [], capacities: [...capacities], poolCapacities: [] };
  const poolById = new Map((pools ?? []).map((p) => [p.id, p] as const));
  const out = { routes: [] as SnapshotRoute[], poolRoutes: [] as SnapshotRoute[], capacities: [] as SnapshotCapacity[], poolCapacities: [] as SnapshotCapacity[] };
  const said = new Set<string>();
  const say = (r: SnapshotRoute, reason: RouteSkipReason, detail: string) => {
    if (said.has(`${r.endpointId}\u0000${reason}`)) return;
    said.add(`${r.endpointId}\u0000${reason}`);
    onSkip(routeSkip(r.endpointId, r.workspaceId, reason, detail));
  };
  for (const r of routes) {
    const group = reservedFor.get(r.endpointId);
    if (group === undefined) {
      out.routes.push(r);
      continue;
    }
    const pool = poolById.get(group);
    if (pool === undefined) {
      say(r, "reserved_group_unlisted", "its group is not listed in privatePools");
      continue;
    }
    if (r.config.auth === "lane_relay" && pool.pricingMode !== undefined && pool.pricingMode !== "overlay") {
      say(r, "reserved_lane_route_unsupported_pricing", `its group prices by ${String(pool.pricingMode)}`);
      continue;
    }
    out.poolRoutes.push({ ...r, reservedFor: group });
  }
  for (const c of capacities) (reservedFor.has(c.endpointId) ? out.poolCapacities : out.capacities).push(c);
  return out;
}

/**
 * The `trafficUntilMs` of a relay stack's route no account of its relay can serve now (`SnapshotReader.stackCoverage`):
 * a traffic limit long past, so every entry leaves the route out of routing as it does a route past its release traffic
 * window (gateway routes.ts `releaseOutdated`, in every entry release since that window), and the route is published
 * only so that the snapshot still names its relay. Both readers of the relay know a stack relay only by its routes'
 * lane records: the entry, whose peer routes (attach, tunnel, boots, healthz) refuse a relay no route names (gateway
 * peer-client.ts `stackRelayKeysOf`), and the relay's VM, whose accounts are usable only while the snapshot names its
 * relay (lane/remote/snapshot.ts `stackRelayOf`). A relay none of whose routes was published was cut off from both:
 * its VM reported no account it could use, so no route was covered again, and a release move's new boot was never
 * found at the entry (observed in production when relays lost coverage). The main view's `laneServed` and `laneOffers` and
 * the catalog leave such a route out (`stackRouteNamesOnly`).
 */
export const STACK_UNCOVERED_TRAFFIC_UNTIL_MS = 0;

/**
 * What a relay stack's VM deployment serves, as the rebuild publishes its routes (`SnapshotReader.stackDeployments`):
 * `serving`, its routes take traffic by their accounts' coverage; `named`, its VM is starting, restarting or failed, so
 * its routes only name the relay (`STACK_UNCOVERED_TRAFFIC_UNTIL_MS`) and the VM, once one runs, attaches and reports;
 * `gone`, it has no VM (deleted, being deleted, never made), and none of its routes is published.
 */
export type StackDeploymentStanding = "serving" | "named" | "gone";

/**
 * Whether `r` is a relay stack's route published only to name its relay (`STACK_UNCOVERED_TRAFFIC_UNTIL_MS`): nothing
 * offers, counts or lists it. The traffic rule's case that needs no clock (expiry.ts `routeTakesTraffic`: a limit of 0
 * has passed at every time), for the readers that have none.
 */
export function stackRouteNamesOnly(r: Pick<SnapshotRoute, "trafficUntilMs">): boolean {
  return r.trafficUntilMs === STACK_UNCOVERED_TRAFFIC_UNTIL_MS;
}

/** Every route of `content`, those that serve streamed requests only (`streamedOnlyRoutes`) after the rest. */
export function snapshotRoutes(content: Pick<SnapshotContent, "routes" | "streamedOnlyRoutes">): SnapshotRoute[] {
  return [...content.routes, ...(content.streamedOnlyRoutes ?? [])];
}

/**
 * The rebuild's read of the routes held by their model check (`modelCheckHeldKeys`, gray-jobs src/model-check-holds.ts),
 * done by `read` after the snapshot's own reads and apart from them, as the coding-agent results are: any failure of
 * it is null, said as the warning `model_check_holds_unavailable`, and the rebuild keeps the previous snapshot's holds
 * (`withModelCheckHolds`).
 */
export async function readModelCheckHolds(read: () => Promise<ReadonlySet<string>>, log: (line: Record<string, unknown>) => void): Promise<ReadonlySet<string> | null> {
  try {
    return await read();
  } catch (error) {
    log({ event: "model_check_holds_unavailable", level: "warn", detail: error instanceof Error ? error.message : String(error) });
    return null;
  }
}

/**
 * Every route of `content` a model-check hold can apply to: `routes`, `streamedOnlyRoutes` and the routes reserved for a
 * private pool (`poolRoutes`), which `snapshotRoutes` leaves out. The holds read and `withModelCheckHolds` take their
 * routes from here, so a pool's reserved route is read and held like a public one.
 */
export type ModelCheckHoldContent = Pick<SnapshotContent, "routes" | "streamedOnlyRoutes" | "poolRoutes">;

export function modelCheckHoldRoutes(content: ModelCheckHoldContent): SnapshotRoute[] {
  return [...content.routes, ...(content.streamedOnlyRoutes ?? []), ...(content.poolRoutes ?? [])];
}

/**
 * `content` with `modelCheckHeld` set on each route whose `offerKey` is in `held`, kept on one that waits for its check
 * through the entry (`attestedUnchecked`) and cleared on every other, in `routes`, `streamedOnlyRoutes` and `poolRoutes` alike. When the read failed (`held` null), each route keeps the hold
 * a route of the same key had in `previous` (the last snapshot, every list, pool routes included; null: none): a failed
 * read neither releases a held route to customers nor holds a new one. Each list keeps its routes and their order.
 */
export function withModelCheckHolds(content: SnapshotContent, held: ReadonlySet<string> | null, previous: ModelCheckHoldContent | null): SnapshotContent {
  const keyOf = (r: SnapshotRoute) => offerKey(r.endpointId, r.mapping.requested_model, r.mapping.protocol);
  const holds = held ?? new Set((previous === null ? [] : modelCheckHoldRoutes(previous)).filter((r) => r.modelCheckHeld === true).map(keyOf));
  const mark = (routes: readonly SnapshotRoute[]): SnapshotRoute[] =>
    routes.map((r) => {
      const { modelCheckHeld: _was, ...rest } = r;
      return holds.has(keyOf(r)) || r.attestedUnchecked === true ? { ...rest, modelCheckHeld: true as const } : rest;
    });
  return {
    ...content,
    routes: mark(content.routes),
    ...(content.streamedOnlyRoutes === undefined ? {} : { streamedOnlyRoutes: mark(content.streamedOnlyRoutes) }),
    ...(content.poolRoutes === undefined ? {} : { poolRoutes: mark(content.poolRoutes) }),
  };
}

/** The endpoints of `routes` whose kept coding-agent results a rebuild reads (gray-control `coding_agent_results`' argument): each once, in byte order. */
export function codingAgentEndpoints(routes: readonly SnapshotRoute[]): string[] {
  return [...new Set(routes.map((r) => r.endpointId))].sort(byText);
}

/**
 * The sorted unique public model ids whose rolling observed workloads (`route_usage_hours`) a rebuild should read.
 * Returns empty when `routing` is absent or `routing_policy.adaptive.observed_workload` is disabled so steady-state
 * rebuilds issue zero `route_usage_hours` queries and never hash unused workload rows into `contentDigest`.
 */
export function observedWorkloadModels(content: Pick<SnapshotContent, "routing" | "routes" | "streamedOnlyRoutes">): string[] {
  if (content.routing === undefined) return [];
  if (routingPolicyOfSnapshot(content.routing).policy.adaptive?.observedWorkload !== true) return [];
  const all = content.streamedOnlyRoutes === undefined ? content.routes : [...content.routes, ...content.streamedOnlyRoutes];
  const live = all.filter((r) => !stackRouteNamesOnly(r));
  return [...new Set(live.map((r) => r.mapping.requested_model))].sort(byText);
}

/**
 * The rebuild's read of rolling closed-hour observed workloads (`route_usage_hours`), run outside the core snapshot
 * read transaction so a slow or failing `route_usage_hours` query never blocks snapshot publication. Any failure is
 * logged once (`observed_workloads_unavailable`) and returned as `null` for `withObservedWorkloads` to fall back.
 */
export async function readObservedWorkloads(
  read: () => Promise<ReadonlyMap<string, ObservedWorkloadTotals>>,
  log: (line: Record<string, unknown>) => void,
): Promise<ReadonlyMap<string, ObservedWorkloadTotals> | null> {
  try {
    return await read();
  } catch (error) {
    log({ event: "observed_workloads_unavailable", level: "warn", detail: error instanceof Error ? error.message : String(error) });
    return null;
  }
}

/**
 * Attaches closed-hour observed workload totals onto `content.routing` when `adaptive.observed_workload` is enabled,
 * omits `observedWorkloads` whenever disabled or empty, and falls back to `previous.routing.observedWorkloads`
 * filtered to currently routed models when the auxiliary read failed (`totals === null`).
 */
export function withObservedWorkloads(
  content: SnapshotContent,
  totals: ReadonlyMap<string, ObservedWorkloadTotals> | null,
  previous: Pick<SnapshotContent, "routing"> | null,
): SnapshotContent {
  if (content.routing === undefined) return content;
  const models = observedWorkloadModels(content);
  const { observedWorkloads: _prev, ...routingWithout } = content.routing;
  if (models.length === 0) {
    return content.routing.observedWorkloads === undefined ? content : { ...content, routing: routingWithout };
  }
  const observed: ModelObservedWorkload[] = [];
  if (totals !== null) {
    for (const model of models) {
      const t = totals.get(model);
      if (t !== undefined && t.requests > 0) observed.push({ model, ...t });
    }
  } else if (previous?.routing?.observedWorkloads !== undefined) {
    const allowed = new Set(models);
    for (const entry of previous.routing.observedWorkloads) {
      if (allowed.has(entry.model) && entry.requests > 0) observed.push(entry);
    }
    observed.sort((a, b) => compareUtf8(a.model, b.model));
  }
  return {
    ...content,
    routing: observed.length === 0 ? routingWithout : { ...routingWithout, observedWorkloads: observed },
  };
}

/**
 * The rebuild's read of the coding-agent results (control_coding_agent_checks, gray-control `coding_agent_results`, of
 * `codingAgentEndpoints`), done by `read` after the snapshot's own reads and apart from them, as the server's
 * `refresh_catalog` reads them after its refresh published the routes: any failure of it, a refused statement or a
 * lost connection alike, is null, said as the warning `catalog_coding_agent_unavailable` (the maintenance event the
 * server records), and the rebuild goes on with the previous passes (`withCodingAgentResults`). Area
 * `scenario-opencode`, `lost-connection-after-key-rotation`.
 */
export async function readCodingAgentResults<T = readonly CodingAgentRow[]>(read: () => Promise<T>, log: (line: Record<string, unknown>) => void): Promise<T | null> {
  try {
    return await read();
  } catch (error) {
    log({ event: "catalog_coding_agent_unavailable", level: "warn", detail: error instanceof Error ? error.message : String(error) });
    return null;
  }
}

/**
 * `content`, as `buildSnapshot` built it at `nowMs`, with what the coding-agent checks found for its routes' current
 * bindings (inference.rs `refresh_catalog`), those that serve streamed requests only (`streamedOnlyRoutes`) as well:
 * of `rows`, the results read (`readCodingAgentResults`), or, when that read failed (null), the passes the `previous`
 * snapshot's routes (`snapshotRoutes` of it) found for the bindings still the same (`stillBound`), so OpenCode's
 * default does not flap on a failed read (`codingAgentFindings`). Each list keeps its routes and their order.
 */
export function withCodingAgentResults(content: SnapshotContent, rows: readonly CodingAgentRow[] | null, previous: readonly SnapshotRoute[], nowMs: number): SnapshotContent {
  const found = rows === null ? null : rows.map(recordFromRow).filter((x): x is CodingAgentRecord => x !== null);
  const at = Math.floor(nowMs / 1000);
  return {
    ...content,
    routes: codingAgentFindings(found, content.routes, previous, at),
    ...(content.streamedOnlyRoutes === undefined ? {} : { streamedOnlyRoutes: codingAgentFindings(found, content.streamedOnlyRoutes, previous, at) }),
  };
}

/**
 * coding_agent.rs `still_bound`: the passes `previous` routes found for `route`'s binding as it is now, which the
 * catalog keeps when it cannot read the results. Kept by endpoint, model and protocol alone, the pass of a
 * credential or a configuration the route no longer has would make it OpenCode's default under its new one, whose
 * own check may have been refused. Only a previous route the catalog listed (priced) found anything, as the server's
 * previous findings are those of the routes it listed (OC-02).
 */
export function stillBound(previous: readonly SnapshotRoute[], route: SnapshotRoute): OpencodeThinking[] {
  const same = previous.find(
    (p) =>
      p.offer !== null &&
      p.endpointId === route.endpointId &&
      p.credentialGeneration === route.credentialGeneration &&
      p.configFingerprint === route.configFingerprint &&
      p.mapping.requested_model === route.mapping.requested_model &&
      p.mapping.protocol === route.mapping.protocol,
  );
  return [...(same?.codingAgentPasses ?? [])];
}

/**
 * `routes` with the passes of their coding-agent findings (coding_agent.rs `catalog_findings`): of `found`, the
 * results read (`codingAgentPasses`), or, when the read failed (null), what `previous` routes found for the same
 * binding (`stillBound`). Findings are kept for the routes the catalog lists at `at` (Unix seconds), those with a
 * price until they expire (inference.rs `listed_supply`, whose routes `refresh_catalog` reads them for): a route
 * without one carries none, and so none is kept from one.
 */
export function codingAgentFindings(found: readonly CodingAgentRecord[] | null, routes: readonly SnapshotRoute[], previous: readonly SnapshotRoute[], at: number): SnapshotRoute[] {
  const listed = (r: SnapshotRoute) => r.offer !== null && r.expires > at;
  return routes.map((r) => {
    const passes = !listed(r) ? [] : found === null ? stillBound(previous, r) : codingAgentPasses(found, r);
    return passes.length === 0 ? r : { ...r, codingAgentPasses: passes };
  });
}

/**
 * The facts and the limits of every model the routes serve (`SnapshotContent.modelFacts`, `modelLimits`):
 * its record, read once per rebuild as the server's refresh reads the records of the listed models
 * (inference.rs `refresh_catalog`), with the reference catalog (model_metadata.rs `facts`, `limits`). A
 * record that does not read is skipped, as `ModelRecord::from_row` skips it. Undefined when the writer has
 * neither source.
 */
async function routedModels(
  reader: SnapshotReader,
  routes: readonly SnapshotRoute[],
  reference: ModelReference | undefined,
): Promise<{ readonly facts: SnapshotModelFacts[]; readonly limits: SnapshotModelLimits[] } | undefined> {
  if (reference === undefined && reader.modelRecords === undefined) return undefined;
  const models = [...new Set(routes.map((r) => r.mapping.requested_model))].sort(byText);
  const records = new Map<string, StoredModelRecord>();
  if (models.length > 0 && reader.modelRecords !== undefined) {
    for (const row of await reader.modelRecords(models)) {
      const source = row.source ?? "provider";
      if (source !== "operator") continue;
      const metadata = parseModelRecord(row.record);
      if (metadata !== null) records.set(row.model, { metadata, source });
    }
  }
  const facts: SnapshotModelFacts[] = [];
  const limits: SnapshotModelLimits[] = [];
  for (const model of models) {
    const stated = reference?.facts(model) ?? null;
    const record = records.get(model) ?? null;
    const known = modelFacts(stated, record);
    if (known !== null) facts.push({ model, ...known });
    const bounds = modelLimits(stated, record);
    const threshold = reference?.longContextThreshold?.(model) ?? null;
    if (!noLimits(bounds) || threshold !== null) {
      limits.push({ model, ...bounds, ...(threshold === null ? {} : { longContextThreshold: threshold }) });
    }
  }
  return { facts, limits };
}

/**
 * The stored eligibility of endpoint `endpointId` for a route whose base URL is `baseUrl`: only on an AWS Bedrock host
 * (`bedrockHost`), the one kind of Direct API route that may serve a request kept to trusted hosts, and only while
 * checked (verified-host.ts). Any other route carries none.
 */
export function routeHostEligibility(stored: ReadonlyMap<string, HostEligibility>, endpointId: string, baseUrl: string): HostEligibility | undefined {
  if (bedrockHost(baseUrl) === null) return undefined;
  return stored.get(endpointId);
}
