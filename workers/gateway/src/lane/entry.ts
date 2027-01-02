import { bytesToLowerHex, dstackGuestAgentQuoter, ed25519Sign, isReceiptRelayImage, isU64, isValidNonce, type Quoter } from "@gray/attest";
import { declaredPath } from "@gray/client-apps";
import { LANE_RELAY_ID_PATTERN } from "@gray/control";
import { laneGatewayConfig, type GatewayConfig } from "@gray/config/gateway";
import { emitStructuredLog, normalizeRequestId, wideEventDurationMs, wideEventTimestamp, wideLogClock } from "@gray/config/wide-log";
import { allowOf, ApiError, isPublicPath, noApi, shapeOf, wrongMethod } from "@gray/errors";
import { ACME_NAMES_MAX, LANE_BACKGROUND_CALL_MS } from "@gray/lane-wire";
import { newRequestId } from "@gray/ledger-keys";
import { parseSerde, toJsonString, type Json } from "@gray/json";
import { readBody } from "../body.ts";
import { allowedOrigin, EXPOSED, preflight, withCors } from "../cors.ts";
import type { GatewayEnv } from "../env.ts";
import { originsOf } from "../hosts.ts";
import { countTokensProtocol, servedProtocol } from "../paths.ts";
import { ModelApiRun, modelApi } from "../apis.ts";
import { CountTokensRun } from "../count-tokens.ts";
import { entryStandardApi } from "./standard-api.ts";
import { InferenceRun } from "../inference.ts";
import "./body-scanner.ts";
import "./policy-interpreter.ts";
import { ATTESTATION_MAX_CONCURRENT, ATTESTATION_PUBLIC_BURST, ATTESTATION_PUBLIC_REFILL_PER_SECOND, AttestationFailureError, AttestationGuard, attestationFor, attestationSlot } from "./attestation.ts";
import { calibrateLaneStep, calibrationLogRecord, LaneCalibrationError } from "./calibration.ts";
import { bridgeFetch, egressBindingOf, endpointRouteDeps, laneBridgeKeySeed, laneGatewayDeps, laneIsolate, laneRegion, missingLaneBindings, type LaneEnv, type LaneIsolate } from "./deps.ts";
import { applyCredentialMessage, type CredentialIntake, intakePolicyBundle, policyRegistryDocument, readSignedLoginStart, readJsonBody, refusalBody, INTAKE_MAX_BYTES, RELAY_CREDENTIALS_PATH, RELAY_POLICY_BUNDLE_PATH, RELAY_POLICY_PREFIX } from "./intake.ts";
import { StackOpsService, type StackOpsKeep } from "./stack-ops.ts";
import { gatedStackCredentials, KMS_LEASE_BINDING, KMS_LEASE_PATH, KMS_LEASE_PUSH_MAX_BYTES, KMS_LEASE_REQUIRED, kmsLeasePushOf } from "./kms-lease.ts";
import { ACI_API_VERSION, ACI_KEYSET_DIGEST_HEADER, ACI_VERSION_HEADER, aciHeaders, aciJson, LANE_ORIGIN_HEADER, RECEIPT_ID_HEADER, withAciHeaders, WORKLOAD_KEYSET_DIGEST_HEADER } from "./receipts.ts";
import { createLaneState, DEFAULT_KEYSET_NOT_AFTER, type LaneProcessState, type LaneVaultSettings } from "./state.ts";
import { appIdOfSubject, VAULT_DISK_BINDING, type LaneVault } from "./vault.ts";
import { RemoteSnapshotSource } from "./remote/snapshot.ts";
import { catalogRoute, serveCatalog } from "../listings.ts";
import { RemoteEndpointShard } from "./remote/endpoint.ts";
import { snapshots, snapshotTiming } from "../snapshot.ts";
import { LaneRouteWarmer, laneRoutesOf } from "./warm.ts";
import { EntryEndpointRoutes, endpointModelsOfSnapshot, endpointModelsOfView, endpointRowsOfSnapshot, endpointRowsOfView, type EndpointRouteSyncRow, type EndpointModelsRow } from "./endpoint-routes.ts";
import { FidesUpstreamRegistry, fidesRegistryEgress } from "./fides-upstream.ts";
import { fidesSend } from "./fides-forward.ts";
import type { LaneFidesUpstreams } from "./types.ts";
import { laneSafeLog } from "./hooks.ts";
import { ATTESTED_ORIGIN, AttestedUpstreamRegistry } from "./attested-upstream.ts";
import { collateralQuoteVerifier, type Collateral } from "@gray/lane-verify/dcap-offline";
import { remoteAttestedBridge } from "./remote/attested.ts";
import { remoteEndpointCredentials } from "./remote/endpoint-credential.ts";
import { remoteShardLocator } from "./remote/account.ts";
import { laneAlerts } from "./remote/alerts.ts";
import { remoteVideoStore } from "./remote/video.ts";
import { RemoteReceiptObjects } from "./remote/receipts.ts";
import { BootAttestation, bootCollateral } from "./receipt-boot.ts";
import { ReceiptPersister } from "./receipt-persist.ts";
import { authClockTimers } from "../clock.ts";
import { authenticateCustomerEdge } from "../customer-edge-auth.ts";
import { Outbound } from "../outbound.ts";
import { VideoJobPolls, videoJobIo } from "./video-jobs.ts";
import { entryVideoRoute, serveEntryVideo } from "./video-routes.ts";
import { backendOf, isPeerRequest, peerRoute } from "./peer-routes.ts";
import { fidesEvidenceServed, serveReceipt, type FidesEvidenceSource } from "./receipt-route.ts";
import { AttestedSessionRouteGuard, SESSIONS_PATH, serveAttestedSession } from "./session-route.ts";
import { DEBUG_REQUESTS_PREFIX, debugCorsOrigin, debugGrantsOf, debugRequestIdOf, serveDebugGrant } from "./debug-route.ts";
import { answerRelayDebug, stackDebugOf } from "./stack-debug.ts";
import { apiArrival, verifyLaneWatchRequest } from "./api-arrival.ts";
import { readLoginCallback, readLoginInput, RELAY_DEBUG_PATH, RELAY_LOGIN_KEY_HEADER, RELAY_LOGIN_PATH, RELAY_LOGIN_SESSION_PATTERN } from "@gray/relay-connector";
import { entrySetsOf, machineRate, machineShare, setEntrySets } from "./machine-share.ts";
import { LaneLoginSessions, MemoryLoginPins, UNKNOWN_SESSION, type LoginAnswer } from "./login-session.ts";
import { BOOT_BOX_DELIVERY_PATH } from "@gray/relay-connector/boot-box";
import type { LaneRequestState } from "./deps.ts";
import { BridgePeerVerifier, peerListKeys, type PeerVerifier } from "./peer.ts";
import { PeerCall, PeerRegistry, peerTimingOf, reservedStackRelaysOf, stackRelayKeysOf } from "./peer-client.ts";
import { PeerLink } from "./peer-link.ts";
import { onceRefusalRecorder, type EntryRefusalRecorder } from "./observability.ts";
import { warnSlowBridgeCall } from "./bridge-budgets.ts";
import type { BridgeClientOptions } from "./remote/client.ts";
import { isTunnelTicketPublicKey } from "./tunnel-ticket.ts";
import { EntryLink } from "./entry-link.ts";
import { BackgroundClient } from "./remote/background.ts";
import { setLaneNonceReplica } from "./remote/nonces.ts";
import { platformTimers } from "../client.ts";
import { EntryRoleClient, entryReadiness, LaneEntryRole, laneReplicaIndex } from "./entry-role.ts";
import { EntryStackKeysCache, EntryStackKeysClient } from "./entry-stack-keys.ts";
import {
  CONFIG_BODY_RAW_MAX_BYTES,
  LANE_BODY_RAW_MAX_BYTES,
  LANE_BODY_RAW_MIN_BYTES,
  LANE_LARGE_BODY_MAX_CONCURRENT,
  LANE_LARGE_BODY_MAX_CONCURRENT_MAX,
  LANE_JSON_HELD_MAX_BYTES,
  LANE_JSON_HELD_MAX_BYTES_MAX,
  LANE_JSON_PARSED_HELD_MAX_BYTES,
  LANE_JSON_PARSED_HELD_MAX_BYTES_MAX,
  entryBodySettingsProblems,
  type EntryBodySettings,
  RELAY_MAX_BODY_BYTES_HEADER,
  bodyIdleMs,
  resolveLaneBodyRawMaxBytes,
  STACK_LARGE_BODY_MAX_CONCURRENT,
} from "./body-limits.ts";
import {
  EGRESS_DOWN_AFTER_FAILURES,
  EGRESS_PROBE_EVERY_MS,
  EGRESS_PROBE_TIMEOUT_MS,
  EgressWatch,
  RecentGrowth,
  SATURATED_REFUSAL_WINDOW_MS,
  slotsSaturated,
} from "./egress-watch.ts";
import type { EntryReplica } from "@gray/request-index";
import { API_FORWARD_HEADER, ENTRY_REFUSALS_PATH, isUnclassifiedKmsLeaseDenial, VIDEO_LEASE_MS } from "@gray/lane-wire";
import { apiForwardOf, forwardedPath, forwardToApi, SERVED_BY_HEADER, type ApiForward } from "./api-forward.ts";
import { SingleFlight } from "./single-flight.ts";
import type { LanePeers, LaneVideos } from "./types.ts";

/**
 * The lane's Worker entry (design v2 section C.1): the same outer behaviour as `../index.ts` — the
 * declared `/v1/client/<client>/` base URL, the public-path filter, CORS and preflight, the 404's
 * shape — with the ACI headers on every response and a narrow route set.
 *
 * Routes:
 *
 * - generation (`POST /v1/messages`, `/v1/chat/completions`, `/v1/responses` and their unprefixed
 *   forms) → `InferenceRun` with the lane's dependency set.
 * - the standard APIs an entry serves itself (`POST /v1/embeddings`, `/v1/rerank`, `/v1/images/generations`,
 *   `/v1/images/edits`, `/v1/audio/speech`, `/v1/audio/transcriptions`, `/v1/audio/translations`, `/v1/videos`,
 *   `/v1/systemone`) → `ModelApiRun` with the lane's dependency set (docs/design/standard-media-at-entry.md section 2).
 * - a video job's retrieve and content (`GET /v1/videos/{id}`, `GET /v1/videos/{id}/content`) → `serveEntryVideo`
 *   (`video-routes.ts`, section 2.7 of that design), on any replica; a job the entry's store does not hold is
 *   `404 video_not_found`. Behind every fetch, the jobs whose poll is due are polled and settled (`warmLane`).
 * - `GET /v1/models`, `/v1/models/{id}`, `/v1beta/models` and `/v1beta/models/{id}` → the models this entry serves,
 *   from its own snapshot (`listings.ts`), with nothing added from another service.
 * - `GET /v1/aci/attestation?nonce=` → the ACI report (moved from M0, `attestation.ts`).
 * - `GET /v1/aci/receipts/{id}` → the receipt store, owner checked (§7.6); on an entry,
 *   `GET /v1/aci/receipts/{id}/peers/{n}` → a peer attempt's stack VM report and inner receipt, the same owner check
 *   (`receipt-route.ts`, docs/confidential-lane-stack-routing.md §4.8).
 * - `POST|GET /v1/aci/requests/{request_id}/debug` → on an entry, a customer's authorization of one request for
 *   debugging at its relay, owner checked as the receipts are (`debug-route.ts`, docs/design/relay-debug-sharing.md).
 * - `POST /v1/aci/relay-debug` → on a stack VM, gray-relay's fetch of a record a customer authorized (`stack-debug.ts`).
 * - `POST /v1/aci/relay-login`, `GET|DELETE /v1/aci/relay-login/{session}`, `POST …/{session}/input|callback|cancel` → on a stack
 *   VM, the login operation of `gray-assistant login <account>` (`login-session.ts`, docs/design/relay-sign-in-in-vm.md).
 * - `POST /v1/aci/relay-credentials`, `POST /v1/aci/relay-policy/bundle` → the intake routes.
 * - `POST /v1/aci/relay-boot-box` → a phase-2 VM's boot box intake (P4b, `boot-intake.ts`).
 * - `GET /v1/aci/relay-policy/{relay_id}` → the accepted bundle's templates (M22).
 * - `GET /healthz` → liveness and whether this boot's identity parsed; an entry replica adds its index, origin, role and
 *   in-flight count (`entry-role.ts`).
 * - `GET /readyz` → 200 when the entry may take new connections from the load balancer, 503 otherwise
 *   (docs/design/entry-replicas.md §13, `entryReadiness`).
 * - with `API_ORIGIN` (default layout only), the paths that carry no prompt or other model content, and only those
 *   (docs/design/standard-media-at-entry.md section 2.9, `api-forward.ts` `forwardedPath`): `GET /v1/key`,
 *   `/v1/setup/*`, `/v1/provider-setup/*` and `/v1/lane-stack/*` → forwarded to the API Worker. Without it they answer
 *   the 404.
 * - every other path → the entry's 404. No model path is ever sent to the API Worker: a request for a model the entry
 *   has no route of gets the entry's own answer (resolution.ts `unrouted`).
 *
 * The relay-stack layout adds a second entrypoint, `relayConfig` below, on its own socket (S28): the
 * relay's two config GETs and nothing else. This one never serves them.
 *
 * Nothing is copied from `index.ts` that belongs to it: `declaredPath`, `isPublicPath`, `noApi`,
 * `shapeOf`, `originsOf`, `withCors` and `preflight` are imported and called, and the 404 is built
 * with the same `noApi(...).render(...)` call `index.ts` makes (`unmatched` below is the one small
 * function that call needs).
 *
 * The one behaviour `index.ts` has and this entry does not is the `/livez` probe: the lane's health
 * route is `/healthz`, the dstack deployment's own probe (M0's), because the edge's internal-name
 * rule has no meaning inside the CVM.
 */

/** The attestation route (ACI §4, M0's path). */
export const ATTESTATION_PATH = "/v1/aci/attestation";
/** The receipts route (§7.1). */
export const RECEIPTS_PATH = "/v1/aci/receipts/";
/** The health route (the dstack deployment's probe). */
export const HEALTH_PATH = "/healthz";
/** The readiness route (the load balancer's HTTPS monitor, docs/design/entry-replicas.md §13). */
export const READY_PATH = "/readyz";

/**
 * The answer headers a browser page may read on a lane answer (F-02): the main lane's list plus the
 * ACI identity headers and the receipt id. The receipt id is the only handle a client has for
 * `GET /v1/aci/receipts/{id}`, and the ACI headers are how it names the keyset the receipt binds; a
 * page that cannot read them cannot verify the answer. The names are the constants the responses
 * set, so the list cannot drift from the headers.
 */
export const LANE_EXPOSED = `${EXPOSED}, ${ACI_VERSION_HEADER}, ${ACI_KEYSET_DIGEST_HEADER}, ${WORKLOAD_KEYSET_DIGEST_HEADER}, ${RECEIPT_ID_HEADER}`;

/** `LANE_EXPOSED` at an entry that forwards (docs/design/one-address.md): also which origin served the answer. */
export const LANE_FORWARD_EXPOSED = `${LANE_EXPOSED}, ${SERVED_BY_HEADER}`;

/**
 * `LANE_EXPOSED` for a boot: an entry replica also lets the page read the origin header it sends
 * (docs/design/entry-replicas.md ER6), which names where the receipt is. Without a replica index the list is
 * `LANE_EXPOSED` itself.
 */
function laneExposed(laneOrigin: string | null, forwards = false): string {
  const base = forwards ? LANE_FORWARD_EXPOSED : LANE_EXPOSED;
  return laneOrigin === null ? base : `${base}, ${LANE_ORIGIN_HEADER}`;
}

/**
 * The deployment names the image (L4) binds, locked by D6 with D17's `LANE_BRIDGE_KEY_SEED` added.
 * This list is the contract the image's config and this reader must agree on: a rename on either side
 * would silently turn a required binding into a missing one. `LANE_RECEIPT_KEY_ID` is an optional
 * override (D11 makes the real id random per boot), and `TLS_DOMAIN` is optional (a keyset entry may
 * omit it); every other name is required in a deployed lane or refused as its class says. `EGRESS`
 * is the one sidecar service every vendor request leaves through (D18).
 */
export const LANE_DEPLOYMENT_NAMES = Object.freeze([
  "LANE_BRIDGE",
  "LANE_BRIDGE_URL",
  "LANE_BRIDGE_KEY_SEED",
  "LANE_KEY_ID",
  "LANE_RECEIPT_KEY_ID",
  "EGRESS",
  "TLS_SPKI_SHA256",
  "TLS_DOMAIN",
  "KEYSET_NOT_AFTER",
  "TEE_TYPE",
  "GUEST_AGENT_URL",
] as const);

/** The lane's declaration of the deployment identity the report publishes. */
export interface LaneIdentity {
  readonly teeType: string;
  readonly guestAgentUrl: string;
  readonly guestAgentTimeoutMs: number;
  readonly provenance: { readonly repo_url: string | null; readonly repo_commit: string | null; readonly image_digest: string | null; readonly image_provenance: null };
  readonly keysetSubject: string | null;
  /** The keyset's `not_after`, a u64 of Unix seconds (§3.1); `KEYSET_NOT_AFTER`, or the year 2100. */
  readonly keysetNotAfter: bigint;
  /** When the container began this boot and ordered its certificate (`LANE_BOOTED_AT_MS`); null where no entrypoint said it. */
  readonly bootedAtMs: number | null;
  /**
   * The TLS entry the keyset publishes: the SPKI of the certificate the client shakes hands with.
   * Required — the lane has no no-TLS mode (`workers/lane-m0/src/config.ts` VG-07), and a keyset
   * without it would attest to an identity the client does not talk to. `replicaDomain` is an entry
   * replica's own name (`TLS_REPLICA_DOMAIN`, docs/design/entry-replicas.md ER2): the keyset then names
   * it beside `domain`; null for a single entry. `extraDomains` are additional multi-SAN hostnames
   * (`TLS_EXTRA_DOMAINS`) attested with the same SPKI beside `domain` (and `replicaDomain`, when set).
   */
  readonly tls: {
    readonly spkiSha256: string;
    readonly domain: string | null;
    readonly replicaDomain: string | null;
    readonly extraDomains: readonly string[];
  };
}

/** The bindings the lane entry reads: the gateway env plus the lane's own. */
export interface LaneGatewayEnv extends LaneEnv {
  readonly TEE_TYPE?: unknown;
  readonly TLS_SPKI_SHA256?: unknown;
  readonly TLS_DOMAIN?: unknown;
  /**
   * docs/design/entry-replicas.md ER2: this entry replica's own name, which the entrypoint renders from the measured
   * pattern and the instance's index; absent for a single entry and in the relay-stack layout.
   */
  readonly TLS_REPLICA_DOMAIN?: unknown;
  /**
   * Optional comma-separated extra lower-case DNS names attested beside TLS_DOMAIN (and TLS_REPLICA_DOMAIN, when set).
   * Rendered by the entrypoint from measured TLS_EXTRA_DOMAINS and TLS_EXTRA_REPLICA_DOMAIN_PATTERNS.
   */
  readonly TLS_EXTRA_DOMAINS?: unknown;
  /**
   * docs/design/entry-replicas.md ER9 as revised: this entry replica's index, 1 to 16, which the entrypoint renders beside
   * TLS_REPLICA_DOMAIN; with it the replica reads its role through the bridge and counts its requests (`entry-role.ts`).
   */
  readonly LANE_REPLICA?: unknown;
  /** How many entries share the machine (machine-share.ts); absent on a machine with one. */
  readonly LANE_ENTRY_SETS?: unknown;
  /** ER9 as revised: the entrypoint's stop socket (`POST /stop`), an external service rendered with LANE_REPLICA only. */
  readonly ENTRY_STOP?: unknown;
  readonly GUEST_AGENT_URL?: unknown;
  readonly GUEST_AGENT_TIMEOUT_MS?: unknown;
  readonly SOURCE_REPO_URL?: unknown;
  readonly SOURCE_REPO_COMMIT?: unknown;
  readonly SOURCE_IMAGE_DIGEST?: unknown;
  readonly KEYSET_SUBJECT?: unknown;
  readonly KEYSET_NOT_AFTER?: unknown;
  readonly LANE_POLICY_STEP_MS?: unknown;
  /** Optional Tier B raw body ceiling on the lane (1 MiB..64 MiB, clamped to 32 MiB; defaults to max(BODY_PARSE_MAX_BYTES, 4 MiB) when unset). */
  readonly BODY_RAW_MAX_BYTES?: unknown;
  /** Optional known egress `-max-body-bytes` cap on this VM (1 MiB..32 MiB). */
  readonly EGRESS_MAX_BODY_BYTES?: unknown;
  /** Bodies above 4 MiB the entry holds at once (1..64; 4 when unset). The compose's literal; a relay stack VM has none. */
  readonly LANE_LARGE_BODY_MAX_CONCURRENT?: unknown;
  readonly LANE_JSON_HELD_MAX_BYTES?: unknown;
  readonly LANE_JSON_PARSED_HELD_MAX_BYTES?: unknown;
  /** The relay-stack layout's relay id (S28; x-gray-relay's `relay_id`); absent in the default layout. */
  readonly LANE_STACK_RELAY_ID?: unknown;
  /** S52/S55: the boot's measured relay image, which the entrypoint read from `gray-relay-image`; stack layout only. */
  readonly LANE_STACK_RELAY_IMAGE?: unknown;
  /** P2d: `1` in a phase-2 boot's empty slot (`gray-relay-image` v2 with `image: null`), instead of LANE_STACK_RELAY_IMAGE. */
  readonly LANE_STACK_EMPTY_SLOT?: unknown;
  /** P7: the image the boot's measured designation replaced (`gray-relay-image` v2 `previous`); phase 2 only. */
  readonly LANE_STACK_RELAY_PREVIOUS?: unknown;
  /**
   * The boot's measured relay key (`gray-stack-identity`'s `public_key`, 64 hex), which the entrypoint read from the
   * guest agent; stack layout only (required). Authenticates every relay-signed push on a stack VM (credentials/vault,
   * boot boxes, login sessions, policy bundles, debug fetches), never a key Gray's snapshot names (P0-14).
   */
  readonly LANE_STACK_RELAY_KEY?: unknown;
  /** `true`: this default-layout lane is an entry that routes stack routes over the peer hop (`peersOf`); off otherwise. */
  readonly LANE_PEERS?: unknown;
  /** Dedicated Ed25519 public key (64 lower hex) verifying `x-gray-tunnel-ticket` on `/v1/peer/tunnel/<relay>`. */
  readonly LANE_TUNNEL_TICKET_PUBLIC_KEY?: unknown;
  /**
   * docs/design/one-address.md, default layout only: the API Worker's origin (app-compose.mjs `--api-origin`, a measured
   * literal), where the entry forwards the paths that carry no model content (`api-forward.ts` `forwardedPath`). Unset
   * or empty: those paths answer the 404.
   */
  readonly API_ORIGIN?: unknown;
  /** The entrypoint's `api` external service, rendered with API_ORIGIN: HTTPS to the API's host, the browser roots. */
  readonly API?: unknown;
  /**
   * docs/design/one-address.md: the API Worker's forward key, `<key id>:<64 lowercase hex>` (app-compose.mjs
   * `--api-forward-public-key`, a measured literal), whose `x-gray-api-forward` mark the entry accepts on a chat request
   * the API Worker forwarded.
   */
  readonly LANE_API_FORWARD_PUBLIC_KEY?: unknown;
  readonly [name: string]: unknown;
}

/** Why the deployment identity could not be read. Names the binding, never the value. */
export class LaneBootError extends Error {
  override readonly name = "LaneBootError";
  readonly problems: readonly string[];

  constructor(problems: readonly string[]) {
    super(`lane configuration: ${problems.join("; ")}`);
    this.problems = problems;
  }
}

const UNSIGNED = /^(0|[1-9][0-9]*)$/;
/** The lane relay id form (`@gray/control` LANE_RELAY_ID_PATTERN). */
const STACK_RELAY_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
const LOWER_HEX_32_BYTES = /^[0-9a-f]{64}$/;
const HTTP_URL = /^https?:\/\/[^\s]+$/;
/** A lower-case DNS name of at least two labels (the entrypoint's `DNS_NAME`, which rendered the replica name). */
const DNS_NAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** The `tee_type` this lane serves: the only platform the v1 attestation reader decodes (§4.2). */
export const LANE_TEE_TYPE = "tdx";

/**
 * A text binding, or undefined when absent or empty (an empty value is what an unset var renders as).
 * A binding of the wrong kind is recorded in `problems` and read as absent, so one boot reports every
 * problem at once rather than one per restart (VERIFY-lane-m0 VG-08, `workers/lane-m0/src/config.ts`).
 */
function textBinding(env: Readonly<Record<string, unknown>>, name: string, problems: string[]): string | undefined {
  const value = env[name];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") {
    problems.push(`${name} must be a text binding`);
    return undefined;
  }
  return value === "" ? undefined : value;
}

/** A bounded integer binding: its default when absent, a problem when present and unusable. */
function intBinding(env: Readonly<Record<string, unknown>>, name: string, fallback: number, min: number, max: number, problems: string[]): number {
  const raw = textBinding(env, name, problems);
  if (raw === undefined) return fallback;
  if (!UNSIGNED.test(raw)) {
    problems.push(`${name} is a whole number`);
    return fallback;
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    problems.push(`${name} is between ${min} and ${max}`);
    return fallback;
  }
  return value;
}

/** What reading the deployment identity found: the identity, the boot-stopping problems, and the missing required settings. */
export interface LaneIdentityRead {
  readonly identity: LaneIdentity | null;
  /** A value that is present and wrong: the boot is refused with `config_invalid`. */
  readonly problems: readonly string[];
  /**
   * A setting a deployed lane must carry that is absent or unusable here (D5). It does not stop the
   * boot: the keyset must still exist so the fixed `503 lane_misconfigured` can carry its digest, but
   * every route but health answers that 503 (`missingLaneBindings` names the bindings, this the
   * settings of the same rule).
   */
  readonly missing: readonly string[];
}

/**
 * The lane's deployment identity from its bindings, or the problems that stop it. Never a default
 * for what names the workload: `TLS_SPKI_SHA256` is required, and `TEE_TYPE` must be the platform the
 * v1 attestation decodes (VERIFY-lane-m0 VG-06/VG-07).
 *
 * `deployed` is `DEPLOY_ENV !== "local"` and changes one rule only (D5): `KEYSET_NOT_AFTER` is
 * required there, because a deployed keyset's expiry must be a decision, never the year 2100. A
 * missing or malformed value is the deployment's `lane_misconfigured` state (`missing`), not a boot
 * failure; `local` may leave it unset, while a present-but-malformed value is a configuration error
 * there as every invalid value is.
 */
export function readLaneIdentity(env: Readonly<Record<string, unknown>>, deployed = false): LaneIdentityRead {
  const problems: string[] = [];
  const missing: string[] = [];
  const teeType = textBinding(env, "TEE_TYPE", problems) ?? LANE_TEE_TYPE;
  const guestAgentUrl = textBinding(env, "GUEST_AGENT_URL", problems) ?? "http://guest-agent";
  const guestAgentTimeoutMs = intBinding(env, "GUEST_AGENT_TIMEOUT_MS", 5000, 100, 60_000, problems);
  const keysetNotAfterText = textBinding(env, "KEYSET_NOT_AFTER", problems);
  const bootedAt = textBinding(env, "LANE_BOOTED_AT_MS", problems);
  const spkiSha256 = textBinding(env, "TLS_SPKI_SHA256", problems);
  const tlsDomain = textBinding(env, "TLS_DOMAIN", problems);
  const replicaDomain = textBinding(env, "TLS_REPLICA_DOMAIN", problems);
  const extraDomainsRaw = textBinding(env, "TLS_EXTRA_DOMAINS", problems);
  const keysetSubject = textBinding(env, "KEYSET_SUBJECT", problems);
  const repoUrl = textBinding(env, "SOURCE_REPO_URL", problems);
  const repoCommit = textBinding(env, "SOURCE_REPO_COMMIT", problems);
  const imageDigest = textBinding(env, "SOURCE_IMAGE_DIGEST", problems);
  if (!HTTP_URL.test(guestAgentUrl)) problems.push("GUEST_AGENT_URL is an http(s) URL");
  if (teeType !== LANE_TEE_TYPE) {
    // The v1 reader only decodes `platform.kind == "tdx"`, so a report naming another TEE type would
    // claim an identity the evidence cannot carry: refused at boot, not served next to TDX bytes.
    problems.push(`TEE_TYPE is ${LANE_TEE_TYPE} for this lane: the v1 attestation decodes only dstack's TDX platform`);
  }
  if (spkiSha256 === undefined) {
    // The entrypoint always computes it from the certificate the CVM generated, so reaching the Worker
    // without it is a packaging error (VERIFY-lane-m0 VG-07). A TLS_DOMAIN beside it does not help: a
    // domain scopes a TLS entry, it is not one.
    problems.push("TLS_SPKI_SHA256 is required: the keyset must bind the certificate this TLS session presents");
  } else if (!LOWER_HEX_32_BYTES.test(spkiSha256)) {
    problems.push("TLS_SPKI_SHA256 is 64 lowercase hex characters (the certificate's SHA-256 SPKI)");
  }
  if (tlsDomain !== undefined && spkiSha256 === undefined) {
    problems.push("TLS_DOMAIN is set without a valid TLS_SPKI_SHA256: a domain scopes a TLS entry, it is not one");
  }
  if (replicaDomain !== undefined) {
    // docs/design/entry-replicas.md EI3: the replica name is a second record beside the shared name's, with the same
    // SPKI. Without the shared name the first record applies to every host, and the second would restrict nothing.
    if (!DNS_NAME.test(replicaDomain)) problems.push("TLS_REPLICA_DOMAIN is a lower-case DNS name");
    if (tlsDomain === undefined) problems.push("TLS_REPLICA_DOMAIN is set without TLS_DOMAIN: a replica's name stands beside the shared name");
    else if (replicaDomain === tlsDomain) problems.push("TLS_REPLICA_DOMAIN is TLS_DOMAIN: a replica's name is a name of its own");
  }
  const extraDomains: string[] = [];
  if (extraDomainsRaw !== undefined) {
    if (tlsDomain === undefined) {
      problems.push("TLS_EXTRA_DOMAINS is set without TLS_DOMAIN: extra names stand beside the shared name");
    }
    const seen = new Set<string>();
    const addProblem = (message: string): void => {
      if (!problems.includes(message)) problems.push(message);
    };
    for (const name of extraDomainsRaw.split(",")) {
      if (name === "") {
        addProblem("TLS_EXTRA_DOMAINS has an empty entry");
        continue;
      }
      if (!DNS_NAME.test(name) || name.endsWith(".invalid")) {
        addProblem("TLS_EXTRA_DOMAINS entries are lower-case DNS names");
        continue;
      }
      if (tlsDomain !== undefined && name === tlsDomain) {
        addProblem("TLS_EXTRA_DOMAINS must not repeat TLS_DOMAIN: extra names are distinct from the shared name");
        continue;
      }
      if (replicaDomain !== undefined && name === replicaDomain) {
        addProblem("TLS_EXTRA_DOMAINS must not repeat TLS_REPLICA_DOMAIN: extra names are distinct from the replica name");
        continue;
      }
      if (seen.has(name)) {
        addProblem("TLS_EXTRA_DOMAINS must not repeat a name");
        continue;
      }
      seen.add(name);
      extraDomains.push(name);
    }
    const totalNames = 1 + (replicaDomain !== undefined ? 1 : 0) + extraDomains.length;
    if (totalNames > ACME_NAMES_MAX) {
      addProblem(`TLS_EXTRA_DOMAINS exceeds ACME_NAMES_MAX (${ACME_NAMES_MAX}) total certificate SANs`);
    }
  }
  let keysetNotAfter = DEFAULT_KEYSET_NOT_AFTER;
  if (keysetNotAfterText !== undefined) {
    if (!UNSIGNED.test(keysetNotAfterText) || !isU64(BigInt(keysetNotAfterText))) {
      if (deployed) missing.push("KEYSET_NOT_AFTER");
      else problems.push("KEYSET_NOT_AFTER is a u64 (0 ..= 2^64 - 1) of Unix seconds");
    } else {
      keysetNotAfter = BigInt(keysetNotAfterText);
    }
  } else if (deployed) {
    // D5: no year-2100 default in a deployed lane. The value below exists only so a keyset can be
    // built for the fixed 503; no route serves a report while the setting is missing.
    missing.push("KEYSET_NOT_AFTER");
  }
  if (problems.length > 0) return { identity: null, problems, missing };
  return {
    identity: {
      teeType,
      guestAgentUrl,
      guestAgentTimeoutMs,
      provenance: { repo_url: repoUrl ?? null, repo_commit: repoCommit ?? null, image_digest: imageDigest ?? null, image_provenance: null },
      keysetSubject: keysetSubject ?? null,
      keysetNotAfter,
      bootedAtMs: bootedAt !== undefined && /^[1-9][0-9]{12}$/.test(bootedAt) ? Number(bootedAt) : null,
      tls: { spkiSha256: spkiSha256 as string, domain: tlsDomain ?? null, replicaDomain: replicaDomain ?? null, extraDomains },
    },
    problems,
    missing,
  };
}

/** `readLaneIdentity` for the paths that must not fail: the boot's identity, or a `LaneBootError`. */
export function laneIdentity(env: Readonly<Record<string, unknown>>, deployed = false): LaneIdentity {
  const read = readLaneIdentity(env, deployed);
  if (read.identity === null) throw new LaneBootError(read.problems);
  return read.identity;
}

/**
 * The lane's timing from its vars: `LANE_POLICY_STEP_MS` (read here) and `@gray/config`'s
 * LANE_POLICY_FUEL_PER_MS and LANE_POLICY_OVERHEAD_MS (F2 D128). A value out of range is a boot
 * error, as every var of `@gray/config` is: never clamped, never defaulted.
 *
 * The append reserve is not a process-wide var (F2 D2): each relay's accepted bundle bounds its own
 * append total, so the hold reserves that relay's number (`LanePolicyRecord.appendReserveTokens`).
 */
export function laneTiming(
  env: Readonly<Record<string, unknown>>,
  cfg: GatewayConfig,
): { readonly policyStepMs: number; readonly policyFuelPerMs: number; readonly policyOverheadMs: number; readonly bodyMaxBytes: number; readonly egressMaxBodyBytes: number | null } & EntryBodySettings {
  const problems: string[] = [];
  const rawEgressMax = env.EGRESS_MAX_BODY_BYTES;
  let egressMaxBodyBytes: number | null = null;
  if (rawEgressMax !== undefined && rawEgressMax !== null && (typeof rawEgressMax !== "string" || rawEgressMax.trim() !== "")) {
    const parsed = intBinding(env, "EGRESS_MAX_BODY_BYTES", LANE_BODY_RAW_MAX_BYTES, LANE_BODY_RAW_MIN_BYTES, CONFIG_BODY_RAW_MAX_BYTES, problems);
    egressMaxBodyBytes = Math.min(parsed, LANE_BODY_RAW_MAX_BYTES);
  }
  // Unset, each layout keeps its own (body-limits.ts LANE_LARGE_BODY_MAX_CONCURRENT, STACK_LARGE_BODY_MAX_CONCURRENT,
  // LANE_JSON_HELD_MAX_BYTES, STACK_JSON_HELD_MAX_BYTES, LANE_JSON_PARSED_HELD_MAX_BYTES).
  const stated = (name: string, least: number, most: number): number | undefined => (textBinding(env, name, problems) === undefined ? undefined : intBinding(env, name, least, least, most, problems));
  const slots = stated("LANE_LARGE_BODY_MAX_CONCURRENT", 1, LANE_LARGE_BODY_MAX_CONCURRENT_MAX);
  const held = stated("LANE_JSON_HELD_MAX_BYTES", LANE_JSON_HELD_MAX_BYTES, LANE_JSON_HELD_MAX_BYTES_MAX);
  const parsedHeld = stated("LANE_JSON_PARSED_HELD_MAX_BYTES", LANE_JSON_PARSED_HELD_MAX_BYTES, LANE_JSON_PARSED_HELD_MAX_BYTES_MAX);
  const bodies: EntryBodySettings = {
    ...(slots === undefined ? {} : { largeBodyMaxConcurrent: slots }),
    ...(held === undefined ? {} : { jsonBodyHeldMaxBytes: held }),
    ...(parsedHeld === undefined ? {} : { jsonParsedHeldMaxBytes: parsedHeld }),
  };
  const timing = {
    // The policy step's cap (D1 as amended by D32 and D128, §C.5, M14): the measured worst case
    // at the body cap plus margin. A request's own budget is at most the cap; a run past its budget
    // is the fixed failure, and fuel bounds the run itself. The boot raises the cap when its
    // calibration makes a full-budget run at the largest input longer (F2 D130, `calibration.ts`).
    policyStepMs: intBinding(env, "LANE_POLICY_STEP_MS", 1_500, 0, 60_000, problems),
    // D128: the request's budget is ceil(fuel / policyFuelPerMs) + policyOverheadMs, at most the cap.
    // These are the configured values; the boot replaces each by its own calibration where that is
    // slower (D128', `calibration.ts`).
    policyFuelPerMs: cfg.lanePolicyFuelPerMs,
    policyOverheadMs: cfg.lanePolicyOverheadMs,
    // Tier B raw body cap on the lane: respects BODY_RAW_MAX_BYTES when set (validated fail-closed, clamped to 32 MiB),
    // or defaults to max(BODY_PARSE_MAX_BYTES, 4 MiB) when unset so existing composes keep their 4 MiB ceiling.
    bodyMaxBytes: resolveLaneBodyRawMaxBytes(env, cfg.bodyParseMaxBytes, problems),
    egressMaxBodyBytes,
    ...bodies,
  };
  if (problems.length === 0) problems.push(...entryBodySettingsProblems(bodies, timing.bodyMaxBytes));
  if (problems.length > 0) throw new LaneBootError(problems);
  return timing;
}

/**
 * The relay-stack layout's settings (S28), or null for the default layout. `LANE_STACK_RELAY_ID` is the
 * compose's literal (the gate makes it x-gray-relay's `relay_id`). The bridge poll interval is
 * `@gray/config`'s LANE_STACK_POLL_MS (a compose literal in the stack layout, bounded there and by the
 * gateway's config). `attempts_max` is the gateway's own per-request attempt bound
 * (RETRY_MAX_ATTEMPTS), and a rotated account's previous credential stays known to egress at most the
 * longest a request lives (STREAM_TOTAL_SECONDS). Account health's report runs at LANE_STACK_REPORT_MIN_MS
 * and LANE_STACK_REPORT_HEARTBEAT_MS (S42). `LANE_STACK_RELAY_IMAGE` is the image the relay chose for this boot,
 * which the entrypoint read from the boot's `gray-relay-image` event (S52) and checked the relay's signature
 * on; the VM report and every receipt name it (S55). It is required in the stack layout and refused outside it, except
 * that a phase-2 boot in the empty slot (docs/design/relay-no-always-on-host.md §3.3, 13.11 P2d: no boot box opened,
 * `gray-relay-image` v2 with `image: null`) sets `LANE_STACK_EMPTY_SLOT` to `1` instead: then `relayImage` is null, the
 * relay's slot runs Gray's idle program, and no entry routes to this boot (@gray/lane-verify's `empty_slot` phase).
 * P7: `LANE_STACK_RELAY_PREVIOUS` is the image the designation replaced (phase 2, beside a relay image only), for which
 * the vault seals each version too (docs/design/relay-no-always-on-host.md 13.4: the previous image's record).
 */
export function laneStackSettings(
  env: Readonly<Record<string, unknown>>,
  cfg: GatewayConfig,
): {
  readonly relayId: string;
  /** P0-14: the boot's measured relay Ed25519 public key (LANE_STACK_RELAY_KEY, 64 lowercase hex). */
  readonly relayKey: string;
  /** Null in the empty slot (P2d). */
  readonly relayImage: string | null;
  /** P7: the image the designation replaced; null when it names none (and in phase 1). */
  readonly relayPrevious: string | null;
  readonly pollMs: number;
  readonly attemptsMax: number;
  readonly rotationGraceMs: number;
  readonly reportMinMs: number;
  readonly reportHeartbeatMs: number;
} | null {
  const problems: string[] = [];
  const relayId = textBinding(env, "LANE_STACK_RELAY_ID", problems);
  const relayKey = textBinding(env, "LANE_STACK_RELAY_KEY", problems);
  const relayImage = textBinding(env, "LANE_STACK_RELAY_IMAGE", problems);
  const emptySlot = textBinding(env, "LANE_STACK_EMPTY_SLOT", problems);
  const relayPrevious = textBinding(env, "LANE_STACK_RELAY_PREVIOUS", problems);
  if (relayPrevious !== undefined && relayImage === undefined) problems.push("LANE_STACK_RELAY_PREVIOUS is set without LANE_STACK_RELAY_IMAGE: only a designation names the image it replaced (P7)");
  if (relayPrevious !== undefined && (!isReceiptRelayImage(relayPrevious) || relayPrevious === relayImage)) problems.push("LANE_STACK_RELAY_PREVIOUS is <registry>/<repository>@sha256:<64 hex>, not the relay image (P7)");
  if (relayId !== undefined && !STACK_RELAY_ID_PATTERN.test(relayId)) problems.push("LANE_STACK_RELAY_ID is 1-128 characters of A-Z a-z 0-9 . _ : -");
  if (relayId === undefined && relayKey !== undefined) problems.push("LANE_STACK_RELAY_KEY is set outside the relay-stack layout");
  if (relayId !== undefined && relayKey === undefined) problems.push("LANE_STACK_RELAY_KEY is required in the relay-stack layout: the entrypoint reads it from the boot's gray-stack-identity event (P0-14)");
  if (relayKey !== undefined && !LOWER_HEX_32_BYTES.test(relayKey)) problems.push("LANE_STACK_RELAY_KEY is 64 lowercase hex characters (the boot's measured relay key)");
  if (relayId === undefined && relayImage !== undefined) problems.push("LANE_STACK_RELAY_IMAGE is set outside the relay-stack layout");
  if (relayId === undefined && emptySlot !== undefined) problems.push("LANE_STACK_EMPTY_SLOT is set outside the relay-stack layout");
  if (emptySlot !== undefined && emptySlot !== "1") problems.push("LANE_STACK_EMPTY_SLOT is 1 or unset");
  if (emptySlot !== undefined && relayImage !== undefined) problems.push("LANE_STACK_EMPTY_SLOT and LANE_STACK_RELAY_IMAGE are both set: the empty slot runs no relay image (P2d)");
  if (relayId !== undefined && relayImage === undefined && emptySlot === undefined) problems.push("LANE_STACK_RELAY_IMAGE is required in the relay-stack layout: the entrypoint reads it from the boot's gray-relay-image event (S52)");
  if (relayImage !== undefined && !isReceiptRelayImage(relayImage)) problems.push("LANE_STACK_RELAY_IMAGE is <registry>/<repository>@sha256:<64 hex> (S51)");
  if (problems.length > 0) throw new LaneBootError(problems);
  if (relayId === undefined) return null;
  return {
    relayId,
    relayKey: relayKey as string,
    relayImage: relayImage ?? null,
    relayPrevious: relayPrevious ?? null,
    pollMs: cfg.laneStackPollMs,
    attemptsMax: cfg.retryMaxAttempts,
    rotationGraceMs: cfg.streamTotalSeconds * 1000,
    reportMinMs: cfg.laneStackReportMinMs,
    reportHeartbeatMs: cfg.laneStackReportHeartbeatMs,
  };
}

/**
 * P2c-2 (docs/design/relay-no-always-on-host.md H9, `kms-lease.ts`): whether this boot keeps a KMS lease. The entrypoint
 * renders `LANE_KMS_LEASE` as `required` only when the measured compose names the KMS to re-check (LANE_KMS_URL), and
 * only in the relay-stack layout; any other value, or the binding outside that layout, stops the boot.
 */
export function laneKmsLease(env: Readonly<Record<string, unknown>>, stackLayout: boolean): boolean {
  const problems: string[] = [];
  const value = textBinding(env, KMS_LEASE_BINDING, problems);
  if (value !== undefined && value !== KMS_LEASE_REQUIRED) problems.push(`${KMS_LEASE_BINDING} is ${KMS_LEASE_REQUIRED} or absent`);
  if (value !== undefined && !stackLayout) problems.push(`${KMS_LEASE_BINDING} is set outside the relay-stack layout: only a relay stack VM keeps a KMS lease`);
  if (problems.length > 0) throw new LaneBootError(problems);
  return value === KMS_LEASE_REQUIRED;
}

/**
 * P2e (docs/design/relay-no-always-on-host.md §3.1, `vault.ts`): the relay's vault, when the entrypoint bound the
 * supervisor's vault disk (`LANE_VAULT_DISK`, rendered with the KMS lease for a phase-2 app). It needs the KMS lease, the
 * relay-stack layout, the measured relay key (LANE_STACK_RELAY_KEY), the app id (KEYSET_SUBJECT's) and the guest agent;
 * a vault binding without any of them stops the boot. Without the binding: null, and the relay's accounts stay in memory
 * only, as in phase 1.
 */
export function laneVaultSettings(env: LaneGatewayEnv, identity: LaneIdentity, stackLayout: boolean, kmsLease: boolean): LaneVaultSettings | null {
  const disk = env.LANE_VAULT_DISK;
  if (disk === undefined || disk === null) return null;
  const problems: string[] = [];
  if (typeof (disk as { fetch?: unknown }).fetch !== "function") problems.push(`${VAULT_DISK_BINDING} must be a service binding to the supervisor's vault disk`);
  if (!stackLayout) problems.push(`${VAULT_DISK_BINDING} is set outside the relay-stack layout: only a relay stack VM keeps a vault`);
  if (!kmsLease) problems.push(`${VAULT_DISK_BINDING} is set without ${KMS_LEASE_BINDING}: only a VM that keeps a KMS lease keeps a vault`);
  const relayKey = env.LANE_STACK_RELAY_KEY;
  if (typeof relayKey !== "string" || !/^[0-9a-f]{64}$/.test(relayKey)) problems.push("a vault needs LANE_STACK_RELAY_KEY, the measured relay key (64 lower-case hex)");
  const appId = appIdOfSubject(identity.keysetSubject);
  if (appId === null) problems.push("a vault needs KEYSET_SUBJECT as dstack:app-id:<40 lower-case hex>");
  const guest = env.GUEST_AGENT;
  if (guest === undefined || typeof guest.fetch !== "function") problems.push("a vault needs GUEST_AGENT, the dstack guest agent");
  if (problems.length > 0 || appId === null || typeof relayKey !== "string" || guest === undefined) throw new LaneBootError(problems);
  return {
    relayKey,
    appId,
    disk: disk as Fetcher,
    guest,
    guestUrl: identity.guestAgentUrl,
    guestTimeoutMs: identity.guestAgentTimeoutMs,
  };
}

/**
 * The boot state, created once per isolate: its first request builds it (a random value in the module
 * scope stops the Worker). `bootKey` is a tuple of every value the state is built from (F2 D33), so a
 * second configuration in one isolate builds its own keyset instead of reusing the first.
 */
let booted: Promise<LaneProcessState> | null = null;
let bootedState: LaneProcessState | null = null;
let bootKey: string | null = null;
const bootFlight = new SingleFlight<LaneProcessState>();
let isolate: LaneIsolate | null = null;
/** Whether this isolate has already logged the bindings a deployed lane is missing (once, not per request). */
let misconfigurationLogged = false;

function boot(env: LaneGatewayEnv, cfg: GatewayConfig): Promise<LaneProcessState> {
  const problems: string[] = [];
  const bridgeUrl = textBinding(env, "LANE_BRIDGE_URL", problems);
  const laneKeyId = textBinding(env, "LANE_KEY_ID", problems);
  // F-09/D11: the receipt key id is an optional override (a random one per boot otherwise), read with
  // the same problems array as every other binding: a value that is present and not text is a
  // configuration error, never a silent default.
  const receiptKeyId = textBinding(env, "LANE_RECEIPT_KEY_ID", problems);
  if (bridgeUrl === undefined) problems.push("LANE_BRIDGE_URL is required");
  if (laneKeyId === undefined) problems.push("LANE_KEY_ID is required");
  // D17: the provisioned lane bridge key. A deployed lane without a usable seed never routes: it is
  // one of `missingLaneBindings`' names and answers the fixed 503. The boot still builds the keyset so
  // that answer can carry its digest. `local` may omit the seed (the test bridge learns the per-boot
  // key from the report, as before); a present-but-unusable seed is a configuration error even there.
  const seedValue = env.LANE_BRIDGE_KEY_SEED;
  const seed = laneBridgeKeySeed(seedValue);
  const deployed = cfg.deployEnv !== "local";
  if (!deployed && seedValue !== undefined && seedValue !== null && seed === null) {
    problems.push("LANE_BRIDGE_KEY_SEED is 64 lowercase hex characters (the 32-byte provisioned lane key seed)");
  }
  if (problems.length > 0 || bridgeUrl === undefined || laneKeyId === undefined) throw new LaneBootError(problems);
  const identity = laneIdentity(env, deployed);
  const timing = laneTiming(env, cfg);
  const stack = laneStackSettings(env, cfg);
  const kmsLease = laneKmsLease(env, stack !== null);
  const vault = laneVaultSettings(env, identity, stack !== null, kmsLease);
  // ER7 (docs/design/entry-replicas.md): the entry layout's affinity key is the app's, through the guest agent the
  // attestation route already uses. The relay-stack layout keeps a random key per boot, as does a boot without one.
  const guest = env.GUEST_AGENT;
  const affinity = stack === null && guest !== undefined && typeof guest.fetch === "function" ? { guest, guestUrl: identity.guestAgentUrl, guestTimeoutMs: identity.guestAgentTimeoutMs } : null;
  const receiptKey = receiptKeyId === undefined ? "" : `receipt:${receiptKeyId}`;
  // F2 D33: the memo key covers every value `createLaneState` builds the state from, the identity
  // (keyset subject and expiry, TLS entry) and the timing included, plus the transport its `fetch`
  // closes over. A second configuration in one isolate therefore cannot reuse the first keyset and
  // publish an expiry the entry no longer reads. Each part is length-prefixed so no two tuples of
  // values can spell the same key.
  const bridgeBound = typeof (env.LANE_BRIDGE as { readonly fetch?: unknown } | undefined)?.fetch === "function" ? "binding" : "platform";
  const key = [
    bridgeUrl,
    laneKeyId,
    receiptKey,
    seed === null ? "" : bytesToLowerHex(seed),
    identity.keysetSubject ?? "",
    identity.keysetNotAfter.toString(),
    identity.tls.spkiSha256,
    identity.tls.domain ?? "",
    identity.tls.replicaDomain ?? "",
    identity.tls.extraDomains.join(","),
    typeof env.LANE_REPLICA === "string" ? env.LANE_REPLICA : "",
    String(timing.policyStepMs),
    String(timing.policyFuelPerMs),
    String(timing.policyOverheadMs),
    String(timing.bodyMaxBytes),
    timing.egressMaxBodyBytes === null ? "" : String(timing.egressMaxBodyBytes),
    [timing.largeBodyMaxConcurrent, timing.jsonBodyHeldMaxBytes, timing.jsonParsedHeldMaxBytes].join("/"),
    String(cfg.laneSchedulerPickMs),
    cfg.deployEnv,
    bridgeBound,
    stack === null ? "" : stack.relayId,
    stack === null ? "" : stack.relayKey,
    stack === null ? "" : (stack.relayImage ?? "empty-slot"),
    stack === null ? "" : `${stack.pollMs}/${stack.attemptsMax}/${stack.rotationGraceMs}/${stack.reportMinMs}/${stack.reportHeartbeatMs}`,
    kmsLease ? "kms-lease" : "",
    vault === null ? "" : `vault/${vault.relayKey}/${vault.appId}`,
    affinity === null ? "" : `affinity/${affinity.guestUrl}/${affinity.guestTimeoutMs}`,
  ]
    .map((part) => `${part.length}:${part}`)
    .join("|");
  if (bootKey === key && bootedState !== null) {
    return Promise.resolve(bootedState);
  }
  if (bootKey !== key) {
    booted = null;
    bootedState = null;
    bootFlight.clear();
    bootKey = key;
  }
  const next = bootFlight.run(() => {
    // F2 D128'(c): the step's settings are the slower rate and the larger overhead of the configured
    // ones and this machine's own calibration, run once per boot before anything is served. A failed
    // calibration fails the boot (no request is served on a rate this machine did not confirm); it is
    // not memoized, so the next request boots again instead of the isolate staying down for a
    // transient failure. D130: the cap is the configured one, raised to the largest input's uncapped T
    // when those settings make it longer.
    const calibration = (() => {
      try {
        return calibrateLaneStep({ fuelPerMs: timing.policyFuelPerMs, overheadMs: timing.policyOverheadMs, stepMs: timing.policyStepMs });
      } catch (thrown) {
        if (bootKey === key) {
          booted = null;
          bootedState = null;
          bootKey = null;
        }
        throw thrown;
      }
    })();
    emitStructuredLog(calibrationLogRecord(calibration), { stream: "log" });
    return createLaneState({
      bridgeUrl,
      laneKeyId,
      ...(receiptKeyId === undefined ? {} : { receiptKeyId }),
      ...(seed === null ? {} : { bridgeKeySeed: seed }),
      keysetSubject: identity.keysetSubject,
      keysetNotAfter: identity.keysetNotAfter,
      tls: {
        spkiSha256: identity.tls.spkiSha256,
        ...(identity.tls.domain === null ? {} : { domain: identity.tls.domain }),
        ...(identity.tls.replicaDomain === null ? {} : { replicaDomain: identity.tls.replicaDomain }),
        ...(identity.tls.extraDomains.length === 0 ? {} : { extraDomains: identity.tls.extraDomains }),
      },
      policyStepMs: calibration.effective.stepMs,
      policyFuelPerMs: calibration.effective.fuelPerMs,
      policyOverheadMs: calibration.effective.overheadMs,
      bodyMaxBytes: timing.bodyMaxBytes,
      ...(timing.egressMaxBodyBytes === null ? {} : { egressMaxBodyBytes: timing.egressMaxBodyBytes }),
      ...(timing.largeBodyMaxConcurrent === undefined ? {} : { largeBodyMaxConcurrent: timing.largeBodyMaxConcurrent }),
      ...(timing.jsonBodyHeldMaxBytes === undefined ? {} : { jsonBodyHeldMaxBytes: timing.jsonBodyHeldMaxBytes }),
      ...(timing.jsonParsedHeldMaxBytes === undefined ? {} : { jsonParsedHeldMaxBytes: timing.jsonParsedHeldMaxBytes }),
      // D109': the pick budget is `@gray/config`'s LANE_SCHEDULER_PICK_MS; each pick's forward carries
      // what is left of it when the transport sends (`budget_ms`, D122' c'), from the bridge's own start.
      schedulerPickMs: cfg.laneSchedulerPickMs,
      // Filled from the first snapshot this boot reads (`primeRegistry`); a boot with no lane routes
      // still serves attestation and health, and an intake request primes it before it looks anything up.
      fetch: bridgeFetch(env.LANE_BRIDGE, cfg.deployEnv),
      // S28: the stack layout's config service; its egress pushes go over the same EGRESS binding.
      ...(stack === null ? {} : { stack: { ...stack, egress: env.EGRESS } }),
      // P2c-2: the relay's accounts are served only while the KMS lease serves.
      ...(kmsLease ? { kmsLease: true } : {}),
      // P2e: the relay's accounts come from its vault and every change goes there.
      ...(vault === null ? {} : { vault }),
      // ER7: one bounded GetKey before the first answer; a failure serves on a random key and retries (`LaneAffinityKey`).
      // The persisted receipts' key comes from the same guest agent (docs/design/persisted-receipts.md section 2).
      ...(affinity === null ? {} : { affinity, continuation: affinity, cacheScope: affinity, receiptsKey: affinity }),
    }).then(
      (state) => {
        if (bootKey === key) bootedState = state;
        return state;
      },
      (thrown) => {
        if (bootKey === key) {
          booted = null;
          bootedState = null;
          bootKey = null;
        }
        throw thrown;
      },
    );
  });
  if (bootKey === key) booted = next;
  return next;
}

/** Single canonical `BridgeClientOptions` builder for this boot, wiring `now` and bridge liveness tracking. */
function bridgeOptionsOf(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig): BridgeClientOptions {
  return {
    baseUrl: state.bridgeUrl,
    keyId: state.laneKeyId,
    // Entry-1/D17: bridge calls are signed with the provisioned lane key, never the receipt key (the
    // bridge verifies `LANE_BRIDGE_PUBLIC_KEYS`, fixed before the boot). `state.signer` stays the
    // receipt and scheduler signer.
    signingKey: state.bridgeSigner,
    fetch: bridgeFetch(env.LANE_BRIDGE, cfg.deployEnv),
    now: state.now,
    onOk: (at) => state.bridgeLiveness.recordOk(at),
    // Every answer says whether the bridge reads an admit's private pool (remote/account.ts `BridgeAdmitReads`).
    onHeaders: (headers) => state.bridgeReads.heard(headers),
    onSlowCall: warnSlowBridgeCall,
  };
}

/**
 * Reads one snapshot so the boot's relay registry knows the relays this deployment serves (design v2
 * section B). The intake routes call it before they look a relay up, so a relay that has been in the
 * snapshot since the boot can seal its first bundle without waiting for generation traffic. A failure
 * leaves the registry as it was (the route then answers `unknown_relay`); a relay whose records
 * conflict is dropped by `refresh` alone (D8), with the rest of the snapshot served.
 */
async function primeRegistry(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig): Promise<void> {
  const source = new RemoteSnapshotSource({
    ...bridgeOptionsOf(state, env, cfg),
    privatePools: cfg.lanePrivatePools === "on",
    // The refresh is the same one the request path's snapshot read performs (§C.2): a relay the
    // snapshot no longer names is cleared from every store here, before the route looks it up.
    onSnapshot: (snapshot) => {
      state.registry.refresh(snapshot);
      const endpointRows = endpointRowsOfSnapshot(snapshot);
      endpointRouteTables.get(state)?.sync(snapshot.version, endpointRows);
      attestedUpstreamRegistries.get(state)?.sync(snapshot.version, endpointRows);
    },
  });
  try {
    await source.current(0);
  } catch (error) {
    // A bridge that cannot answer leaves the registry as it was; the route's own lookup decides.
    emitStructuredLog({ level: "warn", event: "lane_registry_prime_failed", code: error instanceof Error ? error.name : "error" }, { stream: "warn" });
  }
}

/**
 * The boot state this isolate built, or null before its first request: what a test needs to put a
 * receipt into the store or read the credential store (as `index.ts` exports `learnedTables()`).
 * Nothing on the request path calls it.
 */
export function laneBootState(): Promise<LaneProcessState> | null {
  return booted;
}

/**
 * An entry's peer client (docs/confidential-lane-stack-routing.md sections 4.3–4.7), one per boot state: on when the
 * deployment says `LANE_PEERS` is `true`, in the default layout only (a stack VM is never an entry, section 4.6), with
 * the environment's list public keys (`LANE_RELEASE_PUBLIC_KEY`, `LANE_RELEASE_FRESHNESS_PUBLIC_KEY`) to verify the
 * stack list with. Off otherwise, and then the lane routes no stack route, as before. A value it cannot use is logged
 * once by name, never by value, and leaves it off.
 */
/**
 * The entry's persisted receipts (docs/design/persisted-receipts.md), one persister per boot state, attached to the
 * boot's receipt store on the first fetch that has its bindings. The entry layout alone: a relay stack VM keeps its
 * receipts in memory. Without the app's receipts key (`LaneReceiptKey`) the persister stores and reads nothing, and the
 * receipts carry no `retention_seconds`.
 */
const receiptPersisters = new WeakMap<LaneProcessState, ReceiptPersister | null>();

function receiptPersisterOf(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig, identity: LaneIdentity): ReceiptPersister | null {
  if (receiptPersisters.has(state)) return receiptPersisters.get(state) ?? null;
  if (state.stack !== null) {
    receiptPersisters.set(state, null);
    return null;
  }
  const bridge = bridgeOptionsOf(state, env, cfg);
  const boot = new BootAttestation({
    keysetDigest: state.keysetDigest,
    // The report the attestation route serves, under the nonce derived from the keyset: its exact JSON.
    report: async (nonce) => parseSerde((await attestationFor(state.keyset, { teeType: identity.teeType, provenance: identity.provenance }, nonce, quoter(env, identity))).json),
    collateral: bootCollateral(new BackgroundClient(bridge), () => Math.floor(state.now() / 1000)),
    now: state.now,
  });
  const persister = new ReceiptPersister({
    keys: () => state.receiptsKey.keys,
    keyPending: () => state.receiptsKey.pending,
    objects: new RemoteReceiptObjects(bridge),
    boot: () => boot.record(),
    now: state.now,
  });
  state.persistingReceipts.attach(persister);
  receiptPersisters.set(state, persister);
  return persister;
}

/**
 * docs/design/persisted-receipts.md section 6: whether the presented key passes canonical customer edge auth
 * (`authenticateCustomerEdge`: query creds refused, snapshot key present and not revoked/disabled/expired/viewer,
 * and `checkStaleKey` against the account root when the snapshot is stale), asked before any memory, pending or
 * persisted receipt lookup. `unavailable` when no current snapshot can be read or the stale-snapshot root check fails.
 */
function receiptKeyCheck(request: Request, env: LaneGatewayEnv, cfg: GatewayConfig, state: LaneProcessState, ctx: ExecutionContext, peers: EntryPeers | null, entryReplica: EntryReplica | null): () => Promise<"known" | "unknown" | "unavailable"> {
  return async () => {
    const lane: LaneRequestState = {
      cfg,
      env,
      state,
      bridge: bridgeOptionsOf(state, env, cfg),
      ...(peers === null ? {} : { peers }),
      entryReplica,
    };
    // `laneGatewayDeps` mints a fresh lane-generated `newRequestId` (never client-supplied `x-request-id`).
    const deps = laneGatewayDeps(request, env, lane, laneIsolateOnce(), egressBindingOf(env), (work) => ctx.waitUntil(work));
    const authClock = authClockTimers(state.now);
    const auth = await authenticateCustomerEdge({
      url: new URL(request.url),
      headers: request.headers,
      cfg,
      snapshots: deps.snapshots,
      source: deps.source,
      background: (p) => ctx.waitUntil(p),
      outbound: new Outbound(),
      ...(authClock === undefined ? {} : { clockTimers: authClock }),
      stalePolicy: { kind: "root_verified", keyRevoked: deps.keyRevoked, timeoutMs: cfg.internalCallTimeoutMs, event: "receipt_key_check_failed" },
      lane: true,
    });
    if (auth.kind === "authorized") return "known";
    return auth.error.status === 503 ? "unavailable" : "unknown";
  };
}

/** /healthz's `receipt_store`: the persister's counters as integers, absent on a lane that keeps no copies. */
function receiptStoreField(persister: ReceiptPersister | null): { readonly receipt_store?: Record<string, bigint | null> } {
  if (persister === null) return {};
  const counters = persister.counters();
  return { receipt_store: Object.fromEntries(Object.entries(counters).map(([name, value]) => [name, value === null ? null : BigInt(value)])) };
}

/**
 * `ctx` with the persisted receipts' flush behind each piece of work: a receipt is put at the end of the request's own
 * `waitUntil` (its record), so the flush that writes it runs after that work, in the same request's life. Settling
 * returns at once when nothing waits.
 */
function persistingContext(ctx: ExecutionContext, persister: ReceiptPersister | null): ExecutionContext {
  if (persister === null) return ctx;
  const held: Pick<ExecutionContext, "waitUntil" | "passThroughOnException" | "props"> = {
    waitUntil: (work: Promise<unknown>) => {
      ctx.waitUntil(work);
      ctx.waitUntil(
        Promise.resolve(work)
          .catch(() => undefined)
          .then(() => persister.settle()),
      );
    },
    passThroughOnException: () => ctx.passThroughOnException(),
    get props() {
      return ctx.props;
    },
  };
  return held as ExecutionContext;
}

const peerClients = new WeakMap<LaneProcessState, EntryPeers | null>();

/** Scoped opaque-ID opt-ins for peer-client (`channel:<64-hex>` `origin`) and peer-link (`32-hex` `session`) logs. */
export const PEER_CLIENT_LOG_OPAQUE_KEYS: ReadonlySet<string> = new Set(["origin"]);
export const PEER_LINK_LOG_OPAQUE_KEYS: ReadonlySet<string> = new Set(["session"]);

/**
 * An entry's peer client: the request path's view of it (`LanePeers`), over the boot's own registry, which the warm
 * and `/healthz` read.
 */
interface EntryPeers extends LanePeers {
  readonly registry: PeerRegistry;
}
let peersProblemLogged = false;

function peersOf(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig, identity: LaneIdentity): EntryPeers | null {
  const known = peerClients.get(state);
  if (known !== undefined) return known;
  const problem = (message: string): null => {
    if (!peersProblemLogged) emitStructuredLog({ level: "error", event: "lane_peers_refused", message: `lane peers refused: ${message}` }, { stream: "error" });
    peersProblemLogged = true;
    peerClients.set(state, null);
    return null;
  };
  const flag = env.LANE_PEERS;
  if (flag === undefined || flag === null || flag === "" || flag === "false") {
    peerClients.set(state, null);
    return null;
  }
  if (flag !== "true") return problem("LANE_PEERS is true or false");
  if (state.stack !== null) return problem("LANE_PEERS is for the default layout; a relay stack VM is never an entry");
  const keys = peerListKeys(env);
  if (keys === null) return problem("LANE_PEERS needs LANE_RELEASE_PUBLIC_KEY and LANE_RELEASE_FRESHNESS_PUBLIC_KEY (the stack list's keys)");
  if (typeof keys === "string") return problem(keys);
  const egress = env.EGRESS;
  if (egress === undefined || typeof egress.fetch !== "function") return problem("LANE_PEERS needs the EGRESS binding");
  const toEgress = (input: string, init: RequestInit): Promise<Response> => egress.fetch(input, init);
  const background = new BackgroundClient(bridgeOptionsOf(state, env, cfg));
  const registry = new PeerRegistry({
    egress: toEgress,
    verifier: new BridgePeerVerifier(background, keys, state.now, "stack"),
    selfReport: async (nonce) => (await attestationFor(state.keyset, { teeType: identity.teeType, provenance: identity.provenance }, nonce, quoter(env, identity))).json,
    clock: state.now,
    timers: platformTimers,
    // Routing PR 9: the probe, backoff, recheck, renewal and call bounds are `@gray/config`'s PEER_* rows.
    timing: peerTimingOf(cfg),
    log: (line) => emitStructuredLog(line, { stream: "log", opaqueKeys: PEER_CLIENT_LOG_OPAQUE_KEYS }),
  });
  const peers: EntryPeers = { registry, call: (input) => new PeerCall({ ...input, registry, signer: state.signer }), egress: toEgress };
  peerClients.set(state, peers);
  return peers;
}

/**
 * An entry's endpoint routes (`endpoint-routes.ts`, docs/design/lane-provider-routes.md section 5), one per boot state:
 * on in the default layout, whose egress serves the `/route/` kind (`-routes`, deploy/tee/compose.yaml); off on a relay
 * stack VM, whose egress refuses it, and then the view's endpoint routes are passed over as `route_inactive`.
 */
const endpointRouteTables = new WeakMap<LaneProcessState, EntryEndpointRoutes | null>();

function endpointRoutesOf(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig): EntryEndpointRoutes | null {
  const known = endpointRouteTables.get(state);
  if (known !== undefined) return known;
  const egress = env.EGRESS;
  if (state.stack !== null || egress === undefined || typeof egress.fetch !== "function") {
    endpointRouteTables.set(state, null);
    return null;
  }
  const keys = remoteEndpointCredentials(bridgeOptionsOf(state, env, cfg));
  const routes = new EntryEndpointRoutes({
    egress: (input, init) => egress.fetch(input, init),
    credential: (endpointId, generation, timeoutMs) => keys.credentialAndSalt(endpointId, generation, timeoutMs),
    clock: state.now,
    log: (line) => emitStructuredLog(line, { stream: "log" }),
  });
  endpointRouteTables.set(state, routes);
  return routes;
}

const attestedUpstreamRegistries = new WeakMap<LaneProcessState, AttestedUpstreamRegistry | null>();
const attestedSessionGuards = new WeakMap<LaneProcessState, AttestedSessionRouteGuard>();
let attestedUpstreamsProblemLogged = false;

function attestedSessionGuardOf(state: LaneProcessState): AttestedSessionRouteGuard {
  let guard = attestedSessionGuards.get(state);
  if (guard === undefined) {
    guard = new AttestedSessionRouteGuard();
    attestedSessionGuards.set(state, guard);
  }
  return guard;
}

/**
 * Entry-side attested upstream coordinator (`c8s/attest-lb/v1`), one per boot state: active on
 * default-layout entries with an `EGRESS` binding and valid release-list verification keys
 * (independent of `LANE_PEERS`). Off on relay stack VMs or when release keys are unconfigured.
 */
function attestedUpstreamsOf(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig): AttestedUpstreamRegistry | null {
  const known = attestedUpstreamRegistries.get(state);
  if (known !== undefined) return known;
  const egress = env.EGRESS;
  if (state.stack !== null || egress === undefined || typeof egress.fetch !== "function") {
    attestedUpstreamRegistries.set(state, null);
    return null;
  }
  const keys = peerListKeys(env);
  if (keys === null) {
    attestedUpstreamRegistries.set(state, null);
    return null;
  }
  if (typeof keys === "string") {
    if (!attestedUpstreamsProblemLogged) {
      emitStructuredLog(
        laneSafeLog({ level: "error", event: "attested_upstreams_refused", reason: "invalid_release_keys" }),
        { stream: "error" },
      );
    }
    attestedUpstreamsProblemLogged = true;
    attestedUpstreamRegistries.set(state, null);
    return null;
  }
  const bridgeOpts = bridgeOptionsOf(state, env, cfg);
  const verifier = new BridgePeerVerifier(new BackgroundClient(bridgeOpts), keys, state.now, "default");
  const bridge = remoteAttestedBridge(bridgeOpts);
  // An alert line (a worker image nobody compared) goes to the bridge's lane.alert too: no router reads the VM's log.
  const alerts = laneAlerts(bridgeOpts, (work) => void work.catch(() => undefined));
  const registry = new AttestedUpstreamRegistry({
    egress: (input, init) => egress.fetch(input, init),
    verifier,
    bridge,
    clock: state.now,
    log: (line) => {
      emitStructuredLog(laneSafeLog(line), { stream: line.level === "alert" ? "error" : "log" });
      if (line.level === "alert") alerts(line);
    },
    onAnchorsVerified: (hosts) => endpointRoutesOf(state, env, cfg)?.setExcludedHosts(hosts),
    onExcludedHostsChange: (hosts) => endpointRoutesOf(state, env, cfg)?.setExcludedHosts(hosts),
  });
  attestedUpstreamRegistries.set(state, registry);
  return registry;
}

interface EntryFides {
  readonly registry: FidesUpstreamRegistry;
  readonly lane: LaneFidesUpstreams;
  /** The routes of a snapshot or view, with each endpoint's key generation (the registry opens keys by it). */
  sync(version: number, rows: readonly EndpointRouteSyncRow[], models: readonly EndpointModelsRow[]): void;
  /** The evidence the registry keeps, read back for the receipt route; `serve` only with LANE_FIDES_UPSTREAMS `served`. */
  readonly evidence: FidesEvidenceSource;
  /** LANE_FIDES_UPSTREAMS as this boot read it (`on` or `served`), for /healthz. */
  readonly setting: "on" | "served";
}

const fidesRegistries = new WeakMap<LaneProcessState, EntryFides | null>();

/**
 * Entry-side `fides-cvm/v1` coordinator, one per boot state: on only with `LANE_FIDES_UPSTREAMS` on, on a default-layout
 * entry with an `EGRESS` binding, valid release-list keys and its endpoint routes (the provider keys). The registry is
 * given an egress that refuses every path but its three (`fidesRegistryEgress`); the request path sends only through
 * `fidesSend`, to the path `fidesForward` gave the body.
 */
function fidesUpstreamsOf(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig): EntryFides | null {
  const known = fidesRegistries.get(state);
  if (known !== undefined) return known;
  const egress = env.EGRESS;
  // `on` and `served` both verify, keep and send; `served` also gives the evidence to the receipt's owner.
  const sends = cfg.laneFidesUpstreams !== "off";
  const keys = sends ? peerListKeys(env) : null;
  const routes = keys === null || typeof keys === "string" ? null : endpointRoutesOf(state, env, cfg);
  if (state.stack !== null || egress === undefined || typeof egress.fetch !== "function" || keys === null || typeof keys === "string" || routes === null) {
    if (sends && state.stack === null) {
      emitStructuredLog(laneSafeLog({ level: "error", event: "fides_upstreams_refused", reason: typeof keys === "string" ? "invalid_release_keys" : "unavailable" }), { stream: "error" });
    }
    fidesRegistries.set(state, null);
    return null;
  }
  const bridgeOpts = bridgeOptionsOf(state, env, cfg);
  const generations = new Map<string, number>();
  const attestedBridge = remoteAttestedBridge(bridgeOpts);
  // An alert line (the first failed evidence put) goes to the error stream and, as the VM's log reaches no router, to the
  // bridge's lane.alert.
  const alerts = laneAlerts(bridgeOpts, (work) => void work.catch(() => undefined));
  const registry = new FidesUpstreamRegistry({
    egress: fidesRegistryEgress((input, init) => egress.fetch(input, init)),
    verifier: new BridgePeerVerifier(new BackgroundClient(bridgeOpts), keys, state.now, "default"),
    bridge: attestedBridge,
    keptQuoteVerifierFor: (collateral, nowSecs) => collateralQuoteVerifier({ collateral: () => collateral as unknown as Collateral, nowSecs: () => nowSecs }),
    credential: async (endpointId) => {
      const generation = generations.get(endpointId);
      if (generation === undefined) return null;
      try {
        return await routes.credential(endpointId, generation, LANE_BACKGROUND_CALL_MS);
      } catch {
        return null;
      }
    },
    clock: state.now,
    log: (line) => {
      emitStructuredLog(laneSafeLog(line), { stream: line.level === "alert" ? "error" : "log" });
      // The lines lane.alert carries (the page and the line that closes it); it passes every other line over.
      alerts(line);
    },
  });
  const sync = (version: number, rows: readonly EndpointRouteSyncRow[], models: readonly EndpointModelsRow[]): void => {
    for (const row of rows) generations.set(row.endpointId, row.generation);
    registry.sync(version, models);
  };
  const send = fidesSend((input, init) => egress.fetch(input, init), ATTESTED_ORIGIN);
  const lane: LaneFidesUpstreams = {
    syncSnapshot: (snapshot) => sync(snapshot.version, endpointRowsOfSnapshot(snapshot), endpointModelsOfSnapshot(snapshot)),
    anchorsLoaded: () => registry.anchorsLoaded(),
    isFidesRoute: (endpointId) => registry.isFidesRoute(endpointId),
    prepareFides: (endpointId, model) => registry.prepareFides(endpointId, model),
    checkAnswer: (input) => registry.checkAnswer(input),
    onUnpinned: (pinId) => registry.onUnpinned(pinId),
    send,
  };
  const evidence: FidesEvidenceSource = {
    serve: fidesEvidenceServed(cfg.laneFidesUpstreams),
    record: (sessionId) => attestedBridge.evidenceRecord(sessionId),
    pieces: (sha256s) => attestedBridge.evidencePieces(sha256s),
  };
  const fides: EntryFides = { registry, lane, sync, evidence, setting: cfg.laneFidesUpstreams === "served" ? "served" : "on" };
  fidesRegistries.set(state, fides);
  return fides;
}

/**
 * An entry's video jobs (`video-jobs.ts`, docs/design/standard-media-at-entry.md section 2.7), one per boot state: the
 * job store behind the bridge, this replica's index in a job's lease (1 for an entry without one), and the background
 * polls its fetches start. On with the entry's endpoint routes, whose rows and keys a job's requests need; off on a
 * relay stack VM.
 */
interface EntryVideos {
  readonly videos: LaneVideos;
  readonly polls: VideoJobPolls;
}

const entryVideos = new WeakMap<LaneProcessState, EntryVideos | null>();

function entryVideosOf(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig, replicaIndex: number | null): EntryVideos | null {
  const known = entryVideos.get(state);
  if (known !== undefined) return known;
  const made =
    endpointRoutesOf(state, env, cfg) === null
      ? null
      : {
          videos: { store: remoteVideoStore(bridgeOptionsOf(state, env, cfg)), replica: replicaIndex ?? 1 },
          polls: new VideoJobPolls(),
        };
  entryVideos.set(state, made);
  return made;
}

/**
 * An entry replica's role and in-flight count (`entry-role.ts`), one per boot state: on when the deployment gives the
 * entry a replica index (LANE_REPLICA, beside TLS_REPLICA_DOMAIN), off otherwise, and then nothing is polled or counted.
 */
const entryRoles = new WeakMap<LaneProcessState, LaneEntryRole | null>();

/** The entrypoint's stop route on its socket (deploy/tee/bin/entrypoint.mjs `serveEntryStop`). */
const ENTRY_STOP_URL = "http://entry-stop/stop";
/** The entrypoint's stop socket is local and answers at once (`serveEntryStop`); a call past this is a failed one. */
const ENTRY_STOP_CALL_MS = 5_000;

/**
 * The generation path's answers and the forwarded ones (docs/design/one-address.md), which may still be streaming when
 * `route` returns them (`LaneEntryRole.answer`'s `live`).
 */
const liveAnswers = new WeakSet<Response>();

function entryRoleOf(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig, index: number | null): LaneEntryRole | null {
  const known = entryRoles.get(state);
  if (known !== undefined) return known;
  const stopBinding = bindingOf(env.ENTRY_STOP);
  const role =
    index === null || state.laneOrigin === null
      ? null
      : new LaneEntryRole({
          index,
          origin: state.laneOrigin,
          source: new EntryRoleClient(bridgeOptionsOf(state, env, cfg)),
          now: state.now,
          pollMs: cfg.laneEntryRolePollMs,
          // ER9 as revised: at a stop, the stack VMs' channel sessions (the WebSockets workerd's SIGTERM drain waits for).
          closeSessions: async (idle) => {
            const link = peerLinks.get(state);
            return link === undefined || link === null ? 0 : link.closeAll(idle);
          },
          // "Review fixes, 2026-11-17 night": the entrypoint's stop socket (ENTRY_STOP, rendered with the replica index).
          // Bounded (ENTRY_STOP_CALL_MS): a call that never answers would otherwise hold the watch's step to its own bound.
          ...(stopBinding === null ? {} : { requestStop: async () => (await stopBinding.fetch(new Request(ENTRY_STOP_URL, { method: "POST", signal: AbortSignal.timeout(ENTRY_STOP_CALL_MS) }))).status }),
          // docs/design/persisted-receipts.md section 5: a stop waits for the receipts announced and not yet persisted.
          receiptsPending: () => receiptPersisters.get(state)?.counters().pending ?? 0,
        });
  entryRoles.set(state, role);
  return role;
}

/**
 * `ctx` as a counted request's handler gets it (`entry-role.ts`): each `waitUntil` also holds the request's count, so a
 * stopping replica closes its stack VMs' sessions, the last thing that holds workerd's SIGTERM drain, only once the
 * request's own end (its record, receipt and the relay's outcome report) has left.
 */
function heldContext(ctx: ExecutionContext, hold: (work: PromiseLike<unknown>) => void): ExecutionContext {
  const held: Pick<ExecutionContext, "waitUntil" | "passThroughOnException" | "props"> = {
    waitUntil: (work: Promise<unknown>) => {
      hold(work);
      ctx.waitUntil(work);
    },
    passThroughOnException: () => ctx.passThroughOnException(),
    get props() {
      return ctx.props;
    },
  };
  return held as ExecutionContext;
}

/** A service binding as the lane calls it (`PEERLINK`, an `external` service on peerlink's unix socket). */
interface FetchBinding {
  fetch(request: Request): Promise<Response>;
}

function bindingOf(value: unknown): FetchBinding | null {
  return typeof value === "object" && value !== null && typeof (value as { fetch?: unknown }).fetch === "function" ? (value as FetchBinding) : null;
}

/**
 * An entry's channel (docs/design/relay-outbound-only.md sections 3.5, 5), one per boot state: on when the entry's peer
 * client is on and the deployment binds PEERLINK (the entry layout's peerlink, PR 1.4); off otherwise, and then the
 * channel's paths are the lane's as before.
 */
const peerLinks = new WeakMap<LaneProcessState, PeerLink | null>();
const entryStackKeys = new WeakMap<LaneProcessState, EntryStackKeysCache>();

function entryStackKeysOf(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig): EntryStackKeysCache {
  let cache = entryStackKeys.get(state);
  if (cache === undefined) {
    cache = new EntryStackKeysCache({
      source: new EntryStackKeysClient(bridgeOptionsOf(state, env, cfg)),
      now: state.now,
      log: (line) => emitStructuredLog(line, { stream: "log" }),
    });
    entryStackKeys.set(state, cache);
  }
  return cache;
}

function peerLinkOf(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig, peers: EntryPeers | null, identity: LaneIdentity): PeerLink | null {
  const known = peerLinks.get(state);
  if (known !== undefined) return known;
  const binding = bindingOf(env.PEERLINK);
  if (peers === null || binding === null) {
    peerLinks.set(state, null);
    return null;
  }
  const { registry, egress } = peers;
  const rawTicketKey = env.LANE_TUNNEL_TICKET_PUBLIC_KEY;
  let tunnelTicketPublicKey: string | null = null;
  if (rawTicketKey !== undefined && rawTicketKey !== null && rawTicketKey !== "") {
    const releaseKey = typeof env.LANE_RELEASE_PUBLIC_KEY === "string" ? env.LANE_RELEASE_PUBLIC_KEY : "";
    const freshnessKey = typeof env.LANE_RELEASE_FRESHNESS_PUBLIC_KEY === "string" ? env.LANE_RELEASE_FRESHNESS_PUBLIC_KEY : "";
    if (
      typeof rawTicketKey !== "string" ||
      !isTunnelTicketPublicKey(rawTicketKey) ||
      rawTicketKey === releaseKey ||
      rawTicketKey === freshnessKey
    ) {
      emitStructuredLog({ level: "error", event: "lane_tunnel_ticket_key_invalid" }, { stream: "error" });
      peerLinks.set(state, null);
      return null;
    }
    tunnelTicketPublicKey = rawTicketKey;
  }
  const tunnelAudiences: string[] = [];
  if (identity.tls.domain !== null) tunnelAudiences.push(identity.tls.domain);
  if (identity.tls.replicaDomain !== null) tunnelAudiences.push(identity.tls.replicaDomain);
  for (const extra of identity.tls.extraDomains) tunnelAudiences.push(extra);
  if (state.laneOrigin !== null) {
    try {
      const originHost = new URL(state.laneOrigin).hostname;
      if (!tunnelAudiences.includes(originHost)) tunnelAudiences.push(originHost);
    } catch {
      // Ignore malformed origin; TLS domains already provide the entry audiences.
    }
  }
  const stackKeys = entryStackKeysOf(state, env, cfg);
  const link = new PeerLink({
    clock: state.now,
    isStackRelay: (relay) => registry.stackRelays().has(relay),
    stackRelays: () => registry.stackRelays().size,
    // The channel names a keyset by its 64 hex; the registry's pins by the digest.
    pinOf: (relay, keyset) => registry.keysetPin(relay, `sha256:${keyset}`),
    bridgeKeysOf: (relay) => stackKeys.keysOf(relay),
    refreshBridgeKeys: () => stackKeys.refresh(),
    refreshBridgeKeysOnMismatch: () => stackKeys.refreshOnMismatch(),
    bootOf: (relay, keyset) => registry.bootOf(relay, keyset),
    log: (line) => emitStructuredLog(line, { stream: "log", opaqueKeys: PEER_LINK_LOG_OPAQUE_KEYS }),
    peerlink: (request) => binding.fetch(request),
    egress,
    entrySpki: identity.tls.spkiSha256,
    keysetDigest: state.keysetDigest,
    laneOrigin: state.laneOrigin,
    // ER9 as revised: a stopping replica takes no new session or tunnel.
    stopping: () => entryRoles.get(state)?.stopping === true,
    tunnelTicketPublicKey,
    tunnelAudiences,
    // A group's dedicated relays, as the last snapshot this boot read names them (`peerWarm`).
    isReservedRelay: (relay) => reservedRelays.get(state)?.has(relay) === true,
  });
  registry.setChannel(link);
  peerLinks.set(state, link);
  return link;
}

/**
 * A stack VM's attestation of its entries (docs/design/relay-outbound-only.md section 3.3), one per boot state: on in
 * backend mode when the deployment binds PEERLINK (the stack layout's peerlink, PR 1.5). It dials the entries the bridge's
 * `stack.config` answer names (`stack.entries`), and until one did the image's default, `LANE_PEER_ENTRIES` (comma-separated).
 */
const entryLinks = new WeakMap<LaneProcessState, EntryLink | null>();

function entryLinkOf(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig): EntryLink | null {
  const known = entryLinks.get(state);
  if (known !== undefined) return known;
  const binding = bindingOf(env.PEERLINK);
  const names = typeof env.LANE_PEER_ENTRIES === "string" ? env.LANE_PEER_ENTRIES.split(",").map((name) => name.trim()).filter((name) => name !== "") : [];
  const stack = state.stack;
  const backend = stack === null || binding === null ? null : backendOf(state, env, cfg);
  const relayId = typeof env.LANE_STACK_RELAY_ID === "string" && env.LANE_STACK_RELAY_ID !== "" ? env.LANE_STACK_RELAY_ID : null;
  // backendOf's verifier is the BridgePeerVerifier the hello uses: the default list and its quote verifier.
  const verifier = backend?.verifier as Partial<PeerVerifier> | undefined;
  if (binding === null || relayId === null || verifier === undefined || typeof verifier.defaultList !== "function" || typeof verifier.quoteVerifier !== "function") {
    entryLinks.set(state, null);
    return null;
  }
  const link = new EntryLink({
    peerlink: (request) => binding.fetch(request),
    verifier: verifier as PeerVerifier,
    signer: state.signer,
    // Only co-sign attaches when LANE_BRIDGE_KEY_SEED was provisioned (state.bridgeSigner falls back to state.signer in seedless local tests).
    ...(state.bridgeSigner !== state.signer ? { bridgeSigner: state.bridgeSigner } : {}),
    relayId,
    keysetDigest: state.keysetDigest,
    // The bridge's `stack.entries` once an answer named them; until then the image's default (section 3.2).
    entries: () => stack?.entries() ?? names,
    // `entry_addrs` (section 8.4): where peerlink dials each entry before `<entry>:443`.
    entryAddrs: () => stack?.entryAddrs() ?? new Map(),
    clock: state.now,
    log: (line) => emitStructuredLog(line, { stream: "log" }),
  });
  entryLinks.set(state, link);
  return link;
}

/** The boots whose first warm already waited for the stack relays' attaches. */
const sessionWaits = new WeakSet<LaneProcessState>();

/** Each boot's dedicated group relays, from the snapshot its peer work last read (`peerWarm`; peer-link.ts `isReservedRelay`). */
const reservedRelays = new WeakMap<LaneProcessState, ReadonlySet<string>>();

/** How often the boot's warm looks again for attaches while it waits. */
const SESSION_WAIT_STEP_MS = 250;

/**
 * The entry's peer work behind a fetch: the snapshot's stack relays into the registry, peerlink's table
 * into the channel, then everything due. The boot's first warm also waits, up to the warm's bound (M13,
 * `LANE_ROUTE_WARM_MS`), until each stack relay of the snapshot has a usable session (docs/design/relay-outbound-only.md
 * section 8.1 row 1): the VMs redial an entry that booted within their backoff, and their attaches arrive as fetches of
 * their own, each of which advances the registry; a relay whose VM has no session ends the wait at the bound.
 */
async function peerWarm(state: LaneProcessState, peers: EntryPeers, snapshot: Parameters<typeof stackRelayKeysOf>[0], cfg: GatewayConfig, mayWait: boolean): Promise<void> {
  peers.registry.syncRelays(stackRelayKeysOf(snapshot));
  reservedRelays.set(state, reservedStackRelaysOf(snapshot));
  const stackKeys = entryStackKeys.get(state) ?? null;
  if (stackKeys !== null) await stackKeys.refresh();
  const link = peerLinks.get(state) ?? null;
  if (link !== null) await link.sync();
  await peers.registry.maintain();
  if (link === null || !mayWait || sessionWaits.has(state)) return;
  sessionWaits.add(state);
  const relays = [...stackRelayKeysOf(snapshot).keys()];
  const until = Date.now() + cfg.laneRouteWarmMs;
  while (Date.now() < until && !relays.every((relay) => peers.registry.hasSession(relay))) {
    await new Promise((resolve) => setTimeout(resolve, SESSION_WAIT_STEP_MS));
    await link.sync();
    await peers.registry.maintain();
  }
  emitStructuredLog({ level: "info", event: "lane_peer_sessions_warm", relays: relays.length, connected: relays.filter((relay) => peers.registry.hasSession(relay)).length }, { stream: "log" });
}

/** The warm-up of each boot's lane routes (`warm.ts`, docs/request-path-availability.md M13): one per boot state. */
const warmers = new WeakMap<LaneProcessState, LaneRouteWarmer>();

function warmerOf(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig): LaneRouteWarmer {
  let warmer = warmers.get(state);
  if (warmer === undefined) {
    const bridge = bridgeOptionsOf(state, env, cfg);
    warmer = new LaneRouteWarmer({
      warm: (identity, timeoutMs) => new RemoteEndpointShard(bridge, identity.endpointId, identity.region, identity.index).warm(timeoutMs),
      clock: Date.now,
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
      region: laneRegion(cfg),
      warmMs: cfg.laneRouteWarmMs,
      askEveryMs: cfg.endpointRootCallTimeoutMs,
      rewarmMs: (cfg.endpointStandingReturnSeconds * 1000) / 2,
      log: (line) => emitStructuredLog(line, { stream: "log" }),
    });
    warmers.set(state, warmer);
  }
  return warmer;
}

/**
 * In the background of a fetch (the one that boots the isolate, a relay's config poll, a credentials intake, a request):
 * the warm of every lane route that is due (M13), from the request path's snapshot copy. With no usable copy (the boot) the
 * snapshot is read into the request path's cache first, the same read a request makes, so the isolate's first request
 * finds its copy; a relay's credentials (`readyRelay`, its routes due now) read it too, a fresh look at what the relay
 * serves. Otherwise the copy is looked at (`peek`), and checked ahead of a route's expiry (`SnapshotCache.ahead`, M15):
 * the requests' own reads keep it current while they come, and these fetches while they do not. A route the reads
 * bring is warmed at the next fetch. The source reads as the request path's does (r16; lead's decision R1, 2026-11-15):
 * with the ranking members (`laneGatewayDeps`), so the boot's first copy brings the
 * D7 check for the whole ranking feed in its background, and the lane's first customer request ranks with samples.
 * After it, these fetches ask for the ranking at most once per RANKING_AHEAD_MS (`SnapshotCache.rankAhead`; no timer of
 * its own), so an entry the load balancer probes and no customer reaches keeps a base the next request can use.
 */
/**
 * When `/healthz` observes `bridge_last_ok_age_ms` at or above this threshold (50 s), it awaits the already-scheduled
 * `warmLane` bridge snapshot check for up to `HEALTH_BRIDGE_WAIT_MS` before serializing `bridge_last_ok_age_ms`.
 * LB-probed entries (10 s probes, age <= ~25 s) never wait; an idle entry probed only by a 60 s cron survives a
 * 30 s late tick (90 s gap) cleanly without false stale alerts, while a dead or hung bridge still answers 200 within
 * `HEALTH_BRIDGE_WAIT_MS` and crosses 90 s / 120 s on time.
 */
const HEALTH_BRIDGE_REFRESH_WAIT_MS = 50_000;
const HEALTH_BRIDGE_WAIT_MS = 1_500;

function warmLane(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig, ctx: ExecutionContext, readyRelay?: string, peers: EntryPeers | null = null, videos: EntryVideos | null = null): Promise<void> {
  const warmer = warmerOf(state, env, cfg);
  const endpointRoutes = endpointRoutesOf(state, env, cfg);
  const attestedUpstreams = attestedUpstreamsOf(state, env, cfg);
  const fidesUpstreams = fidesUpstreamsOf(state, env, cfg);
  const bridge = bridgeOptionsOf(state, env, cfg);
  let signalBridgeProbe!: (probe: Promise<unknown> | null) => void;
  const bridgeProbeReady = new Promise<unknown>((resolve) => {
    signalBridgeProbe = resolve;
  });
  const work = (async () => {
    let probeSignalled = false;
    const finishProbeSignal = (probe: Promise<unknown> | null): void => {
      if (probeSignalled) return;
      probeSignalled = true;
      signalBridgeProbe(probe);
    };
    try {
      const source = new RemoteSnapshotSource({
        ...bridge,
        now: state.now,
        ranking: true,
        privatePools: cfg.lanePrivatePools === "on",
        onSnapshot: (snapshot) => {
          state.registry.refresh(snapshot);
          const endpointRows = endpointRowsOfSnapshot(snapshot);
          endpointRoutes?.sync(snapshot.version, endpointRows);
          attestedUpstreams?.sync(snapshot.version, endpointRows);
          fidesUpstreams?.sync(snapshot.version, endpointRows, endpointModelsOfSnapshot(snapshot));
        },
      });
      const timing = snapshotTiming(cfg, { lane: true });
      let bridgeProbe: Promise<unknown> | null = null;
      const track = (p: Promise<unknown>): void => {
        ctx.waitUntil(p);
        bridgeProbe ??= p;
      };
      let snapshot = readyRelay === undefined ? snapshots.peek(timing, state.now()) : null;
      // M15: a route about to lapse is renewed now, on this fetch (a relay's poll, a health probe), not by the next
      // customer request waiting for a check (staging 2026-10-30: 2.1 s after 190 s idle).
      if (snapshot !== null) snapshots.ahead(source, timing, state.now(), track);
      // The ranking base kept current behind the same fetches (a probe every 10 s, production Z16), when `ahead` did not
      // start a check that brings it.
      if (snapshot !== null) snapshots.rankAhead(source, timing, state.now(), track);
      if (snapshot === null) {
        const readPromise = snapshots.read(source, timing, state.now(), track);
        finishProbeSignal(readPromise);
        const read = await readPromise;
        if (!read.ok) return;
        snapshot = read.snapshot;
      } else {
        finishProbeSignal(bridgeProbe);
      }
      // The entry's endpoint routes (lane-provider-routes.md section 5): the table of this copy (a boot that found the copy
      // in the cache has seen no snapshot arrive), egress's table pushed and the keys prefetched when due.
      const viewRows = endpointRowsOfView(snapshot);
      endpointRoutes?.sync(snapshot.version, viewRows);
      attestedUpstreams?.sync(snapshot.version, viewRows);
      fidesUpstreams?.sync(snapshot.version, viewRows, endpointModelsOfView(snapshot));
      // Cold-boot isolation ordering: synchronize signed `"default"` attested_upstreams anchors BEFORE
      // starting `endpointRoutes.maintain()`, so any attested host is excluded from unpinned `PUT /v1/routes`.
      if (attestedUpstreams !== null) {
        await attestedUpstreams.syncAnchors();
      }
      const endpointWork = endpointRoutes === null ? Promise.resolve() : endpointRoutes.maintain();
      const attestedWork = attestedUpstreams === null ? Promise.resolve() : attestedUpstreams.maintain({ skipAnchorSync: true });
      // The fides registry loads its own anchors (the same verified list) and verifies one machine at a time.
      const fidesWork = fidesUpstreams === null ? Promise.resolve() : fidesUpstreams.registry.maintain();
      // An entry (LANE_PEERS) routes every stack route too: their shards are warmed, and their stack VMs attested, pinned
      // and helloed, at the boot and as the snapshot changes (docs/confidential-lane-stack-routing.md section 5, row 1).
      const peerWork = peers === null ? Promise.resolve() : peerWarm(state, peers, snapshot, cfg, readyRelay === undefined);
      // A relay-stack VM (`state.stack !== null`) never serves customer keys directly (403 `lane_entry_required`) and never
      // acquires endpoint permits (`backend` bridge keys are refused `endpoint.warm` by lane-bridge). Only entries warm
      // route shards; on a stack VM, `warmer.run([], ...)` marks the warmer listed with zero routes and makes no
      // `endpoint.warm` calls, while snapshot priming and registry refresh above still run.
      let routes: readonly string[] = [];
      let force: ReadonlySet<string> = new Set();
      if (state.stack === null) {
        const relays = new Set(state.registry.relays.map((relay) => relay.relayId));
        if (peers !== null) for (const route of snapshot.routes) if (route.auth === "lane_relay" && route.lane?.mode === "stack") relays.add(route.lane.relayId);
        // An entry warms its endpoint routes' shards too.
        routes = laneRoutesOf(snapshot, relays, endpointRoutes !== null);
        force = readyRelay === undefined ? new Set<string>() : new Set(laneRoutesOf(snapshot, new Set([readyRelay])));
      }
      // The entry's video jobs (docs/design/standard-media-at-entry.md section 2.7): the entry has no timer of its own, so
      // the jobs whose poll is due are leased and polled behind this fetch, whatever it is (a readiness probe included).
      const videoIo = videos === null || endpointRoutes === null ? null : videoJobIo({ cfg, clock: state.now, accounts: remoteShardLocator({ ...bridge, now: state.now }, cfg.laneBridgeAnswerMarginMs) }, { videos: videos.videos, ...endpointRouteDeps(endpointRoutes), alerts: laneAlerts(bridge, (work) => ctx.waitUntil(work)) });
      const videoWork = videos === null || videoIo === null ? Promise.resolve(null) : videos.polls.run(videoIo, snapshot, VIDEO_LEASE_MS);
      await Promise.all([warmer.run(routes, force), peerWork, endpointWork, attestedWork, fidesWork, videoWork]);
    } finally {
      finishProbeSignal(null);
    }
  })().catch((thrown: unknown) => {
    emitStructuredLog({ level: "warn", event: "lane_route_warm_failed", code: thrown instanceof Error ? thrown.name : "error" }, { stream: "warn" });
  });
  ctx.waitUntil(work);
  return bridgeProbeReady.then(
    () => undefined,
    () => undefined,
  );
}

function endpointRoutesField(routes: EntryEndpointRoutes | null): { readonly endpointRoutes?: EntryEndpointRoutes } {
  return routes === null ? {} : { endpointRoutes: routes };
}

/** The isolate's tables, load and content state, made at the first request (exported for the `/readyz` tests, which fill its large-body slots). */
export function laneIsolateOnce(): LaneIsolate {
  isolate ??= laneIsolate();
  return isolate;
}

/** The 404 for a path no API serves, built as `public-routes.ts` builds it (no body on HEAD). */
function unmatched(request: Request, cfg: GatewayConfig, url: URL, path: string): Response {
  const rendered = noApi(request.method, path).render({ shape: shapeOf(path), origins: originsOf(cfg, url), requestId: newRequestId(Date.now()) });
  return new Response(request.method === "HEAD" ? null : rendered.body, { status: rendered.status, headers: rendered.headers });
}

/**
 * The `Allow` header of a mounted entry route for `path`, or null when `path` is not mounted in the active layout:
 * inference and token counting routes (`POST`), mounted standard media routes (`POST` when `endpointRoutes` is active,
 * plus `videos` for `/v1/videos`), mounted video job routes (`GET,HEAD` when `videos` is active), and model catalog routes
 * (`GET,HEAD`, excluding `/v1/key` and Gemini RPC suffixes).
 */
function entryAllowed(path: string, mounted: { readonly endpointRoutes: boolean; readonly videos: boolean }): string | null {
  if (servedProtocol("POST", path) !== null || countTokensProtocol("POST", path) !== null) return allowOf(["POST"]);
  if (mounted.endpointRoutes) {
    const api = modelApi("POST", path);
    if (api !== null && entryStandardApi(api) && (api !== "open_ai_videos" || mounted.videos)) return allowOf(["POST"]);
  }
  if (mounted.videos && entryVideoRoute("GET", path) !== null) return allowOf(["GET"]);
  const cat = catalogRoute("GET", path);
  if (cat !== null && cat.kind !== "key" && !(cat.kind === "gemini_model" && path.includes(":"))) return allowOf(["GET"]);
  return null;
}

/** Layout-aware 405 + `Allow` for a mounted entry route asked with the wrong method, else 404. */
function unmatchedEntry(
  request: Request,
  cfg: GatewayConfig,
  url: URL,
  path: string,
  mounted: { readonly endpointRoutes: boolean; readonly videos: boolean },
): Response {
  const allow = entryAllowed(path, mounted);
  if (allow === null) return unmatched(request, cfg, url, path);
  const rendered = wrongMethod(request.method, path).render({ shape: shapeOf(path), origins: originsOf(cfg, url), requestId: newRequestId(Date.now()) });
  return new Response(request.method === "HEAD" ? null : rendered.body, { status: rendered.status, headers: { ...rendered.headers, allow } });
}

/** The quoter of the attestation route: `@gray/attest`'s dstack client over the guest-agent binding. */
function quoter(env: LaneGatewayEnv, identity: LaneIdentity): Quoter {
  const fetcher = env.GUEST_AGENT;
  if (fetcher === undefined || typeof fetcher.fetch !== "function") throw new LaneBootError(["GUEST_AGENT must be a service binding to the dstack guest agent"]);
  return dstackGuestAgentQuoter({ baseUrl: identity.guestAgentUrl, timeoutMs: identity.guestAgentTimeoutMs, fetch: (input, init) => fetcher.fetch(input, init) });
}

/**
 * The answer to a request whose handling threw: a fixed 500 `internal_error` in the path's shape, and one log line with
 * the error's class only. Without it the exception reaches workerd, whose own report of an uncaught exception prints
 * the error's message to the container log, and a message can quote the request (V8's JSON.parse SyntaxError does:
 * deploy/tee/workerd/uncaught-output-experiment.mjs). The entry's container log is readable outside the VM
 * (deploy/tee/IMPLEMENTATION_NOTES.md §9, "public_logs").
 */
function requestFailed(request: Request, thrown: unknown): Response {
  emitStructuredLog({ level: "error", event: "lane_request_failed", code: thrown instanceof Error ? thrown.name : "error" }, { stream: "error" });
  let path = "/";
  try {
    path = declaredPath(new URL(request.url).pathname)?.path ?? new URL(request.url).pathname;
  } catch {
    // An unparseable URL keeps the default shape.
  }
  const rendered = new ApiError(500, "internal_error").render({ shape: shapeOf(path), requestId: newRequestId(Date.now()) });
  return new Response(request.method === "HEAD" ? null : rendered.body, { status: rendered.status, headers: { ...rendered.headers, [ACI_VERSION_HEADER]: ACI_API_VERSION } });
}

/**
 * Internal progress marker emitted to stdout at most once per `LANE_PROGRESS_EMIT_MS` while
 * handled requests are completing on `default.fetch()`. `deploy/tee/bin/entrypoint.mjs`
 * `passWorkerdOutput` consumes exact `/^__lane_progress__ \d+$/` lines (never forwarding them to
 * container logs) so the liveness watchdog distinguishes a slow saturated isolate making request
 * progress from a wedged/spinning isolate making none.
 */
export const LANE_PROGRESS_LINE_PREFIX = "__lane_progress__ ";
export const LANE_PROGRESS_EMIT_MS = 5_000;
/** Interval at which the lane emits a structured 60 s request summary line (`lane_requests_summary`). */
export const LANE_SUMMARY_EMIT_MS = 60_000;
let laneRequestsCompleted = 0;
let laneLastProgressEmitMs: number | null = null;
let laneLastSummaryEmitMs: number | null = null;
let laneLastSummaryRequests = 0;

export function recordLaneRequestProgress(nowMs: number = Date.now()): boolean {
  laneRequestsCompleted += 1;
  if (
    laneLastProgressEmitMs === null
    || nowMs < laneLastProgressEmitMs
    || nowMs - laneLastProgressEmitMs >= LANE_PROGRESS_EMIT_MS
  ) {
    laneLastProgressEmitMs = nowMs;
    console.log(`${LANE_PROGRESS_LINE_PREFIX}${laneRequestsCompleted}`);
    return true;
  }
  return false;
}

/**
 * Emits a structured `lane_requests_summary` log line at most once per `LANE_SUMMARY_EMIT_MS` (60 s)
 * while requests are completing. Separate from `recordLaneRequestProgress` so the 5 s stripped
 * `__lane_progress__` watchdog IPC contract stays intact.
 */
export function recordLaneRequestSummary(nowMs: number = Date.now()): boolean {
  if (laneLastSummaryEmitMs === null || nowMs < laneLastSummaryEmitMs) {
    laneLastSummaryEmitMs = nowMs;
    laneLastSummaryRequests = laneRequestsCompleted;
    return false;
  }
  const windowMs = nowMs - laneLastSummaryEmitMs;
  if (windowMs < LANE_SUMMARY_EMIT_MS) return false;
  const delta = Math.max(0, laneRequestsCompleted - laneLastSummaryRequests);
  laneLastSummaryEmitMs = nowMs;
  laneLastSummaryRequests = laneRequestsCompleted;
  emitStructuredLog(
    {
      level: "info",
      event: "lane_requests_summary",
      requests_total: laneRequestsCompleted,
      requests_delta: delta,
      window_ms: windowMs,
    },
    { stream: "log" },
  );
  return true;
}

export default {
  async fetch(request: Request, env: LaneGatewayEnv, ctx: ExecutionContext): Promise<Response> {
    try {
      const response = await serveLane(request, env, ctx);
      const nowMs = Date.now();
      recordLaneRequestProgress(nowMs);
      recordLaneRequestSummary(nowMs);
      return response;
    } catch (thrown) {
      return requestFailed(request, thrown);
    }
  },
} satisfies ExportedHandler<LaneGatewayEnv>;

/** One request to the lane (the default export's `fetch`, which answers what this throws). */
async function serveLane(request: Request, env: LaneGatewayEnv, ctx: ExecutionContext): Promise<Response> {
  let cfg: GatewayConfig;
  try {
    // A bad var fails every request with the ConfigError, never a silent default (as `index.ts`).
    cfg = laneGatewayConfig(env);
  } catch (thrown) {
    return bootFailure(thrown);
  }
  // The identity is read before the keyset exists: a refused identity serves no report at all, so
  // every route answers the same 503 (M0's rule; `workers/lane-m0/src/config.ts` VG-06/VG-07).
  // D5: a deployed lane's `KEYSET_NOT_AFTER` is required; its absence is the deployment's fixed
  // `lane_misconfigured` state (`missing` below), not a boot failure.
  const deployed = cfg.deployEnv !== "local";
  let identityRead: LaneIdentityRead;
  let identity: LaneIdentity;
  let replicaIndex: EntryReplica | null;
  try {
    identityRead = readLaneIdentity(env, deployed);
    if (identityRead.identity === null) throw new LaneBootError(identityRead.problems);
    identity = identityRead.identity;
    const replica = laneReplicaIndex(env, identity.tls.replicaDomain);
    if (replica.problem !== null) throw new LaneBootError([replica.problem]);
    replicaIndex = replica.index;
    const sets = entrySetsOf(env);
    if (sets.problem !== null) throw new LaneBootError([sets.problem]);
    setEntrySets(sets.sets);
    setLaneNonceReplica(replicaIndex ?? identity.tls.replicaDomain);
  } catch (thrown) {
    return bootFailure(thrown);
  }
  // The boot's keyset digest is on every answer, errors included; before the boot exists, the entry
  // answers the boot error itself (no keyset digest: there is none to name).
  let state: LaneProcessState;
  try {
    state = await boot(env, cfg);
  } catch (thrown) {
    return bootFailure(thrown);
  }
  if (!bootTimes.has(state)) bootTimes.set(state, state.now());
  const url = new URL(request.url);
  const origin = allowedOrigin(request, cfg.consoleOrigin) ?? debugCorsOrigin(request, declaredPath(url.pathname)?.path ?? url.pathname);
  // §D/M23: every Cloudflare-bound path of a deployed lane is a binding. `local` (a test) may use the
  // platform's `fetch`; anywhere else a missing binding is a boot error the entry answers itself.
  // docs/design/one-address.md: an API_ORIGIN the entry cannot forward to (not an https origin, the relay-stack layout,
  // no API service) is the same fixed misconfiguration, in every environment: never a silent 404 for a forwarded path.
  const api = apiForwardOf(env, typeof env.LANE_STACK_RELAY_ID === "string" && env.LANE_STACK_RELAY_ID !== "");
  const missing = [...(deployed ? [...identityRead.missing, ...missingLaneBindings(env)] : []), ...(api.problem === null ? [] : [api.problem])];
  const peers = missing.length === 0 ? peersOf(state, env, cfg, identity) : null;
  const videos = missing.length === 0 ? entryVideosOf(state, env, cfg, replicaIndex) : null;
  // M13: whatever this fetch is, the lane's routes are warmed behind it when due (the first one also primes the snapshot).
  const warmBridge = missing.length === 0 ? warmLane(state, env, cfg, ctx, undefined, peers, videos) : null;
  // ER7: an affinity key whose GetKey failed at boot is derived again behind requests when its retry is due.
  if (state.affinity.source === "boot") ctx.waitUntil(state.affinity.tick());
  if (state.continuation.source === "boot") ctx.waitUntil(state.continuation.tick());
  if (state.cacheScope.source === "boot") ctx.waitUntil(state.cacheScope.tick());
  // The persisted receipts' key, when its GetKey failed at boot, the same way (`LaneReceiptKey`).
  if (state.receiptsKey.source === "none") ctx.waitUntil(state.receiptsKey.tick());
  const persister = missing.length === 0 ? receiptPersisterOf(state, env, cfg, identity) : null;
  // ER9 as revised: an entry replica reads its role behind requests when its poll is due.
  const replica = missing.length === 0 ? entryRoleOf(state, env, cfg, replicaIndex) : null;
  if (replica !== null) {
    // The tick first, so a role it reads starts the stop's watch behind this same request.
    ctx.waitUntil(replica.tick().then(() => replica.watch((work) => ctx.waitUntil(work))));
  }
  // The outbound-only channel (docs/design/relay-outbound-only.md). A stack VM attests its entries behind each fetch.
  // An entry answers the attach, tunnel and health routes itself: an upgrade's 101 carries peerlink's WebSocket, which
  // the ACI and CORS wrappers below would drop by rebuilding the Response, so the channel's answers are returned as
  // they are (its error answers carry the ACI headers already).
  if (missing.length === 0) {
    const entryLink = entryLinkOf(state, env, cfg);
    if (entryLink !== null) ctx.waitUntil(entryLink.maintain());
    const link = peerLinkOf(state, env, cfg, peers, identity);
    if (link !== null && PeerLink.handles(url.pathname)) return link.route(request, url);
  }
  // ER9 as revised: a replica counts every request but its health route's from here to its answer's end, and until the
  // work it leaves behind settled: the handler's run and its `ctx.waitUntil` (its record, receipt and the relay's
  // outcome report, which frees the pick's lease), which workerd's SIGTERM drain does not wait for (`entry-role.ts`).
  const probe = declaredPath(url.pathname)?.path ?? url.pathname;
  const end = replica === null || probe === HEALTH_PATH || probe === READY_PATH || probe === ENTRY_REFUSALS_PATH ? null : replica.begin(request.signal);
  const reqRefusals = onceRefusalRecorder(state.refusals);
  let answer: Response;
  try {
    if (missing.length > 0) {
      answer = misconfigured(request, url, state, missing, reqRefusals);
    } else {
      // The replica index as the boot validated it, 1 to 16 (`laneReplicaIndex`): the rows' node (0110).
      const work = persistingContext(ctx, persister);
      const routed = route(request, env, cfg, state, identity, url, end === null ? work : heldContext(work, end.hold), origin, peers, replica, api.forward, videos, replicaIndex, reqRefusals, warmBridge);
      end?.hold(routed);
      answer = await routed;
      // The request stays counted until the receipt its answer names is persisted (or counted lost): a planned stop's
      // drain then never ends before that write (docs/design/persisted-receipts.md section 5).
      const receiptId = answer.headers.get(RECEIPT_ID_HEADER);
      if (end !== null && persister !== null && receiptId !== null) end.hold(persister.settled(receiptId));
    }
  } catch (thrown) {
    end?.();
    reqRefusals.record("entry_unavailable", "unrouted");
    throw thrown;
  }
  // docs/design/entry-replicas.md ER6: an entry replica names its own origin wherever it names its keyset digest.
  const served = withCors(
    withAciHeaders(answer, state.keysetDigest, state.laneOrigin),
    origin,
    laneExposed(state.laneOrigin, api.forward !== null),
    cfg.consoleOrigin !== "",
  );
  // ER9 as revised: `Connection: close` while draining, and the count ends with the body (a generation or a forwarded
  // answer's) or now.
  const live = liveAnswers.has(answer) && answer.status >= 200 && answer.status < 300;
  return replica === null ? served : replica.answer(served, end, live);
}

/** The one answer a boot failure gets: 503, the status, and never a value from a binding. */
function bootFailure(thrown: unknown): Response {
  // No keyset digest: the boot built no keyset. `X-ACI-Version` is on every answer (ACI §5.2), the
  // status code is the client's own (`config_invalid`/`boot_failed`, never a binding's value).
  const headers = { [ACI_VERSION_HEADER]: ACI_API_VERSION, "content-type": "application/json", "cache-control": "no-store" };
  const answer = (status: string): Response => new Response(toJsonString({ status }), { status: 503, headers });
  if (thrown instanceof LaneBootError || (thrown instanceof Error && thrown.name === "ConfigError")) {
    // Binding names and the reason, never the values (the two readers' vocabulary).
    emitStructuredLog({ level: "error", event: "lane_configuration_refused", message: `lane configuration refused: ${thrown.message}` }, { stream: "error" });
    return answer("config_invalid");
  }
  if (thrown instanceof LaneCalibrationError) {
    // F2 D128'(c): the reason (which module answered what, or that the clock saw nothing); no request.
    emitStructuredLog({ level: "error", event: "lane_boot_refused", message: `lane boot refused: ${thrown.message}` }, { stream: "error" });
  }
  return answer("boot_failed");
}

/**
 * A deployed lane whose bindings are missing (§D, M23): every route except `GET /healthz` answers one
 * fixed 503 `lane_misconfigured`, the health route reports not ready. Neither body names a binding or
 * a variable: the operator reads the log line, the client only learns that this deployment cannot
 * serve. The keyset exists (the boot built it), so every answer carries the ACI headers.
 */
function misconfigured(request: Request, url: URL, state: LaneProcessState, missing: readonly string[], refusals: EntryRefusalRecorder): Response {
  if (!misconfigurationLogged) {
    misconfigurationLogged = true;
    // The binding names, never a value; one line per isolate, not one per request.
    emitStructuredLog({ level: "error", event: "lane_misconfigured", message: `lane misconfigured: the deployment has no ${missing.join(", ")}` }, { stream: "error" });
  }
  const declared = declaredPath(url.pathname);
  const path = declared?.path ?? url.pathname;
  if ((path === HEALTH_PATH || path === READY_PATH || path === ENTRY_REFUSALS_PATH) && request.method === "GET") return aciJson(503, { status: "not_ready" }, state.keysetDigest);
  refusals.record("entry_unavailable", "unrouted");
  return aciJson(503, { status: "lane_misconfigured" }, state.keysetDigest);
}

async function route(
  request: Request,
  env: LaneGatewayEnv,
  cfg: GatewayConfig,
  state: LaneProcessState,
  identity: LaneIdentity,
  url: URL,
  ctx: ExecutionContext,
  origin: string | null,
  peers: EntryPeers | null,
  replica: LaneEntryRole | null,
  api: ApiForward | null = null,
  videos: EntryVideos | null = null,
  // The replica index the boot validated: required, so a caller that forgets it fails the type check.
  entryReplica: EntryReplica | null,
  refusals: EntryRefusalRecorder,
  warmBridge: Promise<void> | null,
): Promise<Response> {
  const preflighted = preflight(request, origin);
  if (preflighted !== null) return preflighted;
  const declared = declaredPath(url.pathname);
  const path = declared?.path ?? url.pathname;
  if (!isPublicPath(path) && path !== HEALTH_PATH && path !== READY_PATH) return unmatched(request, cfg, url, path);
  if (path === HEALTH_PATH) return health(request, url, identity, state, warmerOf(state, env, cfg), peers, replica, warmBridge);
  if (path === READY_PATH) return readiness(request, env, cfg, state, warmerOf(state, env, cfg), peers, replica, (work) => ctx.waitUntil(work));
  if (path === ENTRY_REFUSALS_PATH) return entryRefusalsRoute(request, env, url, state);
  if (path === ATTESTATION_PATH) return attestation(request, env, url, state, identity);
  if (path.startsWith(RECEIPTS_PATH)) {
    const persisted = receiptPersisters.get(state) ?? null;
    const knownKey = receiptKeyCheck(request, env, cfg, state, ctx, peers, entryReplica);
    const namesStackRelease = peers === null ? undefined : (composeHash: string) => peers.registry.namesStackRelease(composeHash);
    return serveReceipt(request, { receipts: state.receipts, keysetDigest: state.keysetDigest, followUpMs: cfg.peerFollowUpMs, clock: state.now, persisted, knownKey, ctx, ...(namesStackRelease === undefined ? {} : { namesStackRelease }), evidence: fidesUpstreamsOf(state, env, cfg)?.evidence ?? null }, path.slice(RECEIPTS_PATH.length));
  }
  if (path.startsWith(SESSIONS_PATH)) {
    if (state.stack !== null) return unmatched(request, cfg, url, path);
    return serveAttestedSession(
      request,
      {
        keysetDigest: state.keysetDigest,
        laneOrigin: state.laneOrigin,
        clock: state.now,
        fetchSession: (id) => remoteAttestedBridge(bridgeOptionsOf(state, env, cfg)).sessionsGet(id),
        guard: attestedSessionGuardOf(state),
      },
      path.slice(SESSIONS_PATH.length),
    );
  }
  if (path.startsWith(DEBUG_REQUESTS_PREFIX)) {
    const requestId = debugRequestIdOf(path.slice(DEBUG_REQUESTS_PREFIX.length));
    if (requestId === null) return unmatched(request, cfg, url, path);
    const knownKey = receiptKeyCheck(request, env, cfg, state, ctx, peers, entryReplica);
    return serveDebugGrant(request, { receipts: state.receipts, grants: debugGrantsOf(state), keysetDigest: state.keysetDigest, receiptKeyId: state.receiptKeyId, signer: state.signer, followUpMs: cfg.peerFollowUpMs, clock: state.now, knownKey }, requestId);
  }
  if (path === RELAY_DEBUG_PATH) return relayDebug(request, env, cfg, state, ctx);
  if (path === RELAY_LOGIN_PATH || path.startsWith(`${RELAY_LOGIN_PATH}/`)) return relayLogin(request, env, cfg, state, ctx, path.slice(RELAY_LOGIN_PATH.length));
  if (path === RELAY_CREDENTIALS_PATH) return credentials(request, env, cfg, state, ctx);
  if (path === BOOT_BOX_DELIVERY_PATH) return bootBoxIntake(request, env, cfg, state, ctx);
  if (path === RELAY_POLICY_BUNDLE_PATH) return policyBundle(request, env, cfg, state);
  if (path.startsWith(RELAY_POLICY_PREFIX) && path.length > RELAY_POLICY_PREFIX.length) return policyRegistry(request, state, path.slice(RELAY_POLICY_PREFIX.length));
  // Backend mode (docs/confidential-lane-stack-routing.md section 4.6): a stack VM serves the peer hop of the entries it
  // verified; anywhere else a peer path is the lane's 404 and an inference path's envelope is not read.
  if (isPeerRequest(request, path)) {
    const backend = backendOf(state, env, cfg);
    if (backend !== null) return peerRoute(request, env, cfg, state, backend, laneIsolateOnce(), path, ctx);
    if (path.startsWith("/v1/peer/")) return unmatched(request, cfg, url, path);
  }
  // docs/design/standard-media-at-entry.md section 2.9: with API_ORIGIN the entry forwards the paths that carry no
  // prompt or other model content (`forwardedPath`: the key's status and the setup routes) to the API Worker, and no
  // other. Never a request the API Worker forwarded here (its mark): neither side forwards the other's request again.
  if (api !== null && forwardedPath(request.method, path) && !request.headers.has(API_FORWARD_HEADER)) {
    const answer = await forwardToApi(request, url, api, { keyId: state.laneKeyId, signer: state.bridgeSigner, now: state.now }, { cfg, url, path });
    liveAnswers.add(answer);
    return answer;
  }
  // `GET /v1/models` and `/v1/models/{id}`, and Gemini's `GET /v1beta/models` and `/v1beta/models/{id}` (listings.ts): the
  // models this lane serves, with their list prices, from the lane's own snapshot, as the main gateway lists its own, and
  // nothing of another service's list. Every error's text points at this origin's `/v1/models` (hosts.ts `originsOf`):
  // without it that pointer led to a 404 (rehearsal of 2026-11-13). Gemini generation is served for the endpoint routes
  // the lane's view holds (docs/design/lane-provider-routes.md sections 2 and 7; a lane relay maps no Gemini route).
  const geminiInference = servedProtocol("POST", path)?.protocol === "gemini" || countTokensProtocol("POST", path)?.protocol === "gemini";
  const listing = geminiInference ? null : catalogRoute(request.method, path);
  const served = servedProtocol(request.method, path);
  const counted = served === null ? countTokensProtocol(request.method, path) : null;
  // docs/design/standard-media-at-entry.md section 2.2: an entry with its endpoint routes (the default layout) serves the
  // standard APIs itself, on a provider's own API. A relay stack VM has no such route and serves none.
  const endpointRoutes = endpointRoutesOf(state, env, cfg);
  const attestedUpstreams = attestedUpstreamsOf(state, env, cfg);
  const fidesUpstreams = fidesUpstreamsOf(state, env, cfg);
  const modelPath = served === null && counted === null && listing === null && endpointRoutes !== null ? modelApi(request.method, path) : null;
  // A video create needs the entry's job store; so do a job's retrieve and content (section 2.7), which the entry
  // answers for the jobs that store holds.
  const standard = modelPath !== null && entryStandardApi(modelPath) && (modelPath !== "open_ai_videos" || videos !== null) ? modelPath : null;
  const videoJob = served === null && counted === null && listing === null && modelPath === null && videos !== null ? entryVideoRoute(request.method, path) : null;
  // Every other path is answered here: a mounted route asked with the wrong method gets 405 + Allow; a path the entry
  // does not mount (unmounted media/video routes, `/v1/key` without API_ORIGIN or with API_FORWARD_HEADER,
  // unknown paths) stays 404.
  if (listing === null && served === null && counted === null && standard === null && videoJob === null) {
    return unmatchedEntry(request, cfg, url, path, { endpointRoutes: endpointRoutes !== null, videos: videos !== null });
  }
  if (listing !== null && listing.kind === "key") return unmatched(request, cfg, url, path);
  // docs/design/one-address.md: a chat or count_tokens request the API Worker forwarded is marked; the mark is checked
  // and taken off (`api-arrival.ts`), an invalid one refused, and a request without one served as before.
  const arrival = served === null && counted === null && standard === null && videoJob === null ? null : await apiArrival(request, env["LANE_API_FORWARD_PUBLIC_KEY"], url, path, state.now(), originsOf(cfg, url));
  if (arrival?.kind === "refused") {
    refusals.record("invalid_request", "unrouted");
    return arrival.response;
  }
  if (arrival?.kind === "gray_api") request = arrival.request;
  // The generation and token-counting paths: the same runs the main lane runs, with the lane's dependencies.
  const lane: LaneRequestState = {
    cfg,
    env,
    state,
    bridge: bridgeOptionsOf(state, env, cfg),
    ...(peers === null ? {} : { peers }),
    ...endpointRoutesField(endpointRoutes),
    ...(attestedUpstreams === null ? {} : { attestedUpstreams }),
    ...(fidesUpstreams === null ? {} : { fidesUpstreams: fidesUpstreams.lane }),
    ...(videos === null ? {} : { videos: videos.videos }),
    ...(arrival?.kind === "gray_api" ? { arrival: "gray_api" as const } : {}),
    entryReplica,
    refusals,
  };
  const deps = laneGatewayDeps(request, env, lane, laneIsolateOnce(), egressBindingOf(env), (work) => ctx.waitUntil(work));
  if (listing !== null) {
    // The entry's own listing (OpenAI's or Gemini's): exactly the models it serves (@gray/snapshot `routeTakesTraffic`).
    const catalogRequestId = newRequestId(Date.now());
    deps.lane.setRequestId?.(catalogRequestId);
    return serveCatalog(
      request,
      listing,
      path,
      {
        serveKeyStatus: false,
        env: null,
        keyRevoked: deps.keyRevoked,
        cfg,
        snapshots: deps.snapshots,
        source: deps.source,
        background: (p: Promise<unknown>) => ctx.waitUntil(p),
        lane: true,
        ...(fidesUpstreams === null ? {} : { fidesUpstreams: fidesUpstreams.lane }),
      },
      catalogRequestId,
    );
  }
  if (videoJob !== null) {
    // A job the entry's store holds is answered here, on any replica; one it does not hold is `404 video_not_found`.
    const answered = await serveEntryVideo({ request, route: videoJob, deps, ctx, path });
    liveAnswers.add(answered);
    return answered;
  }
  if (standard !== null) {
    // The model APIs' request path with the lane's dependencies. A video job it creates is recorded behind the bridge
    // (`lane.videos`).
    const answered = await new ModelApiRun(request, standard, deps, ctx, declared).serve();
    liveAnswers.add(answered);
    return answered;
  }
  if (counted !== null) {
    const answered = await new CountTokensRun(request, counted, deps, ctx, declared).serve();
    liveAnswers.add(answered);
    return answered;
  }
  if (served === null) return unmatched(request, cfg, url, path);
  // The sinks' buffered points flush at the request's end, from inside `InferenceRun`'s own
  // `waitUntil` block, after the record is emitted (F2 bridge-1, design v2 §C.10): a flush scheduled
  // here would run before `serve()` buffered anything. A slow record never delays the answer.
  const generated = await new InferenceRun(request, served, deps, ctx, declared).serve();
  liveAnswers.add(generated);
  return generated;
}

/**
 * `GET /healthz`: liveness, the identity class, how many receipts this boot holds, how many of its lane routes it has
 * warmed (`routes_warm` of `routes`, M13), which a restart script may wait for, and whether the request path's ranking
 * base can serve now (`ranking_fed`, `SnapshotCache.fed`), which a roll reports. Neither changes the status.
 *
 * With `?relay=<relay_id>`, also the version of that relay's sealed credentials this boot holds (`relay.sealed_version`,
 * decimal text, the credential store's last accepted version; null for none), and on a stack VM of that relay the
 * configuration version its container last fetched (`relay.config_version`, null before the first fetch and elsewhere). gray-relay asks it on every health poll over
 * its pinned connection and re-seals at once when the lane holds none of its last bundle: a boot that cleared the relay
 * (a definite end, or an absence past LANE_RELAY_ABSENCE_MS) is otherwise told nothing until the relay's lease renewal.
 * A held relay keeps its version. It names no account and no credential, only whether a relay id has sealed here.
 *
 * An entry (LANE_PEERS) adds `peers`, its stack VMs by state (docs/confidential-lane-stack-routing.md section 4.3): how
 * many it holds, pinned, unverified, refused and down, and the refused and down ones by closed code, which lane-watch
 * alerts on (`lane_peer_refused`, section 5, row 16). It names no relay and no origin: the route is public, and the
 * entry's log lines name them for the operator.
 *
 * An entry replica (LANE_REPLICA) adds `replica`: its index, its own origin, the role it last read (`serving` or
 * `draining`) and how many requests it holds (`in_flight`, health requests not counted), which the release tool's drain
 * waits on (docs/design/entry-replicas.md ER9 as revised, `entry-role.ts`). An entry without an index answers as before.
 */
/**
 * What `/healthz` says of the channel, from the tables the boot already holds (no call to peerlink): an entry's sessions
 * by state as of its last read of peerlink's table, and a stack VM's entries (named, pinned, refused).
 */
function sessionsSummary(state: LaneProcessState): Record<string, unknown> {
  const link = peerLinks.get(state);
  if (link !== undefined && link !== null) {
    const sessions = link.sessions.sessions;
    const pinned = sessions.filter((session) => session.state === "pinned").length;
    return { sessions: { pinned, unverified: sessions.length - pinned } };
  }
  const entries = entryLinks.get(state);
  if (entries !== undefined && entries !== null) return { entries: entries.summary() };
  return {};
}

/** The fides registry's counts and the switch as this boot read it, on an entry with LANE_FIDES_UPSTREAMS on or served. */
function fidesSummary(state: LaneProcessState): Record<string, unknown> {
  const fides = fidesRegistries.get(state);
  return fides === undefined || fides === null ? {} : { fides: { setting: fides.setting, ...fides.registry.summary() } };
}

/**
 * `GET /v1/aci/entry-refusals`: signed read of this entry's aggregate `(reason, route_class)` refusal breakdown for
 * gray-lane-watch (authenticated with `x-gray-lane-watch`, domain `gray-lane-watch/v1`, verified against the entry's
 * measured `LANE_API_FORWARD_PUBLIC_KEY`). Public `/healthz` exposes only `refusals: { total }`.
 */
async function entryRefusalsRoute(request: Request, env: LaneGatewayEnv, url: URL, state: LaneProcessState): Promise<Response> {
  if (request.method !== "GET") return methodNotAllowed(state.keysetDigest, "GET");
  const checked = await verifyLaneWatchRequest(request, env["LANE_API_FORWARD_PUBLIC_KEY"], url, state.now());
  if (!checked.ok) {
    return aciJson(403, { error: { code: "unauthorized", message: "a valid lane-watch signature is required" } }, state.keysetDigest);
  }
  return aciJson(
    200,
    {
      boot_ms: state.bridgeLiveness.bootedAtMs,
      refusals: state.refusals.snapshot(),
      dispatch_no_attempt: state.dispatchNoAttempt.snapshot(),
      video_reads: state.videoReadRefusals.snapshot(),
      continuation: state.continuationCounters.snapshot(),
    },
    state.keysetDigest,
    { "cache-control": "no-store" },
  );
}

async function health(
  request: Request,
  url: URL,
  identity: LaneIdentity,
  state: LaneProcessState,
  warmer: LaneRouteWarmer,
  peers: EntryPeers | null,
  replica: LaneEntryRole | null,
  warmBridge: Promise<void> | null,
): Promise<Response> {
  if (request.method !== "GET") return methodNotAllowed(state.keysetDigest, "GET");
  if (warmBridge !== null && state.bridgeLiveness.lastOkAgeMs() >= HEALTH_BRIDGE_REFRESH_WAIT_MS) {
    let timer: ReturnType<typeof setTimeout> | null = null;
    try {
      await Promise.race([
        warmBridge,
        new Promise<void>((resolve) => {
          timer = setTimeout(resolve, HEALTH_BRIDGE_WAIT_MS);
        }),
      ]);
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
  }
  const warm = warmer.status();
  const relayId = url.searchParams.get("relay");
  const relay =
    relayId === null || !LANE_RELAY_ID_PATTERN.test(relayId)
      ? null
      : {
          relay_id: relayId,
          sealed_version: state.credentials.relayVersion(relayId)?.toString() ?? null,
          // A stack VM's relay serves once its container fetched a configuration (`StackRelayConfigProvider.current`):
          // before it, a request finds `config_unready`. The entry takes a boot as ready only with both.
          config_version: state.stackConfig.relayId === relayId ? (state.stackConfig.current()?.version ?? null) : null,
        };
  return aciJson(
    200,
    {
      status: "ok",
      tee_type: identity.teeType,
      // When this boot's attested keys end (Unix seconds): no client and no peer trusts them after it (gray-lane-watch warns).
      keyset_not_after: Number(state.keyset.keyset.not_after),
      // When the container began this boot (Unix seconds): its certificate and TLS key are as old, also after workerd alone
      // was started again (gray-lane-watch tells of an old boot).
      booted_at: Math.floor((identity.bootedAtMs ?? state.bridgeLiveness.bootedAtMs) / 1000),
      receipt_key_id: state.receiptKeyId,
      receipts: state.receipts.size,
      // docs/design/persisted-receipts.md section 5: the persisted copies' counters since boot (gray-lane-watch reads them).
      ...receiptStoreField(receiptPersisters.get(state) ?? null),
      routes: warm.routes,
      routes_warm: warm.warm,
      ranking_fed: snapshots.fed(state.now()),
      bridge_last_ok_age_ms: state.bridgeLiveness.lastOkAgeMs(),
      // Public /healthz carries only the aggregate total; the (reason, route_class) breakdown requires GET /v1/aci/entry-refusals.
      refusals: { total: state.refusals.total },
      // Z24+: entry emits `x-gray-model-check-attempt-code` headers on model-check responses so MaintenanceDO can gate pre-Z24 checks without sending a probe.
      model_check_attempt_codes: true,
      max_body_bytes: state.advertisedMaxBodyBytes(),
      ...(relay === null ? {} : { relay }),
      ...(peers === null ? {} : { peers: peers.registry.summary() }),
      // The outbound-only channel (docs/design/relay-outbound-only.md): counts only, the route is public.
      ...sessionsSummary(state),
      // fides-cvm/v1 upstreams, counts only, on an entry with LANE_FIDES_UPSTREAMS on (attested-upstream-rollout.md 7.3).
      ...fidesSummary(state),
      // ER9 as revised: an entry replica's index, origin, role and in-flight count, which the release tool's drain waits on.
      ...(replica === null ? {} : { replica: replica.summary() }),
    },
    state.keysetDigest,
    // The TEE's own clock, which `gray-relay doctor`'s clock line compares with the relay host's: workerd adds no Date.
    { date: new Date(state.now()).toUTCString() },
  );
}

/** When each boot state was first served (the fetch that made or found it): the readiness bound runs from it. */
const bootTimes = new WeakMap<LaneProcessState, number>();

/** Each boot's watch of its egress sidecar (`GET /readyz`, egress-watch.ts); null without an EGRESS binding. */
const egressWatches = new WeakMap<LaneProcessState, EgressWatch | null>();
/** Each boot's view of the lane's large-body refusals (`AnswerPool.largeBodyRefusals`), sampled by `GET /readyz`. */
const largeBodyRefusalWatches = new WeakMap<LaneProcessState, RecentGrowth>();

function egressWatchOf(state: LaneProcessState, env: LaneGatewayEnv): EgressWatch | null {
  let watch = egressWatches.get(state);
  if (watch === undefined) {
    const egress = env.EGRESS;
    watch =
      egress === undefined || typeof egress.fetch !== "function"
        ? null
        : new EgressWatch({
            fetch: (url, init) => egress.fetch(url, init),
            clock: state.now,
            everyMs: EGRESS_PROBE_EVERY_MS,
            timeoutMs: EGRESS_PROBE_TIMEOUT_MS,
            downAfter: EGRESS_DOWN_AFTER_FAILURES,
          });
    egressWatches.set(state, watch);
  }
  return watch;
}

function largeBodyRefusalsOf(state: LaneProcessState): RecentGrowth {
  let watch = largeBodyRefusalWatches.get(state);
  if (watch === undefined) {
    watch = new RecentGrowth();
    largeBodyRefusalWatches.set(state, watch);
  }
  return watch;
}

/**
 * `GET /readyz` (docs/design/entry-replicas.md §13): 200 when the entry may take new connections from the load balancer,
 * 503 otherwise. Local facts only (`entryReadiness`): not told to stop, its routes warmed (`routes_warm` of `routes`, as
 * the release tool's gate reads them from `/healthz`), every stack relay its routes name holding a pinned session, and
 * the request path's ranking base able to serve (`ranking_fed`: the boot's first whole feed with the roots' records
 * landed, `SnapshotCache.fed`); or, unless told to stop, a boot older than LANE_ENTRY_READY_BOUND_MS. Never ready, at any
 * age: egress not answering, or the lane's or egress's large-body slots full and turning bodies away (`entryReadiness`;
 * egress-watch.ts says how egress is asked). `/healthz` keeps its meaning (liveness, read by
 * the release tool and dstack's probe). Counts only, as `/healthz`: the route is public and names no relay. The stopped
 * responder (deploy/tee/bin/entrypoint.mjs `stoppedAnswer`) answers this path 503 `entry_stopped`.
 */
async function readiness(
  request: Request,
  env: LaneGatewayEnv,
  cfg: GatewayConfig,
  state: LaneProcessState,
  warmer: LaneRouteWarmer,
  peers: EntryPeers | null,
  replica: LaneEntryRole | null,
  background: (work: Promise<unknown>) => void,
): Promise<Response> {
  if (request.method !== "GET") return methodNotAllowed(state.keysetDigest, "GET");
  // At most one ask of egress per EGRESS_PROBE_EVERY_MS, bounded by EGRESS_PROBE_TIMEOUT_MS (egress-watch.ts).
  const egress = egressWatchOf(state, env);
  if (egress !== null) await egress.check(background);
  // The lane's large-body slots: the same pool and limit its body reads take them under (body-limits.ts intakeBodyBudget).
  const pool = laneIsolateOnce().load.answers;
  const largeBodyMax = state.timing.largeBodyMaxConcurrent ?? (state.stack !== null ? STACK_LARGE_BODY_MAX_CONCURRENT : LANE_LARGE_BODY_MAX_CONCURRENT);
  const largeBodyRefusals = largeBodyRefusalsOf(state);
  largeBodyRefusals.observe(pool.largeBodyRefusals, state.now());
  const warm = warmer.status();
  const relays = peers === null ? [] : [...peers.registry.stackRelays()];
  // With the outbound-only channel a relay counts once peerlink holds a pinned session for it (the gate's check);
  // without one, once it has a usable peer.
  const channel = (peerLinks.get(state) ?? null) !== null;
  const pinned = peers === null ? 0 : relays.filter((relay) => (channel ? peers.registry.hasSession(relay) : peers.registry.usable(relay).length > 0)).length;
  const now = state.now();
  const ageMs = now - (bootTimes.get(state) ?? now);
  const rankingFed = snapshots.fed(now);
  const verdict = entryReadiness({
    ageMs,
    boundMs: cfg.laneEntryReadyBoundMs,
    stopping: replica?.stopping === true,
    listed: warmer.listed,
    routes: warm.routes,
    routesWarm: warm.warm,
    stackRelays: relays.length,
    stackRelaysPinned: pinned,
    rankingFed,
    egressDown: egress?.down ?? false,
    largeBodiesFull: slotsSaturated(pool.largeBodyActive, largeBodyMax, largeBodyRefusals.within(now, SATURATED_REFUSAL_WINDOW_MS)),
    egressLargeBodiesFull: egress?.largeBodiesFull(SATURATED_REFUSAL_WINDOW_MS) ?? false,
  });
  const egressSlots = egress?.slots ?? null;
  return aciJson(
    verdict.ready ? 200 : 503,
    {
      status: verdict.ready ? "ready" : "not_ready",
      reasons: verdict.reasons,
      fail_open: verdict.failOpen,
      boot_age_ms: ageMs,
      routes: warm.routes,
      routes_warm: warm.warm,
      stack_relays: relays.length,
      stack_relays_pinned: pinned,
      ranking_fed: rankingFed,
      large_bodies: pool.largeBodyActive,
      large_bodies_max: largeBodyMax,
      egress_up: egress === null ? null : !egress.down,
      egress_large_bodies: egressSlots?.active ?? null,
      egress_large_bodies_max: egressSlots?.max ?? null,
    },
    state.keysetDigest,
  );
}

const attestationGuards = new WeakMap<LaneProcessState, AttestationGuard>();

function attestationGuardOf(state: LaneProcessState): AttestationGuard {
  let guard = attestationGuards.get(state);
  if (guard === undefined) {
    // One guest agent makes the quotes of every entry on the machine: what the public may ask of it is divided among them.
    // A stack VM's quotes are not: it asks each entry for its own.
    guard = new AttestationGuard({
      maxConcurrent: machineShare(ATTESTATION_MAX_CONCURRENT),
      publicBurst: machineShare(ATTESTATION_PUBLIC_BURST),
      publicRefillPerSecond: machineRate(ATTESTATION_PUBLIC_REFILL_PER_SECOND),
    });
    attestationGuards.set(state, guard);
  }
  return guard;
}

/** `GET /v1/aci/attestation?nonce=` (ACI §4, M0's route). */
async function attestation(request: Request, env: LaneGatewayEnv, url: URL, state: LaneProcessState, identity: LaneIdentity): Promise<Response> {
  if (request.method !== "GET") return methodNotAllowed(state.keysetDigest, "GET");
  const nonce = url.searchParams.get("nonce");
  if (nonce === null) return aciJson(400, { error: "NONCE_REQUIRED" }, state.keysetDigest);
  if (!isValidNonce(nonce)) return aciJson(400, { error: "INVALID_NONCE" }, state.keysetDigest);
  const slot = await attestationSlot(attestationGuardOf(state), request.headers, url.hostname, nonce, state.now(), (relay) => entryStackKeys.get(state)?.keysOf(relay) ?? null);
  if (!slot.ok) {
    return aciJson(
      429,
      { error: slot.reason === "saturated" ? "ATTESTATION_BUSY" : "RATE_LIMITED" },
      state.keysetDigest,
      { "retry-after": String(slot.retryAfterSeconds) },
    );
  }
  const startedAt = wideLogClock.now();
  const requestId = normalizeRequestId(request.headers.get("x-request-id"));
  let answer;
  try {
    answer = await attestationFor(state.keyset, { teeType: identity.teeType, provenance: identity.provenance }, nonce, quoter(env, identity));
  } catch (thrown) {
    // The agent's answer is quoted in the error, which is not a client body but is not ours either:
    // it is bounded and logged, and the client only learns that no quote was available (M0's rule).
    const endedAt = wideLogClock.now();
    const message = thrown instanceof Error ? thrown.message : String(thrown);
    const reason = thrown instanceof AttestationFailureError ? thrown.reason : "quoter_error";
    const problemCodes = thrown instanceof AttestationFailureError && thrown.problemCodes.length > 0 ? thrown.problemCodes.join(",") : null;
    emitStructuredLog(
      {
        ts: wideEventTimestamp(endedAt),
        level: "error",
        event: "lane_quote_failed",
        request_id: requestId,
        reason,
        problem_codes: problemCodes,
        tee_type: identity.teeType,
        duration_ms: wideEventDurationMs(startedAt, endedAt),
        outcome: "failed",
        message: `lane quote failed: ${message.slice(0, 300)}`,
      },
      { stream: "error" },
    );
    return aciJson(502, { error: "QUOTE_UNAVAILABLE" }, state.keysetDigest);
  } finally {
    slot.release();
  }
  const headers = new Headers(aciHeaders(state.keysetDigest));
  headers.set("content-type", "application/json; charset=utf-8");
  // A report is bound to one nonce, so it is never reusable: no cache may keep it.
  headers.set("cache-control", "no-store");
  return new Response(answer.json, { status: 200, headers });
}

/** `POST /v1/aci/relay-credentials`: one sealed credential message. */
async function credentials(request: Request, env: LaneGatewayEnv, cfg: GatewayConfig, state: LaneProcessState, ctx: ExecutionContext): Promise<Response> {
  if (request.method !== "POST") return methodNotAllowed(state.keysetDigest, "POST");
  await primeRegistry(state, env, cfg);
  // P2d: a phase-2 boot in the empty slot runs no relay image and has no vault of its own; nothing is taken into memory
  // it serves. P4b: once the relay's boot box is taken, the accounts go into the vault of the designated image, which the
  // boot on that image opens after the restart; before one, the boot box comes first.
  if (state.stack !== null && state.stack.relayImage === null) return emptySlotCredentials(request, cfg, state);
  // P2e / DP2-04: a vault VM takes deliveries only while its KMS lease serves (preventing pre-lease or post-expiry
  // vault opens and disk writes); a lease-only VM without a vault keeps accepting gated intake.
  if (state.vault !== null) {
    const refused = leaseGateRefusal(state, "vault_unavailable");
    if (refused !== null) return refused;
  }
  const body = await readIntakeBody(request, cfg, state);
  if (!body.ok) return body.response;
  // P2e: a VM with a vault answers only once the change is on its disk (`vault.ts` deliver).
  const applied = state.vault === null ? await applyCredentialMessage(state, body.value, Date.now()) : await vaultDelivery(state.vault, body.value, Date.now());
  if (!applied.ok) return aciJson(applied.refusal.status, { error: { code: applied.refusal.code, message: applied.refusal.detail } }, state.keysetDigest);
  // S28/S15: a sealed bundle, update or revocation changes what the relay is served, so the stack's
  // document is rebuilt and egress's table pushed now, not at the next poll (a revocation holds at once).
  if (state.stack !== null) ctx.waitUntil(state.stack.refresh().then(() => stackOpsRound(state, env, cfg)));
  // M13: refresh the snapshot after credentials arrive; on an entry/default lane, warm the relay's routes now,
  // whatever their last warm (a stack VM refreshes its snapshot and skips `endpoint.warm`).
  warmLane(state, env, cfg, ctx, applied.relayId);
  return aciJson(200, { relay_id: applied.relayId, version: applied.version, kind: applied.kind, accounts: applied.accounts }, state.keysetDigest);
}

/**
 * P4b: a credential message in the empty slot. Only after a boot box this boot took (`LaneBootBox.stagedVault`): the
 * message goes into the vault for the designated image, through a store of its own that nothing here serves (no
 * document, no egress table). A RAM-only bundle (H13) is refused: this VM restarts before anything could use it. It
 * runs on the boot box's queue: one that waited while another box was taken or the lease refused is refused
 * (`designation_changed`), so it never writes a vault for an image the disk no longer designates.
 */
async function emptySlotCredentials(request: Request, cfg: GatewayConfig, state: LaneProcessState): Promise<Response> {
  const boot = state.bootBox;
  if (boot === null || boot.stagedVault() === null) {
    return aciJson(409, { error: { code: "relay_empty_slot", message: "this VM runs the empty slot: deliver the boot box first" } }, state.keysetDigest);
  }
  const generation = boot.generation;
  const refused = leaseGateRefusal(state, "vault_unavailable");
  if (refused !== null) return refused;
  const body = await readIntakeBody(request, cfg, state);
  if (!body.ok) return body.response;
  const taken = await boot.deliverStaged(generation, async (staged) => ({ applied: await vaultDelivery(staged, body.value, Date.now()), image: staged.image, persists: staged.persists() }));
  if (taken === null) {
    return aciJson(409, { error: { code: "designation_changed", message: "this VM took another boot box, or its KMS lease refused, while the delivery waited: send it again" } }, state.keysetDigest);
  }
  const { applied, image, persists } = taken;
  if (!applied.ok) return aciJson(applied.refusal.status, { error: { code: applied.refusal.code, message: applied.refusal.detail } }, state.keysetDigest);
  if (!persists) {
    return aciJson(409, { error: { code: "vault_ram_only_empty_slot", message: "a RAM-only delivery is not kept, and this VM restarts onto the designated image: deliver the accounts after the restart" } }, state.keysetDigest);
  }
  return aciJson(200, { relay_id: applied.relayId, version: applied.version, kind: applied.kind, accounts: BigInt(applied.accounts), image, staged: true }, state.keysetDigest);
}

/**
 * `POST /v1/aci/relay-boot-box` (P4b, `boot-intake.ts`): one sealed boot box delivery. Opened by the credential store
 * (this boot's intake key and the relay's registered key), checked and written by the boot box intake; a box for another
 * image than the vault's commits with the vault re-wrapped under that image's key, as one pair. The answer is the
 * receipt the relay's tool prints, with `vault` saying what became of the vault (`rewrapped`, `unchanged`, `none`).
 */
async function bootBoxIntake(request: Request, env: LaneGatewayEnv, cfg: GatewayConfig, state: LaneProcessState, ctx: ExecutionContext): Promise<Response> {
  if (request.method !== "POST") return methodNotAllowed(state.keysetDigest, "POST");
  const boot = state.bootBox;
  if (boot === null) return aciJson(404, { error: { code: "boot_box_unsupported", message: "this VM keeps no boot box: it is not a phase-2 VM" } }, state.keysetDigest);
  await primeRegistry(state, env, cfg);
  const refused = leaseGateRefusal(state, "boot_box_unavailable");
  if (refused !== null) return refused;
  // P7 (13.4): a designation goes to the serving instance, which re-wraps the vault; a draining one takes none.
  if (state.instanceRole !== null && !(await state.instanceRole.ensureServing())) {
    return aciJson(409, { error: { code: "vault_not_serving", message: "this VM is not the relay's serving instance (a rollout is moving to another): deliver to the serving one" } }, state.keysetDigest);
  }
  const body = await readIntakeBody(request, cfg, state);
  if (!body.ok) return body.response;
  const opened = await state.credentials.openBootBoxDelivery(body.value);
  if (!opened.ok) {
    const status = opened.code === "unknown_relay" || opened.code === "bad_relay_signature" ? 403 : 400;
    return aciJson(status, { error: { code: opened.code, message: opened.path ?? "the message was refused" } }, state.keysetDigest);
  }
  const taken = await boot.deliver(opened.delivery);
  if (!taken.ok) return aciJson(taken.status, { error: { code: taken.code, message: taken.detail } }, state.keysetDigest);
  ctx.waitUntil(boot.tick(state.kmsLease?.serving() ?? false).catch(() => undefined));
  return aciJson(200, { ...taken.receipt }, state.keysetDigest);
}

/** P2e: a sealed message through the vault, answered as the intake answers the store's (`applyCredentialMessage`). */
async function vaultDelivery(vault: LaneVault, value: Json, nowMs: number): Promise<CredentialIntake> {
  const delivered = await vault.deliver(value, nowMs);
  if (delivered.ok) return { ok: true, relayId: delivered.applied.relay_id, version: delivered.applied.version, kind: delivered.applied.kind, accounts: delivered.applied.accounts };
  if ("applied" in delivered) return { ok: false, refusal: { status: 400, code: delivered.applied.code, detail: delivered.applied.path ?? "the message was refused" } };
  const detail =
    delivered.code === "vault_unavailable"
      ? "this VM's vault is not open yet; send it again"
      : delivered.code === "vault_not_serving"
        ? "this VM is not the relay's serving instance (a rollout is moving to another): deliver to the serving one"
        : "the change could not be written to this VM's vault; send it again";
  return { ok: false, refusal: { status: delivered.status, code: delivered.code, detail } };
}

/**
 * Single vault/boot-box intake lease gate (DP2-04): refuses vault-backed credential deliveries and boot-box deliveries
 * whenever the configured KMS lease does not serve, while preserving lease-only (`vault === null`) pre-lease intake.
 */
function leaseGateRefusal(state: LaneProcessState, code: "vault_unavailable" | "boot_box_unavailable"): Response | null {
  const lease = state.kmsLease;
  if (lease === null || lease.serving()) return null;
  return aciJson(503, { error: { code, message: "this VM's KMS lease does not serve; send it again once it does" } }, state.keysetDigest);
}

/**
 * Single unified KMS lease-transition handler (DP2-04, H9): synchronously drives `LaneVault`, `LaneBootBox`, and active
 * `LaneLoginSessions` from the gate's live serving state.
 * - When `serving` is true: activates `bootBox` (and `vaultTick` opens the vault once).
 * - When `serving` is false: drops `vault` and `bootBox` on explicit refusal, on a live->expired transition, or whenever
 *   either still holds an open/opening/active phase (never on pre-lease `awaiting_lease` boot, so boot logs zero spurious
 *   `lane_vault_dropped`), and sweeps open sign-in sessions at egress.
 */
function syncLeaseState(state: LaneProcessState, ctx: ExecutionContext, options: { readonly refused?: boolean; readonly wasServing?: boolean } = {}): boolean {
  const gate = state.kmsLease;
  if (gate === null) return false;
  const serving = gate.serving();
  if (serving) {
    state.bootBox?.activate();
    return true;
  }
  const vault = state.vault;
  const boot = state.bootBox;
  const staged = boot?.stagedVault() ?? null;
  const shouldDrop =
    options.refused === true ||
    options.wasServing === true ||
    vault?.phase === "open" ||
    vault?.phase === "opening" ||
    boot?.phase === "active" ||
    staged?.phase === "open" ||
    staged?.phase === "opening";
  if (shouldDrop) {
    vault?.drop();
    boot?.drop();
  }
  const sessions = loginSessions.get(state);
  if (sessions?.open) ctx.waitUntil(sessions.sweep().catch(() => undefined));
  return false;
}

/** P2e: the vault's background step behind a request (open when due, an upload when due); never throws. */
function vaultTick(state: LaneProcessState, ctx: ExecutionContext): void {
  const serving = syncLeaseState(state, ctx);
  if (state.vault !== null) ctx.waitUntil(state.vault.tick(serving).catch(() => undefined));
  // P7: the instance's role, read on the same traffic (its listeners hold egress and sync the vault on a change).
  if (state.instanceRole !== null) ctx.waitUntil(state.instanceRole.tick().catch(() => undefined));
  // P4b: the boot box's copy upload when it is due, and the empty slot's staged vault.
  if (state.bootBox !== null) ctx.waitUntil(state.bootBox.tick(serving).catch(() => undefined));
}

/**
 * Own calls (docs/relay-changes-v2.md §6): the boot's `StackOpsService`, made on first use for a stack VM. Its round
 * rides on the traffic the config service's does (the relay's config polls, the credential intake); a token egress
 * refreshed rebuilds the document at once.
 */
const stackOpsServices = new WeakMap<LaneProcessState, StackOpsService>();

function stackOpsOf(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig): StackOpsService | null {
  const stack = state.stack;
  if (stack === null) return null;
  let ops = stackOpsServices.get(state);
  if (ops === undefined) {
    const settings = laneStackSettings(env, cfg);
    ops = new StackOpsService({
      relayId: stack.relayId,
      egress: env.EGRESS,
      // P2c-2: through the KMS lease's gate, as the config service reads the store: egress keeps up no account while
      // the lease does not serve.
      credentials: gatedStackCredentials(state.credentials, state.kmsLease),
      now: () => Date.now(),
      // Review 11-09: egress holds its own calls to the lease's end too (both wall-clock until and bounded TTL).
      ...(state.kmsLease === null ? {} : { leaseBound: () => state.kmsLease!.egressBound() }),
      pollMs: settings?.pollMs ?? 5_000,
      // A token egress hands over moves the document at once. P2e-2: with a vault, persist first (the family is on the
      // disk before egress or the container uses it, `StackOpsService` and `LaneVault.persistToken`).
      onRefreshed: () => stack.refresh(),
      ...(state.vault === null ? {} : { persist: state.vault }),
      // P7 (13.4): only the serving instance refreshes and signs in; egress holds while this VM is not it.
      // P7 (13.4, the final mark): and while a serving instance has not yet merged Gray's newest copy (`syncing`).
      ...(state.instanceRole === null ? {} : { hold: () => !(state.instanceRole?.serving ?? true) || state.vault?.syncing === true }),
      // Review 11-16: with a vault, no push from a state that is not the relay's (`stackOpsKeep`).
      ...(state.vault === null ? {} : { keep: () => stackOpsKeep(state, stack.relayId, Date.now()) }),
    });
    stackOpsServices.set(state, ops);
    // A change of role reaches egress at once, not at the next poll.
    state.instanceRole?.onChange(() => stackOpsRound(state, env, cfg, true));
  }
  return ops;
}

/**
 * Review 11-16 (`StackOpsKeep`): why egress's own-call set is kept as it is now on a VM with a vault, or null to push.
 * egress replaces the set whole, so a push from a store that does not hold the relay's accounts would drop every token
 * egress refreshed and the lane has not written yet. Read from state the boot already holds:
 * - the lease's gate: a refusal (`LaneVault.dropped`) or a pushed state that does not serve (ran out) is never kept: that
 *   push empties egress at once. No state pushed yet (`KmsLeaseGate.state` null) is `lease_unknown`.
 * - the vault: not `open` and not `dropped` is `vault_closed`: on a KMS-leased VM it waits in `awaiting_lease` until the
 *   first serving lease push, or in `closed` after an operational close/failed open until it reopens while the lease serves.
 * - the registry: the stack relay in `heldRelayIds()` (away from the snapshot; with a vault, held through any absence,
 *   `MutableRelayRegistry.trackStackRelay`) is `relay_away`. A definite end (`clearRelay`, back under another key) is no
 *   longer held, and its push empties egress.
 */
function stackOpsKeep(state: LaneProcessState, relayId: string, _now: number): StackOpsKeep | null {
  const vault = state.vault;
  const lease = state.kmsLease;
  if (vault === null) return null;
  if (vault.dropped || (lease !== null && lease.state !== null && !lease.serving())) return null;
  if (!vault.open) return "vault_closed";
  if (lease !== null && lease.state === null) return "lease_unknown";
  if (state.registry.heldRelayIds().includes(relayId)) return "relay_away";
  return null;
}

function stackOpsRound(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig, force = false): Promise<void> {
  const ops = stackOpsOf(state, env, cfg);
  const stack = state.stack;
  if (ops === null || stack === null) return Promise.resolve();
  const view = () => {
    const held = stack.healthView();
    return { metadata: held.metadata, excluded: held.excluded, absent: held.absent };
  };
  // Sign-in sessions whose person left are voided on the lane's own traffic too (30 s idle).
  const sweep = loginSessions.get(state)?.sweep() ?? Promise.resolve();
  const round = Promise.all([sweep, ops.round(view, force)]).then(async () => {
    // P7 (13.4, the final mark): a draining instance's last upload, once egress is idle under the hold.
    if (state.vault !== null && state.instanceRole?.retiring === true) await state.vault.finalMark(ops.idle());
  });
  return round.catch((thrown: unknown) => {
    emitStructuredLog({ level: "error", event: "lane_stack_ops_round_failed", code: thrown instanceof Error ? thrown.name : "error" }, { stream: "error" });
  });
}

/**
 * The login operation's sessions (docs/design/relay-sign-in-in-vm.md §4.2): made on first use for a stack VM with an
 * image. Pins go to the vault when the VM has one (D7), else they last for the boot.
 */
const loginSessions = new WeakMap<LaneProcessState, LaneLoginSessions>();

function loginSessionsOf(state: LaneProcessState, env: LaneGatewayEnv, cfg: GatewayConfig): LaneLoginSessions | null {
  const stack = state.stack;
  if (stack === null || stack.relayImage === null) return null;
  let sessions = loginSessions.get(state);
  if (sessions === undefined) {
    const credentials = gatedStackCredentials(state.credentials, state.kmsLease);
    sessions = new LaneLoginSessions({
      relayId: stack.relayId,
      egress: env.EGRESS,
      accounts: () => credentials.stackAccounts(stack.relayId, Date.now()),
      image: stack.relayImage,
      pins: state.vault ?? new MemoryLoginPins(),
      // P7 (13.4) / DP2-04: only the serving instance with a serving KMS lease signs in, as egress's hold and lease say.
      held: () =>
        (state.kmsLease !== null && !state.kmsLease.serving()) ||
        (state.instanceRole !== null && !(state.instanceRole.serving ?? true)) ||
        state.vault?.syncing === true,
      now: () => Date.now(),
      random: (length) => crypto.getRandomValues(new Uint8Array(length)),
    });
    loginSessions.set(state, sessions);
  }
  return sessions;
}

/**
 * `/v1/aci/relay-login…` (`login-session.ts`): the start (signed by the relay key, as `relay-debug`'s ask), then the
 * session's calls with its key. A VM outside the relay-stack layout, or the empty slot, has no sign-in.
 */
async function relayLogin(request: Request, env: LaneGatewayEnv, cfg: GatewayConfig, state: LaneProcessState, ctx: ExecutionContext, rest: string): Promise<Response> {
  syncLeaseState(state, ctx);
  const answer = (out: LoginAnswer): Response => {
    // A login call that passed its check (a signed start, a session's key) reads egress's tokens at once: a sign-in's
    // family waits on the lane's vault write (persist first). An unauthenticated call starts nothing.
    if (out.status < 300 && (state.kmsLease === null || state.kmsLease.serving())) {
      const ops = stackOpsOf(state, env, cfg);
      if (ops !== null) ctx.waitUntil(ops.tokensNow().catch(() => undefined));
    }
    return out.status === 204 ? new Response(null, { status: 204, headers: aciHeaders(state.keysetDigest) }) : aciJson(out.status, out.body, state.keysetDigest);
  };
  if (rest === "") {
    if (request.method !== "POST") return methodNotAllowed(state.keysetDigest, "POST");
    await primeRegistry(state, env, cfg);
    const sessions = loginSessionsOf(state, env, cfg);
    if (sessions === null) return aciJson(404, { error: { code: "login_unsupported", message: "this VM runs no relay image: it has nothing to sign in" } }, state.keysetDigest);
    const body = await readIntakeBody(request, cfg, state);
    if (!body.ok) return body.response;
    const read = await readSignedLoginStart(state, body.value, Date.now());
    if (!read.ok) return aciJson(read.refusal.status, { error: { code: read.refusal.code, message: read.refusal.detail } }, state.keysetDigest);
    return answer(await sessions.start(read.start));
  }
  const match = /^\/([^/]+)(?:\/(input|callback|cancel))?$/.exec(rest);
  if (match === null || !RELAY_LOGIN_SESSION_PATTERN.test(match[1] as string)) return answer(UNKNOWN_SESSION());
  const sessions = loginSessionsOf(state, env, cfg);
  if (sessions === null) return aciJson(404, { error: { code: "login_unsupported", message: "this VM runs no relay image: it has nothing to sign in" } }, state.keysetDigest);
  const id = match[1] as string;
  const key = request.headers.get(RELAY_LOGIN_KEY_HEADER) ?? "";
  if (!/^[0-9a-f]{64}$/.test(key)) return answer(UNKNOWN_SESSION());
  const action = match[2];
  if (action === undefined) {
    if (request.method === "GET") return answer(await sessions.view(id, key));
    if (request.method === "DELETE") return answer(await sessions.cancel(id, key));
    return methodNotAllowed(state.keysetDigest, "GET, DELETE");
  }
  if (request.method !== "POST") return methodNotAllowed(state.keysetDigest, "POST");
  // `POST …/cancel` is the DELETE for a client whose transport sends GET and POST only (gray-assistant's pinned fetch).
  if (action === "cancel") return answer(await sessions.cancel(id, key));
  const body = await readIntakeBody(request, cfg, state);
  if (!body.ok) return body.response;
  if (action === "input") {
    const text = readLoginInput(body.value);
    if (text === null) return aciJson(400, { error: { code: "invalid_input", message: "the input is one line of printable text, at most 4096 bytes" } }, state.keysetDigest);
    return answer(await sessions.input(id, key, text));
  }
  const callback = readLoginCallback(body.value);
  if (callback === null) return aciJson(400, { error: { code: "invalid_callback", message: "the callback is {method, path, query} of the browser's request" } }, state.keysetDigest);
  return answer(await sessions.callback(id, key, callback));
}

/**
 * `POST /v1/aci/relay-debug` (docs/design/relay-debug-sharing.md §6): gray-relay's signed ask for a record a customer
 * authorized, through the entry's tunnel on the attested TLS session; answered sealed to the ask's reply key. A lane
 * outside the relay-stack layout, or a stack VM whose boot measured no relay key it could read, has no such records.
 */
async function relayDebug(request: Request, env: LaneGatewayEnv, cfg: GatewayConfig, state: LaneProcessState, ctx: ExecutionContext): Promise<Response> {
  if (request.method !== "POST") return methodNotAllowed(state.keysetDigest, "POST");
  const store = stackDebugOf(state, env, cfg);
  if (store === null || store.relayKey === null) return aciJson(404, { error: { code: "debug_unsupported", message: "this VM holds no debug records" } }, state.keysetDigest);
  const body = await readIntakeBody(request, cfg, state);
  if (!body.ok) return body.response;
  const answered = await answerRelayDebug(store, body.value, state.now());
  ctx.waitUntil(store.report());
  return aciJson(answered.status, answered.body, state.keysetDigest);
}

/** `POST /v1/aci/relay-policy/bundle`: one signed policy bundle. */
async function policyBundle(request: Request, env: LaneGatewayEnv, cfg: GatewayConfig, state: LaneProcessState): Promise<Response> {
  if (request.method !== "POST") return methodNotAllowed(state.keysetDigest, "POST");
  await primeRegistry(state, env, cfg);
  const body = await readIntakeBody(request, cfg, state);
  if (!body.ok) return body.response;
  const accepted = await intakePolicyBundle(state, body.value);
  if (!accepted.ok) return aciJson(accepted.refusal.status, { error: { code: accepted.refusal.code, message: accepted.refusal.detail } }, state.keysetDigest);
  return aciJson(200, { version: accepted.version, module_sha256: accepted.moduleSha256 }, state.keysetDigest);
}

/** `GET /v1/aci/relay-policy/{relay_id}`: the accepted bundle's metadata and template texts (M22). */
function policyRegistry(request: Request, state: LaneProcessState, relayId: string): Response {
  if (request.method !== "GET") return methodNotAllowed(state.keysetDigest, "GET");
  const document = policyRegistryDocument(state, relayId);
  if (document === null) return aciJson(404, { error: { code: "unknown_relay_policy", message: "No accepted policy for this relay." } }, state.keysetDigest);
  return aciJson(200, document, state.keysetDigest);
}

/**
 * Reads an intake body within the cap, as a stream: `readBody` counts the bytes while it pulls, so an
 * unauthenticated chunked body (no content-length, the normal HTTP/2/3 form) stops at the cap instead
 * of buffering without bound (entry-3). The lane passes no spool — it keeps no intake body and never
 * starts an R2 spool — and `limit`, `parseMax` and `rawMax` are one number, so the body is tier A. A
 * 413 is `body_too_large`, every other read refusal is `invalid_body`; a body that is not UTF-8 or not
 * JSON is `invalid_body` too.
 */
async function readIntakeBody(request: Request, cfg: GatewayConfig, state: LaneProcessState): Promise<{ readonly ok: true; readonly value: ReturnType<typeof parseSerde> } | { readonly ok: false; readonly response: Response }> {
  const refusal = (status: number, code: string, message: string): { readonly ok: false; readonly response: Response } => ({
    ok: false,
    response: aciJson(status, { error: { code, message } }, state.keysetDigest),
  });
  const read = await readBody(
    request,
    // The protocol names the refusal text `readBody` would render; this route renders its own closed
    // body instead, so any protocol would do — this is the one the lane's other limit is stated for. A sender that stops
    // for BODY_IDLE_MS between bytes is cut there, as on every other body the entry reads, not at REQUEST_BODY_MS.
    { protocol: "anthropic_messages", limit: INTAKE_MAX_BYTES, parseMax: INTAKE_MAX_BYTES, rawMax: INTAKE_MAX_BYTES, waitMs: cfg.requestBodyMs, idleMs: bodyIdleMs(cfg.requestBodyMs) },
    undefined,
  );
  if (!read.ok) {
    if (read.error.status === 413) return refusal(413, "body_too_large", "the intake body is over the cap");
    if (read.error.status === 415) return refusal(415, "unsupported_content_encoding", "unsupported Content-Encoding");
    return refusal(400, "invalid_body", "the body could not be read");
  }
  if (read.body.tier === "C") return refusal(400, "invalid_body", "the body could not be read");
  let text: string;
  try {
    // Fatal: a body that is not UTF-8 is a refusal, never a replacement-character parse (JSON must be
    // UTF-8, and a lossy decode could accept two different bodies as the same document).
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(read.body.bytes);
  } catch {
    return refusal(400, "invalid_body", "the body is not UTF-8");
  }
  const parsed = readJsonBody(text, INTAKE_MAX_BYTES);
  return parsed.ok ? { ok: true, value: parsed.value } : refusal(parsed.refusal.status, parsed.refusal.code, parsed.refusal.detail);
}

function methodNotAllowed(keysetDigest: string, allow: string): Response {
  return aciJson(405, { error: "METHOD_NOT_ALLOWED" }, keysetDigest, { allow });
}

export { refusalBody };

/**
 * The relay config listener's paths (S28, §8, S21.2), the credentials apart from the document (relay standard
 * v1.7 §1), and the optional cooling view (S40, standard v1.5).
 */
export const RELAY_CONFIG_PATH = "/v1/relay/config";
export const RELAY_CONFIG_VERSION_PATH = "/v1/relay/config/version";
export const RELAY_CONFIG_CREDENTIALS_PATH = "/v1/relay/config/credentials";
export const RELAY_CONFIG_COOLING_PATH = "/v1/relay/config/cooling";
const RELAY_CONFIG_PATHS: ReadonlySet<string> = new Set([RELAY_CONFIG_PATH, RELAY_CONFIG_VERSION_PATH, RELAY_CONFIG_CREDENTIALS_PATH, RELAY_CONFIG_COOLING_PATH]);

/** The listener's one 404: every method and path but its GETs. */
function relayNotFound(): Response {
  return new Response('{"error":"not_found"}', { status: 404, headers: { "content-type": "application/json", "cache-control": "no-store" } });
}

/** The listener's one 503: the lane cannot serve the config now (its boot, its configuration or its document). */
function relayUnavailable(): Response {
  return new Response('{"error":"stack_config_unavailable"}', { status: 503, headers: { "content-type": "application/json", "cache-control": "no-store" } });
}

/**
 * The relay config listener (S28): the named entrypoint the relay-stack layout's second socket binds,
 * on lane's relay_in address only (10.231.10.2:8081, deploy/tee/workerd/config.capnp). It serves
 * `GET /v1/relay/config`, `GET /v1/relay/config/version`, `GET /v1/relay/config/credentials` (§8, relay standard
 * v1.7 §1, `stack-service.ts`) and `GET /v1/relay/config/cooling` (S40, `stack-health.ts`) and nothing else:
 * every other method or path is the same 404, and no route of the 443 entry (generation, intake, the
 * ACI routes) is reachable from here. It asks for no credential: only the relay's container and the
 * entry are on relay_in (S21.2). Its answers carry no ACI header and no CORS: it is not a client route.
 *
 * It shares the boot with the 443 entry (one isolate, one `booted`), so the document it serves is
 * built from the same credential store the intake fills. A boot that fails, a deployed lane missing a
 * binding, or a lane outside the stack layout answers as the 443 entry would refuse it: 503, or 404
 * when there is no stack at all.
 */
export const relayConfig = {
  async fetch(request: Request, env: LaneGatewayEnv, ctx: ExecutionContext): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (request.method !== "GET" || !RELAY_CONFIG_PATHS.has(path)) return relayNotFound();
    let state: LaneProcessState;
    let cfg: GatewayConfig;
    try {
      cfg = laneGatewayConfig(env);
      const deployed = cfg.deployEnv !== "local";
      const identityRead = readLaneIdentity(env, deployed);
      if (identityRead.identity === null) throw new LaneBootError(identityRead.problems);
      state = await boot(env, cfg);
      if (deployed && [...identityRead.missing, ...missingLaneBindings(env)].length > 0) return relayUnavailable();
      // M15: the relay's config polls (every LANE_STACK_POLL_MS) keep a stack VM's snapshot and relay registry current
      // while it runs (`warmLane` skips `endpoint.warm` on stack VMs because only entries acquire endpoint permits).
      warmLane(state, env, cfg, ctx);
      // P2e: the same polls open the vault when it is due and retry an upload Gray has not taken.
      vaultTick(state, ctx);
      // docs/design/relay-outbound-only.md §3.2, §3.3: an outbound stack VM gets no request on its 443 until its
      // peerlink has dialed an entry, so the relay's config polls drive the entry link as every fetch does; without
      // them the VM would wait for a request that only the link can let in.
      const entryLink = entryLinkOf(state, env, cfg);
      if (entryLink !== null) ctx.waitUntil(entryLink.maintain());
      // docs/design/relay-debug-sharing.md §7: a debug share's report that failed goes again with the polls.
      const debug = stackDebugOf(state, env, cfg);
      if (debug !== null) ctx.waitUntil(debug.report());
    } catch (thrown) {
      // The boot's own log line (binding names and the reason, never a value); the relay sees the fixed 503.
      bootFailure(thrown);
      return relayUnavailable();
    }
    const stack = state.stack;
    if (stack === null) return relayNotFound();
    // Observe the local partner relay's advertised body ceiling on config polls before customer traffic arrives.
    state.observeRelayMaxBodyBytes(request.headers.get(RELAY_MAX_BODY_BYTES_HEADER));
    // Own calls (§6): the same polls carry the round that gives egress its upkeep set and takes its refreshed tokens.
    // Run after config polls (`serveVersion`'s refresh / `serveConfig`) so a 404/409 transition empties egress at once.
    if (path === RELAY_CONFIG_VERSION_PATH) {
      const ops = () => stackOpsRound(state, env, cfg);
      return stack.serveVersion({ waitUntil: (promise) => ctx.waitUntil(promise.then(ops, ops)) });
    }
    // S40: egress's enforced entries as they are; it never changes `version`, and the read refreshes nothing.
    if (path === RELAY_CONFIG_COOLING_PATH) {
      ctx.waitUntil(stackOpsRound(state, env, cfg));
      return stack.serveCooling();
    }
    try {
      return await (path === RELAY_CONFIG_CREDENTIALS_PATH ? stack.serveCredentials() : stack.serveConfig());
    } catch (thrown) {
      emitStructuredLog({ level: "error", event: "lane_stack_config_failed", code: thrown instanceof Error ? thrown.name : "error" }, { stream: "error" });
      return relayUnavailable();
    } finally {
      ctx.waitUntil(stackOpsRound(state, env, cfg));
    }
  },
} satisfies ExportedHandler<LaneGatewayEnv>;

/**
 * P2c-2 (docs/design/relay-no-always-on-host.md H9, `kms-lease.ts`): the KMS lease listener, the named entrypoint the
 * supervisor's lease socket binds (deploy/tee/workerd/config.capnp's KMS_LEASE_SOCKETS fragment: a unix socket on the
 * lane container's own tmpfs, rendered only for a boot that keeps a lease). It takes `PUT /v1/lane/kms-lease`, the
 * lease's state as the supervisor pushes it (deploy/tee/bin/kms-lease.mjs `startKmsLease`), and answers 204; every other
 * method or path is 404, and so is a push to a boot without a lease. When the push changes what the gate answers, the
 * relay's document is rebuilt and egress's account table and own-call accounts are pushed at once (a refusal empties
 * them; serving again brings them back), behind the answer. The push is the request that drives this: workerd runs
 * nothing between requests, so a lease that ends with no other traffic still reaches egress.
 */
export const kmsLease = {
  async fetch(request: Request, env: LaneGatewayEnv, ctx: ExecutionContext): Promise<Response> {
    const path = new URL(request.url).pathname;
    if (request.method !== "PUT" || path !== KMS_LEASE_PATH) return leaseAnswer(404, "not_found");
    let state: LaneProcessState;
    let cfg: GatewayConfig;
    try {
      cfg = laneGatewayConfig(env);
      const identityRead = readLaneIdentity(env, cfg.deployEnv !== "local");
      if (identityRead.identity === null) throw new LaneBootError(identityRead.problems);
      state = await boot(env, cfg);
    } catch (thrown) {
      // The boot's own log line (binding names and the reason, never a value); the supervisor pushes again.
      bootFailure(thrown);
      return leaseAnswer(503, "lane_unavailable");
    }
    const gate = state.kmsLease;
    if (gate === null) return leaseAnswer(404, "not_found");
    const text = await boundedText(request, KMS_LEASE_PUSH_MAX_BYTES);
    const push = text === null ? null : kmsLeasePushOf(text);
    if (push === null) return leaseAnswer(400, "invalid_body");
    const was = gate.serving();
    const updated = gate.update(push);
    const serving = syncLeaseState(state, ctx, { refused: push.refused_reason !== null, wasServing: was });
    if (updated || was !== serving) {
      // The lease's state only: no key, no account, no credential (the reason is the KMS's, cut by the supervisor).
      emitStructuredLog(
        {
          level: serving ? "info" : "warn",
          event: "lane_kms_lease",
          serving,
          was_serving: was,
          lease_until_ms: push.lease_until_ms,
          ...(push.lease_ttl_ms === undefined ? {} : { lease_ttl_ms: push.lease_ttl_ms }),
          last_outcome: push.last_outcome,
          refused_reason: push.refused_reason,
          ...(push.last_error === undefined ? {} : { last_error: push.last_error }),
        },
        { stream: "log" },
      );
      if (isUnclassifiedKmsLeaseDenial(push)) {
        const relayId = state.stack?.relayId ?? null;
        emitStructuredLog(
          {
            level: "alert",
            event: "lane_kms_lease_unclassified_denial",
            alert_key: `lane_kms_lease_unclassified_denial:${relayId ?? "lane"}`,
            relay_id: relayId,
            serving,
            last_outcome: push.last_outcome,
            last_error: push.last_error,
          },
          { stream: "error" },
        );
      }
      const stack = state.stack;
      // A lease that stopped serving empties egress's request table and own-call set at once, side by side: the table
      // push asks the bridge nothing first (a bridge that is slow or down must not hold it). New requests already plan on
      // no config (`gatedStackConfig`). Serving again rebuilds from the bridge's metadata, then the own-call set.
      if (stack !== null) {
        ctx.waitUntil(serving ? stack.refresh().then(() => stackOpsRound(state, env, cfg, true)) : Promise.all([stack.refresh(false), stackOpsRound(state, env, cfg, true)]));
      }
    }
    vaultTick(state, ctx);
    return new Response(null, { status: 204, headers: { "cache-control": "no-store" } });
  },
} satisfies ExportedHandler<LaneGatewayEnv>;

/**
 * Dedicated plain-HTTP liveness entrypoint served over the container-local Unix socket
 * (`unix:/run/lane/liveness.sock` in `deploy/tee/workerd/config.capnp`). Runs in the same `lane`
 * V8 isolate as the default entrypoint so an isolate event-loop spin or wedge stops it from
 * answering, while answering immediately before `boot()` with zero I/O so slow boots, WASM
 * calibration, or upstream/bridge stalls never trigger a false watchdog restart.
 */
export const liveness = {
  fetch(request: Request): Response {
    if (request.method !== "GET") return new Response(null, { status: 405, headers: { "cache-control": "no-store" } });
    const { pathname } = new URL(request.url);
    if (pathname !== "/livez") return new Response(null, { status: 404, headers: { "cache-control": "no-store" } });
    return new Response("ok\n", { status: 200, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } });
  },
} satisfies ExportedHandler<LaneGatewayEnv>;

/** The lease listener's answers other than 204: a closed code, never a value. */
function leaseAnswer(status: number, code: string): Response {
  return new Response(toJsonString({ error: code }), { status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
}

/** A request's body as UTF-8 text when it is at most `max` bytes, else null (the read stops at the cap). */
async function boundedText(request: Request, max: number): Promise<string | null> {
  const reader = request.body?.getReader();
  if (reader === undefined) return "";
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, at);
    at += chunk.byteLength;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes);
  } catch {
    return null;
  }
}
