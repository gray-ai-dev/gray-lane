import {
  ENTRY_ROUTE_DENY_SUFFIXES,
  endpointRouteKey,
  endpointRoutePath,
  endpointRouteTarget,
} from "@gray/snapshot";
import { sha256BareHex, utf8Bytes } from "@gray/attest";
import { get, isObject, parseSerde, readSerdeBytes, toJsonString, type Json } from "@gray/json";
import {
  attestedUpstreamTrustAnchor,
  c8sUpstreamAnchors,
  readReleaseListText,
  type AttestedUpstreamAnchor,
  type C8sUpstreamAnchor,
  type PeerReleaseList,
  type QuoteVerifier,
} from "@gray/lane-verify";
import {
  C8S_ATTEST_LB_VERSION,
  C8S_LIMITS,
  verifyC8sAttestation,
  type C8sChainFloor,
  type C8sTrustAnchorSet,
  type VerifiedC8sSessionFacts,
} from "@gray/lane-verify/c8s";
import {
  ATTESTED_SESSION_VERSION,
  LANE_BACKGROUND_CALL_MS,
  computeAttestedSessionId,
  serializeAttestedSession,
  type AttestedFloorAdvanceAnswer,
  type AttestedFloorAdvanceRequest,
  type AttestedFloorReadAnswer,
  type AttestedSessionDocument,
  type SessionPutOutcome,
} from "@gray/lane-wire";
import type { Collateral } from "@gray/lane-verify/dcap-offline";
import type { RouteRecord } from "../snapshot.ts";
import { CACHE_SCOPE_ALERT_THROTTLE_MS } from "./cache-scope-alert-throttle.ts";
import { ROUTE_REFUSAL_MAX_BYTES } from "./endpoint-routes.ts";
import { LaneFetchRefusal } from "./fetch-refusal.ts";
import { ATTESTED_LEAF_HEADER, EGRESS_OWN_HEADER } from "./hooks.ts";
import type { PreparedAttestedAttempt } from "./types.ts";

export { ATTESTED_LEAF_HEADER };
export type { PreparedAttestedAttempt };

/**
 * Single-owner entry-side registry for C8s attested external upstreams (`c8s/attest-lb/v1`,
 * `c8s-session/1`).
 *
 * Responsibilities:
 * - Loads and verifies `attested_upstreams` trust anchors from the environment's signed default
 *   release list, enforcing fail-closed retirement (`retire_after`) and cross-anchor host
 *   collision exclusion while keeping every anchor host excluded from unpinned `/route/<id>`.
 * - Refreshes cluster attestations exclusively through egress's unpooled, header-free
 *   `/attested/attest/<host>/...` route, verifies full `c8s/attest-lb/v1` chains and Intel TDX
 *   quotes via `@gray/lane-verify/c8s`, and advances the durable cross-replica log floor via
 *   `attested.floor_advance` STRICTLY BEFORE installing any TLS leaf pin in egress.
 * - Latches equivocation quarantine locally, strips stale/quarantined pins from egress, handles
 *   honest stale-replica `behind` races without quarantining, persists `c8s-session/1` documents
 *   via `sessions.put` before returning a `sessionId`, and serves leaf-pinned fetches through
 *   egress's `/attested/<id>/<path>` route.
 */

export const ATTESTED_PINS_CONTROL_URL = "http://egress/v1/attested/pins";
export const ATTESTED_ORIGIN = "http://attested.gray.invalid";
export const ATTESTED_PIN_MAX_TTL_SECONDS = 3600;
export const ATTESTED_PIN_SKEW_MARGIN_SECONDS = 60;
export const ATTESTED_MAX_PINS = 1024;
export const ATTESTED_ATTEST_MAX_BYTES = 8 * 1024 * 1024;
export const ATTESTED_REFRESH_BACKOFF_MS = 10_000;
/**
 * The longest pause after the same refusal of the same log under the same anchor: each repeat doubles the pause from
 * ATTESTED_REFRESH_BACKOFF_MS. A changed log, a changed anchor (a new release list) or a refusal of another kind starts
 * again at ATTESTED_REFRESH_BACKOFF_MS; a fetch that failed never grows the pause.
 */
export const ATTESTED_REFRESH_REPEAT_MAX_MS = 10 * 60_000;
/** How much of the verifier's detail a refresh failure line carries. */
export const ATTESTED_REFRESH_DETAIL_MAX = 200;
export const ATTESTED_REFUSED_BACKOFF_MS = 60_000;
export const ATTESTED_SESSION_CACHE_MAX = 512;
export { CACHE_SCOPE_ALERT_THROTTLE_MS };

export const ATTESTED_VERSION_HEADER = "x-gray-attested-version";
export const ATTESTED_PUSH_HEADER = "x-gray-attested-push";
export const ATTEST_EGRESS_REFUSED_CODE = "attest_egress_refused";

const B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const REFRESH_FLIGHT_CALLS = 8;

/** Signed release-list and DCAP quote verifier seam (structurally satisfied by `BridgePeerVerifier`). */
export interface AttestedReleaseVerifier {
  list(): Promise<PeerReleaseList | null>;
  reread?(verified?: PeerReleaseList): Promise<PeerReleaseList | null>;
  /** `onCollateral`, when given, is told the Intel collateral each quote is checked with (the fides registry keeps it). */
  quoteVerifier(onCollateral?: (collateral: Collateral) => void): { readonly verifier: QuoteVerifier; readonly unavailable: () => boolean };
}

/** Lane-bridge attested floor and session-persistence seam (structurally satisfied by `RemoteAttestedBridge`). */
export interface AttestedBridgeClient {
  floorAdvance(req: AttestedFloorAdvanceRequest, timeoutMs?: number): Promise<AttestedFloorAdvanceAnswer>;
  floorRead(genesis: string, timeoutMs?: number): Promise<AttestedFloorReadAnswer>;
  sessionsPut(
    sessionId: string,
    document: string,
    timeoutMs?: number,
  ): Promise<{ readonly outcome: SessionPutOutcome; readonly sessionId: string }>;
}

export interface AttestedUpstreamRegistryDeps {
  readonly egress: (input: string, init: RequestInit) => Promise<Response>;
  readonly verifier: AttestedReleaseVerifier;
  readonly bridge: AttestedBridgeClient;
  readonly clock: () => number;
  readonly log: (line: Record<string, unknown>) => void;
  readonly randomBytes?: (length: number) => Uint8Array;
  readonly onAnchorsVerified?: (hosts: ReadonlySet<string>) => void;
  readonly onExcludedHostsChange?: (hosts: ReadonlySet<string>) => void;
  readonly callMs?: number;
}

export interface AttestedUpstreamSummary {
  readonly anchors: number;
  readonly endpoints: number;
  readonly verified: number;
  readonly quarantined: number;
  readonly pushed: boolean;
}

export interface VerifiedAttestedCluster {
  readonly anchor: C8sUpstreamAnchor;
  readonly host: string;
  readonly facts: VerifiedC8sSessionFacts;
  readonly verifiedAtMs: number;
  readonly pinNotAfterSec: number;
  readonly validFromMs: number;
  readonly validUntilMs: number;
}

export interface AnchorHostIndex {
  readonly activeByHost: Map<string, C8sUpstreamAnchor>;
  readonly allAnchorHosts: Set<string>;
  readonly collidedHosts: Set<string>;
  readonly retiredHosts: Set<string>;
}

export interface AttestedPinRow {
  readonly id: string;
  readonly host: string;
  readonly path_prefix: string;
  readonly leaf_sha256: string;
  readonly route_digest: string;
  readonly allowlist_digest?: string;
  readonly not_after: number;
}

interface AttestedEndpointRow {
  readonly endpointId: string;
  readonly generation: number;
  readonly key: string;
  readonly host: string;
  readonly pathPrefix: string;
}

interface PushedPinMeta {
  readonly genesis: string;
  readonly leafSha256: string;
  readonly routeDigest: string;
  readonly allowlistDigest: string | null;
  readonly notAfterSec: number;
}

interface Running<T> {
  done: Promise<T>;
  until: number;
}

/** Encodes a strictly 32-byte nonce into its 43-character unpadded base64url string. */
export function encodeNonceBase64Url(bytes: Uint8Array): string {
  if (bytes.byteLength !== 32) {
    throw new RangeError(`attested nonce must be exactly 32 bytes, got ${bytes.byteLength}`);
  }
  let out = "";
  for (let i = 0; i < 30; i += 3) {
    const b0 = bytes[i]!;
    const b1 = bytes[i + 1]!;
    const b2 = bytes[i + 2]!;
    out +=
      B64URL_ALPHABET[b0 >>> 2]! +
      B64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >>> 4)]! +
      B64URL_ALPHABET[((b1 & 0x0f) << 2) | (b2 >>> 6)]! +
      B64URL_ALPHABET[b2 & 0x3f]!;
  }
  const b30 = bytes[30]!;
  const b31 = bytes[31]!;
  out +=
    B64URL_ALPHABET[b30 >>> 2]! +
    B64URL_ALPHABET[((b30 & 0x03) << 4) | (b31 >>> 4)]! +
    B64URL_ALPHABET[(b31 & 0x0f) << 2]!;
  return out;
}

/**
 * Extracts `entries[0]` (`{ body, sig }`) from page 0 of `/.well-known/c8s/log` using strict
 * `@gray/json` parsing and returns its canonical `{"body":...,"sig":...}` JSON text, preserving
 * exact signed base64 `body` and `sig` strings. Returns `null` on malformed input.
 */
export function extractGenesisEntryJson(page0Bytes: Uint8Array): string | null {
  if (page0Bytes.byteLength === 0 || page0Bytes.byteLength > C8S_LIMITS.MAX_LOG_PAGE_BYTES) {
    return null;
  }
  let serde: ReturnType<typeof readSerdeBytes>;
  try {
    serde = readSerdeBytes(page0Bytes);
  } catch {
    return null;
  }
  if (serde.duplicateKeys || !isObject(serde.value)) return null;
  const entries = get(serde.value, "entries");
  if (!Array.isArray(entries) || entries.length === 0) return null;
  const first = entries[0];
  if (!isObject(first) || Object.keys(first).length !== 2) return null;
  const body = get(first, "body");
  const sig = get(first, "sig");
  if (typeof body !== "string" || body.length === 0 || typeof sig !== "string" || sig.length === 0) {
    return null;
  }
  return JSON.stringify({ body, sig });
}

/**
 * Indexes `attested_upstreams` trust anchors by lowercase DNS host, failing closed on both
 * cross-anchor duplicate `trusted_hosts` (`collidedHosts`) and retired anchors (`retire_after <= nowSec`).
 * Collided and retired hosts are omitted from `activeByHost` while remaining in `allAnchorHosts`
 * so unpinned `/route/<id>` never forwards to them.
 */
export function buildAnchorHostIndex(
  anchors: readonly AttestedUpstreamAnchor[],
  nowSec: number,
): AnchorHostIndex {
  const activeByHost = new Map<string, C8sUpstreamAnchor>();
  const allAnchorHosts = new Set<string>();
  const collidedHosts = new Set<string>();
  const retiredHosts = new Set<string>();
  const ownerByHost = new Map<string, string>();
  const nowBig = Number.isFinite(nowSec) && nowSec >= 0 ? BigInt(Math.floor(nowSec)) : null;

  for (const anchor of anchors) {
    const retired =
      anchor.retire_after !== undefined &&
      anchor.retire_after !== null &&
      (nowBig === null || nowBig >= anchor.retire_after);
    const seenInAnchor = new Set<string>();
    for (const rawHost of anchor.trusted_hosts) {
      const host = rawHost.trim().toLowerCase();
      if (host === "" || seenInAnchor.has(host)) continue;
      seenInAnchor.add(host);
      allAnchorHosts.add(host);
      if (retired) retiredHosts.add(host);
      const prevOwner = ownerByHost.get(host);
      if (prevOwner !== undefined) {
        collidedHosts.add(host);
        activeByHost.delete(host);
        continue;
      }
      ownerByHost.set(host, anchor.id);
      // A host of another protocol is kept off the plain routes, and has no active anchor here: this registry cannot
      // attest it, so an endpoint on it stays unverified.
      if (!retired && !collidedHosts.has(host) && anchor.protocol === C8S_ATTEST_LB_VERSION) {
        activeByHost.set(host, anchor);
      }
    }
  }
  for (const host of collidedHosts) activeByHost.delete(host);
  for (const host of retiredHosts) activeByHost.delete(host);
  return { activeByHost, allAnchorHosts, collidedHosts, retiredHosts };
}

/**
 * Computes the egress pin `not_after` Unix seconds, clamped to at most
 * `nowSec + ATTESTED_PIN_MAX_TTL_SECONDS - ATTESTED_PIN_SKEW_MARGIN_SECONDS` (3540 s) so clock
 * skew never trips egress's 3600 s ceiling. Returns `null` if the resulting pin is already expired.
 */
export function clampPinNotAfterSec(factsValidUntilMs: number, nowMs: number): number | null {
  if (!Number.isFinite(factsValidUntilMs) || !Number.isFinite(nowMs) || nowMs < 0) return null;
  const nowSec = Math.floor(nowMs / 1000);
  const factsSec = Math.floor(factsValidUntilMs / 1000);
  const maxPinSec = nowSec + ATTESTED_PIN_MAX_TTL_SECONDS - ATTESTED_PIN_SKEW_MARGIN_SECONDS;
  const clamped = Math.min(factsSec, maxPinSec);
  if (!Number.isSafeInteger(clamped) || clamped <= nowSec) return null;
  return clamped;
}

export class AttestedUpstreamRegistry {
  readonly #deps: AttestedUpstreamRegistryDeps;
  readonly #callMs: number;
  readonly #randomBytes: (length: number) => Uint8Array;
  readonly #epoch: number;

  #push = 0;
  #lastAcceptedPush = 0;
  #version = -1;
  #endpointRows = new Map<string, AttestedEndpointRow>();

  #anchorsLoaded = false;
  #anchorSyncBackoffUntil = 0;
  #syncingAnchors: Promise<void> | null = null;
  #listed: readonly AttestedUpstreamAnchor[] = [];
  #anchors: readonly C8sUpstreamAnchor[] = [];
  #activeByHost = new Map<string, C8sUpstreamAnchor>();
  #allAnchorHosts = new Set<string>();
  #collidedHosts = new Set<string>();
  #retiredHosts = new Set<string>();

  readonly #verified = new Map<string, VerifiedAttestedCluster>();
  readonly #floors = new Map<string, C8sChainFloor>();
  readonly #quarantined = new Set<string>();
  readonly #quarantineRecheckAt = new Map<string, number>();
  readonly #refreshBackoff = new Map<string, number>();
  /** The last refusal of each anchor's log by the verifier, and how many times in a row it came the same. */
  readonly #refusedAgain = new Map<string, { readonly key: string; readonly times: number }>();
  readonly #refreshing = new Map<string, Running<void>>();

  #changes = 0;
  #pushedChanges = 0;
  #pushedAt = 0;
  #pushedUntil = 0;
  #refusedUntil = 0;
  #pushing: Running<boolean> | null = null;
  #pushedPins = new Map<string, PushedPinMeta>();

  readonly #persistedSessions = new Set<string>();
  readonly #persistingSessions = new Map<string, Running<string | null>>();
  readonly #cacheScopeMismatchAlertedAt = new Map<string, number>();

  constructor(deps: AttestedUpstreamRegistryDeps) {
    this.#deps = deps;
    this.#callMs = deps.callMs ?? LANE_BACKGROUND_CALL_MS;
    this.#randomBytes = deps.randomBytes ?? ((length) => crypto.getRandomValues(new Uint8Array(length)));
    this.#epoch = Math.max(1, Math.trunc(deps.clock()));
  }

  /** Updates tracked snapshot endpoint rows; marks the egress pin table dirty if attested endpoints changed. */
  sync(
    version: number,
    routes: readonly { readonly endpointId: string; readonly generation: number; readonly baseUrl: string }[],
  ): void {
    if (version <= this.#version) return;
    this.#version = version;
    const nextRows = new Map<string, AttestedEndpointRow>();
    for (const route of routes) {
      if (nextRows.has(route.endpointId)) continue;
      const target = endpointRouteTarget(route.baseUrl, ENTRY_ROUTE_DENY_SUFFIXES);
      if (target === null) continue;
      nextRows.set(route.endpointId, {
        endpointId: route.endpointId,
        generation: route.generation,
        key: endpointRouteKey(route.endpointId),
        host: target.host,
        pathPrefix: target.pathPrefix,
      });
    }
    const attestedChanged = this.#attestedRowsDiffer(this.#endpointRows, nextRows);
    this.#endpointRows = nextRows;
    if (attestedChanged) this.#changes += 1;
  }

  /** Whether the signed `"default"` release list has been verified at least once since boot. */
  anchorsLoaded(): boolean {
    return this.#anchorsLoaded;
  }

  /**
   * Ensures the signed `"default"` release list has been verified at least once before cold-boot
   * routing or endpoint dispatch, bounded by `budgetMs` and backed off briefly on bridge failure.
   */
  async ensureAnchorsLoaded(budgetMs: number): Promise<boolean> {
    if (this.#anchorsLoaded) return true;
    const nowMs = this.#deps.clock();
    if (nowMs < this.#anchorSyncBackoffUntil || budgetMs <= 0) return false;
    await raceWithBudget(this.syncAnchors(), budgetMs, undefined);
    return this.#anchorsLoaded;
  }

  /** Loads and cryptographically verifies `"default"` release-list `attested_upstreams` trust anchors. */
  async syncAnchors(): Promise<void> {
    if (this.#syncingAnchors !== null) {
      await this.#syncingAnchors;
      return;
    }
    const work = this.#runSyncAnchors();
    this.#syncingAnchors = work;
    try {
      await work;
    } finally {
      if (this.#syncingAnchors === work) this.#syncingAnchors = null;
    }
  }

  async #runSyncAnchors(): Promise<void> {
    let list: PeerReleaseList | null = null;
    try {
      list = await this.#deps.verifier.list();
    } catch {
      this.#anchorSyncBackoffUntil = this.#deps.clock() + ATTESTED_REFRESH_BACKOFF_MS;
      this.#deps.log({ level: "warn", event: "attested_anchors_unavailable" });
      this.#applyAnchors(this.#listed, this.#deps.clock());
      return;
    }
    if (list === null) {
      this.#anchorSyncBackoffUntil = this.#deps.clock() + ATTESTED_REFRESH_BACKOFF_MS;
      this.#deps.log({ level: "warn", event: "attested_anchors_unavailable" });
      this.#applyAnchors(this.#listed, this.#deps.clock());
      return;
    }
    const readAt = (candidate: PeerReleaseList) =>
      readReleaseListText(candidate.text, {
        publicKey: candidate.publicKey,
        now: Math.floor(this.#deps.clock() / 1000),
        ...(candidate.freshness === undefined ? {} : { freshness: candidate.freshness }),
        requireSignature: true,
      });

    let verified = await readAt(list);
    if (!verified.ok && (verified.code === "stale" || verified.code === "expired") && this.#deps.verifier.reread !== undefined) {
      try {
        const fresh = await this.#deps.verifier.reread(list);
        if (fresh !== null) verified = await readAt(fresh);
      } catch {
        // Keep prior failure outcome.
      }
    }
    if (!verified.ok) {
      this.#anchorSyncBackoffUntil = this.#deps.clock() + ATTESTED_REFRESH_BACKOFF_MS;
      this.#deps.log({ level: "warn", event: "attested_anchors_invalid", code: verified.code });
      this.#applyAnchors(this.#listed, this.#deps.clock());
      return;
    }
    this.#anchorsLoaded = true;
    this.#anchorSyncBackoffUntil = 0;
    this.#applyAnchors(verified.list.attestedUpstreams, this.#deps.clock());
    this.#deps.onAnchorsVerified?.(new Set(this.#allAnchorHosts));
  }

  /** Whether any signed `attested_upstreams` anchor hosts are currently configured. */
  hasAttestedAnchors(): boolean {
    return this.#allAnchorHosts.size > 0;
  }

  /** Whether `route` targets any host declared by a signed `attested_upstreams` anchor (including collided/retired). */
  isAttestedRoute(route: Pick<RouteRecord, "auth" | "baseUrl">): boolean {
    if (route.auth === "lane_relay") return false;
    const target = endpointRouteTarget(route.baseUrl, ENTRY_ROUTE_DENY_SUFFIXES);
    return target !== null && this.#allAnchorHosts.has(target.host);
  }

  /** Whether the anchor matching `endpointId` is locally latched as equivocation-quarantined. */
  isQuarantined(endpointId: string): boolean {
    const row = this.#endpointRows.get(endpointId);
    if (row === undefined) return false;
    const active = this.#activeByHost.get(row.host);
    if (active !== undefined && this.#quarantined.has(active.genesis)) return true;
    for (const anchor of this.#anchors) {
      if (this.#quarantined.has(anchor.genesis) && anchorListsHost(anchor, row.host)) return true;
    }
    return false;
  }

  /** Lowercase DNS hosts that must be excluded from unpinned `/route/<id>` forwarding. */
  excludedHosts(): ReadonlySet<string> {
    return this.#allAnchorHosts;
  }

  /** Count-only summary for `/healthz`. */
  summary(): AttestedUpstreamSummary {
    const nowMs = this.#deps.clock();
    let endpoints = 0;
    for (const row of this.#endpointRows.values()) {
      if (this.#allAnchorHosts.has(row.host)) endpoints += 1;
    }
    let verified = 0;
    for (const [genesis, record] of this.#verified) {
      if (
        !this.#quarantined.has(genesis) &&
        !this.#isAnchorRetired(record.anchor, nowMs) &&
        nowMs < record.validUntilMs
      ) {
        verified += 1;
      }
    }
    return {
      anchors: this.#anchors.length,
      endpoints,
      verified,
      quarantined: this.#quarantined.size,
      pushed: this.#pushedChanges >= this.#changes && nowMs < this.#pushedUntil,
    };
  }

  /**
   * Single-flighted per-genesis cluster attestation refresh:
   * 1. Checks `bridge.floorRead` if locally quarantined (clears only if operator lifted quarantine).
   * 2. Fetches C8s documents via egress `/attested/attest/<host>/...` with bounded reads.
   * 3. Runs `verifyC8sAttestation` and cross-checks genesis, cluster, and `X-Gray-Attested-Leaf`.
   * 4. Advances durable cross-replica floor via `bridge.floorAdvance` STRICTLY BEFORE pinning.
   * 5. Installs verified record and pushes updated egress pin table (`PUT /v1/attested/pins`).
   */
  refreshCluster(anchor: C8sUpstreamAnchor, host: string, endpointId: string): Promise<void> {
    const now = this.#deps.clock();
    const running = this.#refreshing.get(anchor.genesis);
    if (running !== undefined && now < running.until) return running.done;
    const flight: Running<void> = {
      done: Promise.resolve(),
      until: now + this.#callMs * REFRESH_FLIGHT_CALLS,
    };
    this.#refreshing.set(anchor.genesis, flight);
    flight.done = this.#runRefreshCluster(anchor, host, endpointId)
      .catch(() => {
        this.#refreshBackoff.set(anchor.genesis, this.#deps.clock() + ATTESTED_REFRESH_BACKOFF_MS);
      })
      .finally(() => {
        if (this.#refreshing.get(anchor.genesis) === flight) {
          this.#refreshing.delete(anchor.genesis);
        }
      });
    return flight.done;
  }

  /**
   * Ensures the canonical `c8s-session/1` document for `(verified, modelId)` is durably persisted
   * via `bridge.sessionsPut` (single-flighted + bounded LRU cache). Returns `null` on any failure
   * and never returns an unpersisted `sessionId`.
   */
  async ensureSessionPersisted(
    verified: VerifiedAttestedCluster,
    modelId: string,
    budgetMs?: number,
  ): Promise<string | null> {
    const { facts } = verified;
    const doc: AttestedSessionDocument = {
      version: ATTESTED_SESSION_VERSION,
      provider_cluster: facts.clusterId,
      attest_lb_sha256: facts.attestLbSha256,
      ca_evidence_sha256: facts.caEvidenceSha256,
      log_genesis: facts.genesisHash,
      log_seq: facts.logCheckpoint.seq,
      log_head_hash: facts.logCheckpoint.hash,
      serving_leaf_sha256: facts.servingLeafSha256,
      route_digest: facts.routeDigest,
      allowlist_digest: facts.allowlistSha256 ?? null,
      model_id: modelId,
      anchor_set_digest: facts.trustAnchorSetDigest,
      verifier_version: facts.verifierVersion,
      not_before_ms: Math.floor(verified.validFromMs),
      not_after_ms: Math.floor(verified.validUntilMs),
    };
    let canonical: string;
    try {
      canonical = serializeAttestedSession(doc);
    } catch {
      return null;
    }
    const sessionId = await computeAttestedSessionId(canonical);
    if (this.#persistedSessions.has(sessionId)) {
      this.#touchPersistedSession(sessionId);
      return sessionId;
    }
    if (budgetMs !== undefined && budgetMs <= 0) return null;
    const flight = this.#putSession(sessionId, canonical);
    if (budgetMs === undefined) return flight;
    return raceWithBudget(flight, budgetMs, null);
  }

  /**
   * Prepares one attested-upstream attempt for `route` and `modelId` within `budgetMs`.
   * Fails closed on missing/collided/retired anchor, quarantine, stale verification, rejected pin
   * push, or failed session persistence.
   */
  async prepareAttempt(
    route: Pick<RouteRecord, "endpointId" | "baseUrl">,
    modelId: string,
    budgetMs: number,
  ): Promise<PreparedAttestedAttempt> {
    const startedMs = this.#deps.clock();
    const deadlineMs = startedMs + Math.max(0, budgetMs);

    const row = this.#endpointRows.get(route.endpointId);
    if (row === undefined) return { state: "unverified", pinState: "unpinned" };
    const target = endpointRouteTarget(route.baseUrl, ENTRY_ROUTE_DENY_SUFFIXES);
    if (target === null || target.host !== row.host || target.pathPrefix !== row.pathPrefix) {
      return { state: "unverified", pinState: "unpinned" };
    }
    if (this.#collidedHosts.has(row.host) || this.#retiredHosts.has(row.host)) {
      return { state: "unverified", pinState: "unpinned" };
    }
    const anchor = this.#activeByHost.get(row.host);
    if (anchor === undefined || this.#isAnchorRetired(anchor, startedMs)) {
      return { state: "unverified", pinState: "unpinned" };
    }
    if (this.#quarantined.has(anchor.genesis)) {
      return { state: "equivocated_quarantined", pinState: "unpinned" };
    }

    let nowMs = startedMs;
    let verified = this.#verified.get(anchor.genesis);
    if (verified === undefined || nowMs >= verified.validUntilMs) {
      const leftForRefresh = deadlineMs - this.#deps.clock();
      const backoffUntil = this.#refreshBackoff.get(anchor.genesis) ?? 0;
      if (leftForRefresh > 0 && nowMs >= backoffUntil) {
        const refreshing = this.refreshCluster(anchor, row.host, row.endpointId);
        await raceWithBudget(refreshing, leftForRefresh, undefined);
      }
      nowMs = this.#deps.clock();
      if (this.#isAnchorRetired(anchor, nowMs) || this.#activeByHost.get(row.host)?.genesis !== anchor.genesis) {
        return { state: "unverified", pinState: "unpinned" };
      }
      if (this.#quarantined.has(anchor.genesis)) {
        return { state: "equivocated_quarantined", pinState: "unpinned" };
      }
      verified = this.#verified.get(anchor.genesis);
    }

    if (verified === undefined) {
      return { state: "unverified", pinState: "unpinned" };
    }
    if (nowMs < verified.validFromMs || nowMs >= verified.validUntilMs) {
      return { state: "stale", pinState: "unpinned" };
    }

    if (!this.#isEndpointPinned(row.key, verified, nowMs)) {
      await this.#ensurePins(Math.max(0, deadlineMs - this.#deps.clock()));
      nowMs = this.#deps.clock();
      if (this.#isAnchorRetired(anchor, nowMs) || this.#activeByHost.get(row.host)?.genesis !== anchor.genesis) {
        return { state: "unverified", pinState: "unpinned" };
      }
      if (this.#quarantined.has(anchor.genesis)) {
        return { state: "equivocated_quarantined", pinState: "unpinned" };
      }
      verified = this.#verified.get(anchor.genesis);
      if (verified === undefined) return { state: "unverified", pinState: "unpinned" };
      if (nowMs < verified.validFromMs || nowMs >= verified.validUntilMs) {
        return { state: "stale", pinState: "unpinned" };
      }
      if (!this.#isEndpointPinned(row.key, verified, nowMs)) {
        return { state: "verified_fresh", pinState: "unpinned" };
      }
    }

    const leftForSession = Math.max(0, deadlineMs - this.#deps.clock());
    const sessionId = await this.ensureSessionPersisted(verified, modelId, leftForSession);
    if (sessionId === null) {
      return { state: "unverified", pinState: "unpinned" };
    }

    // Post-await guard re-check before returning a verified_fresh/matched attempt handle.
    nowMs = this.#deps.clock();
    if (this.#quarantined.has(anchor.genesis)) {
      return { state: "equivocated_quarantined", pinState: "unpinned" };
    }
    if (this.#isAnchorRetired(anchor, nowMs) || this.#activeByHost.get(row.host)?.genesis !== anchor.genesis) {
      return { state: "unverified", pinState: "unpinned" };
    }
    const latestVerified = this.#verified.get(anchor.genesis);
    if (latestVerified !== verified) {
      return { state: "unverified", pinState: "unpinned" };
    }
    if (nowMs < verified.validFromMs || nowMs >= verified.validUntilMs) {
      return { state: "stale", pinState: "unpinned" };
    }
    if (!this.#isEndpointPinned(row.key, verified, nowMs)) {
      return { state: "verified_fresh", pinState: "unpinned" };
    }

    const pinnedEndpointId = route.endpointId;
    const pinnedGenesis = anchor.genesis;
    const pinnedRow = row;
    const fetch = async (input: string, init: RequestInit): Promise<Response> => {
      if (this.#quarantined.has(pinnedGenesis)) {
        throw new LaneFetchRefusal("attested_quarantined");
      }
      const currentRow = this.#endpointRows.get(pinnedEndpointId);
      if (currentRow === undefined || currentRow.host !== pinnedRow.host || currentRow.pathPrefix !== pinnedRow.pathPrefix) {
        throw new LaneFetchRefusal("attested_route_unknown");
      }
      const path = endpointRoutePath(input, currentRow);
      if (path === null) {
        throw new LaneFetchRefusal("attested_route_path");
      }
      const answer = await this.#deps.egress(`${ATTESTED_ORIGIN}/attested/${currentRow.key}${path}`, init);
      if (
        answer.status === 502 &&
        answer.headers.has(EGRESS_OWN_HEADER) &&
        !exceedsContentLength(answer, ROUTE_REFUSAL_MAX_BYTES)
      ) {
        const peek = await readTextBounded(answer.clone(), ROUTE_REFUSAL_MAX_BYTES, true);
        if (peek !== null) {
          const code = refusalCode(peek, 502);
          if (code === "attested_unpinned") {
            this.#pushedUntil = 0;
            this.#pushedPins.clear();
            this.#deps.log({ level: "warn", event: "attested_upstream_unpinned", endpoint_id: pinnedEndpointId });
          } else if (code === "attested_pin_mismatch") {
            this.onLeafMismatch(pinnedEndpointId);
          }
        }
      }
      return answer;
    };

    return {
      state: "verified_fresh",
      pinState: "matched",
      upstreamId: anchor.id,
      pinnedLeaf: verified.facts.servingLeafSha256,
      sessionId,
      validFromMs: verified.validFromMs,
      validUntilMs: verified.validUntilMs,
      fetch,
    };
  }

  /**
   * Records a pre-delivery `X-Gray-Cache-Scope-Sha256` verification failure on a `2xx` attested
   * upstream response. Returns `true` immediately on the first mismatch for `upstreamId` and at
   * most once every `CACHE_SCOPE_ALERT_THROTTLE_MS` (30 min, under `ALERT_GROUP_MS` = 1 h) while
   * mismatches continue, so `gray-alerts` never auto-closes an active fault as recovered while
   * deduplicating across replicas under `alert_key: cache_scope_echo_mismatch:<upstream_id>`.
   */
  onCacheScopeEchoMismatch(endpointId: string, upstreamId: string, reason: string): boolean {
    const nowMs = this.#deps.clock();
    const lastAt = this.#cacheScopeMismatchAlertedAt.get(upstreamId);
    const shouldAlert = lastAt === undefined || nowMs - lastAt >= CACHE_SCOPE_ALERT_THROTTLE_MS;
    if (shouldAlert) {
      this.#cacheScopeMismatchAlertedAt.set(upstreamId, nowMs);
    }
    this.#deps.log({
      level: "warn",
      event: "attested_upstream_cache_scope_mismatch",
      endpoint_id: endpointId,
      upstream_id: upstreamId,
      code: reason,
    });
    return shouldAlert;
  }

  /**
   * Invalidates verified state for the cluster owning `endpointId`, marks the pin table dirty,
   * clears `#pushedUntil`, and triggers a pin-table push to strip the stale pin from egress.
   */
  onLeafMismatch(endpointId: string): void {
    const row = this.#endpointRows.get(endpointId);
    if (row === undefined) return;
    const anchor = this.#activeByHost.get(row.host) ?? this.#anchors.find((a) => anchorListsHost(a, row.host));
    if (anchor === undefined) return;
    this.#verified.delete(anchor.genesis);
    this.#refreshBackoff.delete(anchor.genesis);
    for (const [id, meta] of this.#pushedPins) {
      if (meta.genesis === anchor.genesis) this.#pushedPins.delete(id);
    }
    this.#changes += 1;
    this.#pushedUntil = 0;
    this.#deps.log({ level: "warn", event: "attested_upstream_leaf_mismatch", endpoint_id: endpointId });
    if (this.#deps.clock() >= this.#refusedUntil) {
      void this.#pushPins();
    }
  }

  /**
   * Synchronizes signed trust anchors, refreshes due/missing/half-TTL active clusters (and
   * periodically rechecks quarantined clusters for operator lift), and pushes the pin table when due.
   * Never throws.
   */
  async maintain(options?: { readonly skipAnchorSync?: boolean }): Promise<void> {
    if (options?.skipAnchorSync !== true) {
      await this.syncAnchors();
    }
    const now = this.#deps.clock();
    const clusters = new Map<string, { readonly anchor: C8sUpstreamAnchor; readonly host: string; readonly endpointId: string }>();
    for (const row of this.#endpointRows.values()) {
      const anchor = this.#activeByHost.get(row.host);
      if (anchor === undefined || this.#isAnchorRetired(anchor, now)) continue;
      if (!clusters.has(anchor.genesis)) {
        clusters.set(anchor.genesis, { anchor, host: row.host, endpointId: row.endpointId });
      }
    }
    const work: Promise<void>[] = [];
    for (const target of clusters.values()) {
      const { anchor } = target;
      if (this.#quarantined.has(anchor.genesis)) {
        if (now >= (this.#quarantineRecheckAt.get(anchor.genesis) ?? 0)) {
          work.push(this.refreshCluster(anchor, target.host, target.endpointId));
        }
        continue;
      }
      if (now < (this.#refreshBackoff.get(anchor.genesis) ?? 0)) continue;
      const verified = this.#verified.get(anchor.genesis);
      const due =
        verified === undefined ||
        now >= verified.validUntilMs ||
        now >= verified.verifiedAtMs + Math.max(0, verified.validUntilMs - verified.verifiedAtMs) / 2;
      if (due) {
        work.push(this.refreshCluster(anchor, target.host, target.endpointId));
      }
    }
    const pushBeforeWork = this.#push;
    if (work.length > 0) await Promise.all(work);
    if (this.#push === pushBeforeWork && this.#pushDue(this.#deps.clock())) {
      await this.#pushPins();
    }
  }

  async #runRefreshCluster(anchor: C8sUpstreamAnchor, host: string, endpointId: string): Promise<void> {
    // `refused`, for a refusal of the fetched log itself: what it is about (the log's digest and the verifier's detail),
    // so the same refusal of the same log under the same anchor waits longer each time it comes.
    const failRefresh = (code: string, extra?: Record<string, unknown>, refused?: { readonly logSha256: string; readonly detail: string }): void => {
      let times = 1;
      if (refused === undefined) {
        this.#refusedAgain.delete(anchor.genesis);
      } else {
        const key = `${code}\n${refused.detail}\n${refused.logSha256}\n${anchorMaterialSha256(anchor)}`;
        const before = this.#refusedAgain.get(anchor.genesis);
        times = before !== undefined && before.key === key ? before.times + 1 : 1;
        this.#refusedAgain.set(anchor.genesis, { key, times });
      }
      const pauseMs = refreshPauseMs(times);
      this.#refreshBackoff.set(anchor.genesis, this.#deps.clock() + pauseMs);
      this.#deps.log({
        level: "warn",
        event: "attested_upstream_refresh_failed",
        endpoint_id: endpointId,
        code,
        ...(extra ?? {}),
        ...(refused === undefined ? {} : { verifier_detail: boundedDetail(refused.detail), times, pause_ms: pauseMs }),
      });
    };

    // Step 1: If locally quarantined, consult DO floor_read to check whether operator lifted quarantine.
    if (this.#quarantined.has(anchor.genesis)) {
      let readAnswer: AttestedFloorReadAnswer;
      try {
        readAnswer = await this.#deps.bridge.floorRead(anchor.genesis, this.#deps.callMs);
      } catch {
        this.#quarantineRecheckAt.set(anchor.genesis, this.#deps.clock() + ATTESTED_REFUSED_BACKOFF_MS);
        return;
      }
      if (readAnswer.quarantined) {
        this.#quarantineRecheckAt.set(anchor.genesis, this.#deps.clock() + ATTESTED_REFUSED_BACKOFF_MS);
        return;
      }
      this.#quarantined.delete(anchor.genesis);
      this.#quarantineRecheckAt.delete(anchor.genesis);
      if (readAnswer.floor !== null) {
        this.#floors.set(anchor.genesis, {
          genesis: readAnswer.floor.genesis,
          seq: readAnswer.floor.highSeq,
          hash: readAnswer.floor.highHash,
        });
      } else {
        this.#floors.delete(anchor.genesis);
      }
      this.#deps.log({ level: "info", event: "attested_upstream_quarantine_lifted", endpoint_id: endpointId });
    }

    // Step 2: Generate fresh 32-byte nonce and unpadded 43-char base64url encoding.
    const nonceBytes = this.#randomBytes(32);
    const nonceB64Url = encodeNonceBase64Url(nonceBytes);

    // Step 3: Fetch C8s attestation bundle strictly via egress `/attested/attest/<host>/...`.
    const failFetch = (
      stage: "attest_lb" | "ca_evidence" | "allowlist" | "log",
      res:
        | { readonly ok: true; readonly status: number }
        | { readonly ok: false; readonly code: string; readonly status?: number; readonly reason?: string },
    ): void => {
      if (!res.ok) {
        failRefresh(res.code, {
          stage,
          ...(res.status !== undefined ? { status: res.status } : {}),
          ...(res.reason !== undefined ? { reason: res.reason } : {}),
        });
        return;
      }
      failRefresh(`${stage}_status_${res.status}`);
    };

    const attestLbRes = await this.#fetchAttestBytes(
      `${ATTESTED_ORIGIN}/attested/attest/${host}/.well-known/c8s/attest-lb?nonce=${nonceB64Url}`,
      Math.min(C8S_LIMITS.MAX_ATTEST_LB_BYTES, ATTESTED_ATTEST_MAX_BYTES),
    );
    if (!attestLbRes.ok || attestLbRes.status !== 200) {
      failFetch("attest_lb", attestLbRes);
      return;
    }
    const rawLeaf = attestLbRes.headers.get(ATTESTED_LEAF_HEADER);
    const attestLbLeaf = rawLeaf === null ? null : rawLeaf.trim().toLowerCase();

    const caEvidenceRes = await this.#fetchAttestBytes(
      `${ATTESTED_ORIGIN}/attested/attest/${host}/.well-known/c8s/ca-evidence`,
      Math.min(C8S_LIMITS.MAX_CA_EVIDENCE_BYTES, ATTESTED_ATTEST_MAX_BYTES),
    );
    if (!caEvidenceRes.ok || caEvidenceRes.status !== 200) {
      failFetch("ca_evidence", caEvidenceRes);
      return;
    }
    let caEvidenceText: string;
    try {
      caEvidenceText = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(caEvidenceRes.bytes);
    } catch {
      failRefresh("ca_evidence_invalid_utf8");
      return;
    }

    const allowlistRes = await this.#fetchAttestBytes(
      `${ATTESTED_ORIGIN}/attested/attest/${host}/allowlist`,
      Math.min(C8S_LIMITS.MAX_ALLOWLIST_BYTES, ATTESTED_ATTEST_MAX_BYTES),
    );
    let allowlistBytes: Uint8Array | undefined;
    if (!allowlistRes.ok) {
      failFetch("allowlist", allowlistRes);
      return;
    }
    if (allowlistRes.status === 200) {
      allowlistBytes = allowlistRes.bytes;
    } else if (allowlistRes.status === 404) {
      allowlistBytes = undefined;
    } else {
      failFetch("allowlist", allowlistRes);
      return;
    }

    const logPages: Uint8Array[] = [];
    let totalLogBytes = 0;
    let cursor: number | null = null;
    for (let pageIndex = 0; pageIndex < C8S_LIMITS.MAX_LOG_PAGES; pageIndex += 1) {
      const remainingBytes = C8S_LIMITS.MAX_LOG_TOTAL_BYTES - totalLogBytes;
      if (remainingBytes <= 0) {
        failRefresh("log_too_large");
        return;
      }
      const pageCap = Math.min(C8S_LIMITS.MAX_LOG_PAGE_BYTES, ATTESTED_ATTEST_MAX_BYTES, remainingBytes);
      const logUrl =
        cursor === null
          ? `${ATTESTED_ORIGIN}/attested/attest/${host}/.well-known/c8s/log`
          : `${ATTESTED_ORIGIN}/attested/attest/${host}/.well-known/c8s/log?after=${cursor}`;
      const pageRes = await this.#fetchAttestBytes(logUrl, pageCap);
      if (!pageRes.ok || pageRes.status !== 200) {
        failFetch("log", pageRes);
        return;
      }
      totalLogBytes += pageRes.bytes.byteLength;
      if (totalLogBytes > C8S_LIMITS.MAX_LOG_TOTAL_BYTES) {
        failRefresh("log_too_large");
        return;
      }
      logPages.push(pageRes.bytes);

      const nextCursor = parseLogNextCursor(pageRes.bytes);
      if (nextCursor === "invalid") {
        failRefresh("log_invalid_cursor");
        return;
      }
      if (nextCursor === null) break;
      const minNext = cursor === null ? 0 : cursor + 1;
      if (nextCursor < minNext) {
        failRefresh("log_cursor_not_advancing");
        return;
      }
      if (pageIndex === C8S_LIMITS.MAX_LOG_PAGES - 1) {
        failRefresh("log_too_many_pages");
        return;
      }
      cursor = nextCursor;
    }

    if (logPages.length === 0) {
      failRefresh("log_empty");
      return;
    }
    const genesisEntryText = extractGenesisEntryJson(logPages[0]!);
    if (genesisEntryText === null) {
      failRefresh("genesis_entry_invalid");
      return;
    }

    // Step 4 & 5: Pure cryptographic verification of chain, TA evidence, front-door attest-lb, and TDX quotes.
    const trustAnchorSet: C8sTrustAnchorSet = attestedUpstreamTrustAnchor(anchor);
    const qv = this.#deps.verifier.quoteVerifier();
    const expectedFrontDoorWorkload = anchor.expected_front_door_workload ?? undefined;
    const chainFloor = this.#floors.get(anchor.genesis);
    const nowMs = this.#deps.clock();
    const verifyRes = await verifyC8sAttestation(
      {
        logPages,
        caEvidence: caEvidenceRes.bytes,
        attestLb: attestLbRes.bytes,
        ...(allowlistBytes !== undefined ? { allowlist: allowlistBytes } : {}),
      },
      trustAnchorSet,
      {
        expectedNonce: nonceBytes,
        ...(expectedFrontDoorWorkload !== undefined ? { expectedFrontDoorWorkload } : {}),
        quoteVerifier: qv.verifier,
        ...(chainFloor !== undefined ? { chainFloor } : {}),
        allowedTcbStatuses: ["UpToDate"],
        requireZeroAdvisories: true,
      },
      nowMs,
    );
    const logSha256 = sha256BareHex(utf8Bytes(logPages.map((page) => sha256BareHex(page)).join("\n")));
    if (!verifyRes.ok) {
      // Only a refusal the log decides grows the pause: a provider mends broken evidence, attest-lb or allowlist answers
      // without a new log entry, and must not wait for it. A collateral fetch that failed is no refusal at all.
      if (qv.unavailable()) failRefresh(verifyRes.code, { reason: "collateral_unavailable" });
      else if (refusalOfLog(verifyRes.code, verifyRes.detail)) failRefresh(verifyRes.code, undefined, { logSha256, detail: verifyRes.detail });
      else failRefresh(verifyRes.code, { verifier_detail: boundedDetail(verifyRes.detail) });
      return;
    }
    const { facts } = verifyRes;
    if (facts.genesisHash !== anchor.genesis) {
      failRefresh("anchor_genesis_mismatch", undefined, { logSha256, detail: `log genesis ${facts.genesisHash} is not the anchor's ${anchor.genesis}` });
      return;
    }
    if (facts.clusterId !== anchor.cluster) {
      failRefresh("anchor_cluster_mismatch", undefined, { logSha256, detail: `log cluster ${facts.clusterId} is not the anchor's ${anchor.cluster}` });
      return;
    }
    if (attestLbLeaf !== null && attestLbLeaf !== facts.servingLeafSha256) {
      failRefresh("attest_lb_leaf_mismatch");
      return;
    }

    // Step 6: STRICT FLOOR-BEFORE-PIN — durably advance cross-replica floor before installing any egress pin.
    let floorAnswer: AttestedFloorAdvanceAnswer;
    try {
      floorAnswer = await this.#deps.bridge.floorAdvance(
        {
          genesis: anchor.genesis,
          cluster: anchor.cluster,
          endpointId,
          seq: facts.logCheckpoint.seq,
          hash: facts.logCheckpoint.hash,
          caEvidence: caEvidenceText,
          genesisEntry: genesisEntryText,
        },
        this.#deps.callMs,
      );
    } catch (thrown) {
      failRefresh("floor_advance_failed", { error: thrown instanceof Error ? thrown.name : "error" });
      return;
    }

    if (floorAnswer.quarantined || floorAnswer.outcome === "equivocated" || floorAnswer.outcome === "quarantined") {
      this.#quarantined.add(anchor.genesis);
      this.#quarantineRecheckAt.set(anchor.genesis, this.#deps.clock() + ATTESTED_REFUSED_BACKOFF_MS);
      const hadVerified = this.#verified.delete(anchor.genesis);
      const hadPushedPin = this.#hasPushedPinForGenesis(anchor.genesis);
      for (const [id, meta] of this.#pushedPins) {
        if (meta.genesis === anchor.genesis) this.#pushedPins.delete(id);
      }
      this.#deps.log({
        level: "error",
        event: "attested_upstream_quarantined",
        endpoint_id: endpointId,
        reason: floorAnswer.quarantineReason ?? floorAnswer.outcome,
      });
      if (hadVerified || hadPushedPin) {
        this.#changes += 1;
        await this.#pushPins();
      }
      return;
    }

    if (floorAnswer.outcome === "behind") {
      this.#floors.set(anchor.genesis, {
        genesis: floorAnswer.floor.genesis,
        seq: floorAnswer.floor.highSeq,
        hash: floorAnswer.floor.highHash,
      });
      this.#deps.log({
        level: "warn",
        event: "attested_upstream_floor_behind",
        endpoint_id: endpointId,
        reason: "behind",
      });
      return;
    }

    // Accepted ("initialized" | "advanced" | "unchanged").
    this.#floors.set(anchor.genesis, {
      genesis: floorAnswer.floor.genesis,
      seq: floorAnswer.floor.highSeq,
      hash: floorAnswer.floor.highHash,
    });
    const verifiedNowMs = this.#deps.clock();
    const pinNotAfterSec = clampPinNotAfterSec(facts.validUntilMs, verifiedNowMs);
    if (pinNotAfterSec === null) {
      failRefresh("pin_not_after_stale");
      return;
    }
    const effectiveValidUntilMs = Math.min(facts.validUntilMs, pinNotAfterSec * 1000);
    const validFromMs = Math.min(facts.validFromMs, effectiveValidUntilMs);

    // Post-await guard re-check: never install a pin for a retired, removed, collided, or quarantined anchor.
    if (
      this.#quarantined.has(anchor.genesis) ||
      this.#isAnchorRetired(anchor, verifiedNowMs) ||
      this.#activeByHost.get(host)?.genesis !== anchor.genesis
    ) {
      return;
    }

    this.#verified.set(anchor.genesis, {
      anchor,
      host,
      facts,
      verifiedAtMs: verifiedNowMs,
      pinNotAfterSec,
      validFromMs,
      validUntilMs: effectiveValidUntilMs,
    });
    this.#refreshBackoff.delete(anchor.genesis);
    this.#refusedAgain.delete(anchor.genesis);
    this.#changes += 1;

    // Step 7: Push updated pin table to egress (`PUT /v1/attested/pins`).
    await this.#pushPins();
  }

  #applyAnchors(anchors: readonly AttestedUpstreamAnchor[], nowMs: number): void {
    const nowSec = Math.floor(nowMs / 1000);
    const index = buildAnchorHostIndex(anchors, nowSec);
    const excludedChanged = !sameStringSet(this.#allAnchorHosts, index.allAnchorHosts);
    let pinsDirty = false;

    for (const [genesis, record] of this.#verified) {
      const active = index.activeByHost.get(record.host);
      if (active === undefined || active.genesis !== genesis || !sameAnchorMaterial(active, record.anchor)) {
        this.#verified.delete(genesis);
        pinsDirty = true;
      }
    }
    if (!pinsDirty) {
      for (const row of this.#endpointRows.values()) {
        const before = this.#activeByHost.get(row.host)?.genesis;
        const after = index.activeByHost.get(row.host)?.genesis;
        if (before !== after && (this.#pushedPins.has(row.key) || (after !== undefined && this.#verified.has(after)))) {
          pinsDirty = true;
          break;
        }
      }
    }

    this.#listed = anchors;
    this.#anchors = c8sUpstreamAnchors(anchors);
    this.#activeByHost = index.activeByHost;
    this.#allAnchorHosts = index.allAnchorHosts;
    this.#collidedHosts = index.collidedHosts;
    this.#retiredHosts = index.retiredHosts;

    if (index.collidedHosts.size > 0) {
      this.#deps.log({ level: "error", event: "attested_anchor_host_collision", failed: index.collidedHosts.size });
    }
    if (pinsDirty) this.#changes += 1;
    if (excludedChanged) {
      this.#deps.onExcludedHostsChange?.(new Set(this.#allAnchorHosts));
    }
  }

  #attestedRowsDiffer(
    prev: ReadonlyMap<string, AttestedEndpointRow>,
    next: ReadonlyMap<string, AttestedEndpointRow>,
  ): boolean {
    for (const row of prev.values()) {
      const cur = next.get(row.endpointId);
      const changed = cur === undefined || cur.host !== row.host || cur.pathPrefix !== row.pathPrefix;
      if (!changed) continue;
      if (this.#pushedPins.has(row.key)) return true;
      const active = this.#activeByHost.get(row.host);
      if (active !== undefined && this.#verified.has(active.genesis)) return true;
    }
    for (const row of next.values()) {
      const was = prev.get(row.endpointId);
      const changed = was === undefined || was.host !== row.host || was.pathPrefix !== row.pathPrefix;
      if (!changed) continue;
      const active = this.#activeByHost.get(row.host);
      if (active !== undefined && this.#verified.has(active.genesis)) return true;
    }
    return false;
  }

  #isAnchorRetired(anchor: C8sUpstreamAnchor, nowMs: number): boolean {
    if (anchor.retire_after === undefined || anchor.retire_after === null) return false;
    if (!Number.isFinite(nowMs) || nowMs < 0) return true;
    return BigInt(Math.floor(nowMs / 1000)) >= anchor.retire_after;
  }

  #hasPushedPinForGenesis(genesis: string): boolean {
    for (const meta of this.#pushedPins.values()) {
      if (meta.genesis === genesis) return true;
    }
    return false;
  }

  #isEndpointPinned(rowKey: string, verified: VerifiedAttestedCluster, nowMs: number): boolean {
    if (this.#pushedUntil <= nowMs) return false;
    const pushed = this.#pushedPins.get(rowKey);
    if (pushed === undefined) return false;
    const allowlistDigest: string | null = verified.facts.allowlistSha256 ?? null;
    return (
      pushed.genesis === verified.anchor.genesis &&
      pushed.leafSha256 === verified.facts.servingLeafSha256 &&
      pushed.routeDigest === verified.facts.routeDigest &&
      pushed.allowlistDigest === allowlistDigest &&
      Math.floor(nowMs / 1000) < pushed.notAfterSec
    );
  }

  #buildPins(nowMs: number): { readonly rows: AttestedPinRow[]; readonly meta: Map<string, PushedPinMeta> } {
    const nowSec = Math.floor(nowMs / 1000);
    const maxPinSec = nowSec + ATTESTED_PIN_MAX_TTL_SECONDS - ATTESTED_PIN_SKEW_MARGIN_SECONDS;
    const entries: { readonly row: AttestedPinRow; readonly meta: PushedPinMeta }[] = [];
    const seenIds = new Set<string>();

    for (const ep of this.#endpointRows.values()) {
      if (seenIds.has(ep.key)) continue;
      const anchor = this.#activeByHost.get(ep.host);
      if (anchor === undefined || this.#isAnchorRetired(anchor, nowMs)) continue;
      if (this.#quarantined.has(anchor.genesis)) continue;
      const verified = this.#verified.get(anchor.genesis);
      if (verified === undefined) continue;
      const notAfter = Math.min(verified.pinNotAfterSec, maxPinSec);
      if (nowSec >= notAfter) continue;
      const allowlistDigest: string | null = verified.facts.allowlistSha256 ?? null;
      seenIds.add(ep.key);
      entries.push({
        row: {
          id: ep.key,
          host: ep.host,
          path_prefix: ep.pathPrefix,
          leaf_sha256: verified.facts.servingLeafSha256,
          route_digest: verified.facts.routeDigest,
          ...(allowlistDigest !== null ? { allowlist_digest: allowlistDigest } : {}),
          not_after: notAfter,
        },
        meta: {
          genesis: anchor.genesis,
          leafSha256: verified.facts.servingLeafSha256,
          routeDigest: verified.facts.routeDigest,
          allowlistDigest,
          notAfterSec: notAfter,
        },
      });
    }

    entries.sort((a, b) => (a.row.id < b.row.id ? -1 : a.row.id > b.row.id ? 1 : 0));
    if (entries.length > ATTESTED_MAX_PINS) {
      this.#deps.log({
        level: "error",
        event: "attested_pins_over_bound",
        candidates: entries.length,
        failed: entries.length - ATTESTED_MAX_PINS,
      });
      entries.length = ATTESTED_MAX_PINS;
    }
    const meta = new Map<string, PushedPinMeta>();
    const rows: AttestedPinRow[] = [];
    for (const entry of entries) {
      rows.push(entry.row);
      meta.set(entry.row.id, entry.meta);
    }
    return { rows, meta };
  }

  #hasActivePins(nowMs: number): boolean {
    const nowSec = Math.floor(nowMs / 1000);
    for (const ep of this.#endpointRows.values()) {
      const anchor = this.#activeByHost.get(ep.host);
      if (anchor === undefined || this.#isAnchorRetired(anchor, nowMs) || this.#quarantined.has(anchor.genesis)) continue;
      const verified = this.#verified.get(anchor.genesis);
      if (verified !== undefined && nowSec < verified.pinNotAfterSec) return true;
    }
    return false;
  }

  #pushDue(now: number): boolean {
    if (now < this.#refusedUntil) return false;
    if (this.#pushing !== null && now < this.#pushing.until) return false;
    if (this.#pushedChanges < this.#changes) return true;
    if (!this.#hasActivePins(now)) return false;
    if (this.#pushedUntil === 0) return true;
    const pushedLifetimeMs = Math.max(0, this.#pushedUntil - this.#pushedAt);
    return now >= this.#pushedAt + pushedLifetimeMs / 2;
  }

  async #ensurePins(budgetMs: number): Promise<void> {
    const now = this.#deps.clock();
    if (now < this.#refusedUntil || budgetMs <= 0) return;
    const running = this.#pushing;
    if (running === null || now >= running.until) {
      await raceWithBudget(this.#pushPins(), budgetMs, false);
      return;
    }
    await raceWithBudget(running.done, Math.min(budgetMs, Math.max(0, running.until - now)), false);
    const afterNow = this.#deps.clock();
    if (
      afterNow >= this.#refusedUntil &&
      this.#pushing === null &&
      (this.#pushedChanges < this.#changes || afterNow >= this.#pushedUntil)
    ) {
      const remaining = budgetMs - (afterNow - now);
      if (remaining > 0) {
        await raceWithBudget(this.#pushPins(), remaining, false);
      }
    }
  }

  #pushPins(): Promise<boolean> {
    const now = this.#deps.clock();
    if (now < this.#refusedUntil) return Promise.resolve(false);
    const running = this.#pushing;
    if (running !== null && now < running.until) return running.done;
    if (running !== null) {
      this.#deps.log({
        level: "warn",
        event: "attested_pins_push_lapsed",
        silence_ms: now - (running.until - this.#callMs),
      });
    }
    const push: Running<boolean> = { done: Promise.resolve(false), until: now + this.#callMs };
    this.#pushing = push;
    push.done = (async () => {
      let taken = false;
      do {
        push.until = this.#deps.clock() + this.#callMs;
        taken = await this.#putPinsTable();
      } while (
        taken &&
        this.#pushedChanges < this.#changes &&
        this.#pushing === push &&
        this.#deps.clock() >= this.#refusedUntil
      );
      return taken;
    })().finally(() => {
      if (this.#pushing === push) this.#pushing = null;
    });
    return push.done;
  }

  async #putPinsTable(): Promise<boolean> {
    const now = this.#deps.clock();
    if (now < this.#refusedUntil) return false;
    this.#push += 1;
    const pushNum = this.#push;
    const covers = this.#changes;
    const { rows, meta } = this.#buildPins(now);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort("attested_pins_push_timeout"), this.#callMs);
    try {
      const answer = await this.#deps.egress(ATTESTED_PINS_CONTROL_URL, {
        method: "PUT",
        headers: {
          "content-type": "application/json",
          [ATTESTED_VERSION_HEADER]: String(this.#epoch),
          [ATTESTED_PUSH_HEADER]: String(pushNum),
        },
        body: JSON.stringify(rows),
        signal: controller.signal,
      });
      const body = answer.status === 204 ? "" : ((await readTextBounded(answer, ROUTE_REFUSAL_MAX_BYTES)) ?? "");
      if (answer.status === 204) {
        if (pushNum > this.#lastAcceptedPush) {
          this.#lastAcceptedPush = pushNum;
          this.#pushedChanges = Math.max(this.#pushedChanges, covers);
          this.#pushedPins = meta;
          this.#pushedAt = now;
          this.#pushedUntil =
            rows.length > 0
              ? Math.min(...rows.map((r) => r.not_after * 1000))
              : Math.floor(now / 1000) * 1000 + ATTESTED_PIN_MAX_TTL_SECONDS * 1000;
          this.#refusedUntil = 0;
        }
        if (rows.length > 0 || covers > 0) {
          this.#deps.log({ level: "info", event: "attested_pins_pushed", candidates: rows.length });
        }
        return true;
      }
      const code = refusalCode(body, answer.status);
      if (answer.status === 409 && code === "attested_pins_stale") {
        // A later push may have landed first; if this was still the latest push, mark pending so next retries with ++#push.
        if (pushNum === this.#push) this.#pushedUntil = 0;
        return false;
      }
      this.#refusedUntil = this.#deps.clock() + ATTESTED_REFUSED_BACKOFF_MS;
      this.#deps.log({
        level: "error",
        event: "attested_pins_refused",
        status: answer.status,
        code,
        candidates: rows.length,
      });
      return false;
    } catch {
      this.#deps.log({ level: "error", event: "attested_pins_push_failed" });
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  #putSession(sessionId: string, canonical: string): Promise<string | null> {
    const now = this.#deps.clock();
    const running = this.#persistingSessions.get(sessionId);
    if (running !== undefined && now < running.until) return running.done;
    const flight: Running<string | null> = { done: Promise.resolve(null), until: now + this.#callMs };
    this.#persistingSessions.set(sessionId, flight);
    flight.done = (async () => {
      try {
        const answer = await this.#deps.bridge.sessionsPut(sessionId, canonical, this.#deps.callMs);
        if ((answer.outcome === "stored" || answer.outcome === "already_exists") && answer.sessionId === sessionId) {
          this.#touchPersistedSession(sessionId);
          return sessionId;
        }
        this.#deps.log({ level: "warn", event: "attested_session_put_unexpected" });
        return null;
      } catch (thrown) {
        this.#deps.log({
          level: "warn",
          event: "attested_session_put_failed",
          code: thrown instanceof Error ? thrown.name : "error",
        });
        return null;
      } finally {
        if (this.#persistingSessions.get(sessionId) === flight) {
          this.#persistingSessions.delete(sessionId);
        }
      }
    })();
    return flight.done;
  }

  #touchPersistedSession(sessionId: string): void {
    this.#persistedSessions.delete(sessionId);
    this.#persistedSessions.add(sessionId);
    while (this.#persistedSessions.size > ATTESTED_SESSION_CACHE_MAX) {
      const oldest = this.#persistedSessions.values().next();
      if (oldest.done) break;
      this.#persistedSessions.delete(oldest.value);
    }
  }

  async #fetchAttestBytes(
    url: string,
    maxBytes: number,
  ): Promise<
    | { readonly ok: true; readonly status: number; readonly headers: Headers; readonly bytes: Uint8Array }
    | { readonly ok: false; readonly code: string; readonly status?: number; readonly reason?: string }
  > {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort("attested_attest_timeout"), this.#callMs);
    try {
      const response = await this.#deps.egress(url, { method: "GET", signal: controller.signal });
      if (response.headers.has(EGRESS_OWN_HEADER)) {
        const body = (await readTextBounded(response, ROUTE_REFUSAL_MAX_BYTES)) ?? "";
        return {
          ok: false,
          code: ATTEST_EGRESS_REFUSED_CODE,
          status: response.status,
          reason: refusalCode(body, response.status),
        };
      }
      const bytes = await readBytesBounded(response, maxBytes);
      if (bytes === null) return { ok: false, code: "attest_response_too_large" };
      return { ok: true, status: response.status, headers: response.headers, bytes };
    } catch {
      return { ok: false, code: "attest_fetch_failed" };
    } finally {
      clearTimeout(timer);
    }
  }
}

function anchorListsHost(anchor: C8sUpstreamAnchor, host: string): boolean {
  for (const h of anchor.trusted_hosts) {
    if (h.trim().toLowerCase() === host) return true;
  }
  return false;
}

function sameStringSet(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  if (a.size !== b.size) return false;
  for (const item of a) {
    if (!b.has(item)) return false;
  }
  return true;
}

function sameAnchorMaterial(a: C8sUpstreamAnchor, b: C8sUpstreamAnchor): boolean {
  if (
    a.cluster !== b.cluster ||
    a.operator_keys_pem !== b.operator_keys_pem ||
    (a.expected_front_door_workload ?? null) !== (b.expected_front_door_workload ?? null) ||
    a.ta_images.length !== b.ta_images.length
  ) {
    return false;
  }
  for (let i = 0; i < a.ta_images.length; i += 1) {
    const ai = a.ta_images[i]!;
    const bi = b.ta_images[i]!;
    if (
      ai.name !== bi.name ||
      ai.mrtd !== bi.mrtd ||
      ai.rtmr1 !== bi.rtmr1 ||
      ai.rtmr2 !== bi.rtmr2 ||
      ai.launch_file !== bi.launch_file ||
      ai.launch_file_digest !== bi.launch_file_digest
    ) {
      return false;
    }
  }
  return true;
}

/** Parses `next` pagination cursor from a C8s log page using `@gray/json` `readSerdeBytes`. */
function parseLogNextCursor(pageBytes: Uint8Array): number | null | "invalid" {
  let serde: ReturnType<typeof readSerdeBytes>;
  try {
    serde = readSerdeBytes(pageBytes);
  } catch {
    return "invalid";
  }
  if (serde.duplicateKeys || !isObject(serde.value)) return "invalid";
  const next = get(serde.value, "next");
  if (next === undefined || next === null) return null;
  if (typeof next === "bigint" && next >= 0n && next <= MAX_SAFE_BIGINT) {
    return Number(next);
  }
  return "invalid";
}

async function raceWithBudget<T>(promise: Promise<T>, budgetMs: number, fallback: T): Promise<T> {
  if (budgetMs <= 0) return fallback;
  let timer: ReturnType<typeof setTimeout> | null = null;
  const late = new Promise<T>((resolve) => {
    timer = setTimeout(() => resolve(fallback), budgetMs);
  });
  try {
    return await Promise.race([promise, late]);
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

function exceedsContentLength(response: Response, maxBytes: number): boolean {
  const raw = response.headers.get("content-length");
  return raw !== null && /^[0-9]+$/.test(raw) && Number(raw) > maxBytes;
}

async function readBytesBounded(response: Response, maxBytes: number): Promise<Uint8Array | null> {
  if (exceedsContentLength(response, maxBytes)) {
    await response.body?.cancel().catch(() => {});
    return null;
  }
  const stream = response.body;
  if (stream === null) return new Uint8Array(0);
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      total += next.value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(next.value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return out;
}

async function readTextBounded(response: Response, maxBytes: number, cloned = false): Promise<string | null> {
  if (exceedsContentLength(response, maxBytes)) {
    const cancelling = response.body?.cancel().catch(() => {});
    if (!cloned) await cancelling;
    return null;
  }
  const stream = response.body;
  if (stream === null) return "";
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let cancelled = false;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      total += next.value.byteLength;
      if (total > maxBytes) {
        cancelled = true;
        const cancelling = reader.cancel().catch(() => {});
        if (!cloned) await cancelling;
        return null;
      }
      chunks.push(next.value);
    }
  } finally {
    if (!cancelled || !cloned) reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return new TextDecoder().decode(out);
}

function refusalCode(body: string, status: number): string {
  try {
    const value = parseSerde(body) as { readonly error?: unknown };
    if (typeof value.error === "string" && /^[a-z_]{1,64}$/.test(value.error)) return value.error;
  } catch {
    // Not a closed refusal body.
  }
  return `status_${status}`;
}

/** The pause after the `times`-th refusal in a row of the same log: doubling from ATTESTED_REFRESH_BACKOFF_MS, capped. */
export function refreshPauseMs(times: number): number {
  return Math.min(ATTESTED_REFRESH_BACKOFF_MS * 2 ** Math.min(Math.max(times, 1) - 1, 16), ATTESTED_REFRESH_REPEAT_MAX_MS);
}

/**
 * Whether a refusal is the log's own, so only a changed log (or anchor) can end it: its chain, its signatures, or its
 * pages' form. Other inputs (CA evidence, attest-lb, quotes, TCB, workload, allowlist) share the generic codes, and the
 * verifier names the log's pages in its detail.
 */
export function refusalOfLog(code: string, detail: string): boolean {
  if (code === "log_equivocation" || code === "log_signature_invalid") return true;
  return (code === "invalid_schema" || code === "input_too_large") && /^(logPages|log entry|cumulative logPages|total log entries)/.test(detail);
}

/** The verifier's detail as a log field: printable ASCII only, at most ATTESTED_REFRESH_DETAIL_MAX characters. */
function boundedDetail(detail: string): string {
  const printable = detail.replace(/[^\x20-\x7e]/g, "?");
  return printable.length <= ATTESTED_REFRESH_DETAIL_MAX ? printable : `${printable.slice(0, ATTESTED_REFRESH_DETAIL_MAX - 3)}...`;
}

/** A digest of what an anchor says, so a release list that changes it starts a refused log's pause again. */
function anchorMaterialSha256(anchor: C8sUpstreamAnchor): string {
  return sha256BareHex(utf8Bytes(toJsonString(anchor as unknown as Json)));
}
