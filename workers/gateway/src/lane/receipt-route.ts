import { emitStructuredLog } from "@gray/config/wide-log";
import { laneSafeLog } from "./hooks.ts";
import { parsePlain, parseSerde, toJsonString, type Json } from "@gray/json";
import {
  FIDES_EVIDENCE_LIMITS,
  FIDES_EVIDENCE_NOT_KEPT,
  FIDES_EVIDENCE_NOT_SERVED,
  parseFidesEvidenceRecord,
  serializeFidesEvidenceBundle,
} from "@gray/lane-verify/fides-evidence";
import { EVIDENCE_GET_MAX_PIECES } from "@gray/lane-wire";
import { hasQueryCredentials, keyHash } from "../auth.ts";
import { QUERY_CREDENTIALS_UNSUPPORTED_MESSAGE } from "../customer-edge-auth.ts";
import { machineRate, machineShare } from "./machine-share.ts";
import { checkedInner } from "./peer-inner.ts";
import type { StoredPeerAttempt } from "./peer-model.ts";
import { keepsRule, PEER_RECEIPT_WITHHELD, peerReceiptVerdict } from "./peer-withheld.ts";
import type { PersistedReceipts, RecalledPeer } from "./receipt-persist.ts";
import type { BootAttestationRecord } from "./receipt-seal.ts";
import { aciHeaders, aciJson, persistReceipts, receiptLookupUnavailable, receiptNotFound, receiptPending, receiptResponse, receiptUnauthorized } from "./receipts.ts";
import type { LaneReceiptStore, StoredReceipt } from "./types.ts";

/**
 * The receipt routes (ACI §7.6, docs/confidential-lane-stack-routing.md §4.8):
 *
 * - `GET /v1/aci/receipts/{id}`: the receipt document, as signed;
 * - `GET /v1/aci/receipts/{id}/peers/{n}`: for an entry's outer receipt, what its peer attempt `n` opens to:
 *   `{n, attestation: {report, nonce, tls_spki_sha256, host, relay_id}, receipt}`. `attestation` is the stack VM's ACI
 *   report the entry verified before it sent, with the nonce and TLS SPKI it verified it under, the VM's host and the
 *   relay the route named, so the customer runs the entry's check again (`gray-lane-verify receipt --peers`). `receipt`
 *   is the stack VM's inner receipt for the attempt: the one the hop's `end` carried, else fetched late from the stack
 *   VM (`GET /v1/peer/attempts/<rid>`, section 4.5), or null when the stack VM holds none (it made none, or the
 *   attempt never reached it). A number that repeats answers for its last attempt.
 *
 *   A record the entry withholds is `410 peer_receipt_withheld` (peer-withheld.ts).
 *
 * - `GET /v1/aci/receipts/{id}/upstream-evidence/{session id}`: for a receipt that cites a `fides-session/1`, what the
 *   entry kept of that machine's verification, as one `fides-evidence-bundle/1` (lane-verify's
 *   `verifyFidesSessionEvidence` checks it again). Only when this entry serves evidence (`evidence.serve`): otherwise
 *   404 `fides_evidence_not_served`. A session the receipt does not cite is 404 `upstream_session_not_found`; one whose
 *   record or any piece the bridge no longer keeps (about a month) is 404 `fides_evidence_not_kept`. It has its own
 *   per-key limit (EVIDENCE_BURST_LIMIT, one more every EVIDENCE_REFILL_SECONDS): one answer reads up to 4 MiB in
 *   calls of EVIDENCE_GET_MAX_PIECES pieces.
 *
 * - `GET /v1/aci/receipts/{id}/attestation`: the report of the entry boot that signed the receipt, under the nonce derived
 *   from its keyset, with the Intel collateral it checked its quote with (docs/design/persisted-receipts.md section 6).
 *
 * A receipt this replica does not hold in memory is read from its sealed copy (`persisted`, the same section): a copy
 * that is not there, is another key's, is past its 30 days or does not open is the same 404 as an unknown id; a lookup
 * the bridge could not answer is 503 `receipt_lookup_unavailable` with `Retry-After`. A stored copy's peer attempt
 * answers from the copy; one whose inner receipt the outer one names and the copy lacks is 502 `peer_receipt_unavailable`
 * without `Retry-After` (nothing holds it any more).
 *
 * All of them have the outer receipt's owner check: no credential is 401; a wrong one, an unknown id and an expired id are
 * all 404 `receipt_not_found`, checked before anything of the attempts is read; an id this boot named for the same key
 * whose receipt is not stored yet is 503 `receipt_pending` with `Retry-After`. Then an attempt the receipt does not
 * have is 404 `peer_attempt_not_found`; a late fetch that got no answer, a stack VM still on the attempt (registered
 * or dialed: its receipt is not signed yet), or one that no longer holds a receipt the outer one names, 502
 * `peer_receipt_unavailable` (the one still on it with `Retry-After`); a late receipt that is not the one the outer receipt names (its
 * JCS SHA-256 or id), does not verify under the stack VM's attested keyset, or whose `peer.entry` names another
 * request, 502 `peer_receipt_mismatch`. A checked late receipt is held for the rest of the outer receipt's lifetime,
 * within the store's byte bound.
 */

export const PEERS_SEGMENT = "/peers/";
export const ATTESTATION_SEGMENT = "/attestation";
export const UPSTREAM_EVIDENCE_SEGMENT = "/upstream-evidence/";
/** Per-key burst and refill of the evidence route: each answer is many bridge reads. Entries of one machine divide them. */
export const EVIDENCE_BURST_LIMIT = 4;
export const EVIDENCE_REFILL_SECONDS = 15;
const SESSION_ID_FORM = /^[0-9a-f]{64}$/;
/** The one form of a receipt id this lane names (`rcpt_` and 32 hex): anything else is never looked up. */
const RECEIPT_ID_FORM = /^rcpt_[0-9a-f]{32}$/;

/** Per-key burst capacity and refill rate for `/v1/aci/receipts/*` (`GW-27`). */
export const RECEIPT_BURST_LIMIT = 30;
export const RECEIPT_REFILL_PER_SECOND = 5;
/** Short TTL for negative-caching confirmed missing persisted receipts (`GW-27`). */
export const RECEIPT_NEGATIVE_CACHE_TTL_MS = 1_500;
const RECEIPT_GUARD_MAX_ENTRIES = 4_096;

interface ReceiptBucket {
  tokens: number;
  atMs: number;
}

/**
 * Per-boot receipt route guard (`GW-27`): smooths per-key bursts before stale `AccountRootDO` or
 * `LANE_BRIDGE` `receipt.get` calls, and caches confirmed missing persisted receipt IDs for a short
 * TTL so repeated bogus lookups cannot amplify bridge/DO traffic.
 */
export class ReceiptRouteGuard {
  readonly #capacity: number;
  readonly #refillPerSecond: number;
  readonly #negativeTtlMs: number;
  readonly #maxEntries: number;
  readonly #buckets = new Map<string, ReceiptBucket>();
  readonly #missing = new Map<string, number>();

  constructor(
    capacity: number = RECEIPT_BURST_LIMIT,
    refillPerSecond: number = RECEIPT_REFILL_PER_SECOND,
    negativeTtlMs: number = RECEIPT_NEGATIVE_CACHE_TTL_MS,
    maxEntries: number = RECEIPT_GUARD_MAX_ENTRIES,
  ) {
    this.#capacity = capacity;
    this.#refillPerSecond = refillPerSecond;
    this.#negativeTtlMs = negativeTtlMs;
    this.#maxEntries = maxEntries;
  }

  take(owner: string, nowMs: number): { readonly allowed: true } | { readonly allowed: false; readonly retryAfterSeconds: number } {
    const existing = this.#buckets.get(owner);
    if (existing !== undefined) {
      const elapsedSec = Math.max(0, (nowMs - existing.atMs) / 1000);
      const tokens = Math.min(this.#capacity, existing.tokens + elapsedSec * this.#refillPerSecond);
      this.#buckets.delete(owner);
      if (tokens < 1) {
        this.#buckets.set(owner, { tokens, atMs: nowMs });
        return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((1 - tokens) / this.#refillPerSecond)) };
      }
      this.#buckets.set(owner, { tokens: tokens - 1, atMs: nowMs });
      return { allowed: true };
    }
    if (this.#buckets.size >= this.#maxEntries) {
      const oldest = this.#buckets.keys().next().value;
      if (oldest !== undefined) this.#buckets.delete(oldest);
    }
    this.#buckets.set(owner, { tokens: this.#capacity - 1, atMs: nowMs });
    return { allowed: true };
  }

  isMissing(owner: string, id: string, nowMs: number): boolean {
    if (this.#negativeTtlMs <= 0) return false;
    const key = `${owner}:${id}`;
    const until = this.#missing.get(key);
    if (until === undefined) return false;
    if (nowMs >= until) {
      this.#missing.delete(key);
      return false;
    }
    return true;
  }

  markMissing(owner: string, id: string, nowMs: number): void {
    if (this.#negativeTtlMs <= 0) return;
    const key = `${owner}:${id}`;
    this.#missing.delete(key);
    if (this.#missing.size >= this.#maxEntries) {
      for (const [k, until] of this.#missing) {
        if (nowMs >= until) this.#missing.delete(k);
      }
      while (this.#missing.size >= this.#maxEntries) {
        const oldest = this.#missing.keys().next().value;
        if (oldest === undefined) break;
        this.#missing.delete(oldest);
      }
    }
    this.#missing.set(key, nowMs + this.#negativeTtlMs);
  }
}

const guardsByStore = new WeakMap<LaneReceiptStore, ReceiptRouteGuard>();

function guardFor(deps: ReceiptRouteDeps): ReceiptRouteGuard {
  if (deps.guard !== undefined) return deps.guard;
  let guard = guardsByStore.get(deps.receipts);
  if (guard === undefined) {
    guard = new ReceiptRouteGuard();
    guardsByStore.set(deps.receipts, guard);
  }
  return guard;
}

export interface ReceiptRouteDeps {
  readonly receipts: LaneReceiptStore;
  /** This boot's keyset digest: the ACI headers, and the entry a late inner receipt's `peer.entry` must name. */
  readonly keysetDigest: string;
  /** PEER_FOLLOW_UP_MS (`@gray/config`): the bound of one late fetch. */
  readonly followUpMs: number;
  readonly clock: () => number;
  /** The sealed copies and this boot's report (`ReceiptPersister`); absent on a lane that keeps none. */
  readonly persisted?: PersistedReceipts | null;
  /**
   * Whether the presented key is authorized by `authenticateCustomerEdge` (snapshot key present, not revoked, disabled,
   * expired or viewer, and checked against the account root when the snapshot is stale), asked before any memory,
   * pending or persisted receipt lookup: a key it does not know reads the one 404 and costs no lookup or late peer
   * fetch. `unavailable` when the entry cannot verify the key. Absent: unit tests without a snapshot.
   */
  readonly knownKey?: () => Promise<"known" | "unknown" | "unavailable">;
  /**
   * Whether the environment's signed stack list names a release by its compose hash (`PeerRegistry.namesStackRelease`);
   * null when the list cannot be read now. Absent on an entry without stack peers, which reads as null.
   */
  readonly namesStackRelease?: (composeHash: string) => Promise<boolean | null>;
  /** The request's context: a late inner receipt's write to the persisted copy goes in its `waitUntil`. */
  readonly ctx?: Pick<ExecutionContext, "waitUntil">;
  /** Optional per-key burst limiter & missing-ID negative cache override (tests); defaults to one per `receipts` store. */
  readonly guard?: ReceiptRouteGuard;
  /** The evidence route's own limiter (tests); defaults to one per `receipts` store. */
  readonly evidenceGuard?: ReceiptRouteGuard;
  /** What the entry kept of fides verifications (the bridge's `evidence.get`), and whether it serves it; absent: none. */
  readonly evidence?: FidesEvidenceSource | null;
}

/** Whether a LANE_FIDES_UPSTREAMS value gives the kept evidence out: only `served` (`on` keeps it without serving it). */
export function fidesEvidenceServed(setting: "off" | "on" | "served"): boolean {
  return setting === "served";
}

/** The kept evidence of fides sessions, as the evidence route reads it. */
export interface FidesEvidenceSource {
  /** Whether this entry gives the evidence out (a setting apart from keeping it: on in staging, off in production). */
  readonly serve: boolean;
  /** A session's record text, or null when none is kept. Throws when the bridge cannot answer. */
  record(sessionId: string): Promise<string | null>;
  /** 1 to EVIDENCE_GET_MAX_PIECES pieces by digest; one not kept is absent. Throws when the bridge cannot answer. */
  pieces(sha256s: readonly string[]): Promise<ReadonlyMap<string, Uint8Array>>;
}

/** `rest` is the path after `/v1/aci/receipts/`. */
export async function serveReceipt(request: Request, deps: ReceiptRouteDeps, rest: string): Promise<Response> {
  if (request.method !== "GET") return aciJson(405, { error: "METHOD_NOT_ALLOWED" }, deps.keysetDigest, { allow: "GET" });
  // Query credentials leak through URL logs (`preflight`).
  if (hasQueryCredentials(new URL(request.url))) {
    return aciJson(
      400,
      { error: { type: "invalid_request_error", code: "query_credentials_unsupported", message: QUERY_CREDENTIALS_UNSUPPORTED_MESSAGE } },
      deps.keysetDigest,
    );
  }
  const presented = presentedToken(request.headers);
  if (presented === null) return receiptUnauthorized(deps.keysetDigest);
  const owner = await keyHash(presented);
  const guard = guardFor(deps);
  const nowMs = deps.clock();
  const limit = guard.take(owner, nowMs);
  if (!limit.allowed) {
    return aciJson(
      429,
      { error: { type: "rate_limit_error", code: "key_rate_limit", message: "Too many receipt requests for this API key." } },
      deps.keysetDigest,
      { "retry-after": String(limit.retryAfterSeconds) },
    );
  }
  if (deps.knownKey !== undefined) {
    const known = await deps.knownKey();
    if (known === "unknown") return receiptNotFound(deps.keysetDigest);
    if (known === "unavailable") return receiptLookupUnavailable(deps.keysetDigest);
  }
  const evidenceAt = rest.indexOf(UPSTREAM_EVIDENCE_SEGMENT);
  if (evidenceAt >= 0) {
    const taken = evidenceGuardFor(deps).take(owner, deps.clock());
    if (!taken.allowed) {
      return aciJson(
        429,
        { error: { type: "rate_limit_error", code: "key_rate_limit", message: "Too many upstream evidence requests for this API key." } },
        deps.keysetDigest,
        { "retry-after": String(taken.retryAfterSeconds) },
      );
    }
  }
  const split = evidenceAt >= 0 ? -1 : rest.indexOf(PEERS_SEGMENT);
  const attestation = evidenceAt < 0 && split < 0 && rest.endsWith(ATTESTATION_SEGMENT);
  const id = evidenceAt >= 0 ? rest.slice(0, evidenceAt) : split >= 0 ? rest.slice(0, split) : attestation ? rest.slice(0, -ATTESTATION_SEGMENT.length) : rest;
  const evidenceSession = evidenceAt >= 0 ? rest.slice(evidenceAt + UPSTREAM_EVIDENCE_SEGMENT.length) : null;
  const entry = deps.receipts.get(id, owner);
  if (entry === null) {
    // An id this boot named for this key whose receipt is not stored yet is retryable, not unknown.
    if (deps.receipts.pending(id, owner)) return receiptPending(deps.keysetDigest);
    const persisted = deps.persisted ?? null;
    if (persisted === null || !RECEIPT_ID_FORM.test(id)) return receiptNotFound(deps.keysetDigest);
    if (guard.isMissing(owner, id, nowMs)) return receiptNotFound(deps.keysetDigest);
    const recalled = await persisted.recall(id, owner);
    if (recalled.outcome === "missing") {
      guard.markMissing(owner, id, deps.clock());
      return receiptNotFound(deps.keysetDigest);
    }
    if (recalled.outcome === "unavailable") return receiptLookupUnavailable(deps.keysetDigest);
    if (evidenceSession !== null) return evidenceAnswer(recalled.receipt, evidenceSession, deps);
    if (attestation) return attestationAnswer(id, recalled.boot, deps.keysetDigest);
    if (split < 0) return documentAnswer(recalled.receipt, deps.keysetDigest);
    const n = attemptNumber(rest.slice(split + PEERS_SEGMENT.length));
    const peer = n === null ? undefined : recalled.peers.get(n);
    if (peer === undefined) return peerError(404, "peer_attempt_not_found", "This receipt has no peer attempt with this number.", deps.keysetDigest);
    return recalledPeerAnswer(peer, deps);
  }
  if (evidenceSession !== null) return evidenceAnswer(entry.receipt.document, evidenceSession, deps);
  if (attestation) {
    const persisted = deps.persisted ?? null;
    if (persisted === null) return receiptNotFound(deps.keysetDigest);
    const boot = await persisted.boot();
    return boot === null ? receiptLookupUnavailable(deps.keysetDigest) : attestationAnswer(id, boot, deps.keysetDigest);
  }
  if (split < 0) return receiptResponse(entry, deps.keysetDigest);
  const n = attemptNumber(rest.slice(split + PEERS_SEGMENT.length));
  const peer = n === null ? undefined : entry.peers.get(n);
  if (peer === undefined) return peerError(404, "peer_attempt_not_found", "This receipt has no peer attempt with this number.", deps.keysetDigest);
  const receipt = peer.receipt !== null ? peer.receipt : await late(entry, peer, deps);
  if (receipt === "unavailable") return peerError(502, "peer_receipt_unavailable", "The relay's VM did not answer for this attempt's receipt; ask again later.", deps.keysetDigest);
  if (receipt === "running") return peerError(502, "peer_receipt_unavailable", "The VM that served this attempt has not finished it yet; ask again shortly.", deps.keysetDigest, { "retry-after": "1" });
  if (receipt === "mismatch") return peerError(502, "peer_receipt_mismatch", "The relay's VM answered a receipt that is not this attempt's.", deps.keysetDigest);
  return peerAnswer(peer, receipt, deps);
}

const evidenceGuards = new WeakMap<LaneReceiptStore, ReceiptRouteGuard>();

function evidenceGuardFor(deps: ReceiptRouteDeps): ReceiptRouteGuard {
  if (deps.evidenceGuard !== undefined) return deps.evidenceGuard;
  let guard = evidenceGuards.get(deps.receipts);
  if (guard === undefined) {
    guard = new ReceiptRouteGuard(machineShare(EVIDENCE_BURST_LIMIT), machineRate(1 / EVIDENCE_REFILL_SECONDS));
    evidenceGuards.set(deps.receipts, guard);
  }
  return guard;
}

/** The fides session ids a receipt document cites (its `upstream.verified` events' `session_id`). */
export function citedSessions(document: Uint8Array): ReadonlySet<string> {
  const out = new Set<string>();
  let value: unknown;
  try {
    value = parseSerde(new TextDecoder().decode(document));
  } catch {
    return out;
  }
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) {
      for (const x of v) walk(x);
      return;
    }
    if (v === null || typeof v !== "object") return;
    for (const [key, x] of Object.entries(v as Record<string, unknown>)) {
      if (key === "session_id" && typeof x === "string" && SESSION_ID_FORM.test(x)) out.add(x);
      else walk(x);
    }
  };
  walk(value);
  return out;
}

/** The evidence route's answer for one session the owner's receipt cites. */
async function evidenceAnswer(document: Uint8Array, sessionId: string, deps: ReceiptRouteDeps): Promise<Response> {
  const notFound = (code: string, message: string): Response => aciJson(404, { error: { type: "not_found", code, message } }, deps.keysetDigest);
  if (!SESSION_ID_FORM.test(sessionId) || !citedSessions(document).has(sessionId)) {
    return notFound("upstream_session_not_found", "This receipt cites no attested upstream session with this id.");
  }
  const evidence = deps.evidence ?? null;
  if (evidence === null || !evidence.serve) {
    return notFound(FIDES_EVIDENCE_NOT_SERVED, "This entry does not serve upstream verification evidence.");
  }
  const notKept = (): Response => notFound(FIDES_EVIDENCE_NOT_KEPT, "No verification evidence is kept for this session (fides evidence is kept for about a month).");
  try {
    const text = await evidence.record(sessionId);
    if (text === null) return notKept();
    let raw: unknown = null;
    try {
      raw = parsePlain(text);
    } catch {
      raw = null;
    }
    const record = parseFidesEvidenceRecord(raw);
    if (record === null || record.session_id !== sessionId) return evidenceUnavailable(deps.keysetDigest);
    const names = [...new Set([record.allowlist, record.evidence, record.tdx_collateral, ...record.rims.map((r) => r.sha256), ...record.ocsp.map((o) => o.sha256)])];
    const pieces = new Map<string, Uint8Array>();
    let bytes = 0;
    for (let i = 0; i < names.length; i += EVIDENCE_GET_MAX_PIECES) {
      const asked = names.slice(i, i + EVIDENCE_GET_MAX_PIECES);
      const got = await evidence.pieces(asked);
      for (const sha256 of asked) {
        const piece = got.get(sha256);
        // The record outlives a piece by at most a day at the end of its month: that is no longer kept, not a fault. On a
        // younger session it is lost storage; the line's age tells the two apart.
        if (piece === undefined) {
          emitStructuredLog(laneSafeLog({ level: "warn", event: "fides_evidence_piece_lapsed", age_days: Math.floor((deps.clock() - record.nonce_sent_at_ms) / 86_400_000) }), {
            stream: "warn",
          });
          return notKept();
        }
        bytes += piece.byteLength;
        if (bytes > FIDES_EVIDENCE_LIMITS.MAX_BUNDLE_BYTES) return evidenceUnavailable(deps.keysetDigest);
        pieces.set(sha256, piece);
      }
    }
    const headers = new Headers(aciHeaders(deps.keysetDigest));
    headers.set("content-type", "application/json; charset=utf-8");
    headers.set("cache-control", "no-store");
    return new Response(serializeFidesEvidenceBundle(record, pieces), { status: 200, headers });
  } catch {
    return receiptLookupUnavailable(deps.keysetDigest);
  }
}

function evidenceUnavailable(keysetDigest: string): Response {
  return aciJson(502, { error: { type: "api_error", code: "fides_evidence_unavailable", message: "The evidence kept for this session could not be read whole." } }, keysetDigest);
}

/** A stored copy's peer attempt: its inner receipt, null when the outer receipt named none, 502 when the copy lacks it. */
async function recalledPeerAnswer(peer: RecalledPeer, deps: PeerAnswerDeps): Promise<Response> {
  if (peer.receipt !== null || peer.inner === null) return peerAnswer(peer, peer.receipt, deps);
  return peerError(502, "peer_receipt_unavailable", "The stored copy of this receipt does not hold this attempt's inner receipt.", deps.keysetDigest);
}

/** A receipt document's bytes, as signed (a stored copy's, which `receiptResponse` serves from memory). */
function documentAnswer(document: Uint8Array, keysetDigest: string): Response {
  const headers = new Headers(aciHeaders(keysetDigest));
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("cache-control", "no-store");
  return new Response(document, { status: 200, headers });
}

/** `/attestation`'s body: the boot's report, its derived nonce and the collateral it checked its quote with. */
function attestationAnswer(receiptId: string, boot: BootAttestationRecord, keysetDigest: string): Response {
  const check = boot.collateralCheck;
  const value: Json = {
    receipt_id: receiptId,
    keyset_digest: boot.keysetDigest,
    report: boot.report,
    nonce: boot.nonce,
    attested_at: BigInt(boot.attestedAt),
    collateral: boot.collateral,
    collateral_check: check === null ? null : { checked_at: BigInt(check.checkedAt), tcb_status: check.tcbStatus, advisory_ids: [...check.advisoryIds] },
  };
  const headers = new Headers(aciHeaders(keysetDigest));
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("cache-control", "no-store");
  return new Response(toJsonString(value), { status: 200, headers });
}

/** An attempt number as the outer events carry it: 1 to 2^31 − 1 in decimal, no sign or leading zero. */
function attemptNumber(text: string): number | null {
  if (!/^[1-9][0-9]{0,9}$/.test(text)) return null;
  const n = Number(text);
  return n <= 2 ** 31 - 1 ? n : null;
}

/**
 * The inner receipt the entry does not hold, from the stack VM: its JCS bytes when it answered one that checks
 * (`checkedInner`), null when it holds none and the outer receipt names none, `running` while it is still on the
 * attempt (registered or dialed), whose receipt it signs once the attempt is done.
 */
export async function late(entry: StoredReceipt, peer: StoredPeerAttempt, deps: Pick<ReceiptRouteDeps, "receipts" | "keysetDigest" | "followUpMs" | "clock" | "ctx">): Promise<Uint8Array | null | "unavailable" | "running" | "mismatch"> {
  const answer = await peer.fetchLate(deps.clock() + deps.followUpMs);
  if (answer === null) return "unavailable";
  if (answer.state === "registered" || answer.state === "dialed") return "running";
  if (answer.state !== "done" || answer.receipt === null) return peer.inner === null ? null : "unavailable";
  const bytes = await checkedInner(answer.receipt, { peer, receiptId: entry.receipt.receiptId, entryKeysetDigest: deps.keysetDigest });
  if (bytes === null) return "mismatch";
  deps.receipts.holdPeerReceipt(entry.receipt.receiptId, peer.n, bytes);
  // The persisted copy gets it too, written behind this request rather than an unrelated later one.
  if (deps.ctx !== undefined) persistReceipts(deps.receipts, deps.ctx);
  return bytes;
}

type PeerAnswerDeps = Pick<ReceiptRouteDeps, "keysetDigest" | "namesStackRelease">;

/**
 * The 200 answer: the inner receipt as its JCS bytes, so its SHA-256 is the digest the outer receipt names; or 410 for one
 * the entry withholds (peer-withheld.ts), wherever its bytes came from.
 */
async function peerAnswer(peer: Pick<StoredPeerAttempt, "n" | "attestation">, receipt: Uint8Array | null, deps: PeerAnswerDeps): Promise<Response> {
  const { keysetDigest } = deps;
  const verdict = receipt === null ? "served" : peerReceiptVerdict(receipt);
  const served = verdict === "by_release" ? await keepsRule(peer.attestation.report, deps.namesStackRelease ?? (async () => null)) : verdict === "served";
  if (served === null) return peerError(503, "receipt_lookup_unavailable", "Gray could not serve this attempt's inner receipt just now. Ask again after Retry-After seconds.", keysetDigest, { "retry-after": "1" });
  if (!served) return peerError(410, PEER_RECEIPT_WITHHELD, "Gray withholds this attempt's inner receipt. This receipt still names its digest, and asking again returns the same answer.", keysetDigest);
  const { report, nonce, tlsSpkiSha256, host, relayId } = peer.attestation;
  const attestation = toJsonString({ report, nonce, tls_spki_sha256: tlsSpkiSha256, host, relay_id: relayId } as unknown as Json);
  const body = `{"n":${peer.n},"attestation":${attestation},"receipt":${receipt === null ? "null" : new TextDecoder().decode(receipt)}}`;
  const headers = new Headers(aciHeaders(keysetDigest));
  headers.set("content-type", "application/json; charset=utf-8");
  // Bound to one request and one key, as the receipt itself: no cache may keep it.
  headers.set("cache-control", "no-store");
  return new Response(body, { status: 200, headers });
}

function peerError(status: number, code: string, message: string, keysetDigest: string, headers?: Record<string, string>): Response {
  return aciJson(status, { error: { type: status === 404 ? "not_found" : "upstream_unavailable", code, message } }, keysetDigest, headers);
}

/** The token a client presented, in `auth.ts`'s order (`presentedKey`): Bearer, `x-api-key`, `x-goog-api-key`. */
export function presentedToken(headers: Headers): string | null {
  const authorization = headers.get("authorization");
  let bearer: string | undefined;
  if (authorization !== null) {
    const at = authorization.search(/\s/);
    if (at > 0) {
      const scheme = authorization.slice(0, at);
      const token = authorization.slice(at + 1).trim();
      if (scheme.toLowerCase() === "bearer" && token !== "" && !token.includes(" ")) bearer = token;
    }
  }
  const apiKey = headers.get("x-api-key")?.trim();
  if (bearer !== undefined && apiKey !== undefined && !bearer.startsWith("gray_key_") && apiKey.startsWith("gray_key_")) return apiKey;
  if (bearer !== undefined) return bearer;
  if (apiKey !== undefined && apiKey !== "") return apiKey;
  const goog = headers.get("x-goog-api-key")?.trim();
  return goog === undefined || goog === "" ? null : goog;
}
