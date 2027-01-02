/**
 * Pure-TypeScript `c8s-session/1` content-addressed attested-upstream session document
 * serializer, byte verifier, and receipt-to-anchor verifier.
 *
 * Mirrors `workers/packages/lane-wire/src/attested-sessions.ts` without runtime Zod or
 * workspace wire dependencies so `@gray/lane-verify` stays lean and runs identically in
 * Node 22+ and Cloudflare `workerd`.
 *
 * Zero I/O, zero network, zero global clock.
 */
import { jcsBytes, jcsText, sha256BareHex, utf8Bytes } from "@gray/attest";
import { get, isObject, readSerdeBytes, type Json, type JsonObject } from "@gray/json";
import type { AttestedUpstreamAnchor, C8sUpstreamAnchor } from "../release-list.ts";
import type { FidesUpstreamAnchor } from "../fides/anchor.ts";
import { FIDES_SESSION_VERSION, fidesSessionJsonObject, validateFidesSessionDocument, type FidesSessionDocument } from "../fides/session.ts";
import { parseSshPublicKey } from "../fides/sshsig.ts";
import { FIDES_CVM_PROTOCOL } from "../fides/types.ts";
import { C8S_ATTEST_LB_VERSION, type C8sTrustAnchorSet } from "./types.ts";

export const ATTESTED_SESSION_VERSION = "c8s-session/1" as const;
export const SESSION_ID_PATTERN = /^[0-9a-f]{64}$/;
export const SESSION_OBJECT_MAX_BYTES = 16 * 1024;
export const ATTESTED_CLUSTER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export const ATTESTED_MODEL_ID_PATTERN = /^[\x21-\x7e]{1,256}$/;
export const ATTESTED_VERIFIER_VERSION_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$/;
export const ATTESTED_SESSIONS_PER_RECEIPT_MAX = 16;

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

const ATTESTED_SESSION_KEYS: ReadonlySet<string> = new Set([
  "version",
  "provider_cluster",
  "attest_lb_sha256",
  "ca_evidence_sha256",
  "log_genesis",
  "log_seq",
  "log_head_hash",
  "serving_leaf_sha256",
  "route_digest",
  "allowlist_digest",
  "model_id",
  "anchor_set_digest",
  "verifier_version",
  "not_before_ms",
  "not_after_ms",
]);

export const ATTESTED_SESSION_REJECTION_REASONS = [
  "invalid_session_id",
  "invalid_utf8",
  "empty_document",
  "document_too_large",
  "invalid_json",
  "duplicate_keys",
  "not_an_object",
  "integer_out_of_range",
  "non_integer_number",
  "unsupported_version",
  "invalid_schema",
  "non_canonical_json",
  "session_id_mismatch",
] as const;

export type AttestedSessionRejectionReason = (typeof ATTESTED_SESSION_REJECTION_REASONS)[number];

export const ATTESTED_UPSTREAM_VERIFY_ERROR_CODES = [
  ...ATTESTED_SESSION_REJECTION_REASONS,
  "model_id_mismatch",
  "served_before_session_window",
  "served_after_session_window",
  "anchor_missing_from_list",
  "anchor_unsupported",
  "anchor_retired_before_served_at",
  "provider_cluster_mismatch",
  "anchor_set_digest_mismatch",
  "invalid_cache_scope_sha256",
  "unexpected_cache_scope_sha256",
  "allowlist_below_anchor_floor",
  "build_not_in_anchor",
  "signer_not_in_anchor",
  "sent_at_missing",
  "served_before_sent",
  "sent_before_session_window",
  "sent_after_session_window",
  "anchor_retired_before_sent_at",
] as const;

export type AttestedUpstreamVerifyErrorCode = (typeof ATTESTED_UPSTREAM_VERIFY_ERROR_CODES)[number];

/** Canonical 15-field `c8s-session/1` attestation session document (attestation facts only). */
export interface AttestedSessionDocument {
  readonly version: typeof ATTESTED_SESSION_VERSION;
  readonly provider_cluster: string;
  readonly attest_lb_sha256: string;
  readonly ca_evidence_sha256: string;
  readonly log_genesis: string;
  readonly log_seq: number;
  readonly log_head_hash: string;
  readonly serving_leaf_sha256: string;
  readonly route_digest: string;
  readonly allowlist_digest: string | null;
  readonly model_id: string;
  readonly anchor_set_digest: string;
  readonly verifier_version: string;
  readonly not_before_ms: number;
  readonly not_after_ms: number;
}

/** A session document of either protocol, told apart by `version`. */
export type AnyAttestedSessionDocument = AttestedSessionDocument | FidesSessionDocument;

export type VerifyAttestedSessionResult =
  | { readonly ok: true; readonly document: AnyAttestedSessionDocument; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly reason: AttestedSessionRejectionReason };

/** Verdict-level verified metadata for one attested upstream session cited by a receipt: either protocol. */
export type VerifiedAttestedUpstream = VerifiedC8sUpstream | VerifiedFidesUpstream;

/** One `c8s/attest-lb/v1` upstream session cited by a receipt. */
export interface VerifiedC8sUpstream {
  readonly protocol: typeof C8S_ATTEST_LB_VERSION;
  readonly sessionId: string;
  readonly providerCluster: string;
  readonly modelId: string;
  readonly required: boolean;
  readonly logGenesis: string;
  readonly logSeq: number;
  readonly logHeadHash: string;
  readonly servingLeafSha256: string;
  readonly routeDigest: string;
  readonly allowlistDigest: string | null;
  readonly anchorSetDigest: string;
  readonly verifierVersion: string;
  readonly notBeforeMs: number;
  readonly notAfterMs: number;
  readonly anchorId: string;
  /** Optional per-request `upstream.verified.cache_scope_sha256` echo digest (64 lowercase hex); never in shared `c8s-session/1`. */
  readonly cacheScopeSha256?: string;
  /** Present when the session was made under an earlier version of the anchor, before its last keys or images were added. */
  readonly earlierAnchor?: EarlierAnchor;
}

/**
 * The earlier version of an anchor a session was made under: the first `operatorKeys` of the keys listed now and the
 * first `taImages` of the images. What was added since had no part in the session, and none in its check.
 */
export interface EarlierAnchor {
  readonly operatorKeys: number;
  readonly operatorKeysListed: number;
  readonly taImages: number;
  readonly taImagesListed: number;
}

/**
 * One `fides-cvm/v1` upstream session cited by a receipt. The entry verified the machine's evidence; what this
 * establishes is the entry's signed record of it, held to the release list's anchor, not the evidence itself.
 */
export interface VerifiedFidesUpstream {
  readonly protocol: typeof FIDES_CVM_PROTOCOL;
  readonly sessionId: string;
  readonly modelId: string;
  readonly required: boolean;
  readonly anchorId: string;
  readonly allowlistVersion: number;
  readonly allowlistSha256: string;
  readonly allowlistSignerFingerprint: string;
  readonly servingSpkiSha256: string;
  readonly evidenceSha256: string;
  readonly model: string;
  readonly revision: string;
  readonly manifestSha256: string;
  readonly verifierVersion: string;
  readonly notBeforeMs: number;
  readonly notAfterMs: number;
}

export interface VerifyAttestedUpstreamSessionInput {
  readonly event: {
    readonly sessionId: string;
    readonly modelId: string;
    readonly required: boolean;
    readonly cacheScopeSha256?: string;
    /**
     * The event's `sent_at`: the entry's Unix time in whole seconds when the request went to the attested machine.
     * Required for `fides-session/1`; for `c8s-session/1` used when present, else `servedAt` stands in for it.
     */
    readonly sentAt?: bigint;
  };
  readonly servedAt: bigint;
  readonly canonicalText: string;
  readonly attestedUpstreams: readonly AttestedUpstreamAnchor[];
}

export type VerifyAttestedUpstreamSessionResult =
  | { readonly ok: true; readonly verified: VerifiedAttestedUpstream }
  | { readonly ok: false; readonly code: AttestedUpstreamVerifyErrorCode; readonly detail: string };

/** Converts a release-list `attested_upstreams[]` anchor shape into a {@link C8sTrustAnchorSet}. */
export function attestedUpstreamToTrustAnchor(anchor: {
  readonly operator_keys_pem: string;
  readonly ta_images: readonly {
    readonly name: string;
    readonly mrtd: string;
    readonly rtmr1: string;
    readonly rtmr2: string;
    readonly launch_file?: string;
    readonly launch_file_digest?: string;
  }[];
}): C8sTrustAnchorSet {
  return {
    operatorKeysPem: anchor.operator_keys_pem,
    taImages: anchor.ta_images.map((img) => ({
      name: img.name,
      mrtd: img.mrtd,
      rtmr1: img.rtmr1,
      rtmr2: img.rtmr2,
      ...(img.launch_file !== undefined ? { launchFile: img.launch_file } : {}),
      ...(img.launch_file_digest !== undefined ? { launchFileDigest: img.launch_file_digest } : {}),
    })),
  };
}

/** Says that a receipt was checked against an earlier version of its anchor, and which. */
export function earlierAnchorText(earlier: EarlierAnchor): string {
  return `checked against an earlier version of this trust anchor (${earlier.operatorKeys} of the ${earlier.operatorKeysListed} keys and ${earlier.taImages} of the ${earlier.taImagesListed} images listed now); what was added since was not used`;
}

/** How many of an anchor's last keys, and of its last images, are left off to find the version a session was made under. */
export const EARLIER_ANCHOR_MAX_LEFT_OFF = 15;

/**
 * The version of `anchor` whose digest is `digest`: `"current"`, an earlier one, or null. An update only adds keys and
 * images after the ones listed (deploy/tee/release/sign-release-list.mjs), so an earlier version is the anchor without
 * some of its last ones. Every key and image of it is still listed: one taken out for a compromise is in no version found
 * here, and a session made under it finds none. The keys are cut as text, as the digest is over the text.
 */
export function anchorVersionOf(anchor: C8sUpstreamAnchor, digest: string): "current" | EarlierAnchor | null {
  const pem = anchor.operator_keys_pem;
  const keyEnds = [...pem.matchAll(/-----END PUBLIC KEY-----/g)].map((m) => m.index + m[0].length);
  const keysListed = keyEnds.length;
  const imagesListed = anchor.ta_images.length;
  for (let keysOff = 0; keysOff < keysListed && keysOff <= EARLIER_ANCHOR_MAX_LEFT_OFF; keysOff += 1) {
    const operator_keys_pem = keysOff === 0 ? pem : pem.slice(0, keyEnds[keysListed - keysOff - 1]);
    for (let imagesOff = 0; imagesOff < imagesListed && imagesOff <= EARLIER_ANCHOR_MAX_LEFT_OFF; imagesOff += 1) {
      const ta_images = anchor.ta_images.slice(0, imagesListed - imagesOff);
      if (trustAnchorSetDigestHex(attestedUpstreamToTrustAnchor({ operator_keys_pem, ta_images })) !== digest) continue;
      if (keysOff === 0 && imagesOff === 0) return "current";
      return { operatorKeys: keysListed - keysOff, operatorKeysListed: keysListed, taImages: ta_images.length, taImagesListed: imagesListed };
    }
  }
  return null;
}

/** Computes the canonical content-addressed SHA-256 hex digest of a caller's C8s trust-anchor set. */
export function trustAnchorSetDigestHex(trustAnchorSet: C8sTrustAnchorSet): string {
  const normalizedImages: Json[] = [...trustAnchorSet.taImages]
    .map((img) => ({
      name: img.name,
      mrtd: img.mrtd,
      rtmr1: img.rtmr1,
      rtmr2: img.rtmr2,
      ...(img.launchFile !== undefined ? { launchFile: img.launchFile } : {}),
      ...(img.launchFileDigest !== undefined ? { launchFileDigest: img.launchFileDigest } : {}),
    }))
    .sort((a, b) => (a.mrtd < b.mrtd ? -1 : a.mrtd > b.mrtd ? 1 : a.name.localeCompare(b.name)));
  const canonical: Json = {
    v: 1n,
    operatorKeysPem: trustAnchorSet.operatorKeysPem.replace(/\r\n/g, "\n").trim(),
    taImages: normalizedImages,
  };
  return sha256BareHex(jcsBytes(canonical));
}

function isHex64(value: unknown): value is string {
  return typeof value === "string" && SESSION_ID_PATTERN.test(value);
}

function isNonNegSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function ownProperty(obj: Record<string, unknown>, key: string): unknown {
  return Object.hasOwn(obj, key) ? obj[key] : undefined;
}

function validateAttestedSessionDocument(
  value: unknown,
): { readonly ok: true; readonly document: AttestedSessionDocument } | { readonly ok: false; readonly message: string } {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return { ok: false, message: "document must be an object" };
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length !== ATTESTED_SESSION_KEYS.size) {
    return { ok: false, message: `document must contain exactly ${ATTESTED_SESSION_KEYS.size} fields` };
  }
  for (const key of keys) {
    if (!ATTESTED_SESSION_KEYS.has(key)) {
      return { ok: false, message: `unexpected field "${key}"` };
    }
  }

  const version = ownProperty(obj, "version");
  if (version !== ATTESTED_SESSION_VERSION) {
    return { ok: false, message: `version must be "${ATTESTED_SESSION_VERSION}"` };
  }
  const provider_cluster = ownProperty(obj, "provider_cluster");
  if (typeof provider_cluster !== "string" || !ATTESTED_CLUSTER_PATTERN.test(provider_cluster)) {
    return { ok: false, message: "provider_cluster does not match ATTESTED_CLUSTER_PATTERN" };
  }
  const attest_lb_sha256 = ownProperty(obj, "attest_lb_sha256");
  if (!isHex64(attest_lb_sha256)) {
    return { ok: false, message: "attest_lb_sha256 must be 64 lowercase hex digits" };
  }
  const ca_evidence_sha256 = ownProperty(obj, "ca_evidence_sha256");
  if (!isHex64(ca_evidence_sha256)) {
    return { ok: false, message: "ca_evidence_sha256 must be 64 lowercase hex digits" };
  }
  const log_genesis = ownProperty(obj, "log_genesis");
  if (!isHex64(log_genesis)) {
    return { ok: false, message: "log_genesis must be 64 lowercase hex digits" };
  }
  const log_seq = ownProperty(obj, "log_seq");
  if (!isNonNegSafeInt(log_seq)) {
    return { ok: false, message: "log_seq must be a non-negative safe integer" };
  }
  const log_head_hash = ownProperty(obj, "log_head_hash");
  if (!isHex64(log_head_hash)) {
    return { ok: false, message: "log_head_hash must be 64 lowercase hex digits" };
  }
  const serving_leaf_sha256 = ownProperty(obj, "serving_leaf_sha256");
  if (!isHex64(serving_leaf_sha256)) {
    return { ok: false, message: "serving_leaf_sha256 must be 64 lowercase hex digits" };
  }
  const route_digest = ownProperty(obj, "route_digest");
  if (!isHex64(route_digest)) {
    return { ok: false, message: "route_digest must be 64 lowercase hex digits" };
  }
  const allowlist_digest = ownProperty(obj, "allowlist_digest");
  if (allowlist_digest !== null && !isHex64(allowlist_digest)) {
    return { ok: false, message: "allowlist_digest must be null or 64 lowercase hex digits" };
  }
  const model_id = ownProperty(obj, "model_id");
  if (typeof model_id !== "string" || !ATTESTED_MODEL_ID_PATTERN.test(model_id)) {
    return { ok: false, message: "model_id does not match ATTESTED_MODEL_ID_PATTERN" };
  }
  const anchor_set_digest = ownProperty(obj, "anchor_set_digest");
  if (!isHex64(anchor_set_digest)) {
    return { ok: false, message: "anchor_set_digest must be 64 lowercase hex digits" };
  }
  const verifier_version = ownProperty(obj, "verifier_version");
  if (typeof verifier_version !== "string" || !ATTESTED_VERIFIER_VERSION_PATTERN.test(verifier_version)) {
    return { ok: false, message: "verifier_version does not match ATTESTED_VERIFIER_VERSION_PATTERN" };
  }
  const not_before_ms = ownProperty(obj, "not_before_ms");
  if (!isNonNegSafeInt(not_before_ms)) {
    return { ok: false, message: "not_before_ms must be a non-negative safe integer" };
  }
  const not_after_ms = ownProperty(obj, "not_after_ms");
  if (!isNonNegSafeInt(not_after_ms)) {
    return { ok: false, message: "not_after_ms must be a non-negative safe integer" };
  }
  if (not_before_ms > not_after_ms) {
    return { ok: false, message: "not_before_ms must not exceed not_after_ms" };
  }

  return {
    ok: true,
    document: {
      version,
      provider_cluster,
      attest_lb_sha256,
      ca_evidence_sha256,
      log_genesis,
      log_seq: log_seq === 0 ? 0 : log_seq,
      log_head_hash,
      serving_leaf_sha256,
      route_digest,
      allowlist_digest,
      model_id,
      anchor_set_digest,
      verifier_version,
      not_before_ms: not_before_ms === 0 ? 0 : not_before_ms,
      not_after_ms: not_after_ms === 0 ? 0 : not_after_ms,
    },
  };
}

function toCanonicalJsonObject(doc: AttestedSessionDocument): JsonObject {
  return {
    version: doc.version,
    provider_cluster: doc.provider_cluster,
    attest_lb_sha256: doc.attest_lb_sha256,
    ca_evidence_sha256: doc.ca_evidence_sha256,
    log_genesis: doc.log_genesis,
    log_seq: BigInt(doc.log_seq),
    log_head_hash: doc.log_head_hash,
    serving_leaf_sha256: doc.serving_leaf_sha256,
    route_digest: doc.route_digest,
    allowlist_digest: doc.allowlist_digest,
    model_id: doc.model_id,
    anchor_set_digest: doc.anchor_set_digest,
    verifier_version: doc.verifier_version,
    not_before_ms: BigInt(doc.not_before_ms),
    not_after_ms: BigInt(doc.not_after_ms),
  };
}

/**
 * Validates `doc` against the strict 15-field `c8s-session/1` schema, enforces the UTF-8 byte cap,
 * and returns its exact RFC 8785 JCS string.
 */
export function serializeAttestedSession(doc: AttestedSessionDocument): string {
  const validated = validateAttestedSessionDocument(doc);
  if (!validated.ok) {
    throw new Error(`invalid attested session document: ${validated.message}`);
  }
  const canonical = jcsText(toCanonicalJsonObject(validated.document));
  if (utf8Bytes(canonical).byteLength > SESSION_OBJECT_MAX_BYTES) {
    throw new Error(`attested session document exceeds ${SESSION_OBJECT_MAX_BYTES} bytes`);
  }
  return canonical;
}

/** Validates `doc` against the strict `fides-session/1` schema, enforces the byte cap, and returns its JCS string. */
export function serializeFidesSession(doc: FidesSessionDocument): string {
  const validated = validateFidesSessionDocument(doc);
  if (!validated.ok) {
    throw new Error(`invalid fides session document: ${validated.message}`);
  }
  const canonical = jcsText(fidesSessionJsonObject(validated.document));
  if (utf8Bytes(canonical).byteLength > SESSION_OBJECT_MAX_BYTES) {
    throw new Error(`fides session document exceeds ${SESSION_OBJECT_MAX_BYTES} bytes`);
  }
  return canonical;
}

/**
 * Computes the content-addressed session ID (`sha256(utf8(JCS(doc)))`, 64 lowercase hex digits).
 * When passed a string, hashes its UTF-8 bytes directly; when passed a document object, serializes
 * it canonically first.
 */
export async function computeAttestedSessionId(docOrCanonical: AttestedSessionDocument | string): Promise<string> {
  const canonical = typeof docOrCanonical === "string" ? docOrCanonical : serializeAttestedSession(docOrCanonical);
  return sha256BareHex(utf8Bytes(canonical));
}

/**
 * Verifies that `canonicalText` is valid UTF-8 JSON within `SESSION_OBJECT_MAX_BYTES`, has no
 * duplicate keys, satisfies the strict 15-field `c8s-session/1` schema, equals its exact RFC 8785
 * JCS canonical serialization byte-for-byte, and hashes to `sessionId`.
 */
export async function verifyAttestedSessionBytes(
  sessionId: string,
  canonicalText: string,
): Promise<VerifyAttestedSessionResult> {
  if (typeof sessionId !== "string" || !SESSION_ID_PATTERN.test(sessionId)) {
    return { ok: false, reason: "invalid_session_id" };
  }
  if (typeof canonicalText !== "string" || !canonicalText.isWellFormed()) {
    return { ok: false, reason: "invalid_utf8" };
  }
  const bytes = utf8Bytes(canonicalText);
  if (bytes.byteLength === 0) {
    return { ok: false, reason: "empty_document" };
  }
  if (bytes.byteLength > SESSION_OBJECT_MAX_BYTES) {
    return { ok: false, reason: "document_too_large" };
  }
  let serde: ReturnType<typeof readSerdeBytes>;
  try {
    serde = readSerdeBytes(bytes);
  } catch {
    return { ok: false, reason: "invalid_json" };
  }
  if (serde.duplicateKeys) {
    return { ok: false, reason: "duplicate_keys" };
  }
  if (!isObject(serde.value)) {
    return { ok: false, reason: "not_an_object" };
  }
  const candidate: Record<string, unknown> = {};
  for (const key of Object.keys(serde.value)) {
    const val = get(serde.value, key);
    if (typeof val === "bigint") {
      if (val < 0n || val > MAX_SAFE_BIGINT) {
        return { ok: false, reason: "integer_out_of_range" };
      }
      Object.defineProperty(candidate, key, { value: Number(val), enumerable: true, writable: true, configurable: true });
    } else if (typeof val === "number") {
      return { ok: false, reason: "non_integer_number" };
    } else {
      Object.defineProperty(candidate, key, { value: val, enumerable: true, writable: true, configurable: true });
    }
  }
  // The version says which schema applies; one this reader does not know is refused as such, never read as c8s.
  const version = Object.hasOwn(candidate, "version") ? candidate.version : undefined;
  let document: AnyAttestedSessionDocument;
  let canonical: string;
  if (version === ATTESTED_SESSION_VERSION) {
    const parsed = validateAttestedSessionDocument(candidate);
    if (!parsed.ok) return { ok: false, reason: "invalid_schema" };
    document = parsed.document;
    canonical = serializeAttestedSession(parsed.document);
  } else if (version === FIDES_SESSION_VERSION) {
    const parsed = validateFidesSessionDocument(candidate);
    if (!parsed.ok) return { ok: false, reason: "invalid_schema" };
    document = parsed.document;
    canonical = serializeFidesSession(parsed.document);
  } else {
    return { ok: false, reason: "unsupported_version" };
  }
  if (canonical !== canonicalText) {
    return { ok: false, reason: "non_canonical_json" };
  }
  const actualId = sha256BareHex(bytes);
  if (actualId !== sessionId) {
    return { ok: false, reason: "session_id_mismatch" };
  }
  return { ok: true, document, bytes };
}

type RequestMoment =
  | { readonly ok: true; readonly at: bigint; readonly field: "sent_at" | "served_at" }
  | { readonly ok: false; readonly code: AttestedUpstreamVerifyErrorCode; readonly detail: string };

/**
 * The second a session is judged at: the event's `sent_at`, when the request went to the machine, so an answer that
 * outlasts the session's window still verifies; `served_at` (the receipt's end) only for a `c8s-session/1` event written
 * before `sent_at` existed. A receipt is never served before its request was sent.
 */
function requestMoment(input: VerifyAttestedUpstreamSessionInput, sentAtRequired: boolean): RequestMoment {
  const sentAt = input.event.sentAt;
  if (sentAt === undefined) {
    if (sentAtRequired) return { ok: false, code: "sent_at_missing", detail: "a fides-cvm/v1 upstream.verified event carries sent_at, the time the request went to the machine" };
    return { ok: true, at: input.servedAt, field: "served_at" };
  }
  if (input.servedAt < sentAt) {
    return { ok: false, code: "served_before_sent", detail: `receipt served_at ${input.servedAt.toString()}s precedes upstream.verified sent_at ${sentAt.toString()}s` };
  }
  return { ok: true, at: sentAt, field: "sent_at" };
}

/**
 * Holds the request's second to the session's window. The second is the half-open millisecond interval
 * `[at * 1000, at * 1000 + 999]`, while the entry verified `[not_before_ms, not_after_ms]`: exact bigint arithmetic, so
 * fractional-ms bounds that overlap the second stay valid without any extra clock skew.
 */
function checkWindow(moment: { readonly at: bigint; readonly field: "sent_at" | "served_at" }, doc: { readonly not_before_ms: number; readonly not_after_ms: number }): VerifyAttestedUpstreamSessionResult | null {
  const startMs = moment.at * 1000n;
  const endMs = startMs + 999n;
  const sent = moment.field === "sent_at";
  const label = sent ? "upstream.verified sent_at" : "receipt served_at";
  if (endMs < BigInt(doc.not_before_ms)) {
    return { ok: false, code: sent ? "sent_before_session_window" : "served_before_session_window", detail: `${label} ${moment.at.toString()}s precedes session not_before_ms ${doc.not_before_ms}` };
  }
  if (startMs > BigInt(doc.not_after_ms)) {
    return { ok: false, code: sent ? "sent_after_session_window" : "served_after_session_window", detail: `${label} ${moment.at.toString()}s exceeds session not_after_ms ${doc.not_after_ms}` };
  }
  return null;
}

/**
 * Strict retirement with zero clock skew, at the request's second: retired anchors stay listed through the receipt
 * retention window so historical receipts (`at < retire_after`) verify, while one at or after `retire_after` fails
 * distinctly from an unlisted anchor.
 */
function checkRetired(moment: { readonly at: bigint; readonly field: "sent_at" | "served_at" }, anchor: { readonly id: string; readonly retire_after?: bigint | null }): VerifyAttestedUpstreamSessionResult | null {
  if (anchor.retire_after === undefined || anchor.retire_after === null || moment.at < anchor.retire_after) return null;
  const sent = moment.field === "sent_at";
  return {
    ok: false,
    code: sent ? "anchor_retired_before_sent_at" : "anchor_retired_before_served_at",
    detail: `attested upstream anchor "${anchor.id}" retired at ${anchor.retire_after.toString()}s (${sent ? "upstream.verified sent_at" : "receipt served_at"} ${moment.at.toString()}s)`,
  };
}

/**
 * Verifies one receipt `upstream.verified` event against its content-addressed `c8s-session/1`
 * document, the event's signed `sent_at` (or, for a c8s event without it, the receipt's signed `served_at`), and the
 * signed release list's `attested_upstreams` trust anchors.
 *
 * Pure and fail-closed: never throws on untrusted input and distinguishes retired anchors
 * (`anchor_retired_before_sent_at`, `anchor_retired_before_served_at`) from unlisted anchors (`anchor_missing_from_list`).
 */
export async function verifyAttestedUpstreamSession(
  input: VerifyAttestedUpstreamSessionInput,
): Promise<VerifyAttestedUpstreamSessionResult> {
  const checked = await verifyAttestedSessionBytes(input.event.sessionId, input.canonicalText);
  if (!checked.ok) {
    return {
      ok: false,
      code: checked.reason,
      detail: `attested session ${input.event.sessionId} failed document verification (${checked.reason})`,
    };
  }
  if (checked.document.version === FIDES_SESSION_VERSION) return verifyFidesUpstreamSession(input, checked.document);
  const doc = checked.document;

  if (doc.model_id !== input.event.modelId) {
    return {
      ok: false,
      code: "model_id_mismatch",
      detail: `session model_id "${doc.model_id}" does not match receipt event model_id "${input.event.modelId}"`,
    };
  }

  if (input.event.cacheScopeSha256 !== undefined && !isHex64(input.event.cacheScopeSha256)) {
    return {
      ok: false,
      code: "invalid_cache_scope_sha256",
      detail: "receipt upstream.verified event has malformed 64-hex cache_scope_sha256",
    };
  }

  const moment = requestMoment(input, false);
  if (!moment.ok) return moment;
  const outside = checkWindow(moment, doc);
  if (outside !== null) return outside;

  const anchor = input.attestedUpstreams.find(
    (entry): entry is C8sUpstreamAnchor => entry.protocol === C8S_ATTEST_LB_VERSION && entry.genesis === doc.log_genesis,
  );
  if (anchor === undefined) {
    return {
      ok: false,
      code: "anchor_missing_from_list",
      detail: `no attested upstream anchor in the release list matches log_genesis ${doc.log_genesis}`,
    };
  }

  const retired = checkRetired(moment, anchor);
  if (retired !== null) return retired;

  if (doc.provider_cluster !== anchor.cluster) {
    return {
      ok: false,
      code: "provider_cluster_mismatch",
      detail: `session provider_cluster "${doc.provider_cluster}" does not match anchor "${anchor.id}" cluster "${anchor.cluster}"`,
    };
  }

  const version = anchorVersionOf(anchor, doc.anchor_set_digest);
  if (version === null) {
    return {
      ok: false,
      code: "anchor_set_digest_mismatch",
      detail: `session anchor_set_digest ${doc.anchor_set_digest} does not match release-list anchor "${anchor.id}" digest ${trustAnchorSetDigestHex(attestedUpstreamToTrustAnchor(anchor))}, nor an earlier version of it`,
    };
  }

  return {
    ok: true,
    verified: {
      protocol: C8S_ATTEST_LB_VERSION,
      sessionId: input.event.sessionId,
      providerCluster: doc.provider_cluster,
      modelId: doc.model_id,
      required: input.event.required,
      logGenesis: doc.log_genesis,
      logSeq: doc.log_seq,
      logHeadHash: doc.log_head_hash,
      servingLeafSha256: doc.serving_leaf_sha256,
      routeDigest: doc.route_digest,
      allowlistDigest: doc.allowlist_digest,
      anchorSetDigest: doc.anchor_set_digest,
      verifierVersion: doc.verifier_version,
      notBeforeMs: doc.not_before_ms,
      notAfterMs: doc.not_after_ms,
      anchorId: anchor.id,
      ...(input.event.cacheScopeSha256 !== undefined ? { cacheScopeSha256: input.event.cacheScopeSha256 } : {}),
      ...(version === "current" ? {} : { earlierAnchor: version }),
    },
  };
}

/** The OpenSSH fingerprint of an anchor's owner key line, or null for a line that does not parse. */
function ownerKeyFingerprint(line: string): string | null {
  try {
    return parseSshPublicKey(line).fingerprint;
  } catch {
    return null;
  }
}

/**
 * The `fides-session/1` half of {@link verifyAttestedUpstreamSession}. It holds the document to the event (model id,
 * no cache scope digest: this path's salt is in `request.modified`), the event's `sent_at` (required; inside the validity
 * window, and not after the receipt's `served_at`), and the release list: an anchor of this protocol with the document's
 * id, not retired at `sent_at`,
 * whose `expected_weights` holds the document's build, whose `min_allowlist_version` the document's allowlist
 * version meets, and whose `owner_keys` hold the allowlist's signer. The machine's measurements and TLS key against the allowlist's text are the entry's check: this
 * reader has the allowlist's digest, not its text.
 */
function verifyFidesUpstreamSession(
  input: VerifyAttestedUpstreamSessionInput,
  doc: FidesSessionDocument,
): VerifyAttestedUpstreamSessionResult {
  if (doc.model_id !== input.event.modelId) {
    return { ok: false, code: "model_id_mismatch", detail: `session model_id "${doc.model_id}" does not match receipt event model_id "${input.event.modelId}"` };
  }
  if (input.event.cacheScopeSha256 !== undefined) {
    return { ok: false, code: "unexpected_cache_scope_sha256", detail: "a fides-cvm/v1 upstream.verified event carries no cache_scope_sha256; its salt is in request.modified" };
  }
  const moment = requestMoment(input, true);
  if (!moment.ok) return moment;
  const outside = checkWindow(moment, doc);
  if (outside !== null) return outside;
  const anchor = input.attestedUpstreams.find(
    (entry): entry is FidesUpstreamAnchor => entry.protocol === FIDES_CVM_PROTOCOL && entry.id === doc.anchor_id,
  );
  const unsupported = input.attestedUpstreams.find((entry) => entry.protocol === "unsupported" && entry.id === doc.anchor_id);
  if (unsupported !== undefined) {
    return { ok: false, code: "anchor_unsupported", detail: `this verifier version cannot check anchor "${doc.anchor_id}" in the release list (it does not indicate an altered answer); update gray-lane-verify and check this receipt again` };
  }
  if (anchor === undefined) {
    return { ok: false, code: "anchor_missing_from_list", detail: `no fides-cvm/v1 anchor in the release list has id "${doc.anchor_id}"` };
  }
  const retired = checkRetired(moment, anchor);
  if (retired !== null) return retired;
  if (doc.allowlist_version < anchor.min_allowlist_version) {
    return {
      ok: false,
      code: "allowlist_below_anchor_floor",
      detail: `session allowlist version ${doc.allowlist_version} is below anchor "${anchor.id}" min_allowlist_version ${anchor.min_allowlist_version}`,
    };
  }
  if (!anchor.expected_weights.some((b) => b.model === doc.model && b.revision === doc.revision && b.manifest_sha256 === doc.manifest_sha256)) {
    return { ok: false, code: "build_not_in_anchor", detail: `session build ${doc.model}@${doc.revision} is not one of anchor "${anchor.id}" expected_weights` };
  }
  // The allowlist's signer must be one of the anchor's owner keys today. A key removed from the anchor (after a
  // compromise) withdraws the receipts served under allowlists it signed, as a raised floor does. The signature itself
  // is checked by the entry; this reader has the signer's fingerprint, not the allowlist.
  if (!anchor.owner_keys.some((line) => ownerKeyFingerprint(line) === doc.allowlist_signer_fingerprint)) {
    return { ok: false, code: "signer_not_in_anchor", detail: `session allowlist signer ${doc.allowlist_signer_fingerprint} is not one of anchor "${anchor.id}" owner_keys` };
  }
  return {
    ok: true,
    verified: {
      protocol: FIDES_CVM_PROTOCOL,
      sessionId: input.event.sessionId,
      modelId: doc.model_id,
      required: input.event.required,
      anchorId: anchor.id,
      allowlistVersion: doc.allowlist_version,
      allowlistSha256: doc.allowlist_sha256,
      allowlistSignerFingerprint: doc.allowlist_signer_fingerprint,
      servingSpkiSha256: doc.serving_spki_sha256,
      evidenceSha256: doc.evidence_sha256,
      model: doc.model,
      revision: doc.revision,
      manifestSha256: doc.manifest_sha256,
      verifierVersion: doc.verifier_version,
      notBeforeMs: doc.not_before_ms,
      notAfterMs: doc.not_after_ms,
    },
  };
}
