/**
 * What an entry kept of one `fides-cvm/v1` verification, so the machine can be checked again later: the allowlist's
 * signed text, the machine's evidence, NVIDIA's manifests and OCSP answers, and Intel's TDX collateral, each stored by
 * the SHA-256 of its bytes, and a record that names them for one session.
 *
 * `verifyFidesSessionEvidence` is the one check, run by the entry on the exact pieces it is about to keep (it pins the
 * machine only when it passes) and by a customer's verifier on the pieces it fetched: `verifyFidesNode` replayed at
 * the session document's `not_before_ms`, the one time the entry judged everything at, and every fact compared with
 * the document. What it cannot show stays the entry's word: that the challenge was fresh (`nonce_sent_at_ms` and the
 * nonce are the entry's), that the allowlist was not behind a floor the entry had seen above the anchor's
 * `min_allowlist_version`, and that no equivocation had been seen. A pass means the machine was good as of
 * `not_before_ms`; a certificate revoked later does not show.
 */
import { jcsText, sha256BareHex, utf8Bytes } from "@gray/attest";
import { isObject, parsePlain, parseStrict, type Json } from "@gray/json";
import type { QuoteVerifier } from "../attestation.ts";
import { fidesTrustAnchors, type FidesUpstreamAnchor } from "./anchor.ts";
import { verifyFidesNode } from "./index.ts";
import { fidesSessionJsonObject, validateFidesSessionDocument, type FidesSessionDocument } from "./session.ts";
import { FIDES_LIMITS, type FidesFailureCode, type FidesServedUnit, type VerifiedFidesFacts } from "./types.ts";

export const FIDES_EVIDENCE_RECORD_VERSION = "fides-evidence-record/1";

/** Where an entry gives a receipt's owner the evidence of one fides session the receipt cites. */
export function fidesEvidencePath(receiptId: string, sessionId: string): string {
  return `/v1/aci/receipts/${encodeURIComponent(receiptId)}/upstream-evidence/${sessionId}`;
}
/** The entry kept the evidence once and no longer does (past its retention). */
export const FIDES_EVIDENCE_NOT_KEPT = "fides_evidence_not_kept";
/** The entry keeps the evidence but does not give it out (its serving setting is off). */
export const FIDES_EVIDENCE_NOT_SERVED = "fides_evidence_not_served";
/** The bundle a verifier reads: the record and every piece it names, base64. */
export const FIDES_EVIDENCE_BUNDLE_VERSION = "fides-evidence-bundle/1";

/** The most pieces of each kind one record names, and the largest piece: bounds a reader holds to before decoding. */
export const FIDES_EVIDENCE_LIMITS = Object.freeze({
  MAX_RIMS: 16,
  MAX_OCSP: 128,
  MAX_PIECE_BYTES: FIDES_LIMITS.MAX_EVIDENCE_BYTES,
  MAX_BUNDLE_BYTES: 4 * 1024 * 1024,
});

export interface FidesEvidenceRecord {
  readonly version: typeof FIDES_EVIDENCE_RECORD_VERSION;
  readonly session_id: string;
  /** The entry's challenge and when it sent it: the entry's word, held to the document's window by the replay. */
  readonly nonce: string;
  readonly nonce_sent_at_ms: number;
  readonly allowlist: string;
  readonly evidence: string;
  /** NVIDIA's manifests by id, sorted by id. */
  readonly rims: readonly { readonly rim_id: string; readonly sha256: string }[];
  /** OCSP answers by the SHA-256 of the certificate they answer for, sorted by it. */
  readonly ocsp: readonly { readonly cert_sha256: string; readonly sha256: string }[];
  /** Intel's TDX collateral (dcap-qvl's `Collateral`, as JSON). */
  readonly tdx_collateral: string;
}

export const FIDES_EVIDENCE_FAILURE_CODES = [
  "evidence_record_invalid",
  "evidence_piece_missing",
  "evidence_piece_mismatch",
  "evidence_replay_failed",
  "evidence_fact_mismatch",
] as const;
export type FidesEvidenceFailureCode = (typeof FIDES_EVIDENCE_FAILURE_CODES)[number];

export type FidesEvidenceResult =
  | { readonly ok: true; readonly facts: VerifiedFidesFacts }
  | { readonly ok: false; readonly code: FidesEvidenceFailureCode; readonly detail: string; readonly replayCode?: FidesFailureCode };

const HEX_64 = /^[0-9a-f]{64}$/;
const RIM_ID = /^[A-Za-z0-9._:-]{1,128}$/;

/** The record's canonical bytes (JCS). */
export function serializeFidesEvidenceRecord(record: FidesEvidenceRecord): string {
  return jcsText(recordJson(record));
}

/** The record as JSON for JCS, whose integers are bigints. */
function recordJson(record: FidesEvidenceRecord): Json {
  return { ...record, nonce_sent_at_ms: BigInt(record.nonce_sent_at_ms), rims: [...record.rims], ocsp: [...record.ocsp] } as unknown as Json;
}

/** The SHA-256 a piece is stored by. */
export function fidesEvidencePieceId(bytes: Uint8Array): string {
  return sha256BareHex(bytes);
}

/** A record read strictly: every member, nothing else, sorted lists, no repeated item. Null when it is not one. */
export function parseFidesEvidenceRecord(value: unknown): FidesEvidenceRecord | null {
  if (!isObject(value as Json)) return null;
  const v = value as Record<string, unknown>;
  const keys = ["version", "session_id", "nonce", "nonce_sent_at_ms", "allowlist", "evidence", "rims", "ocsp", "tdx_collateral"];
  if (Object.keys(v).length !== keys.length || !keys.every((k) => Object.hasOwn(v, k))) return null;
  if (v.version !== FIDES_EVIDENCE_RECORD_VERSION) return null;
  for (const k of ["session_id", "nonce", "allowlist", "evidence", "tdx_collateral"]) {
    if (typeof v[k] !== "string" || !HEX_64.test(v[k] as string)) return null;
  }
  const sentAt = typeof v.nonce_sent_at_ms === "bigint" ? Number(v.nonce_sent_at_ms) : v.nonce_sent_at_ms;
  if (typeof sentAt !== "number" || !Number.isSafeInteger(sentAt) || sentAt < 0) return null;
  const rims = listOf(v.rims, FIDES_EVIDENCE_LIMITS.MAX_RIMS, "rim_id", RIM_ID);
  const ocsp = listOf(v.ocsp, FIDES_EVIDENCE_LIMITS.MAX_OCSP, "cert_sha256", HEX_64);
  if (rims === null || ocsp === null) return null;
  return {
    version: FIDES_EVIDENCE_RECORD_VERSION,
    session_id: v.session_id as string,
    nonce: v.nonce as string,
    nonce_sent_at_ms: sentAt,
    allowlist: v.allowlist as string,
    evidence: v.evidence as string,
    rims: rims.map(([rim_id, sha256]) => ({ rim_id, sha256 })),
    ocsp: ocsp.map(([cert_sha256, sha256]) => ({ cert_sha256, sha256 })),
    tdx_collateral: v.tdx_collateral as string,
  };
}

function listOf(value: unknown, max: number, idKey: string, idPattern: RegExp): [string, string][] | null {
  if (!Array.isArray(value) || value.length > max) return null;
  const out: [string, string][] = [];
  for (const item of value) {
    if (!isObject(item as Json)) return null;
    const entry = item as Record<string, unknown>;
    if (Object.keys(entry).length !== 2) return null;
    const id = entry[idKey];
    const sha = entry.sha256;
    if (typeof id !== "string" || !idPattern.test(id) || typeof sha !== "string" || !HEX_64.test(sha)) return null;
    if (out.length > 0 && !(out[out.length - 1]![0] < id)) return null;
    out.push([id, sha]);
  }
  return out;
}

export interface VerifyFidesSessionEvidenceInput {
  readonly sessionId: string;
  readonly document: FidesSessionDocument;
  readonly record: FidesEvidenceRecord;
  /** Pieces by the SHA-256 of their bytes. */
  readonly pieces: ReadonlyMap<string, Uint8Array>;
  readonly anchor: FidesUpstreamAnchor;
  /** A DCAP quote verifier over the stored Intel collateral, at `nowSecs` (`collateralQuoteVerifier` in Node). */
  readonly quoteVerifierFor: (collateral: Json, nowSecs: number) => QuoteVerifier;
}

/**
 * The machine of a `fides-session/1` document checked again from what the entry kept: pieces against their digests,
 * `verifyFidesNode` at the document's `not_before_ms` under the anchor (its owner keys, its `min_allowlist_version`
 * and its expected builds), and its facts against the document. Never throws.
 */
export async function verifyFidesSessionEvidence(input: VerifyFidesSessionEvidenceInput): Promise<FidesEvidenceResult> {
  try {
    return await check(input);
  } catch (error) {
    return { ok: false, code: "evidence_record_invalid", detail: error instanceof Error ? error.message : "the evidence could not be read" };
  }
}

async function check(input: VerifyFidesSessionEvidenceInput): Promise<FidesEvidenceResult> {
  const { document: doc, record, pieces } = input;
  // The document is held to the session id here, not by the caller: the id is the SHA-256 of its JCS text.
  if (!validateFidesSessionDocument(doc).ok || !HEX_64.test(input.sessionId) || sha256BareHex(utf8Bytes(jcsText(fidesSessionJsonObject(doc)))) !== input.sessionId) {
    return { ok: false, code: "evidence_record_invalid", detail: "the document is not this session's" };
  }
  if (record.session_id !== input.sessionId) {
    return { ok: false, code: "evidence_record_invalid", detail: "the record is not this session's" };
  }
  const piece = (sha256: string): Uint8Array | null => {
    const bytes = pieces.get(sha256);
    return bytes === undefined || bytes.byteLength > FIDES_EVIDENCE_LIMITS.MAX_PIECE_BYTES ? null : bytes;
  };
  const named = [record.allowlist, record.evidence, record.tdx_collateral, ...record.rims.map((r) => r.sha256), ...record.ocsp.map((o) => o.sha256)];
  for (const sha256 of named) {
    const bytes = piece(sha256);
    if (bytes === null) return { ok: false, code: "evidence_piece_missing", detail: `piece ${sha256.slice(0, 12)}... is not supplied` };
    if (fidesEvidencePieceId(bytes) !== sha256) return { ok: false, code: "evidence_piece_mismatch", detail: `piece ${sha256.slice(0, 12)}... is other bytes` };
  }
  const text = (sha256: string): string => new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(piece(sha256)!);
  // Intel's collateral is dcap-qvl's JSON as Intel's service gave it: its byte lists are numbers, not bigints.
  const collateral = parsePlain(text(record.tdx_collateral)) as Json;
  const at = doc.not_before_ms;
  const replay = await verifyFidesNode(
    { allowlist: piece(record.allowlist)!, evidence: piece(record.evidence)! },
    // Builds are held below for the document's unit alone, as the receipt holds the build that served: another unit of
    // the machine leaving the anchor later does not withdraw this session.
    { ...fidesTrustAnchors(input.anchor), expectedWeights: undefined },
    {
      observedSpkiSha256: doc.serving_spki_sha256,
      expectedNonce: record.nonce,
      nonceSentAtMs: record.nonce_sent_at_ms,
      quoteVerifier: input.quoteVerifierFor(collateral, Math.floor(at / 1000)),
      gpuCollateral: {
        rims: new Map(record.rims.map((r) => [r.rim_id, text(r.sha256)])),
        ocsp: new Map(record.ocsp.map((o) => [o.cert_sha256, piece(o.sha256)!])),
      },
      nowMs: at,
    },
  );
  if (!replay.ok) return { ok: false, code: "evidence_replay_failed", detail: `${replay.code}: ${replay.detail}`, replayCode: replay.code };
  const facts = replay.facts;
  const unit = fidesUnitFor(facts.units, doc.model_id);
  if (unit !== undefined && !input.anchor.expected_weights.some((w) => w.model === unit.model && w.revision === unit.revision && w.manifest_sha256 === unit.weightsManifestSha256)) {
    return { ok: false, code: "evidence_replay_failed", detail: `weights_mismatch: ${unit.model} at ${unit.revision} is not a build the anchor expects`, replayCode: "weights_mismatch" };
  }
  const differs = fidesEvidenceMismatches(facts, doc, input.anchor.id, at);
  if (differs.length > 0) return { ok: false, code: "evidence_fact_mismatch", detail: `the document's ${differs.join(", ")} differ from the replay` };
  return { ok: true, facts };
}

/**
 * The members of a session document the replay at `atMs` does not bear out, by name (empty when it does): pure, so the
 * comparison is tested on machines no recording has, such as one with two units.
 */
export function fidesEvidenceMismatches(facts: VerifiedFidesFacts, doc: FidesSessionDocument, anchorId: string, atMs: number): string[] {
  // The unit the request's model reaches on this machine, by the entry's own rule, and that unit's build.
  const unit = fidesUnitFor(facts.units, doc.model_id);
  // Every member of the document, each with what the replay says of it. The type takes every member, so a member added
  // to fides-session/1 cannot go unchecked.
  const held: { readonly [K in keyof FidesSessionDocument]: unknown } = {
    version: doc.version, // the schema's; the caller has validated the document
    anchor_id: anchorId,
    // Found by the entry's rule; model, revision and manifest are that unit's.
    model_id: unit === undefined ? undefined : doc.model_id,
    model: unit?.model,
    revision: unit?.revision,
    manifest_sha256: unit?.weightsManifestSha256,
    allowlist_version: facts.allowlistVersion,
    allowlist_sha256: facts.allowlistSha256,
    allowlist_signer_fingerprint: facts.allowlistSignerFingerprint,
    serving_spki_sha256: facts.spkiSha256,
    evidence_sha256: facts.evidenceSha256,
    config_sha256: facts.configSha256,
    mrtd: facts.measurements.mrtd,
    rtmr0: facts.measurements.rtmr0,
    rtmr1: facts.measurements.rtmr1,
    rtmr2: facts.measurements.rtmr2,
    rtmr3: facts.measurements.rtmr3,
    tcb_status: facts.tcbStatus,
    gpu_count: facts.gpus.length,
    // Which build of the entry's verifier wrote the document: the entry's word, not a fact of the machine.
    verifier_version: doc.verifier_version,
    // The replay ran at this time.
    not_before_ms: atMs,
    // The window the entry wrote is the replay's, to the second. It fixes `nonce_sent_at_ms` only when the challenge's
    // own end (sent plus the session's age) is the earliest of the three ends; the window itself is held either way.
    not_after_ms: Math.floor(facts.validUntilMs / 1000) * 1000,
  };
  return (Object.keys(doc) as (keyof FidesSessionDocument)[]).filter((name) => held[name] !== doc[name]);
}

/** The unit a request for `model` reaches on a machine: by its model or one of its API names, never another unit. */
export function fidesUnitFor(units: readonly FidesServedUnit[], model: string): FidesServedUnit | undefined {
  return units.find((u) => u.model === model || u.names.includes(model));
}

/** A bundle's text read into a record and its pieces; null when it is not one, or past the bounds. */
export function parseFidesEvidenceBundle(text: string): { readonly record: FidesEvidenceRecord; readonly pieces: ReadonlyMap<string, Uint8Array> } | null {
  if (utf8Bytes(text).byteLength > FIDES_EVIDENCE_LIMITS.MAX_BUNDLE_BYTES) return null;
  let value: Json;
  try {
    value = parseStrict(text);
  } catch {
    return null;
  }
  if (!isObject(value)) return null;
  const v = value as Record<string, unknown>;
  if (v.version !== FIDES_EVIDENCE_BUNDLE_VERSION || Object.keys(v).length !== 3 || !isObject(v.pieces as Json)) return null;
  const record = parseFidesEvidenceRecord(v.record);
  if (record === null) return null;
  const pieces = new Map<string, Uint8Array>();
  for (const [sha256, b64] of Object.entries(v.pieces as Record<string, unknown>)) {
    const bytes = typeof b64 === "string" ? base64Bytes(b64) : null;
    if (!HEX_64.test(sha256) || bytes === null) return null;
    pieces.set(sha256, bytes);
  }
  return { record, pieces };
}

/** The bundle a reader is given: the record and its pieces, base64, sorted by digest. */
export function serializeFidesEvidenceBundle(record: FidesEvidenceRecord, pieces: ReadonlyMap<string, Uint8Array>): string {
  const named = [...new Set([record.allowlist, record.evidence, record.tdx_collateral, ...record.rims.map((r) => r.sha256), ...record.ocsp.map((o) => o.sha256)])].sort();
  const out: Record<string, string> = {};
  for (const sha256 of named) {
    const bytes = pieces.get(sha256);
    if (bytes === undefined) throw new Error(`piece ${sha256.slice(0, 12)}... is missing`);
    out[sha256] = bytesBase64(bytes);
  }
  return jcsText({ version: FIDES_EVIDENCE_BUNDLE_VERSION, record: recordJson(record), pieces: out } as unknown as Json);
}

function bytesBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

/** Standard base64 as `bytesBase64` writes it, or null: any other text (a bad character, other padding) is refused. */
function base64Bytes(text: string): Uint8Array | null {
  let binary: string;
  try {
    binary = atob(text);
  } catch {
    return null;
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return bytesBase64(out) === text ? out : null;
}
