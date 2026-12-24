import { bytesToLowerHex, jcsText } from "@gray/attest";
import { get, isObject, readSerdeBytes, type JsonObject } from "@gray/json";
import { z } from "zod";
import { BridgeWireError, fromZod } from "./error.ts";

/**
 * Content-addressed `c8s-session/1` attestation session documents and the `sessions.put` /
 * `sessions.get` lane-bridge wire operations.
 *
 * A session document carries attestation verification facts only (no request bodies, prompts,
 * customer or account identifiers, or keys). Its identifier is the lowercase hex SHA-256 of its
 * exact RFC 8785 JCS UTF-8 bytes, stored in R2 under `s/v1/<session_id>`.
 */

export const ATTESTED_SESSION_VERSION = "c8s-session/1" as const;
export const SESSIONS_TARGET = "sessions" as const;
export const SESSION_OBJECT_KEY_PREFIX = "s/v1/" as const;
export const SESSION_ID_PATTERN = /^[0-9a-f]{64}$/;
export const SESSION_OBJECT_MAX_BYTES = 16 * 1024;
export const ATTESTED_CLUSTER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export const SESSION_PUT_OUTCOMES = ["stored", "already_exists"] as const;
export type SessionPutOutcome = (typeof SESSION_PUT_OUTCOMES)[number];

const UTF8 = new TextEncoder();
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

const hex64 = z.string().regex(SESSION_ID_PATTERN, "64 lowercase hex digits");
const nonNegSafeInt = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);

export const attestedSessionDocumentSchema = z
  .object({
    version: z.literal(ATTESTED_SESSION_VERSION),
    provider_cluster: z.string().regex(ATTESTED_CLUSTER_PATTERN),
    attest_lb_sha256: hex64,
    ca_evidence_sha256: hex64,
    log_genesis: hex64,
    log_seq: nonNegSafeInt,
    log_head_hash: hex64,
    serving_leaf_sha256: hex64,
    route_digest: hex64,
    allowlist_digest: hex64.nullable(),
    model_id: z.string().regex(/^[\x21-\x7e]{1,256}$/),
    anchor_set_digest: hex64,
    verifier_version: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$/),
    not_before_ms: nonNegSafeInt,
    not_after_ms: nonNegSafeInt,
  })
  .strict()
  .refine((d) => d.not_before_ms <= d.not_after_ms, "not_before_ms must not exceed not_after_ms");

export type AttestedSessionDocument = z.infer<typeof attestedSessionDocumentSchema>;

/**
 * `fides-session/1`: what an entry verified about one `fides-cvm/v1` machine (digests and facts only, no request,
 * customer or key). The same document as `@gray/lane-verify`'s `fides/session.ts`; test/attested-session-parity
 * holds the two readers to one answer.
 */
export const FIDES_SESSION_VERSION = "fides-session/1" as const;
/** The longest window a reader accepts: an hour plus the 60 s clock skew (`@gray/lane-verify` `FIDES_SESSION_MAX_WINDOW_MS`; the parity test holds the two). */
export const FIDES_SESSION_MAX_WINDOW_MS = 60 * 60 * 1000 + 60 * 1000;
const hex96 = z.string().regex(/^[0-9a-f]{96}$/, "96 lowercase hex digits");
const visibleName = z.string().regex(/^[\x21-\x7e]{1,256}$/);

export const fidesSessionDocumentSchema = z
  .object({
    version: z.literal(FIDES_SESSION_VERSION),
    anchor_id: z.string().regex(/^[a-z0-9][a-z0-9._-]{0,63}$/),
    model_id: visibleName,
    allowlist_version: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
    allowlist_sha256: hex64,
    allowlist_signer_fingerprint: z.string().regex(/^SHA256:[A-Za-z0-9+/]{43}$/),
    serving_spki_sha256: hex64,
    evidence_sha256: hex64,
    config_sha256: hex64,
    mrtd: hex96,
    rtmr0: hex96,
    rtmr1: hex96,
    rtmr2: hex96,
    rtmr3: hex96,
    tcb_status: z.literal("UpToDate"),
    model: visibleName,
    revision: visibleName,
    manifest_sha256: hex64,
    gpu_count: z.number().int().min(1).max(64),
    verifier_version: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$/),
    not_before_ms: nonNegSafeInt,
    not_after_ms: nonNegSafeInt,
  })
  .strict()
  .refine((d) => d.not_before_ms <= d.not_after_ms, "not_before_ms must not exceed not_after_ms")
  .refine((d) => d.not_after_ms - d.not_before_ms <= FIDES_SESSION_MAX_WINDOW_MS, "the window must be at most an hour and a minute");

export type FidesSessionDocument = z.infer<typeof fidesSessionDocumentSchema>;

/** A session document of either protocol, told apart by `version`. */
export type AnyAttestedSessionDocument = AttestedSessionDocument | FidesSessionDocument;

function fidesCanonicalJsonObject(doc: FidesSessionDocument): JsonObject {
  return {
    version: doc.version,
    anchor_id: doc.anchor_id,
    model_id: doc.model_id,
    allowlist_version: BigInt(doc.allowlist_version),
    allowlist_sha256: doc.allowlist_sha256,
    allowlist_signer_fingerprint: doc.allowlist_signer_fingerprint,
    serving_spki_sha256: doc.serving_spki_sha256,
    evidence_sha256: doc.evidence_sha256,
    config_sha256: doc.config_sha256,
    mrtd: doc.mrtd,
    rtmr0: doc.rtmr0,
    rtmr1: doc.rtmr1,
    rtmr2: doc.rtmr2,
    rtmr3: doc.rtmr3,
    tcb_status: doc.tcb_status,
    model: doc.model,
    revision: doc.revision,
    manifest_sha256: doc.manifest_sha256,
    gpu_count: BigInt(doc.gpu_count),
    verifier_version: doc.verifier_version,
    not_before_ms: BigInt(doc.not_before_ms),
    not_after_ms: BigInt(doc.not_after_ms),
  };
}

/** Validates `doc` against `fidesSessionDocumentSchema`, checks the byte cap, and returns its exact JCS string. */
export function serializeFidesSession(doc: FidesSessionDocument): string {
  const parsed = checked(fidesSessionDocumentSchema, doc);
  const canonical = jcsText(fidesCanonicalJsonObject(parsed));
  if (UTF8.encode(canonical).byteLength > SESSION_OBJECT_MAX_BYTES) {
    throw new BridgeWireError("body_too_large", null, `fides session document exceeds ${SESSION_OBJECT_MAX_BYTES} bytes`);
  }
  return canonical;
}

function checked<T>(schema: z.ZodType<T>, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw fromZod("invalid_document", parsed.error);
  return parsed.data;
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

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return bytesToLowerHex(new Uint8Array(digest));
}

/**
 * Validates `doc` against `attestedSessionDocumentSchema`, checks the UTF-8 byte cap, and
 * returns its exact RFC 8785 JCS string.
 */
export function serializeAttestedSession(doc: AttestedSessionDocument): string {
  const parsed = checked(attestedSessionDocumentSchema, doc);
  const canonical = jcsText(toCanonicalJsonObject(parsed));
  if (UTF8.encode(canonical).byteLength > SESSION_OBJECT_MAX_BYTES) {
    throw new BridgeWireError("body_too_large", null, `attested session document exceeds ${SESSION_OBJECT_MAX_BYTES} bytes`);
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
  return sha256Hex(UTF8.encode(canonical));
}

export type VerifyAttestedSessionResult =
  | { readonly ok: true; readonly document: AnyAttestedSessionDocument; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly reason: string };

/**
 * Verifies that `canonicalText` is valid UTF-8 JSON within `SESSION_OBJECT_MAX_BYTES`, has no
 * duplicate keys, satisfies the strict schema its `version` names (`c8s-session/1` or `fides-session/1`; any other
 * version is `unsupported_version`, never read as c8s), equals its exact RFC 8785 JCS canonical serialization
 * byte-for-byte, and hashes to `sessionId`.
 */
export async function verifyAttestedSessionBytes(sessionId: string, canonicalText: string): Promise<VerifyAttestedSessionResult> {
  if (!SESSION_ID_PATTERN.test(sessionId)) {
    return { ok: false, reason: "invalid_session_id" };
  }
  if (typeof canonicalText !== "string" || !canonicalText.isWellFormed()) {
    return { ok: false, reason: "invalid_utf8" };
  }
  const bytes = UTF8.encode(canonicalText);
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
  const version = Object.hasOwn(candidate, "version") ? candidate.version : undefined;
  let document: AnyAttestedSessionDocument;
  let canonical: string;
  if (version === ATTESTED_SESSION_VERSION) {
    const parsed = attestedSessionDocumentSchema.safeParse(candidate);
    if (!parsed.success) return { ok: false, reason: "invalid_schema" };
    document = parsed.data;
    canonical = serializeAttestedSession(parsed.data);
  } else if (version === FIDES_SESSION_VERSION) {
    const parsed = fidesSessionDocumentSchema.safeParse(candidate);
    if (!parsed.success) return { ok: false, reason: "invalid_schema" };
    document = parsed.data;
    canonical = serializeFidesSession(parsed.data);
  } else {
    return { ok: false, reason: "unsupported_version" };
  }
  if (canonical !== canonicalText) {
    return { ok: false, reason: "non_canonical_json" };
  }
  const actualId = await sha256Hex(bytes);
  if (actualId !== sessionId) {
    return { ok: false, reason: "session_id_mismatch" };
  }
  return { ok: true, document, bytes };
}

/** Returns the R2 object key `s/v1/<session_id>` after validating `sessionId`. */
export function sessionObjectKey(sessionId: string): string {
  if (!SESSION_ID_PATTERN.test(sessionId)) {
    throw new BridgeWireError("invalid_document", "session_id", "session_id must be 64 lowercase hex digits");
  }
  return `${SESSION_OBJECT_KEY_PREFIX}${sessionId}`;
}

const sessionDocumentWireSchema = z
  .string()
  .min(2)
  .max(SESSION_OBJECT_MAX_BYTES)
  .refine((value) => value.isWellFormed() && UTF8.encode(value).byteLength <= SESSION_OBJECT_MAX_BYTES, `at most ${SESSION_OBJECT_MAX_BYTES} UTF-8 bytes`);

const nullableSessionDocumentWireSchema = z
  .string()
  .max(SESSION_OBJECT_MAX_BYTES)
  .refine((value) => value.isWellFormed() && UTF8.encode(value).byteLength <= SESSION_OBJECT_MAX_BYTES, `at most ${SESSION_OBJECT_MAX_BYTES} UTF-8 bytes`)
  .nullable();

export const sessionsPutRequestSchema = z
  .object({
    session_id: hex64,
    document: sessionDocumentWireSchema,
  })
  .strict();
export type SessionsPutRequestDto = z.infer<typeof sessionsPutRequestSchema>;

export const sessionsPutAnswerSchema = z
  .object({
    outcome: z.enum(SESSION_PUT_OUTCOMES),
    session_id: hex64,
  })
  .strict();
export type SessionsPutAnswerDto = z.infer<typeof sessionsPutAnswerSchema>;

export const sessionsGetRequestSchema = z
  .object({
    session_id: hex64,
  })
  .strict();
export type SessionsGetRequestDto = z.infer<typeof sessionsGetRequestSchema>;

export const sessionsGetAnswerSchema = z
  .object({
    session_id: hex64,
    document: nullableSessionDocumentWireSchema,
  })
  .strict();
export type SessionsGetAnswerDto = z.infer<typeof sessionsGetAnswerSchema>;

export function sessionsPutRequestDtoOf(input: { readonly sessionId: string; readonly document: string }): SessionsPutRequestDto {
  return checked(sessionsPutRequestSchema, { session_id: input.sessionId, document: input.document });
}

export function sessionsPutAnswerDtoOf(input: { readonly outcome: SessionPutOutcome; readonly sessionId: string }): SessionsPutAnswerDto {
  return checked(sessionsPutAnswerSchema, { outcome: input.outcome, session_id: input.sessionId });
}

export function sessionsGetRequestDtoOf(sessionId: string): SessionsGetRequestDto {
  return checked(sessionsGetRequestSchema, { session_id: sessionId });
}

export function sessionsGetAnswerDtoOf(input: { readonly sessionId: string; readonly document: string | null }): SessionsGetAnswerDto {
  return checked(sessionsGetAnswerSchema, { session_id: input.sessionId, document: input.document });
}
