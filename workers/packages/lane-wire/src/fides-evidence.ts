import { isObject, parsePlain, type Json } from "@gray/json";
import { z } from "zod";
import { SESSION_ID_PATTERN } from "./attested-sessions.ts";
import { BridgeWireError, fromZod } from "./error.ts";
import { decodeSchedulerBody, encodeSchedulerBody } from "./scheduler.ts";

/**
 * `evidence.put` and `evidence.get`: what an entry kept of a `fides-cvm/v1` verification, so the receipt's owner can
 * check the machine again (lane-verify's `verifyFidesSessionEvidence`, docs/design/attested-upstream-rollout.md).
 *
 * Two kinds of object in the bridge's R2 bucket (LANE_RECEIPTS), both under `s/`, so the bucket's 32-day rule for the
 * session documents (`sessions-expire-32d`) removes them too:
 * - a piece, content addressed, `s/e1/p/<SHA-256 of its bytes>`: an allowlist's text, a machine's evidence, an NVIDIA
 *   manifest, an OCSP answer, Intel's TDX collateral. Many sessions cite one piece, and R2 ages an object from its last
 *   write, so a put writes a piece again when it is missing or older than EVIDENCE_PIECE_REFRESH_MS. A piece is then at
 *   most a day older than the newest record that cites it: a session's evidence is whole for at least 31 days, past the
 *   30 days a receipt signs. (R2 takes one write a second to one name, so a piece is not written on every put.)
 * - a record, by session, `s/e1/r/<session id>`: a `fides-evidence-record/1` text, which names the session's pieces by
 *   digest. Written once; another put of other bytes for the same session is a conflict.
 *
 * A put carries one record and exactly the pieces it names: the bridge checks each piece against its digest and the
 * record's names against the pieces, writes the pieces, and then the record, so no record is ever stored without its
 * pieces. A get asks for one session's record, or for 1 to EVIDENCE_GET_MAX_PIECES pieces; an R2 error fails the
 * call and never reads as a missing object.
 *
 * Only an entry's key may make either call. The target is the one name `evidence`.
 */

/** The one target both ops sign. */
export const EVIDENCE_TARGET = "evidence";
/** The record version the bridge stores (lane-verify's `FIDES_EVIDENCE_RECORD_VERSION`). */
export const EVIDENCE_RECORD_VERSION = "fides-evidence-record/1";
/** A piece's object name: the prefix and the lower-hex SHA-256 of its bytes. */
export const EVIDENCE_PIECE_KEY_PREFIX = "s/e1/p/";
/** A record's object name: the prefix and the session id it is kept for. */
export const EVIDENCE_RECORD_KEY_PREFIX = "s/e1/r/";
/** How old a piece may be before a put that cites it writes it again (restarting its 32 days). */
export const EVIDENCE_PIECE_REFRESH_MS = 24 * 60 * 60 * 1000;
/**
 * The most bytes a record's text may have (its pieces' digests, the challenge and its time): one with the most a record
 * names (16 manifests, 128 OCSP answers at about 160 bytes each) is about 23 KiB.
 */
export const EVIDENCE_RECORD_MAX_BYTES = 32 * 1024;
/** The most bytes one piece may have (lane-verify's `FIDES_EVIDENCE_LIMITS.MAX_PIECE_BYTES`). */
export const EVIDENCE_PIECE_MAX_BYTES = 1024 * 1024;
/** The most pieces one record names: an allowlist, an evidence, a TDX collateral, 16 manifests and 128 OCSP answers. */
export const EVIDENCE_PUT_MAX_PIECES = 147;
/**
 * The request body bound of `evidence.put`: a bundle a verifier reads is at most 4 MiB (lane-verify's
 * `FIDES_EVIDENCE_LIMITS.MAX_BUNDLE_BYTES`) with the same base64 pieces, and a put adds a little per piece.
 */
export const EVIDENCE_PUT_MAX_BYTES = 4 * 1024 * 1024 + 64 * 1024;
/** The most pieces one get asks for: four at most 1 MiB pieces in base64 stay under the bridge's answer bound. */
export const EVIDENCE_GET_MAX_PIECES = 4;
export const EVIDENCE_PUT_OUTCOMES = ["stored", "already_exists"] as const;
export type EvidencePutOutcome = (typeof EVIDENCE_PUT_OUTCOMES)[number];

const UTF8 = new TextEncoder();
const hex64 = z.string().regex(SESSION_ID_PATTERN, "64 lowercase hex digits");
const PIECE_MAX_LENGTH = Math.ceil(EVIDENCE_PIECE_MAX_BYTES / 3) * 4;
const pieceBytesSchema = z.string().superRefine((text, ctx) => {
  const bytes = text.length > PIECE_MAX_LENGTH ? null : decodeSchedulerBody(text);
  if (bytes === null || bytes.length === 0 || bytes.length > EVIDENCE_PIECE_MAX_BYTES) {
    ctx.addIssue({ code: "custom", message: `canonical standard base64 of 1 to ${EVIDENCE_PIECE_MAX_BYTES} bytes` });
  }
});
const recordTextSchema = z
  .string()
  .min(2)
  .max(EVIDENCE_RECORD_MAX_BYTES)
  .refine((value) => value.isWellFormed() && UTF8.encode(value).byteLength <= EVIDENCE_RECORD_MAX_BYTES, `at most ${EVIDENCE_RECORD_MAX_BYTES} UTF-8 bytes`);
const pieceSchema = z.object({ sha256: hex64, bytes: pieceBytesSchema }).strict();
const distinct = (values: readonly string[]): boolean => new Set(values).size === values.length;

export const evidencePutRequestSchema = z
  .object({ session_id: hex64, record: recordTextSchema, pieces: z.array(pieceSchema).min(1).max(EVIDENCE_PUT_MAX_PIECES) })
  .strict()
  .refine((value) => distinct(value.pieces.map((p) => p.sha256)), "each piece once");
export type EvidencePutRequestDto = z.infer<typeof evidencePutRequestSchema>;

export const evidencePutAnswerSchema = z.object({ outcome: z.enum(EVIDENCE_PUT_OUTCOMES), session_id: hex64 }).strict();
export type EvidencePutAnswerDto = z.infer<typeof evidencePutAnswerSchema>;

const recordGetSchema = z.object({ session_id: hex64 }).strict();
const piecesGetSchema = z
  .object({ pieces: z.array(hex64).min(1).max(EVIDENCE_GET_MAX_PIECES) })
  .strict()
  .refine((value) => distinct(value.pieces), "each piece once");
export const evidenceGetRequestSchema = z.union([recordGetSchema, piecesGetSchema]);
export type EvidenceGetRequestDto = z.infer<typeof evidenceGetRequestSchema>;

export const evidenceGetAnswerSchema = z.union([
  z.object({ session_id: hex64, record: recordTextSchema.nullable() }).strict(),
  z.object({ pieces: z.array(pieceSchema.nullable()).min(1).max(EVIDENCE_GET_MAX_PIECES) }).strict(),
]);
export type EvidenceGetAnswerDto = z.infer<typeof evidenceGetAnswerSchema>;

function checked<T>(schema: z.ZodType<T>, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw fromZod("invalid_document", parsed.error);
  return parsed.data;
}

/** A piece's object name, after checking the digest's form. */
export function evidencePieceKey(sha256: string): string {
  if (!SESSION_ID_PATTERN.test(sha256)) throw new BridgeWireError("invalid_document", "sha256", "a piece's digest is 64 lowercase hex digits");
  return `${EVIDENCE_PIECE_KEY_PREFIX}${sha256}`;
}

/** A record's object name, after checking the session id's form. */
export function evidenceRecordKey(sessionId: string): string {
  if (!SESSION_ID_PATTERN.test(sessionId)) throw new BridgeWireError("invalid_document", "session_id", "session_id must be 64 lowercase hex digits");
  return `${EVIDENCE_RECORD_KEY_PREFIX}${sessionId}`;
}

/**
 * The digests a record's text names, or why it is not a record of `sessionId`: a JSON object of version
 * `fides-evidence-record/1` for that session, whose `allowlist`, `evidence`, `tdx_collateral`, `rims[].sha256` and
 * `ocsp[].sha256` are digests. The bridge reads no more of it; lane-verify reads the whole record strictly.
 */
export function evidenceRecordPieces(recordText: string, sessionId: string): { readonly ok: true; readonly pieces: ReadonlySet<string> } | { readonly ok: false; readonly reason: string } {
  let value: Json;
  try {
    value = parsePlain(recordText) as Json;
  } catch {
    return { ok: false, reason: "not_json" };
  }
  if (!isObject(value)) return { ok: false, reason: "not_an_object" };
  const v = value as Record<string, unknown>;
  if (v.version !== EVIDENCE_RECORD_VERSION) return { ok: false, reason: "unsupported_version" };
  if (v.session_id !== sessionId) return { ok: false, reason: "another_session" };
  const named: unknown[] = [v.allowlist, v.evidence, v.tdx_collateral];
  for (const list of [v.rims, v.ocsp]) {
    if (!Array.isArray(list)) return { ok: false, reason: "malformed_digests" };
    for (const item of list) named.push(isObject(item as Json) ? (item as Record<string, unknown>).sha256 : undefined);
  }
  if (!named.every((d): d is string => typeof d === "string" && SESSION_ID_PATTERN.test(d))) return { ok: false, reason: "malformed_digests" };
  return { ok: true, pieces: new Set(named) };
}

/** The entry's put: the record's text and the pieces it names, by digest. */
export function evidencePutRequestDtoOf(input: { readonly sessionId: string; readonly record: string; readonly pieces: ReadonlyMap<string, Uint8Array> }): EvidencePutRequestDto {
  const pieces = [...input.pieces].map(([sha256, bytes]) => {
    if (bytes.byteLength === 0 || bytes.byteLength > EVIDENCE_PIECE_MAX_BYTES) {
      throw new BridgeWireError("body_too_large", "pieces", `a piece is 1 to ${EVIDENCE_PIECE_MAX_BYTES} bytes`);
    }
    return { sha256, bytes: encodeSchedulerBody(bytes) };
  });
  const dto = checked(evidencePutRequestSchema, { session_id: input.sessionId, record: input.record, pieces });
  // {"session_id":"<64>","record":"<text>","pieces":[...]}: the record's escaped text is at most six bytes a character,
  // and each piece is {"sha256":"<64>","bytes":"<base64>"} and a comma.
  const bytes = 128 + 6 * dto.record.length + dto.pieces.reduce((sum, p) => sum + 96 + p.bytes.length, 0);
  if (bytes > EVIDENCE_PUT_MAX_BYTES) {
    throw new BridgeWireError("body_too_large", "pieces", `an evidence.put body is at most ${EVIDENCE_PUT_MAX_BYTES} bytes`);
  }
  return dto;
}

export function evidencePutAnswerDtoOf(input: { readonly outcome: EvidencePutOutcome; readonly sessionId: string }): EvidencePutAnswerDto {
  return checked(evidencePutAnswerSchema, { outcome: input.outcome, session_id: input.sessionId });
}

export function evidenceRecordGetRequestDtoOf(sessionId: string): EvidenceGetRequestDto {
  return checked(evidenceGetRequestSchema, { session_id: sessionId });
}

export function evidencePiecesGetRequestDtoOf(sha256s: readonly string[]): EvidenceGetRequestDto {
  return checked(evidenceGetRequestSchema, { pieces: [...sha256s] });
}

export function evidenceRecordGetAnswerDtoOf(input: { readonly sessionId: string; readonly record: string | null }): EvidenceGetAnswerDto {
  return checked(evidenceGetAnswerSchema, { session_id: input.sessionId, record: input.record });
}

export function evidencePiecesGetAnswerDtoOf(pieces: readonly ({ readonly sha256: string; readonly bytes: Uint8Array } | null)[]): EvidenceGetAnswerDto {
  return checked(evidenceGetAnswerSchema, { pieces: pieces.map((p) => (p === null ? null : { sha256: p.sha256, bytes: encodeSchedulerBody(p.bytes) })) });
}

/** A pieces answer's bytes by digest; a piece the bridge does not hold is absent. */
export function evidencePiecesOf(answer: EvidenceGetAnswerDto): ReadonlyMap<string, Uint8Array> {
  if (!("pieces" in answer)) throw new BridgeWireError("invalid_document", "pieces", "not a pieces answer");
  const out = new Map<string, Uint8Array>();
  for (const piece of answer.pieces) {
    if (piece === null) continue;
    const bytes = decodeSchedulerBody(piece.bytes);
    if (bytes === null) throw new BridgeWireError("invalid_document", "pieces", "a piece is canonical standard base64");
    out.set(piece.sha256, bytes);
  }
  return out;
}
