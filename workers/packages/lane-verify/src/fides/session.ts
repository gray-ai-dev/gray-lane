/**
 * The `fides-session/1` document: what an entry verified about one `fides-cvm/v1` machine before sending a request to
 * it, kept content-addressed beside `c8s-session/1` (c8s/session.ts) and named by a receipt's `upstream.verified`
 * `session_id`.
 *
 * It holds digests and facts only, no request, customer or key. The entry checked the machine's evidence (TDX quote,
 * GPU reports, the owner-signed allowlist) when it connected; a customer checks the entry, through its signed receipt,
 * and this document against the signed release list. The customer does not re-check the machine's evidence: the
 * document carries its digest, not the evidence.
 *
 * There is no anchor digest in it. A `fides-cvm/v1` anchor grows (new model builds, hosts and keys are added to the
 * release list), and a digest of it would fail every earlier receipt at the first addition. Instead the reader holds
 * the document to the anchor's members that only narrow: the anchor is listed and not retired, the build is one of its
 * builds, and the allowlist version is at least its floor. A raised floor withdraws trust in receipts served under the
 * older allowlists, which is what raising it means.
 *
 * Pure: no I/O.
 */
import { type JsonObject } from "@gray/json";
import { FIDES_CVM_PROTOCOL, FIDES_LIMITS } from "./types.ts";

export const FIDES_SESSION_VERSION = "fides-session/1" as const;

/** The anchor id grammar of the release list (`release-list.ts` `ATTESTED_UPSTREAM_ID`). */
const ANCHOR_ID_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/;
/** A model id, model name or revision: 1 to 256 visible ASCII characters (`release-list.ts` `VISIBLE_NAME`). */
const VISIBLE_NAME = /^[\x21-\x7e]{1,256}$/;
const HEX64 = /^[0-9a-f]{64}$/;
/** A TDX measurement register: 48 bytes as 96 lower-case hex characters. */
const MEASUREMENT = /^[0-9a-f]{96}$/;
/** An OpenSSH key fingerprint: `SHA256:` and 32 bytes as unpadded base64 (`sshsig.ts`). */
const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
const VERIFIER_VERSION = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,63}$/;
/**
 * The longest window a reader accepts: an hour plus the clock skew. One verification of a machine is valid for at most
 * `FIDES_LIMITS.MAX_SESSION_MS` (index.ts); the margin above that lets the entry verify less often without a new
 * reader, since a reader cannot be loosened once released.
 */
export const FIDES_SESSION_MAX_WINDOW_MS = 60 * 60 * 1000 + FIDES_LIMITS.CLOCK_SKEW_MS;
/** The most GPUs one machine reports. */
export const FIDES_SESSION_MAX_GPUS = 64;

const FIELDS: ReadonlySet<string> = new Set([
  "version",
  "anchor_id",
  "model_id",
  "allowlist_version",
  "allowlist_sha256",
  "allowlist_signer_fingerprint",
  "serving_spki_sha256",
  "evidence_sha256",
  "config_sha256",
  "mrtd",
  "rtmr0",
  "rtmr1",
  "rtmr2",
  "rtmr3",
  "tcb_status",
  "model",
  "revision",
  "manifest_sha256",
  "gpu_count",
  "verifier_version",
  "not_before_ms",
  "not_after_ms",
]);

/** A `fides-session/1` document. */
export interface FidesSessionDocument {
  readonly version: typeof FIDES_SESSION_VERSION;
  /** The release list's `fides-cvm/v1` anchor the machine was verified against. */
  readonly anchor_id: string;
  /** The model id the request was sent with. */
  readonly model_id: string;
  readonly allowlist_version: number;
  readonly allowlist_sha256: string;
  readonly allowlist_signer_fingerprint: string;
  /** SHA-256 of the machine's TLS key (SPKI) the evidence bound and the request was pinned to. */
  readonly serving_spki_sha256: string;
  readonly evidence_sha256: string;
  readonly config_sha256: string;
  readonly mrtd: string;
  readonly rtmr0: string;
  readonly rtmr1: string;
  readonly rtmr2: string;
  readonly rtmr3: string;
  /** Always `UpToDate`: the entry refuses a machine whose TDX TCB is anything else. */
  readonly tcb_status: "UpToDate";
  /** The build that served: one of the anchor's `expected_weights`. */
  readonly model: string;
  readonly revision: string;
  readonly manifest_sha256: string;
  readonly gpu_count: number;
  readonly verifier_version: string;
  readonly not_before_ms: number;
  readonly not_after_ms: number;
}

function own(obj: Record<string, unknown>, key: string): unknown {
  return Object.hasOwn(obj, key) ? obj[key] : undefined;
}

function safeInt(value: unknown, min: number, max = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= min && value <= max;
}

/** Holds `value` to the strict 22-member `fides-session/1` shape. */
export function validateFidesSessionDocument(
  value: unknown,
): { readonly ok: true; readonly document: FidesSessionDocument } | { readonly ok: false; readonly message: string } {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return { ok: false, message: "document must be an object" };
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length !== FIELDS.size) return { ok: false, message: `document must contain exactly ${FIELDS.size} fields` };
  for (const key of keys) if (!FIELDS.has(key)) return { ok: false, message: `unexpected field "${key}"` };

  const text = (key: string, pattern: RegExp): string | null => {
    const v = own(obj, key);
    return typeof v === "string" && pattern.test(v) ? v : null;
  };
  if (own(obj, "version") !== FIDES_SESSION_VERSION) return { ok: false, message: `version must be "${FIDES_SESSION_VERSION}"` };
  const anchor_id = text("anchor_id", ANCHOR_ID_PATTERN);
  if (anchor_id === null) return { ok: false, message: "anchor_id is not an anchor id" };
  const model_id = text("model_id", VISIBLE_NAME);
  if (model_id === null) return { ok: false, message: "model_id is not 1 to 256 visible ASCII characters" };
  const allowlist_version = own(obj, "allowlist_version");
  if (!safeInt(allowlist_version, 1)) return { ok: false, message: "allowlist_version must be a positive safe integer" };
  const hex: Record<string, string> = {};
  for (const key of ["allowlist_sha256", "serving_spki_sha256", "evidence_sha256", "config_sha256", "manifest_sha256"]) {
    const v = text(key, HEX64);
    if (v === null) return { ok: false, message: `${key} must be 64 lowercase hex digits` };
    hex[key] = v;
  }
  const measurements: Record<string, string> = {};
  for (const key of ["mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"]) {
    const v = text(key, MEASUREMENT);
    if (v === null) return { ok: false, message: `${key} must be 96 lowercase hex digits` };
    measurements[key] = v;
  }
  const allowlist_signer_fingerprint = text("allowlist_signer_fingerprint", FINGERPRINT);
  if (allowlist_signer_fingerprint === null) return { ok: false, message: "allowlist_signer_fingerprint is not an OpenSSH SHA256 fingerprint" };
  if (own(obj, "tcb_status") !== "UpToDate") return { ok: false, message: 'tcb_status must be "UpToDate"' };
  const model = text("model", VISIBLE_NAME);
  const revision = text("revision", VISIBLE_NAME);
  if (model === null || revision === null) return { ok: false, message: "model and revision must be 1 to 256 visible ASCII characters" };
  const gpu_count = own(obj, "gpu_count");
  if (!safeInt(gpu_count, 1, FIDES_SESSION_MAX_GPUS)) return { ok: false, message: `gpu_count must be 1 to ${FIDES_SESSION_MAX_GPUS}` };
  const verifier_version = text("verifier_version", VERIFIER_VERSION);
  if (verifier_version === null) return { ok: false, message: "verifier_version is not a verifier version" };
  const not_before_ms = own(obj, "not_before_ms");
  const not_after_ms = own(obj, "not_after_ms");
  if (!safeInt(not_before_ms, 0) || !safeInt(not_after_ms, 0)) return { ok: false, message: "not_before_ms and not_after_ms must be non-negative safe integers" };
  if (not_before_ms > not_after_ms) return { ok: false, message: "not_before_ms must not exceed not_after_ms" };
  if (not_after_ms - not_before_ms > FIDES_SESSION_MAX_WINDOW_MS) {
    return { ok: false, message: `the window must be at most ${FIDES_SESSION_MAX_WINDOW_MS} ms` };
  }

  return {
    ok: true,
    document: {
      version: FIDES_SESSION_VERSION,
      anchor_id,
      model_id,
      allowlist_version,
      allowlist_sha256: hex.allowlist_sha256!,
      allowlist_signer_fingerprint,
      serving_spki_sha256: hex.serving_spki_sha256!,
      evidence_sha256: hex.evidence_sha256!,
      config_sha256: hex.config_sha256!,
      mrtd: measurements.mrtd!,
      rtmr0: measurements.rtmr0!,
      rtmr1: measurements.rtmr1!,
      rtmr2: measurements.rtmr2!,
      rtmr3: measurements.rtmr3!,
      tcb_status: "UpToDate",
      model,
      revision,
      manifest_sha256: hex.manifest_sha256!,
      gpu_count,
      verifier_version,
      not_before_ms: not_before_ms === 0 ? 0 : not_before_ms,
      not_after_ms: not_after_ms === 0 ? 0 : not_after_ms,
    },
  };
}

/** The document as a JSON object for JCS, integers as `bigint`. */
export function fidesSessionJsonObject(doc: FidesSessionDocument): JsonObject {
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

/** The protocol a `fides-session/1` document belongs to. */
export const FIDES_SESSION_PROTOCOL = FIDES_CVM_PROTOCOL;
