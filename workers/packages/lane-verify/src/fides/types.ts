/**
 * Types, closed failure codes and byte caps of the `fides-cvm/v1` verifier.
 *
 * Pure definitions: no I/O, no global clock, no network, no provider or company names.
 */
import type { QuoteVerifier } from "../attestation.ts";
import { C8sFail } from "../c8s/types.ts";
import type { NvidiaCcCollateral, NvidiaCcFailureCode, VerifiedNvidiaCcDevice } from "../nvidia-cc/index.ts";

export const FIDES_CVM_PROTOCOL = "fides-cvm/v1";
export const FIDES_VERIFIER_VERSION = "fides-verify/1";

export const FIDES_FAILURE_CODES = [
  "input_too_large",
  "invalid_json",
  "duplicate_json_key",
  "unknown_field",
  "invalid_schema",
  "trust_anchor_invalid",
  "allowlist_signature_invalid",
  "allowlist_not_canonical",
  "allowlist_expired",
  "allowlist_rollback",
  "allowlist_lifetime_exceeded",
  "spki_mismatch",
  "nonce_mismatch",
  "evidence_stale",
  "config_not_measured",
  "rtmr3_mismatch",
  "config_policy_violation",
  "weights_mismatch",
  "quote_verification_failed",
  "tcb_not_up_to_date",
  "gpu_verification_failed",
  "allowlist_no_match",
  "verifier_internal_error",
] as const;

export type FidesFailureCode = (typeof FIDES_FAILURE_CODES)[number];

export const FIDES_LIMITS = Object.freeze({
  MAX_ALLOWLIST_BYTES: 512 * 1024,
  MAX_EVIDENCE_BYTES: 1024 * 1024,
  MAX_CONFIG_BYTES: 64 * 1024,
  MAX_SIGNATURE_CHARS: 4096,
  MAX_OWNER_KEYS: 16,
  MAX_EVENTS: 64,
  /** The longest an allowlist may be valid for: `expires_at` at most this long after `issued_at`, plus CLOCK_SKEW_MS. */
  MAX_ALLOWLIST_LIFETIME_MS: 30 * 24 * 60 * 60 * 1000,
  /** Forward clock skew tolerated on the allowlist's `issued_at`. */
  CLOCK_SKEW_MS: 60 * 1000,
  /** The protocol has a client check a node's evidence again at least this often. */
  MAX_SESSION_MS: 5 * 60 * 1000,
});

/** Trust anchors the caller holds out of band. */
export interface FidesTrustAnchors {
  /** The allowlist owners' keys, as OpenSSH public key lines. Any one of them may sign. */
  readonly ownerKeys: readonly string[];
  /** The lowest allowlist version accepted: the highest one this caller has verified before. */
  readonly minAllowlistVersion: number;
  /** When given, every model the node serves must be one of these builds. */
  readonly expectedWeights?: readonly FidesExpectedWeights[];
}

export interface FidesExpectedWeights {
  readonly model: string;
  readonly revision: string;
  readonly manifestSha256: string;
}

export interface FidesDocuments {
  /** The body of the gateway's allowlist answer: `{ text, signature, version }`. */
  readonly allowlist: Uint8Array | string;
  /** The body of the node's `/.well-known/fides-attestation` answer. */
  readonly evidence: Uint8Array | string;
}

export interface FidesVerifyInput {
  /** SHA-256 (hex) of the SPKI of the leaf certificate seen on the TLS connection the evidence came over. */
  readonly observedSpkiSha256: string;
  /** The fresh 32-byte challenge sent with the evidence request, hex. */
  readonly expectedNonce: string;
  /** When the caller sent that challenge. The evidence cannot be older; its own `issued_at` is signed by nothing. */
  readonly nonceSentAtMs: number;
  /**
   * Verifies the quote to Intel's root with current collateral. It must itself refuse a debug TD, one without
   * SEPT_VE_DISABLE and a non-TDX quote, as `collateralQuoteVerifier` does: its answer does not carry the TD's
   * attributes, so nothing here can.
   */
  readonly quoteVerifier: QuoteVerifier;
  readonly gpuCollateral: NvidiaCcCollateral;
  readonly nowMs: number;
}

/** One model unit of the node's measured configuration. */
export interface FidesServedUnit {
  readonly unit: string;
  /** The names the node's API accepts for this unit. */
  readonly names: readonly string[];
  readonly model: string;
  readonly revision: string;
  readonly weightsManifestSha256: string;
  readonly verityRootHash: string;
  readonly image: string;
}

export interface FidesTdxMeasurements {
  readonly mrtd: string;
  readonly rtmr0: string;
  readonly rtmr1: string;
  readonly rtmr2: string;
  readonly rtmr3: string;
}

export interface VerifiedFidesFacts {
  readonly protocol: typeof FIDES_CVM_PROTOCOL;
  readonly verifierVersion: string;
  readonly spkiSha256: string;
  readonly executor: string;
  readonly allowlistVersion: number;
  readonly allowlistSha256: string;
  /** `SHA256:<base64>`, as ssh-keygen prints the key that signed the allowlist. */
  readonly allowlistSignerFingerprint: string;
  readonly allowlistExpiresAtMs: number;
  readonly evidenceSha256: string;
  readonly configSha256: string;
  readonly measurements: FidesTdxMeasurements;
  readonly tcbStatus: string;
  readonly units: readonly FidesServedUnit[];
  readonly gpus: readonly VerifiedNvidiaCcDevice[];
  readonly verifiedAtMs: number;
  /** Verify again before this time. */
  readonly validUntilMs: number;
}

export type FidesVerifyResult =
  | { readonly ok: true; readonly facts: VerifiedFidesFacts }
  | { readonly ok: false; readonly code: FidesFailureCode; readonly detail: string; readonly gpuCode?: NvidiaCcFailureCode };

export class FidesFail extends Error {
  readonly code: FidesFailureCode;
  readonly gpuCode: NvidiaCcFailureCode | undefined;
  constructor(code: FidesFailureCode, detail: string, gpuCode?: NvidiaCcFailureCode) {
    super(detail);
    this.name = "FidesFail";
    this.code = code;
    this.gpuCode = gpuCode;
  }
}

export function fail(code: FidesFailureCode, detail: string, gpuCode?: NvidiaCcFailureCode): never {
  throw new FidesFail(code, detail, gpuCode);
}

const SHARED_CODES: ReadonlySet<string> = new Set(["input_too_large", "invalid_json", "duplicate_json_key", "unknown_field", "invalid_schema"]);

/** Turns a failure of the shared strict JSON readers into this verifier's, keeping the code where both have it. */
export function asFidesFail(error: unknown): FidesFail {
  if (error instanceof FidesFail) return error;
  if (error instanceof C8sFail && SHARED_CODES.has(error.code)) return new FidesFail(error.code as FidesFailureCode, error.message);
  return new FidesFail("verifier_internal_error", error instanceof Error ? error.message : String(error));
}
