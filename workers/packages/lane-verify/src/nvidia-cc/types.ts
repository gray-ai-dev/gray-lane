/**
 * Types, closed failure codes and byte caps of the NVIDIA Confidential Computing GPU verifier.
 *
 * Pure definitions: no I/O, no global clock, no network.
 */
import { C8sFail } from "../c8s/types.ts";

export const NVIDIA_CC_VERIFIER_VERSION = "nvidia-cc-verify/1";

/** SHA-256 of the DER of "NVIDIA Device Identity CA", the root of every GPU's attestation chain. */
export const NVIDIA_DEVICE_ROOT_SHA256 = "102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48";
/** SHA-256 of the DER of "NVIDIA CoRIM signing Root CA", the root of every reference manifest's chain. */
export const NVIDIA_RIM_ROOT_SHA256 = "12977b5115acb0381179279fffeb5a8c4d264971ebb32298023a465fa41df5d1";

export const NVIDIA_CC_FAILURE_CODES = [
  "input_too_large",
  "spdm_invalid",
  "spdm_nonce_mismatch",
  "spdm_signature_invalid",
  "unsupported_gpu",
  "gpu_mode_refused",
  "device_chain_invalid",
  "certificate_expired",
  "fwid_mismatch",
  "duplicate_gpu",
  "ocsp_missing",
  "ocsp_invalid",
  "ocsp_stale",
  "certificate_revoked",
  "rim_missing",
  "rim_invalid",
  "rim_signature_invalid",
  "rim_version_mismatch",
  "measurement_mismatch",
  "verifier_internal_error",
] as const;

export type NvidiaCcFailureCode = (typeof NVIDIA_CC_FAILURE_CODES)[number];

export const NVIDIA_CC_LIMITS = Object.freeze({
  MAX_DEVICES: 16,
  MAX_SPDM_BYTES: 64 * 1024,
  MAX_CERT_CHAIN_BYTES: 64 * 1024,
  MAX_CHAIN_CERTS: 6,
  MAX_OCSP_BYTES: 16 * 1024,
  MAX_RIM_BYTES: 512 * 1024,
  /** The oldest OCSP answer accepted, whatever its nextUpdate: how long a revocation can go unseen. */
  MAX_OCSP_AGE_MS: 60 * 60 * 1000,
  /** Forward clock skew tolerated on an OCSP answer's thisUpdate. */
  CLOCK_SKEW_MS: 5 * 60 * 1000,
});

export class NvidiaCcFail extends Error {
  readonly code: NvidiaCcFailureCode;
  constructor(code: NvidiaCcFailureCode, detail: string) {
    super(detail);
    this.name = "NvidiaCcFail";
    this.code = code;
  }
}

export function fail(code: NvidiaCcFailureCode, detail: string): never {
  throw new NvidiaCcFail(code, detail);
}

/** Runs the shared DER/base64 readers, whose failures carry another verifier's codes, under this one's `code`. */
export function guard<T>(code: NvidiaCcFailureCode, label: string, read: () => T): T {
  try {
    return read();
  } catch (error) {
    if (error instanceof C8sFail) fail(code, `${label}: ${error.message}`);
    throw error;
  }
}
