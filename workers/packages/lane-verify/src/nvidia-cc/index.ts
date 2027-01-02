/**
 * Verifies NVIDIA Confidential Computing GPU evidence.
 *
 * For each GPU: the certificate chain to NVIDIA's device root, the SPDM transcript signed over the caller's nonce, the
 * firmware identity the attestation key was certified for, and the measurements against NVIDIA's signed driver and
 * VBIOS manifests. Every non-root certificate with a revocation service (all but the GPU's own per-boot leaf) must have
 * a current "good" OCSP answer.
 *
 * Zero I/O, network and clock. The caller fetches what {@link nvidiaCcCollateralPlan} and {@link rimOcspPlan} name;
 * wherever that comes from is untrusted transport, because every document is checked by its NVIDIA signature here.
 */
import { NVIDIA_DEVICE_ROOT_SHA256, NVIDIA_RIM_ROOT_SHA256 } from "./types.ts";
import { verifyDevicesUnder, type NvidiaCcCollateral, type NvidiaCcDevice, type NvidiaCcResult } from "./verify.ts";

export {
  NVIDIA_CC_FAILURE_CODES,
  NVIDIA_CC_LIMITS,
  NVIDIA_CC_VERIFIER_VERSION,
  NVIDIA_DEVICE_ROOT_SHA256,
  NVIDIA_RIM_ROOT_SHA256,
  type NvidiaCcFailureCode,
} from "./types.ts";
export {
  nvidiaCcCollateralPlan,
  rimOcspPlan,
  type NvidiaCcCollateral,
  type NvidiaCcDevice,
  type NvidiaCcResult,
  type OcspQuery,
  type VerifiedNvidiaCcDevice,
} from "./verify.ts";
export type { NvidiaCcMode } from "./spdm.ts";
export { ocspAnswerTimes } from "./ocsp.ts";

/** Verifies every GPU in `devices` at `nowMs`, each over the same 32-byte `expectedNonce`. */
export function verifyNvidiaCcDevices(
  devices: readonly NvidiaCcDevice[],
  expectedNonce: Uint8Array,
  collateral: NvidiaCcCollateral,
  nowMs: number,
): Promise<NvidiaCcResult> {
  return verifyDevicesUnder({ device: NVIDIA_DEVICE_ROOT_SHA256, rim: NVIDIA_RIM_ROOT_SHA256 }, devices, expectedNonce, collateral, nowMs);
}
