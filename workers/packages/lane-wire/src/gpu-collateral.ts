import { z } from "zod";
import { decodeSchedulerBody } from "./scheduler.ts";

/**
 * `attest.gpu_collateral`: an entry's read of NVIDIA's GPU attestation collateral, for a `fides-cvm/v1` machine whose
 * GPUs it is verifying (`@gray/lane-verify/fides`): the reference integrity manifests (RIMs) its driver and VBIOS
 * measurements are compared with, and OCSP answers for the device and RIM certificate chains.
 *
 * The entry reaches no NVIDIA host itself; the bridge does, at two fixed addresses (gray-lane-bridge
 * src/gpu-collateral.ts). The bridge is outside the entry's trust: everything it returns is checked in the entry (RIM
 * signatures and chains to the pinned NVIDIA root, OCSP signatures, status and dates), so the bridge can withhold or
 * replay an answer but not change one. An OCSP request goes to the one fixed address, never to an address read from a
 * certificate. A missing answer means the machine is not verified.
 *
 * Request: `rim_ids`, the manifests by id, and `ocsp`, DER OCSP requests each named by the SHA-256 of the certificate it
 * asks about (`@gray/lane-verify` nvidia-cc `OcspQuery`). Answer: the same items in the same order, each either its
 * collateral (a RIM as the XML text the RIM service holds, an OCSP answer as its DER bytes) or the code of why it is
 * missing (`GPU_COLLATERAL_ITEM_CODES`). One NVIDIA failure costs that item only: the entry keeps what it verified and
 * asks again for what is missing, and the machine stays unverified until everything is there. The `cert_sha256` is the
 * caller's name for an item; the bridge echoes it and the entry matches the answer to the certificate itself.
 */

/**
 * Why an item is missing: NVIDIA answered 404 (`not_found`), another status, a body that is not the collateral or no
 * answer (`upstream_unavailable`), its body was over the bound (`too_large`), the call's time bound ended
 * (`upstream_timeout`), or the bridge's own bound on NVIDIA reads was reached (`rate_limited`).
 */
export const GPU_COLLATERAL_ITEM_CODES = ["not_found", "upstream_unavailable", "too_large", "upstream_timeout", "rate_limited"] as const;
export type GpuCollateralItemCode = (typeof GPU_COLLATERAL_ITEM_CODES)[number];

/** The target the op signs: NVIDIA's public collateral, not an object. */
export const GPU_COLLATERAL_TARGET = "gpu_collateral";

/** A RIM id as the RIM service names one (`NV_GPU_CC_DRIVER_GB110_595.91.07`): no slash, no `..`, at most 128 characters. */
export const RIM_ID_PATTERN = /^NV_[A-Z0-9_]+(?:\.[A-Z0-9_]+)*$/;
export const RIM_ID_MAX_LENGTH = 128;
/** At most this many RIMs in one call: a machine's GPUs of one model need two (driver and VBIOS). */
export const GPU_COLLATERAL_MAX_RIMS = 8;
/** At most this many OCSP requests in one call: one per certificate of eight GPUs' chains and two RIMs' chains. */
export const GPU_COLLATERAL_MAX_OCSP = 64;
/** The most bytes one OCSP request may have (a request for one certificate is about 80). */
export const OCSP_REQUEST_MAX_BYTES = 512;
/** The most bytes one OCSP answer may have (NVIDIA's are about 1 KiB). */
export const OCSP_RESPONSE_MAX_BYTES = 8 * 1024;
/** The most UTF-8 bytes one RIM may have (NVIDIA's are about 20 KiB). */
export const RIM_MAX_BYTES = 256 * 1024;

const HEX64 = /^[0-9a-f]{64}$/;

const rimId = z
  .string()
  .max(RIM_ID_MAX_LENGTH)
  .regex(RIM_ID_PATTERN, "a RIM id: NV_ and upper-case letters, digits and underscores, dot-separated");

/** Canonical standard base64 of 1 to `max` bytes. */
function base64Bytes(max: number) {
  return z.string().superRefine((text, ctx) => {
    const bytes = text.length > Math.ceil(max / 3) * 4 ? null : decodeSchedulerBody(text);
    if (bytes === null || bytes.length === 0 || bytes.length > max) ctx.addIssue({ code: "custom", message: `canonical standard base64 of 1 to ${max} bytes` });
  });
}

/** DER of the SHA-384 AlgorithmIdentifier `@gray/lane-verify` nvidia-cc `buildOcspRequest` writes (with NULL parameters). */
const SHA384_ALGORITHM = [0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00];

function tlv(tag: number, body: readonly number[]): number[] {
  const n = body.length;
  const length = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
  return [tag, ...length, ...body];
}

/**
 * Whether `bytes` is exactly the request `buildOcspRequest` makes: one certificate id (SHA-384 of the issuer's name and
 * key, the certificate's serial as a minimal positive INTEGER of 1 to 20 octets), no version, requestor, extensions or
 * signature. Read as those parts, rebuilt, and compared byte for byte, so the op never posts other bytes to NVIDIA and
 * one question has one form.
 */
export function isOcspRequestShape(bytes: Uint8Array): boolean {
  let at = 0;
  /** One DER header at `at` with this tag: the length of its contents, and `at` moved past the header. */
  const header = (tag: number): number | null => {
    if (at + 2 > bytes.length || bytes[at] !== tag) return null;
    const first = bytes[at + 1]!;
    if (first < 0x80) {
      at += 2;
      return first;
    }
    if (first === 0x81 && at + 3 <= bytes.length) {
      at += 3;
      return bytes[at - 1]!;
    }
    return null;
  };
  // OCSPRequest > TBSRequest > requestList > Request > CertID, each the only thing in the one before.
  for (let depth = 0; depth < 5; depth += 1) {
    const length = header(0x30);
    if (length === null || at + length !== bytes.length) return false;
  }
  for (const b of SHA384_ALGORITHM) if (bytes[at++] !== b) return false;
  const parts: number[][] = [];
  for (const [tag, want] of [[0x04, 48], [0x04, 48], [0x02, 0]] as const) {
    const length = header(tag);
    if (length === null || (want !== 0 && length !== want) || at + length > bytes.length) return false;
    parts.push([...bytes.subarray(at, (at += length))]);
  }
  if (at !== bytes.length) return false;
  const [nameHash, keyHash, serial] = parts as [number[], number[], number[]];
  // A minimal positive INTEGER of at most 20 octets of value: no sign bit, a leading zero only before a set top bit.
  if (serial.length < 1 || serial.length > 21 || serial[0]! >= 0x80) return false;
  if (serial.length > 1 && serial[0] === 0 && serial[1]! < 0x80) return false;
  if (serial.length === 21 && serial[0] !== 0) return false;
  const certId = tlv(0x30, [...SHA384_ALGORITHM, ...tlv(0x04, nameHash), ...tlv(0x04, keyHash), ...tlv(0x02, serial)]);
  const rebuilt = tlv(0x30, tlv(0x30, tlv(0x30, tlv(0x30, certId))));
  return rebuilt.length === bytes.length && rebuilt.every((b, k) => b === bytes[k]);
}

const ocspRequest = base64Bytes(OCSP_REQUEST_MAX_BYTES).refine((text) => {
  const bytes = decodeSchedulerBody(text);
  return bytes !== null && isOcspRequestShape(bytes);
}, "not the one-certificate OCSP request buildOcspRequest makes");

const ocspQuery = z.object({ cert_sha256: z.string().regex(HEX64), request: ocspRequest }).strict();

export const attestGpuCollateralRequestSchema = z
  .object({
    rim_ids: z.array(rimId).max(GPU_COLLATERAL_MAX_RIMS),
    ocsp: z.array(ocspQuery).max(GPU_COLLATERAL_MAX_OCSP),
  })
  .strict()
  .refine((r) => r.rim_ids.length + r.ocsp.length > 0, "asks for nothing")
  .refine((r) => new Set(r.rim_ids).size === r.rim_ids.length, "a RIM id twice")
  .refine((r) => new Set(r.ocsp.map((q) => q.cert_sha256)).size === r.ocsp.length, "a certificate twice");
export type AttestGpuCollateralRequestDto = z.infer<typeof attestGpuCollateralRequestSchema>;

const rimText = z
  .string()
  .min(1)
  .max(RIM_MAX_BYTES)
  .refine((text) => text.isWellFormed() && new TextEncoder().encode(text).byteLength <= RIM_MAX_BYTES, `at most ${RIM_MAX_BYTES} UTF-8 bytes`);

const itemCode = z.enum(GPU_COLLATERAL_ITEM_CODES);

export const attestGpuCollateralAnswerSchema = z
  .object({
    rims: z
      .array(z.union([z.object({ id: rimId, rim: rimText }).strict(), z.object({ id: rimId, code: itemCode }).strict()]))
      .max(GPU_COLLATERAL_MAX_RIMS),
    ocsp: z
      .array(
        z.union([
          z.object({ cert_sha256: z.string().regex(HEX64), response: base64Bytes(OCSP_RESPONSE_MAX_BYTES) }).strict(),
          z.object({ cert_sha256: z.string().regex(HEX64), code: itemCode }).strict(),
        ]),
      )
      .max(GPU_COLLATERAL_MAX_OCSP),
  })
  .strict();
export type AttestGpuCollateralAnswerDto = z.infer<typeof attestGpuCollateralAnswerSchema>;

/** The delivered items of an answer, keyed as `@gray/lane-verify`'s `NvidiaCcCollateral` takes them, and what is missing. */
export interface GpuCollateralItems {
  readonly rims: ReadonlyMap<string, string>;
  readonly ocsp: ReadonlyMap<string, Uint8Array>;
  /** The RIM ids and certificate hashes not delivered, with why. */
  readonly missing: readonly { readonly item: string; readonly code: GpuCollateralItemCode }[];
}

/**
 * The answer held to the request: every item asked for is answered, in the order asked, and nothing else. Null when it
 * does not match; the caller then treats the machine as not verified. A delivered item is still unverified: the
 * caller checks its signatures, chain and dates before it uses it.
 */
export function gpuCollateralOf(request: AttestGpuCollateralRequestDto, answer: AttestGpuCollateralAnswerDto): GpuCollateralItems | null {
  if (answer.rims.length !== request.rim_ids.length || answer.ocsp.length !== request.ocsp.length) return null;
  const rims = new Map<string, string>();
  const ocsp = new Map<string, Uint8Array>();
  const missing: { item: string; code: GpuCollateralItemCode }[] = [];
  for (const [i, id] of request.rim_ids.entries()) {
    const item = answer.rims[i]!;
    if (item.id !== id) return null;
    if ("code" in item) missing.push({ item: id, code: item.code });
    else rims.set(id, item.rim);
  }
  for (const [i, query] of request.ocsp.entries()) {
    const item = answer.ocsp[i]!;
    if (item.cert_sha256 !== query.cert_sha256) return null;
    if ("code" in item) {
      missing.push({ item: query.cert_sha256, code: item.code });
      continue;
    }
    const bytes = decodeSchedulerBody(item.response);
    if (bytes === null) return null;
    ocsp.set(query.cert_sha256, bytes);
  }
  return { rims, ocsp, missing };
}
