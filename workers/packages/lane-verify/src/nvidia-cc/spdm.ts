/**
 * The SPDM 1.1 GET_MEASUREMENTS transcript a GPU signs: the 37-byte request, then the response, whose last 96 bytes
 * are an ECDSA P-384 signature over everything before them. Every byte is accounted for; anything else fails.
 */
import { bytesToLowerHex } from "@gray/attest";
import type { ParsedCert } from "../c8s/x509.ts";
import { verifyRaw } from "./certs.ts";
import { fail, NVIDIA_CC_LIMITS } from "./types.ts";

const REQUEST_BYTES = 37;
const NONCE_BYTES = 32;
const SIGNATURE_BYTES = 96;
const DIGEST_BYTES = 48;

/** NVIDIA's opaque data field ids (nvtrust, spdm_msrt_resp_msg.py). Every field is covered by the signature. */
const FIELD = {
  DRIVER_VERSION: 3,
  VBIOS_VERSION: 6,
  CHIP_SKU: 15,
  PROJECT: 17,
  PROJECT_SKU: 18,
  FWID: 20,
  /** The legacy layout's major version. A layout with a header of its own does not parse here. */
  OPAQUE_DATA_VERSION: 34,
  CHIP_INFO: 35,
  FEATURE_FLAG: 36,
} as const;

const OPAQUE_DATA_VERSION = 1;

/**
 * How the GPU was started: alone (SPT), or with others whose links are encrypted (MPT). NVIDIA's third mode, PPCIE,
 * leaves GPU-to-GPU traffic in the clear, so it is refused along with any value not known here.
 */
export type NvidiaCcMode = "SPT" | "MPT";
const MODES: ReadonlyMap<number, NvidiaCcMode> = new Map([[0, "SPT"], [1, "MPT"]]);

export interface SpdmMeasurements {
  readonly nonce: Uint8Array;
  readonly signed: Uint8Array;
  readonly signature: Uint8Array;
  /** The measurement at SPDM index `i + 1`, 96 lower-case hex. */
  readonly measurements: readonly string[];
  readonly chip: string;
  readonly driverVersion: string;
  /** `97.10.64.00.0C`, upper case, as NVIDIA's manifests write it. */
  readonly vbiosVersion: string;
  readonly project: string;
  readonly projectSku: string;
  readonly chipSku: string;
  readonly firmwareId: string;
  readonly mode: NvidiaCcMode;
}

function text(fields: ReadonlyMap<number, Uint8Array>, id: number, label: string): string {
  const raw = fields.get(id);
  if (raw === undefined) fail("spdm_invalid", `${label} is missing from the opaque data`);
  let end = raw.length;
  while (end > 0 && raw[end - 1] === 0) end -= 1;
  const value = new TextDecoder("latin1").decode(raw.subarray(0, end));
  if (!/^[A-Za-z0-9.-]{1,32}$/.test(value)) fail("spdm_invalid", `${label} is not a plain token`);
  return value;
}

function u16Field(fields: ReadonlyMap<number, Uint8Array>, id: number): number | null {
  const raw = fields.get(id);
  return raw === undefined || raw.length !== 2 ? null : raw[0]! | (raw[1]! << 8);
}

export function parseSpdmMeasurements(bytes: Uint8Array): SpdmMeasurements {
  if (bytes.length > NVIDIA_CC_LIMITS.MAX_SPDM_BYTES) fail("input_too_large", "SPDM evidence too large");
  const need = (end: number): void => {
    if (end > bytes.length) fail("spdm_invalid", "SPDM evidence is truncated");
  };
  const u16 = (at: number): number => {
    need(at + 2);
    return bytes[at]! | (bytes[at + 1]! << 8);
  };

  need(REQUEST_BYTES + 8);
  // Version 1.1, GET_MEASUREMENTS, signature requested, all measurements.
  if (bytes[0] !== 0x11 || bytes[1] !== 0xe0 || bytes[2] !== 0x01 || bytes[3] !== 0xff) {
    fail("spdm_invalid", "not a signed SPDM 1.1 GET_MEASUREMENTS request for all measurements");
  }
  const nonce = bytes.subarray(4, 4 + NONCE_BYTES);
  let at = REQUEST_BYTES;
  if (bytes[at] !== 0x11 || bytes[at + 1] !== 0x60) fail("spdm_invalid", "not an SPDM 1.1 MEASUREMENTS response");
  const count = bytes[at + 4]!;
  const recordBytes = bytes[at + 5]! | (bytes[at + 6]! << 8) | (bytes[at + 7]! << 16);
  at += 8;
  const recordEnd = at + recordBytes;
  need(recordEnd);
  if (count === 0) fail("spdm_invalid", "the response carries no measurements");
  const measurements: string[] = [];
  for (let i = 0; i < count; i += 1) {
    need(at + 7);
    // Block: index, specification (1 = DMTF), size; then DMTF: type, value size, value.
    if (bytes[at] !== i + 1) fail("spdm_invalid", `measurement block ${i} has index ${bytes[at]}`);
    if (bytes[at + 1] !== 1 || u16(at + 2) !== 3 + DIGEST_BYTES || u16(at + 5) !== DIGEST_BYTES) {
      fail("spdm_invalid", `measurement block ${i} is not a 48-byte DMTF measurement`);
    }
    const start = at + 7;
    need(start + DIGEST_BYTES);
    measurements.push(bytesToLowerHex(bytes.subarray(start, start + DIGEST_BYTES)));
    at = start + DIGEST_BYTES;
  }
  if (at !== recordEnd) fail("spdm_invalid", "the measurement record's length is wrong");

  at += NONCE_BYTES; // The responder's own nonce, covered by the signature.
  const opaqueBytes = u16(at);
  at += 2;
  const opaqueEnd = at + opaqueBytes;
  need(opaqueEnd);
  const fields = new Map<number, Uint8Array>();
  while (at < opaqueEnd) {
    const id = u16(at);
    const size = u16(at + 2);
    const end = at + 4 + size;
    if (end > opaqueEnd) fail("spdm_invalid", "an opaque field overruns the opaque data");
    if (fields.has(id)) fail("spdm_invalid", `opaque field ${id} appears twice`);
    fields.set(id, bytes.subarray(at + 4, end));
    at = end;
  }
  if (bytes.length - at !== SIGNATURE_BYTES) fail("spdm_invalid", "the signature is not the last 96 bytes");

  // NVIDIA's format has a verifier fail on a major version above the ones it knows.
  const version = u16Field(fields, FIELD.OPAQUE_DATA_VERSION);
  if (version !== OPAQUE_DATA_VERSION) fail("spdm_invalid", `opaque data version ${version} is not supported`);
  const flag = u16Field(fields, FIELD.FEATURE_FLAG);
  const mode = flag === null ? undefined : MODES.get(flag);
  if (mode === undefined) fail("gpu_mode_refused", `the GPU's mode is ${flag}, neither SPT nor MPT`);
  const vbios = fields.get(FIELD.VBIOS_VERSION);
  if (vbios === undefined || vbios.length !== 8) fail("spdm_invalid", "VBIOS version is missing from the opaque data");
  const fwid = fields.get(FIELD.FWID);
  if (fwid === undefined || fwid.length !== DIGEST_BYTES) fail("spdm_invalid", "firmware identity is missing from the opaque data");
  return {
    nonce,
    signed: bytes.subarray(0, at),
    signature: bytes.subarray(at),
    measurements,
    chip: text(fields, FIELD.CHIP_INFO, "chip"),
    driverVersion: text(fields, FIELD.DRIVER_VERSION, "driver version"),
    // Two little-endian words: the version's first four bytes, then its last one.
    vbiosVersion: [vbios[3]!, vbios[2]!, vbios[1]!, vbios[0]!, vbios[4]!].map((b) => b.toString(16).padStart(2, "0").toUpperCase()).join("."),
    project: text(fields, FIELD.PROJECT, "project"),
    projectSku: text(fields, FIELD.PROJECT_SKU, "project SKU"),
    chipSku: text(fields, FIELD.CHIP_SKU, "chip SKU"),
    firmwareId: bytesToLowerHex(fwid),
    mode,
  };
}

/** The signature is 96 bytes, so only a P-384 key can have made it. */
export async function verifySpdmSignature(spdm: SpdmMeasurements, leaf: ParsedCert): Promise<void> {
  if (!(await verifyRaw(leaf, spdm.signed, spdm.signature, "SHA-384", "SPDM", "spdm_signature_invalid"))) {
    fail("spdm_signature_invalid", "the attestation key did not sign this transcript");
  }
}
