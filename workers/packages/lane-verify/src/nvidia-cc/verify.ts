/** Verifying GPUs under a pair of root certificates; index.ts is the public entry, bound to NVIDIA's. */
import { bytesToLowerHex } from "@gray/attest";
import { constantTimeEqual } from "../c8s/json.ts";
import type { ParsedCert } from "../c8s/x509.ts";
import { certSha256, firmwareId, parseCertChainPem, verifyChain } from "./certs.ts";
import { buildOcspRequest, verifyOcspResponse } from "./ocsp.ts";
import { compareMeasurements, parseRim, rimIds, verifyRim, type VerifiedRim } from "./rim.ts";
import { parseSpdmMeasurements, verifySpdmSignature, type NvidiaCcMode, type SpdmMeasurements } from "./spdm.ts";
import {
  fail,
  NVIDIA_CC_LIMITS,
  NvidiaCcFail,
  type NvidiaCcFailureCode,
} from "./types.ts";

/** One GPU's evidence, as the machine it is in reports it. */
export interface NvidiaCcDevice {
  /** The SPDM GET_MEASUREMENTS request followed by the signed response. */
  readonly evidence: Uint8Array;
  /** PEM, attestation key first, NVIDIA's device root last. */
  readonly certChainPem: string;
}

/** NVIDIA-signed documents, from anywhere. */
export interface NvidiaCcCollateral {
  /** Reference manifests (XML) by RIM id. */
  readonly rims: ReadonlyMap<string, string>;
  /** DER OCSP answers by the SHA-256 (hex) of the certificate each is about. */
  readonly ocsp: ReadonlyMap<string, Uint8Array>;
}

export interface OcspQuery {
  readonly certSha256: string;
  /** The DER to POST as `application/ocsp-request`. */
  readonly request: Uint8Array;
}

export interface VerifiedNvidiaCcDevice {
  readonly chip: string;
  readonly driverVersion: string;
  readonly vbiosVersion: string;
  readonly firmwareId: string;
  readonly mode: NvidiaCcMode;
  readonly attestationKeyCertSha256: string;
  /** SHA-256 of the certificate of the GPU's permanent identity key: the same for every report of one GPU. */
  readonly deviceIdentityCertSha256: string;
  readonly driverRimId: string;
  readonly vbiosRimId: string;
  readonly measurementsCompared: number;
}

export type NvidiaCcResult =
  | {
      readonly ok: true;
      readonly devices: readonly VerifiedNvidiaCcDevice[];
      /** The earliest expiry of any certificate or OCSP answer used. */
      readonly validUntilMs: number;
    }
  | { readonly ok: false; readonly code: NvidiaCcFailureCode; readonly detail: string };

const DEVICE_CHAIN_CERTS = 5;

function ocspQueries(chain: readonly ParsedCert[], from: number): OcspQuery[] {
  const out: OcspQuery[] = [];
  for (let i = from; i < chain.length - 1; i += 1) {
    out.push({ certSha256: certSha256(chain[i]!), request: buildOcspRequest(chain[i]!, chain[i + 1]!) });
  }
  return out;
}

const distinct = (queries: readonly OcspQuery[]): OcspQuery[] => [...new Map(queries.map((q) => [q.certSha256, q])).values()];

/** What to fetch before verifying `devices`: the manifests' ids, and the OCSP queries for the GPUs' chains. */
export function nvidiaCcCollateralPlan(
  devices: readonly NvidiaCcDevice[],
): { readonly rimIds: readonly string[]; readonly ocsp: readonly OcspQuery[] } {
  requireDeviceCount(devices.length);
  const ids = new Set<string>();
  const ocsp: OcspQuery[] = [];
  devices.forEach((device, i) => {
    const { driver, vbios } = rimIds(parseSpdmMeasurements(device.evidence));
    ids.add(driver).add(vbios);
    ocsp.push(...ocspQueries(parseCertChainPem(device.certChainPem, `GPU ${i}`, "device_chain_invalid"), 1));
  });
  return { rimIds: [...ids], ocsp: distinct(ocsp) };
}

/** The OCSP queries for the certificates that signed a manifest. */
export function rimOcspPlan(rimXml: string): readonly OcspQuery[] {
  return distinct(ocspQueries(parseRim(rimXml, "RIM").chain, 0));
}

function requireDeviceCount(count: number): void {
  if (count === 0 || count > NVIDIA_CC_LIMITS.MAX_DEVICES) fail("unsupported_gpu", `${count} GPUs is not in 1..${NVIDIA_CC_LIMITS.MAX_DEVICES}`);
}

/** SHA-256 of the DER of the two root certificates. */
export interface NvidiaCcRoots {
  readonly device: string;
  readonly rim: string;
}

/** {@link verifyNvidiaCcDevices} under the given roots. Tests use their own; everything else uses NVIDIA's. */
export async function verifyDevicesUnder(
  roots: NvidiaCcRoots,
  devices: readonly NvidiaCcDevice[],
  expectedNonce: Uint8Array,
  collateral: NvidiaCcCollateral,
  nowMs: number,
): Promise<NvidiaCcResult> {
  try {
    if (expectedNonce.length !== 32) fail("spdm_nonce_mismatch", "the expected nonce is not 32 bytes");
    if (!Number.isFinite(nowMs)) fail("verifier_internal_error", "nowMs is not a time");
    requireDeviceCount(devices.length);
    let validUntilMs = Number.POSITIVE_INFINITY;
    const until = (ms: number): void => {
      validUntilMs = Math.min(validUntilMs, ms);
    };

    const checked = new Set<string>();
    const requireGood = async (chain: readonly ParsedCert[], from: number, label: string): Promise<void> => {
      for (let i = from; i < chain.length - 1; i += 1) {
        const id = certSha256(chain[i]!);
        if (checked.has(id)) continue;
        const answer = collateral.ocsp.get(id);
        if (answer === undefined) fail("ocsp_missing", `${label}[${i}]: no OCSP answer for ${id}`);
        until((await verifyOcspResponse(answer, chain[i]!, chain[i + 1]!, nowMs, `${label}[${i}]`)).validUntilMs);
        checked.add(id);
      }
    };

    const rims = new Map<string, VerifiedRim>();
    const rimFor = async (id: string, spdm: SpdmMeasurements, version: string): Promise<VerifiedRim> => {
      // The id names the chip, SKU and version, so one id is one manifest for one version.
      const known = rims.get(id);
      if (known !== undefined) return known;
      const xml = collateral.rims.get(id);
      if (xml === undefined) fail("rim_missing", `no reference manifest ${id}`);
      const parsed = parseRim(xml, id);
      const verified = await verifyRim(parsed, roots.rim, spdm.chip, version, nowMs, id);
      await requireGood(parsed.chain, 0, `${id} chain`);
      until(verified.notAfterMs);
      rims.set(id, verified);
      return verified;
    };

    const identities = new Set<string>();
    const out: VerifiedNvidiaCcDevice[] = [];
    for (let i = 0; i < devices.length; i += 1) {
      const label = `GPU ${i}`;
      const device = devices[i]!;
      const spdm = parseSpdmMeasurements(device.evidence);
      // Blackwell only. Hopper reports its firmware identity and manifests in another form.
      if (!/^GB1[0-9]{2}$/.test(spdm.chip)) fail("unsupported_gpu", `${label}: ${spdm.chip} is not a supported GPU`);
      // Several GPUs pass data between them: each must say it was started to encrypt that.
      if (devices.length > 1 && spdm.mode !== "MPT") fail("gpu_mode_refused", `${label}: ${spdm.mode} beside other GPUs`);
      if (!constantTimeEqual(spdm.nonce, expectedNonce)) {
        fail("spdm_nonce_mismatch", `${label}: signed nonce ${bytesToLowerHex(spdm.nonce)} is not the expected one`);
      }
      const chain = parseCertChainPem(device.certChainPem, label, "device_chain_invalid");
      if (chain.length !== DEVICE_CHAIN_CERTS) fail("device_chain_invalid", `${label}: expected ${DEVICE_CHAIN_CERTS} certificates, got ${chain.length}`);
      until(await verifyChain(chain, roots.device, nowMs, label, "device_chain_invalid"));
      await verifySpdmSignature(spdm, chain[0]!);
      if (firmwareId(chain[0]!) !== spdm.firmwareId) {
        fail("fwid_mismatch", `${label}: the attestation key was certified for other firmware`);
      }
      const identity = certSha256(chain[1]!);
      if (identities.has(identity)) fail("duplicate_gpu", `${label}: the same GPU appears twice`);
      identities.add(identity);
      await requireGood(chain, 1, label);

      const ids = rimIds(spdm);
      const driver = await rimFor(ids.driver, spdm, spdm.driverVersion);
      const vbios = await rimFor(ids.vbios, spdm, spdm.vbiosVersion);
      out.push({
        chip: spdm.chip,
        driverVersion: spdm.driverVersion,
        vbiosVersion: spdm.vbiosVersion,
        firmwareId: spdm.firmwareId,
        mode: spdm.mode,
        attestationKeyCertSha256: certSha256(chain[0]!),
        deviceIdentityCertSha256: identity,
        driverRimId: ids.driver,
        vbiosRimId: ids.vbios,
        measurementsCompared: compareMeasurements(spdm, driver, vbios, label),
      });
    }
    return { ok: true, devices: out, validUntilMs };
  } catch (error) {
    if (error instanceof NvidiaCcFail) return { ok: false, code: error.code, detail: error.message };
    return { ok: false, code: "verifier_internal_error", detail: error instanceof Error ? error.message : String(error) };
  }
}
