/**
 * NVIDIA's signed reference manifests (RIMs): one for the driver and one for the VBIOS, each naming the measurements a
 * GPU running that version reports. The XML signature covers the whole document and chains to NVIDIA's RIM root.
 */
import { utf8Bytes } from "@gray/attest";
import { sha384 } from "@noble/hashes/sha2.js";
import { constantTimeEqual, decodeBase64Std } from "../c8s/json.ts";
import type { ParsedCert } from "../c8s/x509.ts";
import { parseCertChainDer, verifyChain, verifyRaw } from "./certs.ts";
import type { SpdmMeasurements } from "./spdm.ts";
import { fail, guard, NVIDIA_CC_LIMITS } from "./types.ts";
import { attribute, canonicalize, elementsOf, only, parseXml, textOf, type XmlElement } from "./xml.ts";

const SWID = "http://standards.iso.org/iso/19770/-2/2015/schema.xsd";
const DSIG = "http://www.w3.org/2000/09/xmldsig#";
const SHA384_NS = "http://www.w3.org/2001/04/xmlenc#sha384";
const C14N11 = "http://www.w3.org/2006/12/xml-c14n11";
const ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const ECDSA_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
const DIGEST_SHA384 = "http://www.w3.org/2001/04/xmldsig-more#sha384";

/** The ids NVIDIA's RIM service serves this GPU's two manifests under. */
export function rimIds(spdm: SpdmMeasurements): { readonly driver: string; readonly vbios: string } {
  return {
    driver: `NV_GPU_CC_DRIVER_${spdm.chip}_${spdm.driverVersion}`,
    vbios: `NV_GPU_VBIOS_${spdm.project}_${spdm.projectSku}_${spdm.chipSku}_${spdm.vbiosVersion.replaceAll(".", "")}`,
  };
}

export interface ParsedRim {
  readonly root: XmlElement;
  readonly signature: XmlElement;
  /** Signer first, NVIDIA's RIM root last. */
  readonly chain: readonly ParsedCert[];
}

export interface VerifiedRim {
  readonly version: string;
  readonly product: string;
  /** The accepted values of each active measurement, by measurement index. */
  readonly active: ReadonlyMap<number, readonly string[]>;
  readonly notAfterMs: number;
}

/** Reads a manifest's structure and certificate chain. Nothing in the result is verified yet. */
export function parseRim(xml: string, label: string): ParsedRim {
  if (xml.length > NVIDIA_CC_LIMITS.MAX_RIM_BYTES) fail("input_too_large", `${label}: reference manifest too large`);
  const root = parseXml(xml);
  if (root.uri !== SWID || root.local !== "SoftwareIdentity") fail("rim_invalid", `${label}: not a SoftwareIdentity document`);
  const signature = only(root, DSIG, "Signature");
  const data = only(only(signature, DSIG, "KeyInfo"), DSIG, "X509Data");
  const ders = elementsOf(data).map((node) => {
    if (node.uri !== DSIG || node.local !== "X509Certificate") fail("rim_invalid", `${label}: unexpected ${node.name} in X509Data`);
    return guard("rim_invalid", label, () => decodeBase64Std(textOf(node).replace(/\s/g, ""), "X509Certificate"));
  });
  return { root, signature, chain: parseCertChainDer(ders, `${label} chain`, "rim_invalid") };
}

function requireAlgorithm(node: XmlElement, expected: string, label: string): void {
  if (attribute(node, "Algorithm") !== expected || elementsOf(node).length !== 0) {
    fail("rim_signature_invalid", `${label}: unsupported ${node.local}`);
  }
}

async function verifyXmlSignature(rim: ParsedRim, label: string): Promise<void> {
  const code = "rim_signature_invalid";
  const signedInfo = only(rim.signature, DSIG, "SignedInfo");
  requireAlgorithm(only(signedInfo, DSIG, "CanonicalizationMethod"), C14N11, label);
  requireAlgorithm(only(signedInfo, DSIG, "SignatureMethod"), ECDSA_SHA384, label);
  // One reference, to the whole document less this signature: there is no second part to be confused with.
  const reference = only(signedInfo, DSIG, "Reference");
  if (attribute(reference, "URI") !== "") fail(code, `${label}: the signature does not cover the whole document`);
  const transforms = elementsOf(only(reference, DSIG, "Transforms"));
  if (transforms.length !== 2) fail(code, `${label}: unsupported transforms`);
  requireAlgorithm(transforms[0]!, ENVELOPED, label);
  requireAlgorithm(transforms[1]!, C14N11, label);
  requireAlgorithm(only(reference, DSIG, "DigestMethod"), DIGEST_SHA384, label);

  const base64 = (node: XmlElement): Uint8Array =>
    guard(code, label, () => decodeBase64Std(textOf(node).replace(/\s/g, ""), node.local));
  const digest = sha384(utf8Bytes(canonicalize(rim.root, rim.signature)));
  if (!constantTimeEqual(base64(only(reference, DSIG, "DigestValue")), digest)) fail(code, `${label}: the document's digest does not match`);
  const signer = rim.chain[0]!;
  // 96 bytes: only a P-384 key can have made it.
  const value = base64(only(rim.signature, DSIG, "SignatureValue"));
  if (value.length !== 96 || !(await verifyRaw(signer, utf8Bytes(canonicalize(signedInfo)), value, "SHA-384", label, code))) {
    fail(code, `${label}: the signature is invalid`);
  }
}

function readMeasurements(root: XmlElement, label: string): Map<number, readonly string[]> {
  const active = new Map<number, readonly string[]>();
  const seen = new Set<number>();
  for (const node of elementsOf(only(root, SWID, "Payload"))) {
    const at = `${label} ${node.local}`;
    if (node.uri !== SWID || node.local !== "Resource" || attribute(node, "type") !== "Measurement") fail("rim_invalid", `${at}: unexpected payload entry`);
    const indexText = attribute(node, "index");
    const index = Number(indexText);
    if (!/^(0|[1-9][0-9]{0,2})$/.test(indexText) || seen.has(index)) fail("rim_invalid", `${at}: bad or repeated index ${indexText}`);
    seen.add(index);
    const state = attribute(node, "active");
    if (state !== "True" && state !== "False") fail("rim_invalid", `${at} ${index}: active is neither True nor False`);
    const values = node.attributes.filter((a) => a.uri === SHA384_NS);
    if (values.length === 0 || attribute(node, "alternatives") !== String(values.length) || attribute(node, "size") !== "48") {
      fail("rim_invalid", `${at} ${index}: alternatives or size do not match its values`);
    }
    const hashes = values.map((_, i) => attribute(node, `Hash${i}`, SHA384_NS).toLowerCase());
    if (!hashes.every((hash) => /^[0-9a-f]{96}$/.test(hash))) fail("rim_invalid", `${at} ${index}: a value is not a SHA-384 digest`);
    if (state === "True") active.set(index, hashes);
  }
  if (active.size === 0) fail("rim_invalid", `${label}: no active measurements`);
  return active;
}

/** Verifies the manifest's chain and signature, and that it is for `product` at `version`. */
export async function verifyRim(rim: ParsedRim, rootSha256: string, product: string, version: string, nowMs: number, label: string): Promise<VerifiedRim> {
  const notAfterMs = await verifyChain(rim.chain, rootSha256, nowMs, `${label} chain`, "rim_signature_invalid");
  await verifyXmlSignature(rim, label);
  const meta = only(rim.root, SWID, "Meta");
  const signedProduct = attribute(meta, "product");
  const signedVersion = attribute(meta, "colloquialVersion");
  if (signedProduct !== product || signedVersion.toUpperCase() !== version.toUpperCase()) {
    fail("rim_version_mismatch", `${label}: signed for ${signedProduct} ${signedVersion}, the GPU reports ${product} ${version}`);
  }
  return { version: signedVersion, product: signedProduct, active: readMeasurements(rim.root, label), notAfterMs };
}

/** Compares the GPU's measurements with every active value of both manifests. Returns how many were compared. */
export function compareMeasurements(spdm: SpdmMeasurements, driver: VerifiedRim, vbios: VerifiedRim, label: string): number {
  const golden = new Map(driver.active);
  for (const [index, values] of vbios.active) {
    if (golden.has(index)) fail("rim_invalid", `${label}: both manifests set measurement ${index}`);
    golden.set(index, values);
  }
  const mismatched: number[] = [];
  for (const [index, values] of golden) {
    const measured = spdm.measurements[index];
    if (measured === undefined || !values.includes(measured)) mismatched.push(index);
  }
  if (mismatched.length > 0) {
    fail("measurement_mismatch", `${label}: measurements [${mismatched.sort((a, b) => a - b).join(", ")}] are not NVIDIA's reference values`);
  }
  return golden.size;
}
