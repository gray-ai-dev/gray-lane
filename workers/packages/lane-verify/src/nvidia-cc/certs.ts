/**
 * X.509 chains of NVIDIA attestation: a chain is accepted only when it ends in the root whose SHA-256 the caller
 * names, every certificate is in its validity period, and every link is an ECDSA signature by the next key.
 */
import { bytesToLowerHex, sha256BareHex } from "@gray/attest";
import { constantTimeEqual } from "../c8s/json.ts";
import {
  assertsCA,
  CURVE_COORD_BYTES,
  decodeOid,
  decodePemBlocks,
  ecdsaDerToRaw,
  parseCertificate,
  permitsCertSign,
  readChildren,
  readTlv,
  type DerNode,
  type ParsedCert,
} from "../c8s/x509.ts";
import { fail, guard, NVIDIA_CC_LIMITS, type NvidiaCcFailureCode } from "./types.ts";

export const TAG = {
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  OID: 0x06,
  ENUMERATED: 0x0a,
  SEQUENCE: 0x30,
} as const;

const OID_BASIC_CONSTRAINTS = "2.5.29.19";
const OID_KEY_USAGE = "2.5.29.15";
const OID_EXT_KEY_USAGE = "2.5.29.37";
const OID_OCSP_NO_CHECK = "1.3.6.1.5.5.7.48.1.5";
/** TCG DICE TcbInfo: the firmware identity the GPU's root of trust certified the attestation key for. */
const OID_TCG_DICE_TCB_INFO = "2.23.133.5.4.1";
const OID_NVIDIA_TCB_INFO = "2.23.133.5.4.1.1";

const HANDLED_CRITICAL: ReadonlySet<string> = new Set([
  OID_BASIC_CONSTRAINTS,
  OID_KEY_USAGE,
  OID_EXT_KEY_USAGE,
  OID_OCSP_NO_CHECK,
]);

const SIGNATURE_HASH: Readonly<Record<string, "SHA-256" | "SHA-384">> = {
  "1.2.840.10045.4.3.2": "SHA-256",
  "1.2.840.10045.4.3.3": "SHA-384",
};

export function certSha256(cert: ParsedCert): string {
  return sha256BareHex(cert.der);
}

export function single(buf: Uint8Array, tag: number, label: string, code: NvidiaCcFailureCode): DerNode {
  const node = guard(code, label, () => readTlv(buf, 0));
  if (node.tag !== tag || node.end !== buf.length) fail(code, `${label}: expected one DER element of tag ${tag}`);
  return node;
}

export function children(buf: Uint8Array, node: DerNode, label: string, code: NvidiaCcFailureCode): DerNode[] {
  return guard(code, label, () => readChildren(buf, node));
}

export function oidOf(node: DerNode | undefined, label: string, code: NvidiaCcFailureCode): string {
  if (node === undefined || node.tag !== TAG.OID) fail(code, `${label}: expected an OID`);
  return guard(code, label, () => decodeOid(node.content));
}

export function parseCertChainPem(pem: string, label: string, code: NvidiaCcFailureCode): ParsedCert[] {
  if (pem.length > NVIDIA_CC_LIMITS.MAX_CERT_CHAIN_BYTES) fail("input_too_large", `${label}: certificate chain too large`);
  return parseCertChainDer(guard(code, label, () => decodePemBlocks(pem, "CERTIFICATE", "identity_proof_invalid")), label, code);
}

export function parseCertChainDer(ders: readonly Uint8Array[], label: string, code: NvidiaCcFailureCode): ParsedCert[] {
  if (ders.length < 2 || ders.length > NVIDIA_CC_LIMITS.MAX_CHAIN_CERTS) {
    fail(code, `${label}: a chain of ${ders.length} certificates is not in 2..${NVIDIA_CC_LIMITS.MAX_CHAIN_CERTS}`);
  }
  return ders.map((der, i) => guard(code, `${label}[${i}]`, () => parseCertificate(der)));
}

/** The certificate's serial number, as its whole DER INTEGER. */
export function serialDer(cert: ParsedCert, code: NvidiaCcFailureCode): Uint8Array {
  const parts = children(cert.tbs, single(cert.tbs, TAG.SEQUENCE, "tbsCertificate", code), "tbsCertificate", code);
  const serial = parts[parts[0]?.tag === 0xa0 ? 1 : 0];
  if (serial === undefined || serial.tag !== TAG.INTEGER) fail(code, "tbsCertificate: missing serial number");
  return serial.bytes;
}

/** The subject public key's bits, without the BIT STRING's unused-bits octet (what OCSP hashes). */
export function publicKeyBits(cert: ParsedCert, code: NvidiaCcFailureCode): Uint8Array {
  const bits = children(cert.spki, single(cert.spki, TAG.SEQUENCE, "SPKI", code), "SPKI", code)[1];
  if (bits === undefined || bits.tag !== TAG.BIT_STRING || bits.content[0] !== 0) fail(code, "SPKI: missing public key bits");
  return bits.content.subarray(1);
}

/** Verifies an ECDSA DER signature by `signer`'s key. */
export async function verifySignedBy(
  signer: ParsedCert,
  data: Uint8Array,
  signatureDer: Uint8Array,
  algorithmOid: string,
  label: string,
  code: NvidiaCcFailureCode,
): Promise<boolean> {
  const hash = SIGNATURE_HASH[algorithmOid];
  if (hash === undefined) fail(code, `${label}: unsupported signature algorithm ${algorithmOid}`);
  if (signer.spkiCurve === null) fail(code, `${label}: the signer's key is not a supported EC key`);
  const raw = guard(code, label, () => ecdsaDerToRaw(signatureDer, CURVE_COORD_BYTES[signer.spkiCurve!], "identity_proof_invalid"));
  return verifyRaw(signer, data, raw, hash, label, code);
}

/** Verifies an IEEE P1363 (`r || s`) ECDSA signature by `signer`'s key. */
export async function verifyRaw(
  signer: ParsedCert,
  data: Uint8Array,
  raw: Uint8Array,
  hash: "SHA-256" | "SHA-384",
  label: string,
  code: NvidiaCcFailureCode,
): Promise<boolean> {
  if (signer.spkiCurve === null) fail(code, `${label}: the signer's key is not a supported EC key`);
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey("spki", signer.spki, { name: "ECDSA", namedCurve: signer.spkiCurve }, false, ["verify"]);
  } catch {
    fail(code, `${label}: the signer's key does not import`);
  }
  return crypto.subtle.verify({ name: "ECDSA", hash }, key, raw, data);
}

export function requireValidNow(cert: ParsedCert, nowMs: number, label: string): void {
  if (nowMs < cert.notBeforeMs) fail("certificate_expired", `${label}: not valid before ${cert.notBeforeMs}`);
  if (nowMs > cert.notAfterMs) fail("certificate_expired", `${label}: expired at ${cert.notAfterMs}`);
}

export function requireHandledCritical(cert: ParsedCert, label: string, code: NvidiaCcFailureCode): void {
  for (const oid of cert.critical) {
    if (!HANDLED_CRITICAL.has(oid)) fail(code, `${label}: unhandled critical extension ${oid}`);
  }
}

/** `basicConstraints.pathLenConstraint`, or null when absent. */
function pathLen(cert: ParsedCert, label: string, code: NvidiaCcFailureCode): number | null {
  const value = cert.extensions.get(OID_BASIC_CONSTRAINTS);
  if (value === undefined) return null;
  const limit = children(value, single(value, TAG.SEQUENCE, label, code), label, code)[1];
  if (limit === undefined) return null;
  if (limit.tag !== TAG.INTEGER || limit.content.length !== 1 || limit.content[0]! > 0x7f) fail(code, `${label}: invalid pathLenConstraint`);
  return limit.content[0]!;
}

function permitsDigitalSignature(cert: ParsedCert, label: string, code: NvidiaCcFailureCode): boolean {
  const value = cert.extensions.get(OID_KEY_USAGE);
  if (value === undefined) return false;
  const bits = single(value, TAG.BIT_STRING, label, code).content;
  return bits.length >= 2 && (bits[1]! & 0x80) !== 0;
}

/**
 * Verifies `chain` (leaf first, root last) up to the root with SHA-256 `rootSha256`.
 * Returns the earliest notAfter of the chain.
 */
export async function verifyChain(
  chain: readonly ParsedCert[],
  rootSha256: string,
  nowMs: number,
  label: string,
  code: NvidiaCcFailureCode,
): Promise<number> {
  const root = chain[chain.length - 1]!;
  if (certSha256(root) !== rootSha256) fail(code, `${label}: the chain does not end in the pinned NVIDIA root`);
  let notAfterMs = Number.POSITIVE_INFINITY;
  for (let i = 0; i < chain.length; i += 1) {
    const cert = chain[i]!;
    const issuer = chain[i + 1] ?? root;
    const at = `${label}[${i}]`;
    requireValidNow(cert, nowMs, at);
    requireHandledCritical(cert, at, code);
    if (i === 0) {
      if (assertsCA(cert)) fail(code, `${at}: the leaf is a CA certificate`);
      if (!permitsDigitalSignature(cert, at, code)) fail(code, `${at}: the leaf's key usage does not permit signing`);
    } else {
      if (!assertsCA(cert) || !permitsCertSign(cert)) fail(code, `${at}: not a certificate authority`);
      const limit = pathLen(cert, at, code);
      if (limit !== null && i - 1 > limit) fail(code, `${at}: pathLenConstraint ${limit} is exceeded`);
    }
    if (!constantTimeEqual(cert.rawIssuer, issuer.rawSubject)) fail(code, `${at}: the issuer name is not the next certificate's subject`);
    if (!(await verifySignedBy(issuer, cert.tbs, cert.signatureDer, cert.sigAlgOid, at, code))) {
      fail(code, `${at}: the signature is not by the next certificate's key`);
    }
    notAfterMs = Math.min(notAfterMs, cert.notAfterMs);
  }
  return notAfterMs;
}

/** The first FWID digest (hex) of the leaf's DICE TcbInfo extension. */
export function firmwareId(leaf: ParsedCert): string {
  const code = "fwid_mismatch";
  const value = leaf.extensions.get(OID_NVIDIA_TCB_INFO) ?? leaf.extensions.get(OID_TCG_DICE_TCB_INFO);
  if (value === undefined) fail(code, "the attestation key's certificate names no firmware identity");
  const fields = children(value, single(value, TAG.SEQUENCE, "TcbInfo", code), "TcbInfo", code);
  const fwids = fields.find((node) => node.tag === 0xa6);
  if (fwids === undefined) fail(code, "TcbInfo: no fwids");
  const first = children(value, fwids, "TcbInfo.fwids", code)[0];
  if (first === undefined || first.tag !== TAG.SEQUENCE) fail(code, "TcbInfo.fwids: empty");
  const digest = children(value, first, "TcbInfo.fwids[0]", code)[1];
  if (digest === undefined || digest.tag !== TAG.OCTET_STRING || digest.content.length !== 48) {
    fail(code, "TcbInfo.fwids[0]: expected a 48-byte digest");
  }
  return bytesToLowerHex(digest.content);
}

/** Whether a certificate's extended key usage names OCSP signing. */
export function permitsOcspSigning(cert: ParsedCert): boolean {
  const code = "ocsp_invalid";
  const value = cert.extensions.get(OID_EXT_KEY_USAGE);
  if (value === undefined) return false;
  return children(value, single(value, TAG.SEQUENCE, "extKeyUsage", code), "extKeyUsage", code)
    .some((node) => oidOf(node, "extKeyUsage", code) === "1.3.6.1.5.5.7.3.9");
}
