/**
 * Minimal, strict ASN.1 DER / PEM / X.509 certificate chain and C8s matched-workload parser
 * running on WebCrypto (`crypto.subtle`) in both Node 22+ and workerd.
 */
import { bytesToLowerHex, sha256BareHex } from "@gray/attest";
import { get, isObject } from "@gray/json";
import { constantTimeEqual, decodeBase64Std, parseStrictJsonCapped } from "./json.ts";
import { C8S_LIMITS, fail, type C8sVerifyFailureCode } from "./types.ts";

export const OID_MATCHED_WORKLOAD = "1.3.6.1.4.1.66378.1.5";

const TAG = {
  BOOLEAN: 0x01,
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  OID: 0x06,
  SEQUENCE: 0x30,
  SET: 0x31,
  IA5_STRING: 0x16,
  UTC_TIME: 0x17,
  GENERALIZED_TIME: 0x18,
} as const;

const OID = {
  EC_PUBLIC_KEY: "1.2.840.10045.2.1",
  P256: "1.2.840.10045.3.1.7",
  P384: "1.3.132.0.34",
  P521: "1.3.132.0.35",
  ECDSA_SHA256: "1.2.840.10045.4.3.2",
  ECDSA_SHA384: "1.2.840.10045.4.3.3",
  BASIC_CONSTRAINTS: "2.5.29.19",
  KEY_USAGE: "2.5.29.15",
  SUBJECT_ALT_NAME: "2.5.29.17",
} as const;

const HANDLED_CRITICAL_OIDS: ReadonlySet<string> = new Set([
  OID.BASIC_CONSTRAINTS,
  OID.KEY_USAGE,
  OID.SUBJECT_ALT_NAME,
]);

const CURVE_BY_OID: Readonly<Record<string, "P-256" | "P-384" | "P-521">> = {
  [OID.P256]: "P-256",
  [OID.P384]: "P-384",
  [OID.P521]: "P-521",
};

export const CURVE_COORD_BYTES: Readonly<Record<"P-256" | "P-384" | "P-521", number>> = {
  "P-256": 32,
  "P-384": 48,
  "P-521": 66,
};

const SIG_ALG_HASH: Readonly<Record<string, "SHA-256" | "SHA-384">> = {
  [OID.ECDSA_SHA256]: "SHA-256",
  [OID.ECDSA_SHA384]: "SHA-384",
};

const KEY_USAGE_CERT_SIGN = 0x04;
const WORKLOAD_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
const ALLOWLIST_VERSION_PATTERN = /^[1-9][0-9]{0,19}$/;

export interface DerNode {
  readonly tag: number;
  readonly constructed: boolean;
  readonly start: number;
  readonly headerLen: number;
  readonly contentStart: number;
  readonly contentEnd: number;
  readonly end: number;
  readonly bytes: Uint8Array;
  readonly content: Uint8Array;
}

export interface ParsedCert {
  readonly der: Uint8Array;
  readonly tbs: Uint8Array;
  readonly notBeforeMs: number;
  readonly notAfterMs: number;
  readonly rawIssuer: Uint8Array;
  readonly rawSubject: Uint8Array;
  readonly spki: Uint8Array;
  readonly spkiCurve: "P-256" | "P-384" | "P-521" | null;
  readonly sigAlgOid: string;
  readonly signatureDer: Uint8Array;
  readonly extensions: ReadonlyMap<string, Uint8Array>;
  readonly critical: ReadonlySet<string>;
}

export interface ParsedEcPublicKey {
  readonly spki: Uint8Array;
  readonly curve: "P-256" | "P-384" | "P-521";
  readonly cryptoKey: CryptoKey;
}

export interface MatchedWorkloadStamp {
  readonly name: string;
  readonly allowlistVersion: string;
  readonly allowlistDigestHex: string;
}

export function readTlv(buf: Uint8Array, offset: number, code: C8sVerifyFailureCode = "identity_proof_invalid"): DerNode {
  if (offset >= buf.length) fail(code, "ASN.1: unexpected end of input");
  const tag = buf[offset]!;
  if ((tag & 0x1f) === 0x1f) fail(code, "ASN.1: high-tag-number form unsupported");
  let pos = offset + 1;
  if (pos >= buf.length) fail(code, "ASN.1: truncated length");
  let len = buf[pos++]!;
  if ((len & 0x80) !== 0) {
    const numBytes = len & 0x7f;
    if (numBytes === 0 || numBytes > 4) fail(code, "ASN.1: unsupported length encoding");
    if (numBytes === 4 && pos < buf.length && (buf[pos]! & 0x80) !== 0) {
      fail(code, "ASN.1: length exceeds supported range");
    }
    len = 0;
    for (let i = 0; i < numBytes; i += 1) {
      if (pos >= buf.length) fail(code, "ASN.1: truncated long length");
      len = (len << 8) | buf[pos++]!;
    }
  }
  const contentStart = pos;
  const contentEnd = contentStart + len;
  if (len < 0 || contentEnd > buf.length) fail(code, "ASN.1: content exceeds buffer");
  return {
    tag,
    constructed: (tag & 0x20) !== 0,
    start: offset,
    headerLen: contentStart - offset,
    contentStart,
    contentEnd,
    end: contentEnd,
    bytes: buf.subarray(offset, contentEnd),
    content: buf.subarray(contentStart, contentEnd),
  };
}

export function requireMinimalLength(node: DerNode, label: string, code: C8sVerifyFailureCode): void {
  const len = node.content.length;
  let expectedLenBytes = 1;
  if (len >= 0x80) {
    let n = len;
    let count = 0;
    while (n > 0) {
      n >>>= 8;
      count += 1;
    }
    expectedLenBytes = 1 + count;
  }
  if (node.headerLen !== 1 + expectedLenBytes) {
    fail(code, `${label}: non-minimal DER length encoding`);
  }
}

export function readChildren(buf: Uint8Array, node: DerNode, code: C8sVerifyFailureCode = "identity_proof_invalid"): DerNode[] {
  if (!node.constructed) fail(code, "ASN.1: expected constructed node");
  const out: DerNode[] = [];
  let off = node.contentStart;
  while (off < node.contentEnd) {
    const child = readTlv(buf, off, code);
    if (child.end <= off) fail(code, "ASN.1: element does not advance");
    out.push(child);
    off = child.end;
  }
  if (off !== node.contentEnd) fail(code, "ASN.1: child overruns parent");
  return out;
}

export function decodeOid(content: Uint8Array, code: C8sVerifyFailureCode = "identity_proof_invalid"): string {
  if (content.length === 0) fail(code, "ASN.1: empty OID");
  const subids: number[] = [];
  let value = 0;
  let inArc = false;
  for (let i = 0; i < content.length; i += 1) {
    const b = content[i]!;
    if (!inArc && b === 0x80) fail(code, "ASN.1: non-minimal OID subidentifier");
    inArc = true;
    value = value * 128 + (b & 0x7f);
    if (!Number.isSafeInteger(value)) fail(code, "ASN.1: OID subidentifier overflow");
    if ((b & 0x80) === 0) {
      subids.push(value);
      value = 0;
      inArc = false;
    }
  }
  if (inArc || subids.length === 0) fail(code, "ASN.1: truncated OID");
  const first = subids[0]!;
  const arcs: number[] =
    first < 40 ? [0, first] : first < 80 ? [1, first - 40] : [2, first - 80];
  for (let i = 1; i < subids.length; i += 1) {
    arcs.push(subids[i]!);
  }
  return arcs.join(".");
}

export function decodeAsn1TimeMs(node: DerNode, code: C8sVerifyFailureCode): number {
  const s = new TextDecoder("ascii").decode(node.content);
  if (node.tag === TAG.UTC_TIME) {
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
    if (m === null) fail(code, "ASN.1: invalid UTCTime");
    const yy = Number(m[1]);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  }
  if (node.tag === TAG.GENERALIZED_TIME) {
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
    if (m === null) fail(code, "ASN.1: invalid GeneralizedTime");
    return Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  }
  fail(code, "ASN.1: expected UTCTime or GeneralizedTime");
}

/** Decodes all PEM blocks of `label` (e.g. `"CERTIFICATE"` or `"PUBLIC KEY"`). */
export function decodePemBlocks(pem: string, label: string, code: C8sVerifyFailureCode): Uint8Array[] {
  const re = new RegExp(`-----BEGIN ${label}-----([\\s\\S]*?)-----END ${label}-----`, "g");
  const blocks: Uint8Array[] = [];
  let match: RegExpExecArray | null;
  while ((match = re.exec(pem)) !== null) {
    const body = match[1]!.replace(/\s+/g, "");
    try {
      blocks.push(decodeBase64Std(body, `PEM ${label}`));
    } catch {
      fail(code, `invalid base64 inside PEM ${label}`);
    }
  }
  return blocks;
}

/** Decodes exactly one PEM block with no unexpected blocks. */
export function decodeSinglePem(pem: string, label: string, code: C8sVerifyFailureCode): Uint8Array {
  const anyBlocks = pem.match(/-----BEGIN [A-Z0-9 ]+-----/g) ?? [];
  const blocks = decodePemBlocks(pem, label, code);
  if (anyBlocks.length !== 1 || blocks.length !== 1) {
    fail(code, `expected exactly one PEM ${label} block, found ${blocks.length}`);
  }
  return blocks[0]!;
}

/** Parses one uncompressed ECDSA SubjectPublicKeyInfo (P-256, P-384, or P-521) and imports it into WebCrypto. */
export async function parseEcPublicKeysPem(
  pem: string,
  code: C8sVerifyFailureCode,
  label: string,
): Promise<ParsedEcPublicKey[]> {
  const blocks = decodePemBlocks(pem, "PUBLIC KEY", code);
  if (blocks.length === 0) fail(code, `${label}: no PEM PUBLIC KEY blocks found`);
  const keys: ParsedEcPublicKey[] = [];
  for (let i = 0; i < blocks.length; i += 1) {
    const spki = blocks[i]!;
    const curve = extractEcSpkiCurve(spki, code);
    if (curve === null) {
      fail(code, `${label}[${i}]: unsupported or malformed EC public key`);
    }
    let cryptoKey: CryptoKey;
    try {
      cryptoKey = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: curve }, false, ["verify"]);
    } catch {
      fail(code, `${label}[${i}]: failed to import EC public key`);
    }
    keys.push({ spki, curve, cryptoKey });
  }
  return keys;
}

function extractEcSpkiCurve(spki: Uint8Array, code: C8sVerifyFailureCode): "P-256" | "P-384" | "P-521" | null {
  try {
    const top = readTlv(spki, 0, code);
    if (top.tag !== TAG.SEQUENCE || top.end !== spki.length) return null;
    const [alg, point] = readChildren(spki, top, code);
    if (alg === undefined || point === undefined || alg.tag !== TAG.SEQUENCE || point.tag !== TAG.BIT_STRING) {
      return null;
    }
    const [oid, params] = readChildren(spki, alg, code);
    if (oid === undefined || params === undefined || oid.tag !== TAG.OID || params.tag !== TAG.OID) {
      return null;
    }
    if (decodeOid(oid.content, code) !== OID.EC_PUBLIC_KEY) return null;
    const curve = CURVE_BY_OID[decodeOid(params.content, code)];
    if (curve === undefined) return null;
    const coordSize = CURVE_COORD_BYTES[curve];
    if (point.content.length !== 2 + 2 * coordSize || point.content[0] !== 0 || point.content[1] !== 0x04) {
      return null;
    }
    return curve;
  } catch {
    return null;
  }
}

/** Converts an ASN.1 DER ECDSA signature (`SEQUENCE { r INTEGER, s INTEGER }`) into IEEE P1363 raw `(r || s)`. */
export function ecdsaDerToRaw(der: Uint8Array, coordSize: number, code: C8sVerifyFailureCode): Uint8Array {
  const seq = readTlv(der, 0, code);
  if (seq.tag !== TAG.SEQUENCE || seq.end !== der.length) {
    fail(code, "ECDSA signature is not a canonical DER SEQUENCE");
  }
  requireMinimalLength(seq, "ECDSA signature SEQUENCE", code);
  const parts = readChildren(der, seq, code);
  if (parts.length !== 2 || parts[0]!.tag !== TAG.INTEGER || parts[1]!.tag !== TAG.INTEGER) {
    fail(code, "ECDSA signature must contain two INTEGERs");
  }
  const out = new Uint8Array(coordSize * 2);
  for (let i = 0; i < 2; i += 1) {
    const node = parts[i]!;
    requireMinimalLength(node, `ECDSA component ${i}`, code);
    let bytes = node.content;
    if (bytes.length === 0 || (bytes[0]! & 0x80) !== 0) {
      fail(code, "ECDSA signature component is empty or negative");
    }
    if (bytes.length > 1 && bytes[0] === 0x00) {
      if ((bytes[1]! & 0x80) === 0) fail(code, "ECDSA signature component has redundant leading zero");
      bytes = bytes.subarray(1);
    }
    if (bytes.length > coordSize) fail(code, "ECDSA signature component exceeds curve size");
    out.set(bytes, i * coordSize + (coordSize - bytes.length));
  }
  return out;
}

export async function verifyEcdsaDerSignature(
  key: ParsedEcPublicKey,
  data: Uint8Array,
  signatureDer: Uint8Array,
  hash: "SHA-256" | "SHA-384",
  code: C8sVerifyFailureCode,
): Promise<boolean> {
  const raw = ecdsaDerToRaw(signatureDer, CURVE_COORD_BYTES[key.curve], code);
  return crypto.subtle.verify({ name: "ECDSA", hash }, key.cryptoKey, raw, data);
}

/** Parses one DER-encoded X.509 v3 certificate. */
export function parseCertificate(der: Uint8Array, code: C8sVerifyFailureCode = "identity_proof_invalid"): ParsedCert {
  if (der.length === 0 || der.length > C8S_LIMITS.MAX_CERT_DER_BYTES) {
    fail(code, `certificate DER length ${der.length} out of bounds`);
  }
  const certSeq = readTlv(der, 0, code);
  if (certSeq.tag !== TAG.SEQUENCE || certSeq.end !== der.length) {
    fail(code, "certificate is not a single DER SEQUENCE");
  }
  const certParts = readChildren(der, certSeq, code);
  if (certParts.length !== 3) fail(code, "certificate SEQUENCE must have 3 fields");
  const [tbsNode, sigAlgNode, sigBitsNode] = certParts as [DerNode, DerNode, DerNode];
  if (tbsNode.tag !== TAG.SEQUENCE || sigAlgNode.tag !== TAG.SEQUENCE || sigBitsNode.tag !== TAG.BIT_STRING) {
    fail(code, "certificate top-level field tags invalid");
  }
  if (sigBitsNode.content.length < 2 || sigBitsNode.content[0] !== 0) {
    fail(code, "certificate signature BIT STRING invalid");
  }
  const sigAlgChildren = readChildren(der, sigAlgNode, code);
  if (sigAlgChildren.length < 1 || sigAlgChildren[0]!.tag !== TAG.OID) {
    fail(code, "certificate signatureAlgorithm missing OID");
  }
  const sigAlgOid = decodeOid(sigAlgChildren[0]!.content, code);

  const tbsChildren = readChildren(der, tbsNode, code);
  let idx = 0;
  if (tbsChildren[idx]?.tag === 0xa0) idx += 1; // optional explicit [0] version
  if (tbsChildren.length < idx + 6) fail(code, "tbsCertificate truncated");
  // serial (idx), signature (idx+1), issuer (idx+2), validity (idx+3), subject (idx+4), spki (idx+5)
  const issuerNode = tbsChildren[idx + 2]!;
  const validityNode = tbsChildren[idx + 3]!;
  const subjectNode = tbsChildren[idx + 4]!;
  const spkiNode = tbsChildren[idx + 5]!;
  if (validityNode.tag !== TAG.SEQUENCE) fail(code, "validity is not a SEQUENCE");
  const validityParts = readChildren(der, validityNode, code);
  if (validityParts.length !== 2) fail(code, "validity must have 2 times");
  const notBeforeMs = decodeAsn1TimeMs(validityParts[0]!, code);
  const notAfterMs = decodeAsn1TimeMs(validityParts[1]!, code);

  const spki = spkiNode.bytes;
  const spkiCurve = extractEcSpkiCurve(spki, code);

  const extensions = new Map<string, Uint8Array>();
  const critical = new Set<string>();
  for (let i = idx + 6; i < tbsChildren.length; i += 1) {
    const extWrap = tbsChildren[i]!;
    if (extWrap.tag !== 0xa3) continue;
    const [extSeq] = readChildren(der, extWrap, code);
    if (extSeq === undefined || extSeq.tag !== TAG.SEQUENCE) fail(code, "extensions is not a SEQUENCE");
    for (const ext of readChildren(der, extSeq, code)) {
      if (ext.tag !== TAG.SEQUENCE) fail(code, "extension entry is not a SEQUENCE");
      const extParts = readChildren(der, ext, code);
      if (extParts.length !== 2 && extParts.length !== 3) fail(code, "extension entry must have 2 or 3 fields");
      if (extParts[0]!.tag !== TAG.OID) fail(code, "extension OID invalid");
      const oid = decodeOid(extParts[0]!.content, code);
      if (extensions.has(oid)) fail(code, `duplicate X.509 extension ${oid}`);
      let isCrit = false;
      let valNode: DerNode;
      if (extParts.length === 3) {
        if (extParts[1]!.tag !== TAG.BOOLEAN || extParts[1]!.content.length !== 1) {
          fail(code, "extension critical flag invalid");
        }
        isCrit = extParts[1]!.content[0] === 0xff;
        valNode = extParts[2]!;
      } else {
        valNode = extParts[1]!;
      }
      if (valNode.tag !== TAG.OCTET_STRING) fail(code, "extension extnValue must be OCTET STRING");
      extensions.set(oid, valNode.content);
      if (isCrit) critical.add(oid);
    }
  }

  return {
    der,
    tbs: tbsNode.bytes,
    notBeforeMs,
    notAfterMs,
    rawIssuer: issuerNode.bytes,
    rawSubject: subjectNode.bytes,
    spki,
    spkiCurve,
    sigAlgOid,
    signatureDer: sigBitsNode.content.subarray(1),
    extensions,
    critical,
  };
}

export function assertsCA(cert: ParsedCert): boolean {
  const val = cert.extensions.get(OID.BASIC_CONSTRAINTS);
  if (val === undefined) return false;
  try {
    const seq = readTlv(val, 0);
    if (seq.tag !== TAG.SEQUENCE || seq.end !== val.length) return false;
    const parts = readChildren(val, seq);
    return parts.length >= 1 && parts[0]!.tag === TAG.BOOLEAN && parts[0]!.content.length === 1 && parts[0]!.content[0] === 0xff;
  } catch {
    return false;
  }
}

export function permitsCertSign(cert: ParsedCert): boolean {
  const val = cert.extensions.get(OID.KEY_USAGE);
  if (val === undefined) return true;
  try {
    const bits = readTlv(val, 0);
    if (bits.tag !== TAG.BIT_STRING || bits.end !== val.length || bits.content.length < 2) return false;
    return (bits.content[1]! & KEY_USAGE_CERT_SIGN) !== 0;
  } catch {
    return false;
  }
}

/**
 * Verifies a 2-cert mesh leaf -> mesh CA chain at injected `nowMs`.
 * Freshness failures return `attest_lb_stale`; structural/signature failures return `identity_proof_invalid`.
 */
export async function verifyMeshCertChain(
  leaf: ParsedCert,
  ca: ParsedCert,
  nowMs: number,
  leafValiditySkewMs: number,
): Promise<void> {
  for (const [label, cert] of [
    ["leaf", leaf],
    ["CA", ca],
  ] as const) {
    if (nowMs + leafValiditySkewMs < cert.notBeforeMs) {
      fail("attest_lb_stale", `${label} certificate is not yet valid at ${nowMs}ms (notBefore=${cert.notBeforeMs}ms)`);
    }
    if (nowMs > cert.notAfterMs) {
      fail("attest_lb_stale", `${label} certificate expired at ${cert.notAfterMs}ms (now=${nowMs}ms)`);
    }
    for (const critOid of cert.critical) {
      if (!HANDLED_CRITICAL_OIDS.has(critOid)) {
        fail("identity_proof_invalid", `${label} certificate has unhandled critical extension ${critOid}`);
      }
    }
  }
  if (constantTimeEqual(leaf.tbs, ca.tbs)) {
    fail("identity_proof_invalid", "mesh leaf and CA are identical certificates");
  }
  if (!assertsCA(ca)) {
    fail("identity_proof_invalid", "CA certificate does not assert basicConstraints cA=TRUE");
  }
  if (!permitsCertSign(ca)) {
    fail("identity_proof_invalid", "CA certificate keyUsage does not permit keyCertSign");
  }
  if (!constantTimeEqual(leaf.rawIssuer, ca.rawSubject)) {
    fail("identity_proof_invalid", "leaf issuer DN does not match CA subject DN");
  }
  const hash = SIG_ALG_HASH[leaf.sigAlgOid];
  if (hash === undefined) {
    fail("identity_proof_invalid", `unsupported leaf signature algorithm ${leaf.sigAlgOid}`);
  }
  if (ca.spkiCurve === null) {
    fail("identity_proof_invalid", "unsupported CA public key curve");
  }
  let caCryptoKey: CryptoKey;
  try {
    caCryptoKey = await crypto.subtle.importKey("spki", ca.spki, { name: "ECDSA", namedCurve: ca.spkiCurve }, false, ["verify"]);
  } catch {
    fail("identity_proof_invalid", "failed to import CA SPKI for certificate signature check");
  }
  const ok = await verifyEcdsaDerSignature(
    { spki: ca.spki, curve: ca.spkiCurve, cryptoKey: caCryptoKey },
    leaf.tbs,
    leaf.signatureDer,
    hash,
    "identity_proof_invalid",
  );
  if (!ok) {
    fail("identity_proof_invalid", "mesh leaf certificate signature failed verification against mesh CA");
  }
}

/**
 * Decodes the strict canonical DER matched-workload extension (`1.3.6.1.4.1.66378.1.5`):
 *   SEQUENCE { formatVersion INTEGER (1), name IA5String, allowlistVersion IA5String, allowlistDigest OCTET STRING(32) }
 */
export function parseMatchedWorkloadExtension(leaf: ParsedCert): MatchedWorkloadStamp {
  const extnValue = leaf.extensions.get(OID_MATCHED_WORKLOAD);
  if (extnValue === undefined) {
    fail("workload_mismatch", `mesh leaf missing matched-workload extension ${OID_MATCHED_WORKLOAD}`);
  }
  const seq = readTlv(extnValue, 0, "workload_mismatch");
  if (seq.tag !== TAG.SEQUENCE || seq.end !== extnValue.length) {
    fail("workload_mismatch", "matched-workload extension must be a single DER SEQUENCE");
  }
  requireMinimalLength(seq, "matched-workload SEQUENCE", "workload_mismatch");
  const parts = readChildren(extnValue, seq, "workload_mismatch");
  if (parts.length !== 4) {
    fail("workload_mismatch", `matched-workload SEQUENCE must have 4 fields, got ${parts.length}`);
  }
  for (let i = 0; i < 4; i += 1) {
    requireMinimalLength(parts[i]!, `matched-workload field ${i}`, "workload_mismatch");
  }
  const [verNode, nameNode, allowVerNode, digestNode] = parts as [DerNode, DerNode, DerNode, DerNode];
  if (verNode.tag !== TAG.INTEGER || verNode.content.length !== 1 || verNode.content[0] !== 1) {
    fail("workload_mismatch", "matched-workload formatVersion must be canonical INTEGER 1");
  }
  if (nameNode.tag !== TAG.IA5_STRING) {
    fail("workload_mismatch", "matched-workload name must be IA5String");
  }
  const name = new TextDecoder("ascii").decode(nameNode.content);
  if (!WORKLOAD_NAME_PATTERN.test(name)) {
    fail("workload_mismatch", `matched-workload name "${name}" does not match workload grammar`);
  }
  if (allowVerNode.tag !== TAG.IA5_STRING) {
    fail("workload_mismatch", "matched-workload allowlistVersion must be IA5String");
  }
  const allowlistVersion = new TextDecoder("ascii").decode(allowVerNode.content);
  if (!ALLOWLIST_VERSION_PATTERN.test(allowlistVersion)) {
    fail("workload_mismatch", `matched-workload allowlistVersion "${allowlistVersion}" invalid`);
  }
  if (digestNode.tag !== TAG.OCTET_STRING || digestNode.content.length !== 32) {
    fail("workload_mismatch", "matched-workload allowlistDigest must be 32-byte OCTET STRING");
  }
  return {
    name,
    allowlistVersion,
    allowlistDigestHex: bytesToLowerHex(digestNode.content),
  };
}

/** Validates a `c8s.allowlist/v1` document and returns its workload names and exact byte SHA-256. */
export function parseAllowlistDocument(
  input: Uint8Array | string,
  label = "allowlist",
): { readonly bytes: Uint8Array; readonly sha256Hex: string; readonly workloadNames: ReadonlySet<string> } {
  const { bytes, value } = parseStrictJsonCapped(input, C8S_LIMITS.MAX_ALLOWLIST_BYTES, label);
  if (!isObject(value)) fail("invalid_schema", `${label}: expected JSON object`);
  if (get(value, "schema") !== "c8s.allowlist/v1") {
    fail("invalid_schema", `${label}: schema must be "c8s.allowlist/v1"`);
  }
  const workloads = get(value, "workloads");
  if (workloads === undefined || !isObject(workloads)) {
    fail("invalid_schema", `${label}: workloads must be a JSON object`);
  }
  return {
    bytes,
    sha256Hex: sha256BareHex(bytes),
    workloadNames: new Set(Object.keys(workloads)),
  };
}
