/**
 * RFC 6960 for NVIDIA's certificates: builds the request a caller posts to the OCSP service, and verifies the answer.
 *
 * The answer must be signed by a responder the certificate's own issuer delegated (extended key usage OCSPSigning).
 * Only "good" passes: "revoked" (a certificate hold included) and "unknown" both fail.
 */
import { sha384 } from "@noble/hashes/sha2.js";
import { concatBytes, constantTimeEqual } from "../c8s/json.ts";
import { assertsCA, decodeAsn1TimeMs, parseCertificate, type DerNode, type ParsedCert } from "../c8s/x509.ts";
import {
  children,
  oidOf,
  permitsOcspSigning,
  publicKeyBits,
  requireHandledCritical,
  requireValidNow,
  serialDer,
  single,
  TAG,
  verifySignedBy,
} from "./certs.ts";
import { fail, guard, NVIDIA_CC_LIMITS } from "./types.ts";

const CODE = "ocsp_invalid";
const OID_SHA384 = "2.16.840.1.101.3.4.2.2";
const OID_BASIC_RESPONSE = "1.3.6.1.5.5.7.48.1.1";
const SHA384_ALGORITHM = Uint8Array.of(0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00);

function tlv(tag: number, ...parts: readonly Uint8Array[]): Uint8Array {
  const body = concatBytes(...parts);
  const length = body.length < 0x80
    ? [body.length]
    : body.length < 0x100
      ? [0x81, body.length]
      : [0x82, body.length >> 8, body.length & 0xff];
  return concatBytes(Uint8Array.of(tag, ...length), body);
}

/**
 * The DER OCSP request for `cert`, issued by `issuer`. It carries no nonce, so an answer can be cached and shared;
 * {@link verifyOcspResponse} bounds its age instead.
 */
export function buildOcspRequest(cert: ParsedCert, issuer: ParsedCert): Uint8Array {
  const certId = tlv(
    TAG.SEQUENCE,
    SHA384_ALGORITHM,
    tlv(TAG.OCTET_STRING, sha384(issuer.rawSubject)),
    tlv(TAG.OCTET_STRING, sha384(publicKeyBits(issuer, CODE))),
    serialDer(cert, CODE),
  );
  return tlv(TAG.SEQUENCE, tlv(TAG.SEQUENCE, tlv(TAG.SEQUENCE, tlv(TAG.SEQUENCE, certId))));
}

export interface VerifiedOcspAnswer {
  readonly thisUpdateMs: number;
  /** When to ask again: the answer's own nextUpdate, or the age limit if that is sooner. */
  readonly validUntilMs: number;
}

/** Verifies that `der` says `cert`, issued by `issuer`, is good at `nowMs`. */
export async function verifyOcspResponse(
  der: Uint8Array,
  cert: ParsedCert,
  issuer: ParsedCert,
  nowMs: number,
  label: string,
): Promise<VerifiedOcspAnswer> {
  if (der.length > NVIDIA_CC_LIMITS.MAX_OCSP_BYTES) fail("input_too_large", `${label}: OCSP answer too large`);
  const kids = (node: DerNode, buf: Uint8Array): DerNode[] => children(buf, node, label, CODE);

  const [status, wrapped] = kids(single(der, TAG.SEQUENCE, label, CODE), der);
  if (status?.tag !== TAG.ENUMERATED || status.content.length !== 1 || status.content[0] !== 0) {
    fail(CODE, `${label}: the OCSP service did not answer successfully`);
  }
  if (wrapped?.tag !== 0xa0) fail(CODE, `${label}: no responseBytes`);
  const [type, octets] = kids(kids(wrapped, der)[0] ?? fail(CODE, `${label}: empty responseBytes`), der);
  if (oidOf(type, label, CODE) !== OID_BASIC_RESPONSE || octets?.tag !== TAG.OCTET_STRING) fail(CODE, `${label}: not a basic OCSP response`);

  const basic = octets.content;
  const [tbs, algorithm, signature, certsWrap] = kids(single(basic, TAG.SEQUENCE, label, CODE), basic);
  if (tbs?.tag !== TAG.SEQUENCE || algorithm?.tag !== TAG.SEQUENCE || signature?.tag !== TAG.BIT_STRING || signature.content[0] !== 0 || certsWrap?.tag !== 0xa0) {
    fail(CODE, `${label}: malformed basic OCSP response`);
  }

  // The responder: the first certificate, issued and delegated by the same CA as the certificate asked about.
  const certs = kids(kids(certsWrap, basic)[0] ?? fail(CODE, `${label}: no responder certificate`), basic);
  const responder = guard(CODE, label, () => parseCertificate((certs[0] ?? fail(CODE, `${label}: no responder certificate`)).bytes));
  requireValidNow(responder, nowMs, `${label} responder`);
  requireHandledCritical(responder, `${label} responder`, CODE);
  if (assertsCA(responder) || !permitsOcspSigning(responder)) fail(CODE, `${label}: the responder may not sign OCSP answers`);
  if (
    !constantTimeEqual(responder.rawIssuer, issuer.rawSubject) ||
    !(await verifySignedBy(issuer, responder.tbs, responder.signatureDer, responder.sigAlgOid, `${label} responder`, CODE))
  ) {
    fail(CODE, `${label}: the responder was not issued by the certificate's issuer`);
  }
  const algorithmOid = oidOf(kids(algorithm, basic)[0], label, CODE);
  if (!(await verifySignedBy(responder, tbs.bytes, signature.content.subarray(1), algorithmOid, label, CODE))) {
    fail(CODE, `${label}: the OCSP answer's signature is invalid`);
  }

  // ResponseData: [0] version?, responderID, producedAt, responses, [1] extensions?
  const fields = kids(tbs, basic);
  const at = fields[0]?.tag === 0xa0 ? 1 : 0;
  const responses = fields[at + 2];
  if (responses?.tag !== TAG.SEQUENCE) fail(CODE, `${label}: no responses`);
  const answers = kids(responses, basic);
  if (answers.length !== 1) fail(CODE, `${label}: expected one answer, got ${answers.length}`);
  const [certId, certStatus, thisUpdate, nextWrap] = kids(answers[0]!, basic);
  if (certId?.tag !== TAG.SEQUENCE || certStatus === undefined || thisUpdate === undefined || nextWrap?.tag !== 0xa0) {
    fail(CODE, `${label}: malformed answer (nextUpdate is required)`);
  }

  const [hashAlgorithm, nameHash, keyHash, serial] = kids(certId, basic);
  if (
    hashAlgorithm === undefined ||
    oidOf(kids(hashAlgorithm, basic)[0], label, CODE) !== OID_SHA384 ||
    nameHash?.tag !== TAG.OCTET_STRING || !constantTimeEqual(nameHash.content, sha384(issuer.rawSubject)) ||
    keyHash?.tag !== TAG.OCTET_STRING || !constantTimeEqual(keyHash.content, sha384(publicKeyBits(issuer, CODE))) ||
    serial?.tag !== TAG.INTEGER || !constantTimeEqual(serial.bytes, serialDer(cert, CODE))
  ) {
    fail(CODE, `${label}: the answer is about another certificate`);
  }

  // [0] good, [1] revoked, [2] unknown.
  if (certStatus.tag !== 0x80 || certStatus.content.length !== 0) fail("certificate_revoked", `${label}: status is not good`);

  const thisUpdateMs = guard(CODE, label, () => decodeAsn1TimeMs(thisUpdate, "identity_proof_invalid"));
  const nextNode = kids(nextWrap, basic)[0] ?? fail(CODE, `${label}: empty nextUpdate`);
  const nextUpdateMs = guard(CODE, label, () => decodeAsn1TimeMs(nextNode, "identity_proof_invalid"));
  if (thisUpdateMs > nowMs + NVIDIA_CC_LIMITS.CLOCK_SKEW_MS) fail("ocsp_stale", `${label}: the answer is from the future`);
  const validUntilMs = Math.min(nextUpdateMs, thisUpdateMs + NVIDIA_CC_LIMITS.MAX_OCSP_AGE_MS);
  if (nowMs >= validUntilMs) fail("ocsp_stale", `${label}: the answer was good only until ${validUntilMs}`);
  return { thisUpdateMs, validUntilMs };
}

/**
 * The `thisUpdate` and `nextUpdate` of one OCSP answer, read without checking its signature: only for a caller's cache
 * of answers that {@link verifyOcspResponse} has already accepted, to drop one before its age limit. Null for bytes that
 * are not one answer of a successful basic response.
 */
export function ocspAnswerTimes(der: Uint8Array): { readonly thisUpdateMs: number; readonly nextUpdateMs: number } | null {
  try {
    if (der.length > NVIDIA_CC_LIMITS.MAX_OCSP_BYTES) return null;
    const label = "OCSP answer";
    const kids = (node: DerNode, buf: Uint8Array): DerNode[] => children(buf, node, label, CODE);
    const [status, wrapped] = kids(single(der, TAG.SEQUENCE, label, CODE), der);
    if (status?.tag !== TAG.ENUMERATED || status.content.length !== 1 || status.content[0] !== 0 || wrapped?.tag !== 0xa0) return null;
    const [type, octets] = kids(kids(wrapped, der)[0] ?? fail(CODE, label), der);
    if (oidOf(type, label, CODE) !== OID_BASIC_RESPONSE || octets?.tag !== TAG.OCTET_STRING) return null;
    const basic = octets.content;
    const [tbs] = kids(single(basic, TAG.SEQUENCE, label, CODE), basic);
    if (tbs?.tag !== TAG.SEQUENCE) return null;
    const fields = kids(tbs, basic);
    const responses = fields[(fields[0]?.tag === 0xa0 ? 1 : 0) + 2];
    if (responses?.tag !== TAG.SEQUENCE) return null;
    const answers = kids(responses, basic);
    if (answers.length !== 1) return null;
    const [, , thisUpdate, nextWrap] = kids(answers[0]!, basic);
    if (thisUpdate === undefined || nextWrap?.tag !== 0xa0) return null;
    const nextNode = kids(nextWrap, basic)[0];
    if (nextNode === undefined) return null;
    return { thisUpdateMs: decodeAsn1TimeMs(thisUpdate, "identity_proof_invalid"), nextUpdateMs: decodeAsn1TimeMs(nextNode, "identity_proof_invalid") };
  } catch {
    return null;
  }
}
