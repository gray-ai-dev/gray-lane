/**
 * Pure Trust Authority `ca-evidence` verifier (`c8s-mesh-ca/v1`).
 *
 * Verifies the TA's TDX quote against caller-pinned `taImages` + accepted builds in the published
 * chain, binds the mesh CA SPKI, genesis, log head, and `issued_at` into `report_data`, and
 * enforces whole-second freshness and clock-skew bounds using the caller-injected `nowMs`.
 */
import { bytesToLowerHex, sha256BareHex, utf8Bytes } from "@gray/attest";
import { get, isObject, type JsonObject } from "@gray/json";
import { sha256, sha384 } from "@noble/hashes/sha2.js";
import type { QuoteVerifier } from "../attestation.ts";
import type { AcceptedTaBuild, VerifiedPublishedChain } from "./chain.ts";
import {
  concatBytes,
  constantTimeEqual,
  decodeBase64Std,
  hexToBytes,
  parseStrictJsonCapped,
  readHex64,
  readNonEmptyString,
  readSafeInt,
  readStrictObject,
  readString,
} from "./json.ts";
import { C8S_LIMITS, fail, type C8sTaImagePin, type C8sTdxMeasurements, type C8sVerifyFailureCode } from "./types.ts";
import { assertsCA, decodeSinglePem, parseCertificate, type ParsedCert } from "./x509.ts";

const CA_EVIDENCE_DOMAIN = utf8Bytes("c8s-mesh-ca/v1");

export interface VerifiedTaEvidence {
  readonly caEvidenceSha256: string;
  readonly caCert: ParsedCert;
  readonly issuedAtSecs: number;
  readonly headSeq: number;
  readonly headHash: string;
  readonly taMeasurements: C8sTdxMeasurements;
  readonly taTcbStatus: string;
}

function u64Be(n: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n), false);
  return out;
}

/**
 * Pads a 48-byte SHA-384 digest to the 64-byte Intel TDX `report_data` slot (`digest || 0x00 * 16`).
 */
export function padReportData48To64(digest48: Uint8Array): Uint8Array {
  const out = new Uint8Array(64);
  out.set(digest48, 0);
  return out;
}

/**
 * Computes the 48-byte `c8s-mesh-ca/v1` `report_data` hash:
 *   SHA-384("c8s-mesh-ca/v1" || 0x00 || u8(len(cluster)) || cluster || SHA-256(caSpki) ||
 *           genesis(32) || u64be(head.seq) || head.hash(32) || u64be(issued_at))
 */
export function computeCaEvidenceReportData48(params: {
  readonly cluster: string;
  readonly caSpki: Uint8Array;
  readonly genesisHex: string;
  readonly headSeq: number;
  readonly headHashHex: string;
  readonly issuedAtSecs: number;
}): Uint8Array {
  const clusterBytes = utf8Bytes(params.cluster);
  if (clusterBytes.length === 0 || clusterBytes.length > 255) {
    fail("ta_evidence_invalid", `ca-evidence cluster length ${clusterBytes.length} out of bounds`);
  }
  return sha384(
    concatBytes(
      CA_EVIDENCE_DOMAIN,
      Uint8Array.of(0, clusterBytes.length),
      clusterBytes,
      sha256(params.caSpki),
      hexToBytes(params.genesisHex),
      u64Be(params.headSeq),
      hexToBytes(params.headHashHex),
      u64Be(params.issuedAtSecs),
    ),
  );
}

function validateTaImagePins(taImages: readonly C8sTaImagePin[]): void {
  if (taImages.length === 0) {
    fail("trust_anchor_invalid", "trustAnchorSet.taImages must contain at least one TA image pin");
  }
  for (let i = 0; i < taImages.length; i += 1) {
    const img = taImages[i]!;
    if (
      img.name.trim().length === 0 ||
      !/^[0-9a-f]{96}$/.test(img.mrtd) ||
      !/^[0-9a-f]{96}$/.test(img.rtmr1) ||
      !/^[0-9a-f]{96}$/.test(img.rtmr2)
    ) {
      fail("trust_anchor_invalid", `taImages[${i}] has invalid name or 96-hex TDX measurements`);
    }
    if (img.launchFile !== undefined && img.launchFileDigest !== undefined) {
      fail("trust_anchor_invalid", `taImages[${i}] may set launchFile or launchFileDigest, not both`);
    }
    if (img.launchFileDigest !== undefined && !/^[0-9a-f]{96}$/.test(img.launchFileDigest)) {
      fail("trust_anchor_invalid", `taImages[${i}].launchFileDigest must be 96 lowercase hex`);
    }
  }
}

function matchesTaPin(build: AcceptedTaBuild, pin: C8sTaImagePin): boolean {
  if (build.mrtd !== pin.mrtd || build.rtmr1 !== pin.rtmr1 || build.rtmr2 !== pin.rtmr2) return false;
  if (pin.launchFile !== undefined && build.launchFile !== pin.launchFile) return false;
  if (pin.launchFileDigest !== undefined && build.launchFileSha384Hex !== pin.launchFileDigest) return false;
  return true;
}

export function checkTcbStatus(
  tcbStatus: string | undefined,
  advisoryIds: readonly string[] | undefined,
  allowedStatuses: readonly string[],
  requireZeroAdvisories: boolean,
  label: string,
): string {
  if (tcbStatus === undefined || !allowedStatuses.includes(tcbStatus)) {
    fail(
      "tcb_not_up_to_date",
      `${label}: Intel TDX TCB status "${tcbStatus ?? "missing"}" is not in allowed set [${allowedStatuses.join(", ")}]`,
    );
  }
  if (requireZeroAdvisories && advisoryIds !== undefined && advisoryIds.length > 0) {
    fail("tcb_not_up_to_date", `${label}: Intel TDX quote carries disallowed advisories [${advisoryIds.join(", ")}]`);
  }
  return tcbStatus;
}

export interface ParsedCaEvidence {
  readonly bytes: Uint8Array;
  readonly caEvidenceSha256: string;
  readonly cluster: string;
  readonly caCertPem: string;
  readonly genesis: string;
  readonly headSeq: number;
  readonly headHash: string;
  readonly issuedAtSecs: number;
  readonly innerEvObj: JsonObject;
  readonly quoteBytes: Uint8Array;
}

/**
 * Strictly parses a `ca-evidence` document (`GET /.well-known/c8s/ca-evidence`) under an explicit
 * byte cap, shared by {@link verifyTaEvidence} and {@link verifyC8sSignedCheckpoint}.
 */
export function parseCaEvidenceDocument(
  caEvidenceInput: Uint8Array | string,
  maxBytes: number,
  platformErrorCode: C8sVerifyFailureCode = "ta_evidence_invalid",
): ParsedCaEvidence {
  if (typeof caEvidenceInput === "string" && caEvidenceInput.length > maxBytes) {
    fail("input_too_large", `ca-evidence: exceeds maximum ${maxBytes} bytes`);
  }
  const { bytes, value } = parseStrictJsonCapped(caEvidenceInput, maxBytes, "ca-evidence");
  const top = readStrictObject(value, "ca-evidence", [
    "cluster",
    "ca_cert",
    "genesis",
    "head",
    "issued_at",
    "evidence",
  ]);
  const cluster = readNonEmptyString(get(top, "cluster"), "ca-evidence.cluster");
  const caCertPem = readNonEmptyString(get(top, "ca_cert"), "ca-evidence.ca_cert");
  const genesis = readHex64(get(top, "genesis"), "ca-evidence.genesis");
  const headObj = readStrictObject(get(top, "head"), "ca-evidence.head", ["seq", "hash"]);
  const headSeq = readSafeInt(get(headObj, "seq"), "ca-evidence.head.seq", 0);
  const headHash = readHex64(get(headObj, "hash"), "ca-evidence.head.hash");
  const issuedAtSecs = readSafeInt(get(top, "issued_at"), "ca-evidence.issued_at", 0);

  const envelopeBytes = decodeBase64Std(readString(get(top, "evidence"), "ca-evidence.evidence"), "ca-evidence.evidence");
  const parsedEnv = parseStrictJsonCapped(envelopeBytes, maxBytes, "ca-evidence.evidence");
  const envObj = readStrictObject(parsedEnv.value, "ca-evidence.evidence", ["platform", "evidence"]);
  const platform = readString(get(envObj, "platform"), "ca-evidence.evidence.platform");
  if (platform !== "tdx") {
    fail(platformErrorCode, `ca-evidence platform "${platform}" is not "tdx"`);
  }
  const innerEv = get(envObj, "evidence");
  if (innerEv === undefined || !isObject(innerEv)) {
    fail("invalid_schema", "ca-evidence.evidence.evidence must be a JSON object");
  }
  const innerEvObj = readStrictObject(innerEv, "ca-evidence.evidence.evidence", ["quote"], ["cc_eventlog"]);
  const quoteBytes = decodeBase64Std(
    readNonEmptyString(get(innerEvObj, "quote"), "ca-evidence.evidence.evidence.quote"),
    "ca-evidence.evidence.evidence.quote",
  );
  return {
    bytes,
    caEvidenceSha256: sha256BareHex(bytes),
    cluster,
    caCertPem,
    genesis,
    headSeq,
    headHash,
    issuedAtSecs,
    innerEvObj,
    quoteBytes,
  };
}

/**
 * Pure verification of `ca-evidence` against a verified published chain and caller `taImages`.
 */
export async function verifyTaEvidence(params: {
  readonly caEvidenceInput: Uint8Array | string;
  readonly chain: VerifiedPublishedChain;
  readonly taImages: readonly C8sTaImagePin[];
  readonly quoteVerifier: QuoteVerifier;
  readonly nowMs: number;
  readonly maxAgeSecs: number;
  readonly clockSkewSecs: number;
  readonly allowedTcbStatuses: readonly string[];
  readonly requireZeroAdvisories: boolean;
}): Promise<VerifiedTaEvidence> {
  validateTaImagePins(params.taImages);
  const {
    caEvidenceSha256,
    cluster,
    caCertPem,
    genesis,
    headSeq,
    headHash,
    issuedAtSecs,
    innerEvObj,
    quoteBytes,
  } = parseCaEvidenceDocument(params.caEvidenceInput, C8S_LIMITS.MAX_CA_EVIDENCE_BYTES, "ta_evidence_invalid");

  // Chain binding checks.
  if (cluster !== params.chain.clusterId) {
    fail("ta_evidence_invalid", `ca-evidence cluster "${cluster}" != chain cluster "${params.chain.clusterId}"`);
  }
  if (genesis !== params.chain.genesisHash) {
    fail("ta_evidence_invalid", `ca-evidence genesis ${genesis} != chain genesis ${params.chain.genesisHash}`);
  }
  if (headSeq > params.chain.seq || params.chain.hashes[headSeq] !== headHash) {
    fail("ta_evidence_invalid", `ca-evidence head (${headSeq}, ${headHash}) is not on the verified chain`);
  }

  // CA certificate binding check.
  const caDer = decodeSinglePem(caCertPem, "CERTIFICATE", "ta_evidence_invalid");
  const caCert = parseCertificate(caDer, "ta_evidence_invalid");
  if (!assertsCA(caCert) || !constantTimeEqual(caCert.spki, params.chain.caKeySpki)) {
    fail("ta_evidence_invalid", "ca-evidence certificate is not a CA matching the genesis ca_key SPKI");
  }

  // Whole-second freshness and clock-skew bounds using injected nowMs.
  const nowSecs = Math.floor(params.nowMs / 1000);
  const ageSecs = nowSecs - issuedAtSecs;
  if (ageSecs > params.maxAgeSecs) {
    fail("ta_evidence_stale", `ca-evidence is ${ageSecs}s old, exceeding max age ${params.maxAgeSecs}s`);
  }
  if (ageSecs < -params.clockSkewSecs) {
    fail("ta_evidence_stale", `ca-evidence issued_at is ${-ageSecs}s ahead of clock (skew limit ${params.clockSkewSecs}s)`);
  }

  // Match accepted chain TA builds against caller's pinned taImages.
  const matchingBuilds = params.chain.acceptedTaBuilds.filter((build) =>
    params.taImages.some((pin) => matchesTaPin(build, pin)),
  );
  if (matchingBuilds.length === 0) {
    fail("ta_evidence_invalid", "no accepted TA build on the chain matches caller taImages");
  }

  const reportData48 = computeCaEvidenceReportData48({
    cluster,
    caSpki: caCert.spki,
    genesisHex: genesis,
    headSeq,
    headHashHex: headHash,
    issuedAtSecs,
  });
  const expectedReportData = padReportData48To64(reportData48);

  // Verify TDX DCAP quote through injected verifier (untrusted collateral transport; Intel-signed
  // collateral is cryptographically verified inside @phala/dcap-qvl).
  const appraisal = await params.quoteVerifier({
    quote: quoteBytes,
    reportData: expectedReportData,
    teeType: "tdx",
    evidence: innerEvObj,
  });
  if (!appraisal.ok) {
    const joined = (appraisal.problems ?? []).join("; ");
    if (
      appraisal.reportData !== undefined &&
      appraisal.reportData.length === 64 &&
      !constantTimeEqual(appraisal.reportData, expectedReportData)
    ) {
      fail("ta_evidence_invalid", `ca-evidence quote report_data does not match c8s-mesh-ca/v1 binding`);
    }
    fail("quote_verification_failed", `ca-evidence DCAP verification failed: ${joined || "unknown error"}`);
  }
  if (
    appraisal.teeType !== "tdx" ||
    appraisal.reportData === undefined ||
    !constantTimeEqual(appraisal.reportData, expectedReportData) ||
    appraisal.measurements === undefined ||
    appraisal.rtmr3 === undefined ||
    appraisal.rtmr3.length !== 48
  ) {
    fail("ta_evidence_invalid", "ca-evidence quote appraisal missing required TDX measurements or report_data binding");
  }

  const taTcbStatus = checkTcbStatus(
    appraisal.tcbStatus,
    appraisal.advisoryIds,
    params.allowedTcbStatuses,
    params.requireZeroAdvisories,
    "ca-evidence",
  );

  const gotMrtd = appraisal.measurements.mrtd;
  const gotRtmr1 = appraisal.measurements.rtmr1;
  const gotRtmr2 = appraisal.measurements.rtmr2;
  const gotRtmr3 = bytesToLowerHex(appraisal.rtmr3);

  const matched = matchingBuilds.find(
    (b) => b.mrtd === gotMrtd && b.rtmr1 === gotRtmr1 && b.rtmr2 === gotRtmr2 && b.rtmr3SeedHex === gotRtmr3,
  );
  if (matched === undefined) {
    fail(
      "ta_evidence_invalid",
      `ca-evidence TDX measurements (mrtd=${gotMrtd.slice(0, 16)}..., rtmr3=${gotRtmr3.slice(0, 16)}...) do not match any accepted TA build`,
    );
  }

  return {
    caEvidenceSha256,
    caCert,
    issuedAtSecs,
    headSeq,
    headHash,
    taMeasurements: { mrtd: gotMrtd, rtmr1: gotRtmr1, rtmr2: gotRtmr2, rtmr3: gotRtmr3 },
    taTcbStatus,
  };
}
