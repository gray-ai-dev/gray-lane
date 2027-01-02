/**
 * Pure C8s front-door `c8s/attest-lb/v1` verifier.
 *
 * Verifies:
 * 1. Strict schema, byte cap, duplicate-key rejection, and version/platform lock.
 * 2. Fresh 32-byte nonce match (`nonce_mismatch`).
 * 3. `ta_cert_pem` 2-cert mesh chain (`leaf -> CA`), pinned CA byte equality against `ca-evidence`,
 *    and freshness bounds at injected `nowMs` (`attest_lb_stale` / `identity_proof_invalid`).
 * 4. Route digest binding against the verified published chain and optional caller pins (`route_digest_mismatch`).
 * 5. `LBTranscriptHash` (`SHA-384`) + ECDSA-SHA384 `identity_proof` possession signature (`identity_proof_invalid`).
 * 6. Intel TDX DCAP quote verification via injected `quoteVerifier` (reusing `@phala/dcap-qvl`;
 *    collateral transport is untrusted and verified against Intel's signatures), `report_data`
 *    transcript binding (`transcript_mismatch`), TCB status (`tcb_not_up_to_date`), and the
 *    `MRTD`/`RTMR1`/`RTMR2` of one of the node images the chain pins in force (`node_image_mismatch`).
 * 7. `RTMR[3]` allowlist policy history replay against node launch seed and chain `pinnedPolicyDigests` (`rtmr3_mismatch`).
 * 8. Mesh leaf canonical DER matched-workload extension (`1.3.6.1.4.1.66378.1.5`) against chain
 *    policy history, active allowlist, and optional expected workload name (`workload_mismatch`).
 */
import { bytesToLowerHex, sha256BareHex, utf8Bytes } from "@gray/attest";
import { get, isObject } from "@gray/json";
import { sha256, sha384 } from "@noble/hashes/sha2.js";
import type { QuoteVerifier } from "../attestation.ts";
import type { NodeImagePin, VerifiedPublishedChain } from "./chain.ts";
import {
  concatBytes,
  constantTimeEqual,
  decodeBase64Std,
  decodeBase64UrlStrict,
  hexToBytes,
  parseStrictJsonCapped,
  readHex64,
  readNonEmptyString,
  readStrictObject,
  readString,
} from "./json.ts";
import { knownNodeImageRelease } from "./known-images.ts";
import { replayMeasuredPolicies, validateMeasuredPolicies } from "./rtmr3.ts";
import { checkTcbStatus, padReportData48To64, type VerifiedTaEvidence } from "./ta-evidence.ts";
import { C8S_ATTEST_LB_VERSION, C8S_LIMITS, fail, type C8sNodeImageFact, type C8sTdxMeasurements } from "./types.ts";
import {
  decodePemBlocks,
  parseAllowlistDocument,
  parseCertificate,
  parseMatchedWorkloadExtension,
  verifyEcdsaDerSignature,
  verifyMeshCertChain,
  type ParsedCert,
} from "./x509.ts";

const BINDING_ATTEST_LB = utf8Bytes(C8S_ATTEST_LB_VERSION);
const IDENTITY_PROOF_ALGORITHM = "ecdsa-sha384";

function lengthPrefixed(field: Uint8Array): Uint8Array {
  const out = new Uint8Array(4 + field.length);
  new DataView(out.buffer).setUint32(0, field.length, false);
  out.set(field, 4);
  return out;
}

/**
 * Computes the 48-byte `c8s/attest-lb/v1` transcript hash shared with `c8s/pkg/overenc` `LBTranscriptHash`:
 *   SHA-384(lp("c8s/attest-lb/v1") || lp(frontDoorMode) || lp(nonce) || lp(servingLeafSha256) ||
 *           lp(SHA-256(meshLeafDer)) || lp(SHA-256(meshCaDer)) || lp(routeDigest))
 */
export function computeLbTranscriptHash48(params: {
  readonly frontDoorMode: string;
  readonly nonce: Uint8Array;
  readonly servingLeafSha256: Uint8Array;
  readonly meshLeafDer: Uint8Array;
  readonly meshCaDer: Uint8Array;
  readonly routeDigest: Uint8Array;
}): Uint8Array {
  if (params.frontDoorMode.length === 0) fail("invalid_schema", "front_door_mode must be non-empty");
  if (params.nonce.length !== 32) fail("nonce_mismatch", `nonce must be 32 bytes, got ${params.nonce.length}`);
  if (params.servingLeafSha256.length !== 32) {
    fail("invalid_schema", `serving_leaf_sha256 must be 32 bytes, got ${params.servingLeafSha256.length}`);
  }
  if (params.routeDigest.length !== 32) {
    fail("route_digest_mismatch", `route_digest must be 32 bytes, got ${params.routeDigest.length}`);
  }
  const encoded = concatBytes(
    lengthPrefixed(BINDING_ATTEST_LB),
    lengthPrefixed(utf8Bytes(params.frontDoorMode)),
    lengthPrefixed(params.nonce),
    lengthPrefixed(params.servingLeafSha256),
    lengthPrefixed(sha256(params.meshLeafDer)),
    lengthPrefixed(sha256(params.meshCaDer)),
    lengthPrefixed(params.routeDigest),
  );
  return sha384(encoded);
}

export interface VerifiedAttestLb {
  readonly attestLbSha256: string;
  readonly servingLeafSha256: string;
  readonly meshLeafSha256: string;
  readonly meshCaSha256: string;
  readonly routeDigest: string;
  readonly frontDoorMode: string;
  readonly frontDoorWorkload: string;
  readonly allowlistVersion: string;
  readonly nodeImageMeasurements: C8sTdxMeasurements;
  readonly nodeImages: readonly C8sNodeImageFact[];
  readonly frontDoorTcbStatus: string;
  readonly measuredPoliciesCount: number;
  readonly replayedPolicies: readonly string[];
  readonly leafCert: ParsedCert;
  readonly caCert: ParsedCert;
}

export async function verifyAttestLb(params: {
  readonly attestLbInput: Uint8Array | string;
  readonly allowlistInput?: Uint8Array | string;
  readonly chain: VerifiedPublishedChain;
  readonly taEvidence: VerifiedTaEvidence;
  readonly expectedNonce: Uint8Array;
  readonly expectedFrontDoorWorkload?: string;
  readonly expectedRouteDigests?: readonly string[];
  readonly quoteVerifier: QuoteVerifier;
  readonly nowMs: number;
  readonly leafValiditySkewMs: number;
  readonly allowedTcbStatuses: readonly string[];
  readonly requireZeroAdvisories: boolean;
}): Promise<VerifiedAttestLb> {
  if (params.expectedNonce.length !== 32) {
    fail("invalid_schema", `expectedNonce must be 32 bytes, got ${params.expectedNonce.length}`);
  }

  const { bytes, value } = parseStrictJsonCapped(
    params.attestLbInput,
    C8S_LIMITS.MAX_ATTEST_LB_BYTES,
    "attest-lb",
  );
  const top = readStrictObject(value, "attest-lb", [
    "version",
    "platform",
    "generation",
    "nonce",
    "evidence",
    "ta_cert_pem",
    "front_door_mode",
    "identity_proof",
    "serving_leaf_sha256",
    "measured_policies",
    "route_digest",
  ]);

  const version = readString(get(top, "version"), "attest-lb.version");
  if (version !== C8S_ATTEST_LB_VERSION) {
    fail("invalid_schema", `attest-lb.version "${version}" != "${C8S_ATTEST_LB_VERSION}"`);
  }
  const platform = readString(get(top, "platform"), "attest-lb.platform");
  if (platform !== "tdx") {
    fail("invalid_schema", `attest-lb.platform "${platform}" != "tdx"`);
  }
  const generation = readString(get(top, "generation"), "attest-lb.generation");
  if (generation !== "") {
    fail("invalid_schema", `attest-lb.generation must be empty for TDX, got "${generation}"`);
  }

  const nonceStr = readNonEmptyString(get(top, "nonce"), "attest-lb.nonce");
  const gotNonce = decodeBase64UrlStrict(nonceStr, "attest-lb.nonce");
  if (gotNonce.length !== 32 || !constantTimeEqual(gotNonce, params.expectedNonce)) {
    fail("nonce_mismatch", "attest-lb nonce does not match caller expectedNonce");
  }

  const frontDoorMode = readNonEmptyString(get(top, "front_door_mode"), "attest-lb.front_door_mode");
  const servingLeafBytes = decodeBase64UrlStrict(
    readNonEmptyString(get(top, "serving_leaf_sha256"), "attest-lb.serving_leaf_sha256"),
    "attest-lb.serving_leaf_sha256",
  );
  if (servingLeafBytes.length !== 32) {
    fail("invalid_schema", `attest-lb.serving_leaf_sha256 must decode to 32 bytes, got ${servingLeafBytes.length}`);
  }

  const routeDigestHex = readHex64(get(top, "route_digest"), "attest-lb.route_digest");
  if (routeDigestHex !== params.chain.routeDigest) {
    fail(
      "route_digest_mismatch",
      `attest-lb route_digest ${routeDigestHex} != published chain route digest ${params.chain.routeDigest}`,
    );
  }
  if (params.expectedRouteDigests !== undefined && !params.expectedRouteDigests.includes(routeDigestHex)) {
    fail("route_digest_mismatch", `attest-lb route_digest ${routeDigestHex} is not in expectedRouteDigests`);
  }

  const evVal = get(top, "evidence");
  if (evVal === undefined || !isObject(evVal)) {
    fail("invalid_schema", "attest-lb.evidence must be a JSON object");
  }
  const evObj = readStrictObject(evVal, "attest-lb.evidence", ["quote"], ["cc_eventlog"]);
  const quoteBytes = decodeBase64Std(
    readNonEmptyString(get(evObj, "quote"), "attest-lb.evidence.quote"),
    "attest-lb.evidence.quote",
  );

  // Verify 2-cert mesh chain (leaf -> CA) and tie mesh CA directly to verified ca-evidence CA DER.
  const taCertPem = readNonEmptyString(get(top, "ta_cert_pem"), "attest-lb.ta_cert_pem");
  const certDers = decodePemBlocks(taCertPem, "CERTIFICATE", "identity_proof_invalid");
  if (certDers.length !== 2) {
    fail("identity_proof_invalid", `attest-lb.ta_cert_pem must contain exactly 2 certificates (leaf + CA), got ${certDers.length}`);
  }
  const leafCert = parseCertificate(certDers[0]!, "identity_proof_invalid");
  const caCert = parseCertificate(certDers[1]!, "identity_proof_invalid");
  if (!constantTimeEqual(caCert.der, params.taEvidence.caCert.der)) {
    fail("identity_proof_invalid", "attest-lb mesh CA certificate does not match verified ca-evidence CA");
  }
  await verifyMeshCertChain(leafCert, caCert, params.nowMs, params.leafValiditySkewMs);

  // Compute LBTranscriptHash and verify identity_proof ECDSA-SHA384 proof of possession by mesh leaf.
  const proofObj = readStrictObject(get(top, "identity_proof"), "attest-lb.identity_proof", [
    "algorithm",
    "leaf_sha256",
    "mesh_ca_sha256",
    "signature",
  ]);
  const proofAlg = readString(get(proofObj, "algorithm"), "attest-lb.identity_proof.algorithm");
  if (proofAlg !== IDENTITY_PROOF_ALGORITHM) {
    fail("identity_proof_invalid", `unsupported identity_proof algorithm "${proofAlg}"`);
  }
  const proofLeafHash = decodeBase64UrlStrict(
    readString(get(proofObj, "leaf_sha256"), "attest-lb.identity_proof.leaf_sha256"),
    "attest-lb.identity_proof.leaf_sha256",
  );
  const proofCaHash = decodeBase64UrlStrict(
    readString(get(proofObj, "mesh_ca_sha256"), "attest-lb.identity_proof.mesh_ca_sha256"),
    "attest-lb.identity_proof.mesh_ca_sha256",
  );
  const proofSigDer = decodeBase64UrlStrict(
    readString(get(proofObj, "signature"), "attest-lb.identity_proof.signature"),
    "attest-lb.identity_proof.signature",
  );

  const leafHashBytes = sha256(leafCert.der);
  const caHashBytes = sha256(caCert.der);
  if (!constantTimeEqual(proofLeafHash, leafHashBytes)) {
    fail("identity_proof_invalid", "identity_proof.leaf_sha256 does not match served mesh leaf");
  }
  if (!constantTimeEqual(proofCaHash, caHashBytes)) {
    fail("identity_proof_invalid", "identity_proof.mesh_ca_sha256 does not match verified mesh CA");
  }

  const transcript48 = computeLbTranscriptHash48({
    frontDoorMode,
    nonce: gotNonce,
    servingLeafSha256: servingLeafBytes,
    meshLeafDer: leafCert.der,
    meshCaDer: caCert.der,
    routeDigest: hexToBytes(routeDigestHex),
  });

  if (leafCert.spkiCurve === null) {
    fail("identity_proof_invalid", "mesh leaf SPKI uses unsupported EC curve");
  }
  let leafCryptoKey: CryptoKey;
  try {
    leafCryptoKey = await crypto.subtle.importKey(
      "spki",
      leafCert.spki,
      { name: "ECDSA", namedCurve: leafCert.spkiCurve },
      false,
      ["verify"],
    );
  } catch {
    fail("identity_proof_invalid", "failed to import mesh leaf SPKI");
  }
  const proofOk = await verifyEcdsaDerSignature(
    { spki: leafCert.spki, curve: leafCert.spkiCurve, cryptoKey: leafCryptoKey },
    transcript48,
    proofSigDer,
    "SHA-384",
    "identity_proof_invalid",
  );
  if (!proofOk) {
    fail("identity_proof_invalid", "identity_proof ECDSA-SHA384 signature verification failed");
  }

  // Verify front-door Intel TDX DCAP quote and bind report_data to transcript48 || 0^16.
  const expectedReportData = padReportData48To64(transcript48);
  const appraisal = await params.quoteVerifier({
    quote: quoteBytes,
    reportData: expectedReportData,
    teeType: "tdx",
    evidence: evObj,
  });
  if (!appraisal.ok) {
    if (
      appraisal.reportData !== undefined &&
      appraisal.reportData.length === 64 &&
      !constantTimeEqual(appraisal.reportData, expectedReportData)
    ) {
      fail("transcript_mismatch", "attest-lb quote report_data does not match LBTranscriptHash");
    }
    const joined = (appraisal.problems ?? []).join("; ");
    fail("quote_verification_failed", `attest-lb DCAP verification failed: ${joined || "unknown error"}`);
  }
  if (
    appraisal.teeType !== "tdx" ||
    appraisal.reportData === undefined ||
    !constantTimeEqual(appraisal.reportData, expectedReportData)
  ) {
    fail("transcript_mismatch", "attest-lb quote report_data mismatch or missing");
  }
  if (appraisal.measurements === undefined || appraisal.rtmr3 === undefined || appraisal.rtmr3.length !== 48) {
    fail("quote_verification_failed", "attest-lb quote appraisal missing TDX measurements or RTMR[3]");
  }

  const frontDoorTcbStatus = checkTcbStatus(
    appraisal.tcbStatus,
    appraisal.advisoryIds,
    params.allowedTcbStatuses,
    params.requireZeroAdvisories,
    "attest-lb",
  );

  // The front door's machine must run one of the worker images the chain pins in force. Two pins may have the same
  // registers and another launch binding: the machine runs the one from whose seed its measured policies replay to RTMR[3].
  const gotMrtd = appraisal.measurements.mrtd;
  const gotRtmr1 = appraisal.measurements.rtmr1;
  const gotRtmr2 = appraisal.measurements.rtmr2;
  const gotRtmr3 = bytesToLowerHex(appraisal.rtmr3);
  const matching = params.chain.nodeImages.filter(
    (image) => image.mrtd === gotMrtd && image.rtmr1 === gotRtmr1 && image.rtmr2 === gotRtmr2,
  );
  if (matching.length === 0) {
    fail(
      "node_image_mismatch",
      `attest-lb node TDX measurements match none of the ${params.chain.nodeImages.length} chain-pinned node images`,
    );
  }

  // Require every replayed policy to be pinned on the chain, and enforce strict v1 policy currency: the last replayed
  // policy must equal the active allowlist at log head.
  const measuredPolicies = validateMeasuredPolicies(get(top, "measured_policies"));
  let running: NodeImagePin | null = null;
  let replayed: string[] | null = null;
  for (const image of matching) {
    replayed = replayMeasuredPolicies(image.rtmr3SeedHex, measuredPolicies, gotRtmr3);
    if (replayed !== null) {
      running = image;
      break;
    }
  }
  if (replayed === null) {
    fail("rtmr3_mismatch", "measured_policies did not replay to quote RTMR[3] from node launch seed");
  }
  for (const digest of replayed) {
    if (!params.chain.pinnedPolicyDigests.has(digest)) {
      fail("rtmr3_mismatch", `replayed policy digest ${digest} is not present in verified chain policy history`);
    }
  }
  const activeAllowlistDigest = `sha256:${params.chain.activeAllowlistSha256}`;
  if (replayed.length === 0 || replayed[replayed.length - 1] !== activeAllowlistDigest) {
    fail(
      "policy_not_current",
      `last replayed policy ${replayed[replayed.length - 1] ?? "(none)"} != active chain allowlist ${activeAllowlistDigest}`,
    );
  }

  // Verify mesh leaf matched-workload stamp (OID 1.3.6.1.4.1.66378.1.5) against chain policies & active allowlist.
  const stamp = parseMatchedWorkloadExtension(leafCert);
  const stampPolicyDigest = `sha256:${stamp.allowlistDigestHex}`;
  if (!params.chain.pinnedPolicyDigests.has(stampPolicyDigest)) {
    fail("workload_mismatch", `mesh leaf matched-workload allowlist digest ${stampPolicyDigest} is not pinned on chain`);
  }
  if (stampPolicyDigest !== activeAllowlistDigest) {
    fail(
      "policy_not_current",
      `mesh leaf matched-workload allowlist digest ${stampPolicyDigest} != active chain allowlist ${activeAllowlistDigest}`,
    );
  }
  if (!params.chain.activeAllowlistWorkloads.has(stamp.name)) {
    fail("workload_mismatch", `mesh leaf matched workload "${stamp.name}" is absent from active chain allowlist`);
  }
  if (params.expectedFrontDoorWorkload !== undefined && stamp.name !== params.expectedFrontDoorWorkload) {
    fail(
      "workload_mismatch",
      `front-door workload "${stamp.name}" != expected "${params.expectedFrontDoorWorkload}"`,
    );
  }

  // Optional raw /allowlist cross-check.
  if (params.allowlistInput !== undefined) {
    const parsedAllowlist = parseAllowlistDocument(params.allowlistInput, "allowlist");
    if (parsedAllowlist.sha256Hex !== params.chain.activeAllowlistSha256) {
      fail(
        "allowlist_mismatch",
        `supplied allowlist sha256:${parsedAllowlist.sha256Hex} != chain active allowlist sha256:${params.chain.activeAllowlistSha256}`,
      );
    }
  }

  return {
    attestLbSha256: sha256BareHex(bytes),
    servingLeafSha256: bytesToLowerHex(servingLeafBytes),
    meshLeafSha256: bytesToLowerHex(leafHashBytes),
    meshCaSha256: bytesToLowerHex(caHashBytes),
    routeDigest: routeDigestHex,
    frontDoorMode,
    frontDoorWorkload: stamp.name,
    allowlistVersion: stamp.allowlistVersion,
    nodeImageMeasurements: { mrtd: gotMrtd, rtmr1: gotRtmr1, rtmr2: gotRtmr2, rtmr3: gotRtmr3 },
    nodeImages: params.chain.nodeImages.map((image) => ({
      name: image.name,
      mrtd: image.mrtd,
      rtmr1: image.rtmr1,
      rtmr2: image.rtmr2,
      release: knownNodeImageRelease(image),
      frontDoor: image === running,
    })),
    frontDoorTcbStatus,
    measuredPoliciesCount: replayed.length,
    replayedPolicies: replayed,
    leafCert,
    caCert,
  };
}
