/**
 * `@gray/lane-verify/c8s` — pure-TypeScript verifier for C8s (`attest-lb/v1`, `ca-evidence`,
 * Trust Authority published chain, and `ta-manifest`) Intel TDX attestations.
 *
 * Pure function contract:
 *   `verifyC8sAttestation(documents, trustAnchorSet, policy, nowMs)`
 *   -> `{ ok: true, facts }` | `{ ok: false, code, detail }`
 *
 * Zero I/O, zero network, zero global clock. Reuses `@gray/lane-verify`'s `QuoteVerifier`
 * (`@phala/dcap-qvl` / `collateralQuoteVerifier`) so the exact same code runs in Node 22+ and
 * Cloudflare `workerd` with no extra WASM modules.
 */
import { verifyAttestLb } from "./attest-lb.ts";
import {
  extendPublishedChain,
  parseTaImagesDocument,
  parseTaManifest,
  publishedChainInForce,
  verifyPublishedChain,
  type C8sChainState,
  type VerifiedPublishedChain,
} from "./chain.ts";
import { trustAnchorSetDigestHex } from "./session.ts";
import { verifyTaEvidence } from "./ta-evidence.ts";
import {
  C8S_ATTEST_LB_VERSION,
  C8S_LIMITS,
  C8S_VERIFIER_VERSION,
  C8S_VERIFY_FAILURE_CODES,
  C8sFail,
  type C8sChainFloor,
  type C8sDocuments,
  type C8sLimitUse,
  type C8sNodeImageFact,
  type C8sTaImagePin,
  type C8sTdxMeasurements,
  type C8sTrustAnchorSet,
  type C8sVerifyFailureCode,
  type C8sVerifyPolicy,
  type C8sVerifyResult,
  type VerifiedC8sSessionFacts,
} from "./types.ts";

export {
  C8S_ATTEST_LB_VERSION,
  C8S_LIMITS,
  C8S_VERIFIER_VERSION,
  C8S_VERIFY_FAILURE_CODES,
  parseTaImagesDocument,
  parseTaManifest,
  type C8sChainFloor,
  type C8sDocuments,
  type C8sLimitUse,
  type C8sNodeImageFact,
  type C8sTaImagePin,
  type C8sTdxMeasurements,
  type C8sTrustAnchorSet,
  type C8sVerifyFailureCode,
  type C8sVerifyPolicy,
  type C8sVerifyResult,
  type VerifiedC8sSessionFacts,
};
export { computeLbTranscriptHash48 } from "./attest-lb.ts";
export {
  nextLogSeq,
  verifyGenesisEntry,
  verifyPublishedChain,
  type AcceptedTaBuild,
  type C8sChainState,
  type VerifiedGenesisEntry,
  type VerifiedPublishedChain,
} from "./chain.ts";
export { C8S_KNOWN_NODE_IMAGES, type C8sKnownNodeImage } from "./known-images.ts";
export {
  C8S_CHECKPOINT_FAILURE_CODES,
  C8S_CHECKPOINT_MAX_INPUT_BYTES,
  attestedUpstreamToCheckpointAnchor,
  verifyC8sSignedCheckpoint,
  type C8sCheckpointAnchor,
  type C8sCheckpointExpectation,
  type C8sCheckpointFailureCode,
  type C8sCheckpointInput,
  type C8sCheckpointPolicy,
  type C8sCheckpointVerifyResult,
  type VerifiedC8sCheckpoint,
} from "./checkpoint.ts";
export { extendRtmr3, launchSeedHex, replayMeasuredPolicies, validateMeasuredPolicies } from "./rtmr3.ts";
export {
  ATTESTED_CLUSTER_PATTERN,
  ATTESTED_MODEL_ID_PATTERN,
  ATTESTED_SESSIONS_PER_RECEIPT_MAX,
  ATTESTED_SESSION_REJECTION_REASONS,
  ATTESTED_SESSION_VERSION,
  ATTESTED_UPSTREAM_VERIFY_ERROR_CODES,
  ATTESTED_VERIFIER_VERSION_PATTERN,
  SESSION_ID_PATTERN,
  SESSION_OBJECT_MAX_BYTES,
  attestedUpstreamToTrustAnchor,
  computeAttestedSessionId,
  serializeAttestedSession,
  serializeFidesSession,
  trustAnchorSetDigestHex,
  verifyAttestedSessionBytes,
  verifyAttestedUpstreamSession,
  type AnyAttestedSessionDocument,
  type AttestedSessionDocument,
  type AttestedSessionRejectionReason,
  type AttestedUpstreamVerifyErrorCode,
  type EarlierAnchor,
  type VerifiedAttestedUpstream,
  type VerifiedC8sUpstream,
  type VerifiedFidesUpstream,
  type VerifyAttestedSessionResult,
  type VerifyAttestedUpstreamSessionInput,
  type VerifyAttestedUpstreamSessionResult,
} from "./session.ts";
export { computeCaEvidenceReportData48, padReportData48To64 } from "./ta-evidence.ts";
export { OID_MATCHED_WORKLOAD, parseAllowlistDocument, parseCertificate, parseMatchedWorkloadExtension } from "./x509.ts";

/**
 * Pure end-to-end verification of a C8s front-door attestation bundle (`logPages` + `caEvidence` +
 * `attestLb`, plus optional raw `allowlist`) against `trustAnchorSet` and `policy` at `nowMs`.
 *
 * Never throws: every validation or cryptographic error returns `{ ok: false, code, detail }`
 * where `code` is a closed member of {@link C8S_VERIFY_FAILURE_CODES}.
 */
export async function verifyC8sAttestation(
  documents: C8sDocuments,
  trustAnchorSet: C8sTrustAnchorSet,
  policy: C8sVerifyPolicy,
  nowMs: number,
): Promise<C8sVerifyResult> {
  return appraise(documents, trustAnchorSet, policy, nowMs, () =>
    verifyPublishedChain(documents.logPages, trustAnchorSet.operatorKeysPem, policy.chainFloor),
  );
}

export type C8sLogPageResult =
  | { readonly ok: true; readonly state: C8sChainState; readonly complete: boolean }
  | { readonly ok: false; readonly code: C8sVerifyFailureCode; readonly detail: string };

/** {@link extendPublishedChain} for callers outside: never throws, and answers a refusal as `verifyC8sAttestation` does. */
export async function verifyC8sLogPage(
  state: C8sChainState | null,
  page: Uint8Array | string,
  operatorKeysPem: string,
  label?: string,
): Promise<C8sLogPageResult> {
  try {
    return { ok: true, ...(await extendPublishedChain(state, page, operatorKeysPem, label)) };
  } catch (err) {
    return refusalOf(err);
  }
}

/**
 * {@link verifyC8sAttestation} on a chain read page by page with {@link verifyC8sLogPage}. The caller must have read
 * `chain` under the same `operatorKeysPem`.
 */
export async function verifyC8sAttestationOnChain(
  documents: Omit<C8sDocuments, "logPages">,
  chain: C8sChainState,
  trustAnchorSet: C8sTrustAnchorSet,
  policy: C8sVerifyPolicy,
  nowMs: number,
): Promise<C8sVerifyResult> {
  return appraise(documents, trustAnchorSet, policy, nowMs, async () => publishedChainInForce(chain, policy.chainFloor));
}

function refusalOf(err: unknown): { readonly ok: false; readonly code: C8sVerifyFailureCode; readonly detail: string } {
  if (err instanceof C8sFail) return { ok: false, code: err.code, detail: err.message };
  return { ok: false, code: "verifier_internal_error", detail: err instanceof Error ? err.message : String(err) };
}

async function appraise(
  documents: Omit<C8sDocuments, "logPages">,
  trustAnchorSet: C8sTrustAnchorSet,
  policy: C8sVerifyPolicy,
  nowMs: number,
  chainOf: () => Promise<VerifiedPublishedChain>,
): Promise<C8sVerifyResult> {
  if (!Number.isFinite(nowMs) || nowMs < 0) {
    return { ok: false, code: "invalid_schema", detail: `nowMs must be a finite non-negative timestamp, got ${nowMs}` };
  }
  const allowedTcbStatuses = policy.allowedTcbStatuses ?? ["UpToDate"];
  const requireZeroAdvisories = policy.requireZeroAdvisories ?? true;
  const maxAgeSecs = policy.caEvidenceMaxAgeSecs ?? C8S_LIMITS.DEFAULT_CA_EVIDENCE_MAX_AGE_SECS;
  const clockSkewSecs = policy.clockSkewSecs ?? C8S_LIMITS.DEFAULT_CLOCK_SKEW_SECS;
  const leafValiditySkewMs = policy.leafValiditySkewMs ?? C8S_LIMITS.DEFAULT_LEAF_VALIDITY_SKEW_MS;

  try {
    const chain = await chainOf();

    const taEvidence = await verifyTaEvidence({
      caEvidenceInput: documents.caEvidence,
      chain,
      taImages: trustAnchorSet.taImages,
      quoteVerifier: policy.quoteVerifier,
      nowMs,
      maxAgeSecs,
      clockSkewSecs,
      allowedTcbStatuses,
      requireZeroAdvisories,
    });

    const lb = await verifyAttestLb({
      attestLbInput: documents.attestLb,
      allowlistInput: documents.allowlist,
      chain,
      taEvidence,
      expectedNonce: policy.expectedNonce,
      expectedFrontDoorWorkload: policy.expectedFrontDoorWorkload,
      expectedRouteDigests: policy.expectedRouteDigests,
      quoteVerifier: policy.quoteVerifier,
      nowMs,
      leafValiditySkewMs,
      allowedTcbStatuses,
      requireZeroAdvisories,
    });

    const taEvidenceValidUntilMs = (taEvidence.issuedAtSecs + maxAgeSecs) * 1000;
    const validFromMs = Math.max(lb.leafCert.notBeforeMs, lb.caCert.notBeforeMs, taEvidence.issuedAtSecs * 1000);
    const validUntilMs = Math.min(lb.leafCert.notAfterMs, lb.caCert.notAfterMs, taEvidenceValidUntilMs);

    return {
      ok: true,
      facts: {
        verifierVersion: C8S_VERIFIER_VERSION,
        clusterId: chain.clusterId,
        genesisHash: chain.genesisHash,
        logCheckpoint: {
          genesis: chain.genesisHash,
          seq: chain.seq,
          hash: chain.hashes[chain.seq]!,
        },
        attestLbSha256: lb.attestLbSha256,
        caEvidenceSha256: taEvidence.caEvidenceSha256,
        servingLeafSha256: lb.servingLeafSha256,
        meshLeafSha256: lb.meshLeafSha256,
        meshCaSha256: lb.meshCaSha256,
        routeDigest: lb.routeDigest,
        allowlistSha256: chain.activeAllowlistSha256,
        trustAnchorSetDigest: trustAnchorSetDigestHex(trustAnchorSet),
        frontDoorMode: lb.frontDoorMode,
        frontDoorWorkload: lb.frontDoorWorkload,
        allowlistVersion: lb.allowlistVersion,
        nodeImageMeasurements: lb.nodeImageMeasurements,
        nodeImages: lb.nodeImages,
        limits: [
          { limit: "log_pages", used: chain.servedPages, max: C8S_LIMITS.MAX_LOG_PAGES },
          { limit: "log_entries", used: chain.hashes.length, max: C8S_LIMITS.MAX_LOG_ENTRIES },
          { limit: "measured_policies", used: lb.measuredPoliciesCount, max: C8S_LIMITS.MAX_MEASURED_POLICIES },
        ],
        taMeasurements: taEvidence.taMeasurements,
        taIssuedAtSecs: taEvidence.issuedAtSecs,
        taTcbStatus: taEvidence.taTcbStatus,
        frontDoorTcbStatus: lb.frontDoorTcbStatus,
        measuredPoliciesCount: lb.measuredPoliciesCount,
        replayedPolicies: lb.replayedPolicies,
        leafNotBeforeMs: lb.leafCert.notBeforeMs,
        leafNotAfterMs: lb.leafCert.notAfterMs,
        caNotBeforeMs: lb.caCert.notBeforeMs,
        caNotAfterMs: lb.caCert.notAfterMs,
        validFromMs,
        validUntilMs,
      },
    };
  } catch (err) {
    return refusalOf(err);
  }
}
