/**
 * Verifies a `fides-cvm/v1` node, an Intel TDX virtual machine with NVIDIA Confidential
 * Computing GPUs that ends the caller's TLS connection itself.
 *
 * What a pass proves, for the TLS key the caller saw:
 *   - an owner's signed allowlist, current and not older than one seen before, approves this image, configuration,
 *     driver and GPU firmware together;
 *   - a genuine, up-to-date TDX platform booted that image and measured that configuration, which names the model
 *     weights and refuses requests without a gateway ticket;
 *   - the machine holds this TLS key, answered this nonce, and has these GPUs, each genuine, distinct, unrevoked and
 *     running NVIDIA's reference firmware.
 *
 * It does not prove the node keeps one tenant's prompt cache from another's: the measured configuration turns prefix
 * caching on, so a caller with several tenants separates them in the request.
 *
 * Zero I/O, network and clock. Runs in Node 22+ and workerd.
 */
import { bytesToLowerHex, sha256BareHex } from "@gray/attest";
import { constantTimeEqual } from "../c8s/json.ts";
import { nvidiaCcCollateralPlan, verifyNvidiaCcDevices } from "../nvidia-cc/index.ts";
import { matchPolicy, verifyAllowlist } from "./allowlist.ts";
import { deviceNonce, expectedReportData, parseConfig, parseEvidence, replayConfigRtmr3 } from "./evidence.ts";
import {
  asFidesFail,
  fail,
  FIDES_CVM_PROTOCOL,
  FIDES_LIMITS,
  FIDES_VERIFIER_VERSION,
  type FidesDocuments,
  type FidesServedUnit,
  type FidesTrustAnchors,
  type FidesVerifyInput,
  type FidesVerifyResult,
  type VerifiedFidesFacts,
} from "./types.ts";

export {
  FIDES_CVM_PROTOCOL,
  FIDES_FAILURE_CODES,
  FIDES_LIMITS,
  FIDES_VERIFIER_VERSION,
  type FidesDocuments,
  type FidesExpectedWeights,
  type FidesFailureCode,
  type FidesServedUnit,
  type FidesTdxMeasurements,
  type FidesTrustAnchors,
  type FidesVerifyInput,
  type FidesVerifyResult,
  type VerifiedFidesFacts,
} from "./types.ts";

export {
  checkFidesAllowlist,
  fidesFloorKey,
  fidesTrustAnchors,
  type FidesAdmitted,
  type FidesAllowlistCheck,
  type FidesUpstreamAnchor,
} from "./anchor.ts";
export { nvidiaCcCollateralPlan, ocspAnswerTimes, rimOcspPlan, type NvidiaCcCollateral, type OcspQuery } from "../nvidia-cc/index.ts";
export {
  FIDES_SESSION_MAX_GPUS,
  FIDES_SESSION_MAX_WINDOW_MS,
  FIDES_SESSION_VERSION,
  fidesSessionJsonObject,
  validateFidesSessionDocument,
  type FidesSessionDocument,
} from "./session.ts";

const HEX_64 = /^[0-9a-f]{64}$/;

/** What to fetch before verifying `evidence`: its quote, and the GPUs' manifests and OCSP queries. Throws on evidence it cannot read. */
export function fidesCollateralPlan(
  evidence: Uint8Array | string,
): { readonly quote: Uint8Array } & ReturnType<typeof nvidiaCcCollateralPlan> {
  const parsed = parseEvidence(evidence);
  return { quote: parsed.quote, ...nvidiaCcCollateralPlan(parsed.groups.flat()) };
}

function requireExpectedWeights(units: readonly FidesServedUnit[], anchors: FidesTrustAnchors): void {
  if (anchors.expectedWeights === undefined) return;
  for (const unit of units) {
    const known = anchors.expectedWeights.some((expected) =>
      expected.model === unit.model && expected.revision === unit.revision && expected.manifestSha256 === unit.weightsManifestSha256);
    if (!known) fail("weights_mismatch", `${unit.model} at ${unit.revision} is not a build the caller expects`);
  }
}

async function verify(documents: FidesDocuments, anchors: FidesTrustAnchors, input: FidesVerifyInput): Promise<VerifiedFidesFacts> {
  const { nowMs } = input;
  if (!Number.isFinite(nowMs)) fail("verifier_internal_error", "nowMs is not a time");
  if (!(input.nonceSentAtMs <= nowMs)) fail("evidence_stale", "nonceSentAtMs is not a time before nowMs");
  if (!HEX_64.test(input.observedSpkiSha256)) fail("spki_mismatch", "observedSpkiSha256 is not 64 lower-case hex");
  if (!HEX_64.test(input.expectedNonce)) fail("nonce_mismatch", "expectedNonce is not 64 lower-case hex");

  const allowlist = await verifyAllowlist(documents.allowlist, anchors, nowMs);
  const evidence = parseEvidence(documents.evidence);
  if (evidence.spkiSha256 !== input.observedSpkiSha256) fail("spki_mismatch", "the evidence is for another TLS key");
  if (evidence.nonce !== input.expectedNonce) fail("nonce_mismatch", "the evidence answers another nonce");

  // Every hash below is computed from what the caller saw, not from what the evidence says it is about.
  const reportData = expectedReportData(input.observedSpkiSha256, input.expectedNonce, evidence.groups);
  const quote = await input.quoteVerifier({
    quote: evidence.quote,
    reportData,
    teeType: "tdx",
    evidence: {},
  });
  if (!quote.ok || quote.teeType !== "tdx" || quote.measurements === undefined || quote.rtmr3 === undefined || quote.advisoryIds === undefined) {
    fail("quote_verification_failed", (quote.problems ?? ["the quote verifier's answer is incomplete"]).join("; "));
  }
  if (quote.reportData === undefined || !constantTimeEqual(quote.reportData, reportData)) {
    fail("quote_verification_failed", "the quote's report_data does not bind this TLS key, nonce and GPU evidence");
  }
  if (quote.tcbStatus !== "UpToDate" || quote.advisoryIds.length > 0) {
    fail("tcb_not_up_to_date", `TDX TCB is ${quote.tcbStatus ?? "unknown"} with advisories [${quote.advisoryIds.join(", ")}]`);
  }
  const measurements = { ...quote.measurements, rtmr3: bytesToLowerHex(quote.rtmr3) };

  if (replayConfigRtmr3(evidence) !== measurements.rtmr3) fail("rtmr3_mismatch", "the quote's RTMR3 is not this configuration's");
  const config = parseConfig(evidence.configBytes);
  requireExpectedWeights(config.units, anchors);

  const gpus = await verifyNvidiaCcDevices(
    evidence.groups.flat(),
    deviceNonce(input.observedSpkiSha256, input.expectedNonce),
    input.gpuCollateral,
    nowMs,
  );
  if (!gpus.ok) fail("gpu_verification_failed", gpus.detail, gpus.code);

  const configSha256 = sha256BareHex(evidence.configBytes);
  const policy = matchPolicy(allowlist, measurements, configSha256, gpus.devices);
  const validUntilMs = Math.min(
    input.nonceSentAtMs + Math.min(FIDES_LIMITS.MAX_SESSION_MS, policy.maxAgeMs),
    allowlist.expiresAtMs,
    gpus.validUntilMs,
  );
  if (nowMs >= validUntilMs) fail("evidence_stale", "the challenge was sent too long ago");

  return {
    protocol: FIDES_CVM_PROTOCOL,
    verifierVersion: FIDES_VERIFIER_VERSION,
    spkiSha256: input.observedSpkiSha256,
    executor: config.executor,
    allowlistVersion: allowlist.version,
    allowlistSha256: allowlist.sha256,
    allowlistSignerFingerprint: allowlist.signerFingerprint,
    allowlistExpiresAtMs: allowlist.expiresAtMs,
    evidenceSha256: evidence.sha256,
    configSha256,
    measurements,
    tcbStatus: quote.tcbStatus,
    units: config.units,
    gpus: gpus.devices,
    verifiedAtMs: nowMs,
    validUntilMs,
  };
}

/** Verifies one node. Every failure is returned as a code; nothing is thrown. */
export async function verifyFidesNode(
  documents: FidesDocuments,
  anchors: FidesTrustAnchors,
  input: FidesVerifyInput,
): Promise<FidesVerifyResult> {
  try {
    return { ok: true, facts: await verify(documents, anchors, input) };
  } catch (error) {
    const { code, message, gpuCode } = asFidesFail(error);
    return { ok: false, code, detail: message, ...(gpuCode === undefined ? {} : { gpuCode }) };
  }
}
