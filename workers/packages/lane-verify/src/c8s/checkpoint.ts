/**
 * Pure hardware-signed C8s Trust Authority log checkpoint verifier (`genesisEntry` + `ca-evidence`).
 *
 * Verifies a cluster's log head (`cluster`, `genesis`, `headSeq`, `headHash`) without replaying the
 * full log:
 * 1. Verifies the signed genesis entry (`entries[0]`) against caller-pinned `operatorKeysPem`
 *    using the exact same single source of truth as {@link verifyPublishedChain}, binding
 *    `cluster`, `genesisHash`, `caKeySpki`, and genesis `acceptedTaBuilds`.
 * 2. Verifies `ca-evidence` (`c8s-mesh-ca/v1`) schema, cluster/genesis/head bindings, mesh CA
 *    certificate SPKI against genesis `ca_key`, and whole-second freshness against injected `nowMs`.
 * 3. Verifies the Trust Authority's Intel TDX DCAP quote via the injected `quoteVerifier`, binds
 *    `report_data` to `c8s-mesh-ca/v1`, enforces Intel TCB status and advisories, and pins measured
 *    `(MRTD, RTMR1, RTMR2, RTMR3)` against `anchor.taImages` (and genesis `acceptedTaBuilds` when a
 *    pin omits explicit launch-file binding).
 *
 * Zero I/O, zero network, zero global clock. Never throws.
 */
import { bytesToLowerHex, sha256BareHex, utf8Bytes } from "@gray/attest";
import { sha384 } from "@noble/hashes/sha2.js";
import type { QuoteAppraisal, QuoteVerifier } from "../attestation.ts";
import {
  parseSignedLogEntryObject,
  verifySignedGenesisEntry,
  type VerifiedGenesisEntry,
} from "./chain.ts";
import { constantTimeEqual, hexToBytes, parseStrictJsonCapped } from "./json.ts";
import { launchSeedHex } from "./rtmr3.ts";
import {
  computeCaEvidenceReportData48,
  padReportData48To64,
  parseCaEvidenceDocument,
  type ParsedCaEvidence,
} from "./ta-evidence.ts";
import {
  C8S_LIMITS,
  C8sFail,
  type C8sTaImagePin,
  type C8sTdxMeasurements,
} from "./types.ts";
import {
  assertsCA,
  decodeSinglePem,
  parseCertificate,
  parseEcPublicKeysPem,
  type ParsedCert,
  type ParsedEcPublicKey,
} from "./x509.ts";

/** Hard byte cap enforced fail-closed before parsing either `genesisEntry` or `caEvidence`. */
export const C8S_CHECKPOINT_MAX_INPUT_BYTES = 256 * 1024;

/** Closed set of failure reason codes returned by {@link verifyC8sSignedCheckpoint}. */
export const C8S_CHECKPOINT_FAILURE_CODES = [
  "checkpoint_input_too_large",
  "checkpoint_invalid_schema",
  "checkpoint_trust_anchor_invalid",
  "checkpoint_genesis_signature_invalid",
  "checkpoint_cluster_mismatch",
  "checkpoint_genesis_mismatch",
  "checkpoint_ca_spki_mismatch",
  "checkpoint_head_mismatch",
  "checkpoint_stale",
  "checkpoint_ta_image_unlisted",
  "checkpoint_report_data_mismatch",
  "checkpoint_quote_invalid",
  "checkpoint_tcb_not_up_to_date",
  "checkpoint_internal_error",
] as const;

export type C8sCheckpointFailureCode = (typeof C8S_CHECKPOINT_FAILURE_CODES)[number];

/** Raw wire documents supplied to {@link verifyC8sSignedCheckpoint}. */
export interface C8sCheckpointInput {
  /** Raw bytes (or UTF-8 JSON string) of the signed genesis entry (`entries[0]`, `{ body, sig }`). */
  readonly genesisEntry: Uint8Array | string;
  /** Raw bytes (or UTF-8 JSON string) of `GET /.well-known/c8s/ca-evidence`. */
  readonly caEvidence: Uint8Array | string;
}

/** Out-of-band trust anchor pinning a C8s cluster's identity, operator keys, and TA images. */
export interface C8sCheckpointAnchor {
  /** RFC1123 cluster label. */
  readonly cluster: string;
  /** Expected genesis entry hash (64 lowercase hex). */
  readonly genesis: string;
  /** PEM bundle of trusted operator ECDSA public keys (`-----BEGIN PUBLIC KEY-----`). */
  readonly operatorKeysPem: string;
  /** Accepted Trust Authority TDX image pins. */
  readonly taImages: readonly C8sTaImagePin[];
}

/** Expected log checkpoint claim that `ca-evidence` must hardware-sign. */
export interface C8sCheckpointExpectation {
  readonly cluster: string;
  readonly genesis: string;
  readonly headSeq: number;
  readonly headHash: string;
}

/** Caller policy and injected Intel TDX DCAP quote verifier (zero I/O). */
export interface C8sCheckpointPolicy {
  readonly quoteVerifier: QuoteVerifier;
  /** Accepted Intel TDX TCB statuses; defaults strictly to `["UpToDate"]`. */
  readonly allowedTcbStatuses?: readonly string[];
  /** When true (default), any non-empty Intel TDX advisory list fails with `checkpoint_tcb_not_up_to_date`. */
  readonly requireZeroAdvisories?: boolean;
  /** Maximum age of `ca-evidence.issued_at` in whole seconds; defaults to 1800 (30m). */
  readonly caEvidenceMaxAgeSecs?: number;
  /** Maximum forward clock skew tolerated on `ca-evidence.issued_at` in whole seconds; defaults to 300 (5m). */
  readonly clockSkewSecs?: number;
}

/** Cryptographic facts proved by a passing hardware-signed C8s checkpoint verification. */
export interface VerifiedC8sCheckpoint {
  readonly cluster: string;
  readonly genesis: string;
  readonly headSeq: number;
  readonly headHash: string;
  readonly issuedAtSecs: number;
  readonly caSpkiSha256: string;
  readonly caEvidenceSha256: string;
  readonly taMeasurements: C8sTdxMeasurements;
  readonly taTcbStatus: string;
}

export type C8sCheckpointVerifyResult =
  | { readonly ok: true; readonly checkpoint: VerifiedC8sCheckpoint }
  | { readonly ok: false; readonly code: C8sCheckpointFailureCode; readonly detail: string };

const LABEL_PATTERN = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const HEX_64 = /^[0-9a-f]{64}$/;
const HEX_96 = /^[0-9a-f]{96}$/;

/** Converts a signed release-list `attested_upstreams[]` anchor shape into a {@link C8sCheckpointAnchor}. */
export function attestedUpstreamToCheckpointAnchor(anchor: {
  readonly cluster: string;
  readonly genesis: string;
  readonly operator_keys_pem: string;
  readonly ta_images: readonly {
    readonly name: string;
    readonly mrtd: string;
    readonly rtmr1: string;
    readonly rtmr2: string;
    readonly launch_file?: string;
    readonly launch_file_digest?: string;
  }[];
}): C8sCheckpointAnchor {
  return {
    cluster: anchor.cluster,
    genesis: anchor.genesis,
    operatorKeysPem: anchor.operator_keys_pem,
    taImages: anchor.ta_images.map((img) => ({
      name: img.name,
      mrtd: img.mrtd,
      rtmr1: img.rtmr1,
      rtmr2: img.rtmr2,
      ...(img.launch_file !== undefined ? { launchFile: img.launch_file } : {}),
      ...(img.launch_file_digest !== undefined ? { launchFileDigest: img.launch_file_digest } : {}),
    })),
  };
}

function failResult(code: C8sCheckpointFailureCode, detail: string): C8sCheckpointVerifyResult {
  return { ok: false, code, detail };
}

function capRawInput(
  raw: Uint8Array | string,
  label: string,
): { readonly ok: true; readonly bytes: Uint8Array } | { readonly ok: false; readonly result: C8sCheckpointVerifyResult } {
  if (typeof raw === "string") {
    if (raw.length > C8S_CHECKPOINT_MAX_INPUT_BYTES) {
      return {
        ok: false,
        result: failResult(
          "checkpoint_input_too_large",
          `${label}: exceeds maximum ${C8S_CHECKPOINT_MAX_INPUT_BYTES} bytes`,
        ),
      };
    }
    const bytes = utf8Bytes(raw);
    if (bytes.length > C8S_CHECKPOINT_MAX_INPUT_BYTES) {
      return {
        ok: false,
        result: failResult(
          "checkpoint_input_too_large",
          `${label}: ${bytes.length} bytes exceeds maximum ${C8S_CHECKPOINT_MAX_INPUT_BYTES} bytes`,
        ),
      };
    }
    return { ok: true, bytes };
  }
  if (raw instanceof Uint8Array) {
    if (raw.byteLength > C8S_CHECKPOINT_MAX_INPUT_BYTES) {
      return {
        ok: false,
        result: failResult(
          "checkpoint_input_too_large",
          `${label}: ${raw.byteLength} bytes exceeds maximum ${C8S_CHECKPOINT_MAX_INPUT_BYTES} bytes`,
        ),
      };
    }
    return { ok: true, bytes: raw };
  }
  return {
    ok: false,
    result: failResult("checkpoint_invalid_schema", `${label}: expected string or Uint8Array`),
  };
}

function mapGenesisError(err: C8sFail): C8sCheckpointVerifyResult {
  switch (err.code) {
    case "input_too_large":
      return failResult("checkpoint_input_too_large", err.message);
    case "trust_anchor_invalid":
      return failResult("checkpoint_trust_anchor_invalid", err.message);
    case "log_signature_invalid":
      return failResult("checkpoint_genesis_signature_invalid", err.message);
    case "invalid_json":
    case "duplicate_json_key":
    case "unknown_field":
    case "invalid_schema":
    case "log_equivocation":
      return failResult("checkpoint_invalid_schema", err.message);
    default:
      return failResult("checkpoint_internal_error", err.message);
  }
}

function mapCaParseError(err: C8sFail): C8sCheckpointVerifyResult {
  switch (err.code) {
    case "input_too_large":
      return failResult("checkpoint_input_too_large", err.message);
    case "invalid_json":
    case "duplicate_json_key":
    case "unknown_field":
    case "invalid_schema":
    case "ta_evidence_invalid":
      return failResult("checkpoint_invalid_schema", err.message);
    default:
      return failResult("checkpoint_internal_error", err.message);
  }
}

function matchesCheckpointTaPin(
  pin: C8sTaImagePin,
  gotMrtd: string,
  gotRtmr1: string,
  gotRtmr2: string,
  gotRtmr3: string,
  verifiedGenesis: VerifiedGenesisEntry,
): boolean {
  if (pin.mrtd !== gotMrtd || pin.rtmr1 !== gotRtmr1 || pin.rtmr2 !== gotRtmr2) {
    return false;
  }
  if (pin.launchFile !== undefined) {
    return gotRtmr3 === launchSeedHex(sha384(utf8Bytes(pin.launchFile)));
  }
  if (pin.launchFileDigest !== undefined) {
    return gotRtmr3 === launchSeedHex(hexToBytes(pin.launchFileDigest));
  }
  return verifiedGenesis.acceptedTaBuilds.some(
    (b) => b.mrtd === gotMrtd && b.rtmr1 === gotRtmr1 && b.rtmr2 === gotRtmr2 && b.rtmr3SeedHex === gotRtmr3,
  );
}

/**
 * Pure verification of a hardware-signed C8s log checkpoint (`genesisEntry` + `caEvidence`)
 * against `anchor`, `expected`, and `policy` at injected `nowMs`.
 *
 * Never throws: every validation or cryptographic failure maps to a closed member of
 * {@link C8S_CHECKPOINT_FAILURE_CODES}.
 */
export async function verifyC8sSignedCheckpoint(
  input: C8sCheckpointInput,
  anchor: C8sCheckpointAnchor,
  expected: C8sCheckpointExpectation,
  policy: C8sCheckpointPolicy,
  nowMs: number,
): Promise<C8sCheckpointVerifyResult> {
  try {
    // (a) Validate nowMs, policy, anchor, and expected.
    if (typeof nowMs !== "number" || !Number.isFinite(nowMs) || nowMs < 0) {
      return failResult("checkpoint_invalid_schema", `nowMs must be a finite non-negative timestamp, got ${String(nowMs)}`);
    }
    if (policy === null || typeof policy !== "object" || typeof policy.quoteVerifier !== "function") {
      return failResult("checkpoint_invalid_schema", "policy.quoteVerifier must be a function");
    }
    const allowedTcbStatuses = policy.allowedTcbStatuses ?? ["UpToDate"];
    const requireZeroAdvisories = policy.requireZeroAdvisories ?? true;
    const maxAgeSecs = policy.caEvidenceMaxAgeSecs ?? C8S_LIMITS.DEFAULT_CA_EVIDENCE_MAX_AGE_SECS;
    const clockSkewSecs = policy.clockSkewSecs ?? C8S_LIMITS.DEFAULT_CLOCK_SKEW_SECS;
    if (
      !Array.isArray(allowedTcbStatuses) ||
      !Number.isSafeInteger(maxAgeSecs) ||
      maxAgeSecs < 0 ||
      !Number.isSafeInteger(clockSkewSecs) ||
      clockSkewSecs < 0
    ) {
      return failResult("checkpoint_invalid_schema", "checkpoint policy bounds are invalid");
    }

    if (anchor === null || typeof anchor !== "object") {
      return failResult("checkpoint_trust_anchor_invalid", "checkpoint anchor must be an object");
    }
    if (typeof anchor.cluster !== "string" || !LABEL_PATTERN.test(anchor.cluster)) {
      return failResult("checkpoint_trust_anchor_invalid", `anchor.cluster "${String(anchor.cluster)}" is not a valid RFC1123 label`);
    }
    if (typeof anchor.genesis !== "string" || !HEX_64.test(anchor.genesis)) {
      return failResult("checkpoint_trust_anchor_invalid", "anchor.genesis must be 64 lowercase hex characters");
    }
    const pemByteLimit = C8S_LIMITS.MAX_OPERATOR_KEYS_BYTES;
    const rawPem = anchor.operatorKeysPem;
    if (
      typeof rawPem !== "string" ||
      rawPem.length === 0 ||
      rawPem.length > pemByteLimit ||
      utf8Bytes(rawPem).length > pemByteLimit
    ) {
      return failResult(
        "checkpoint_trust_anchor_invalid",
        `anchor.operatorKeysPem must be a non-empty string of at most ${pemByteLimit} bytes`,
      );
    }
    let trustedOperatorKeys: readonly ParsedEcPublicKey[];
    try {
      trustedOperatorKeys = await parseEcPublicKeysPem(
        anchor.operatorKeysPem,
        "trust_anchor_invalid",
        "checkpoint.anchor.operatorKeysPem",
      );
    } catch (err) {
      if (err instanceof C8sFail) {
        return failResult("checkpoint_trust_anchor_invalid", err.message);
      }
      throw err;
    }
    if (!Array.isArray(anchor.taImages) || anchor.taImages.length === 0) {
      return failResult("checkpoint_trust_anchor_invalid", "anchor.taImages must be a non-empty array");
    }
    for (let i = 0; i < anchor.taImages.length; i += 1) {
      const img = anchor.taImages[i];
      if (
        img === null ||
        img === undefined ||
        typeof img !== "object" ||
        typeof img.name !== "string" ||
        img.name.trim().length === 0 ||
        typeof img.mrtd !== "string" ||
        !HEX_96.test(img.mrtd) ||
        typeof img.rtmr1 !== "string" ||
        !HEX_96.test(img.rtmr1) ||
        typeof img.rtmr2 !== "string" ||
        !HEX_96.test(img.rtmr2)
      ) {
        return failResult(
          "checkpoint_trust_anchor_invalid",
          `anchor.taImages[${i}] has invalid name or 96-hex TDX measurements`,
        );
      }
      if (img.launchFile !== undefined && img.launchFileDigest !== undefined) {
        return failResult(
          "checkpoint_trust_anchor_invalid",
          `anchor.taImages[${i}] may set launchFile or launchFileDigest, not both`,
        );
      }
      if (img.launchFile !== undefined) {
        if (
          typeof img.launchFile !== "string" ||
          img.launchFile.length === 0 ||
          img.launchFile.length > C8S_CHECKPOINT_MAX_INPUT_BYTES ||
          utf8Bytes(img.launchFile).length > C8S_CHECKPOINT_MAX_INPUT_BYTES
        ) {
          return failResult(
            "checkpoint_trust_anchor_invalid",
            `anchor.taImages[${i}].launchFile must be a non-empty string of at most ${C8S_CHECKPOINT_MAX_INPUT_BYTES} bytes`,
          );
        }
      }
      if (img.launchFileDigest !== undefined) {
        if (typeof img.launchFileDigest !== "string" || !HEX_96.test(img.launchFileDigest)) {
          return failResult(
            "checkpoint_trust_anchor_invalid",
            `anchor.taImages[${i}].launchFileDigest must be 96 lowercase hex characters`,
          );
        }
      }
    }

    if (expected === null || typeof expected !== "object") {
      return failResult("checkpoint_invalid_schema", "checkpoint expectation must be an object");
    }
    if (typeof expected.cluster !== "string" || !LABEL_PATTERN.test(expected.cluster)) {
      return failResult("checkpoint_invalid_schema", `expected.cluster "${String(expected.cluster)}" is not a valid RFC1123 label`);
    }
    if (typeof expected.genesis !== "string" || !HEX_64.test(expected.genesis)) {
      return failResult("checkpoint_invalid_schema", "expected.genesis must be 64 lowercase hex characters");
    }
    if (typeof expected.headSeq !== "number" || !Number.isSafeInteger(expected.headSeq) || expected.headSeq < 0) {
      return failResult("checkpoint_invalid_schema", `expected.headSeq must be a non-negative safe integer, got ${String(expected.headSeq)}`);
    }
    if (typeof expected.headHash !== "string" || !HEX_64.test(expected.headHash)) {
      return failResult("checkpoint_invalid_schema", "expected.headHash must be 64 lowercase hex characters");
    }

    // (b) Enforce byte caps on BOTH genesisEntry and caEvidence BEFORE parsing either.
    if (input === null || typeof input !== "object") {
      return failResult("checkpoint_invalid_schema", "checkpoint input must be an object");
    }
    const genesisCap = capRawInput(input.genesisEntry, "checkpoint.genesisEntry");
    if (!genesisCap.ok) return genesisCap.result;
    const caCap = capRawInput(input.caEvidence, "checkpoint.caEvidence");
    if (!caCap.ok) return caCap.result;

    // (c) Bind expectation to trust anchor before cryptographic parsing.
    if (expected.genesis !== anchor.genesis) {
      return failResult(
        "checkpoint_genesis_mismatch",
        `expected genesis ${expected.genesis} does not match anchor genesis ${anchor.genesis}`,
      );
    }
    if (expected.cluster !== anchor.cluster) {
      return failResult(
        "checkpoint_cluster_mismatch",
        `expected cluster "${expected.cluster}" does not match anchor cluster "${anchor.cluster}"`,
      );
    }

    // (d) Parse & verify genesisEntry via shared single source of truth.
    let verifiedGenesis: VerifiedGenesisEntry;
    try {
      const parsedGenesisEnvelope = parseStrictJsonCapped(
        genesisCap.bytes,
        C8S_CHECKPOINT_MAX_INPUT_BYTES,
        "checkpoint.genesisEntry",
      );
      const signedGenesis = parseSignedLogEntryObject(
        parsedGenesisEnvelope.value,
        "checkpoint.genesisEntry",
        C8S_CHECKPOINT_MAX_INPUT_BYTES,
      );
      verifiedGenesis = await verifySignedGenesisEntry(
        signedGenesis,
        trustedOperatorKeys,
        C8S_CHECKPOINT_MAX_INPUT_BYTES,
      );
    } catch (err) {
      if (err instanceof C8sFail) return mapGenesisError(err);
      throw err;
    }
    if (verifiedGenesis.genesisHash !== anchor.genesis) {
      return failResult(
        "checkpoint_genesis_mismatch",
        `verified genesis hash ${verifiedGenesis.genesisHash} does not match anchor genesis ${anchor.genesis}`,
      );
    }
    if (verifiedGenesis.clusterId !== anchor.cluster) {
      return failResult(
        "checkpoint_cluster_mismatch",
        `verified genesis cluster "${verifiedGenesis.clusterId}" does not match anchor cluster "${anchor.cluster}"`,
      );
    }

    // (e) Parse caEvidence strictly and check bindings, CA SPKI, and whole-second freshness.
    let parsedCa: ParsedCaEvidence;
    try {
      parsedCa = parseCaEvidenceDocument(caCap.bytes, C8S_CHECKPOINT_MAX_INPUT_BYTES, "invalid_schema");
    } catch (err) {
      if (err instanceof C8sFail) return mapCaParseError(err);
      throw err;
    }
    if (parsedCa.quoteBytes.length === 0) {
      return failResult("checkpoint_invalid_schema", "ca-evidence.evidence.evidence.quote decoded to empty bytes");
    }
    if (parsedCa.genesis !== anchor.genesis) {
      return failResult(
        "checkpoint_genesis_mismatch",
        `ca-evidence genesis ${parsedCa.genesis} does not match anchor genesis ${anchor.genesis}`,
      );
    }
    if (parsedCa.cluster !== anchor.cluster) {
      return failResult(
        "checkpoint_cluster_mismatch",
        `ca-evidence cluster "${parsedCa.cluster}" does not match anchor cluster "${anchor.cluster}"`,
      );
    }
    if (parsedCa.headSeq !== expected.headSeq || parsedCa.headHash !== expected.headHash) {
      return failResult(
        "checkpoint_head_mismatch",
        `ca-evidence head (${parsedCa.headSeq}, ${parsedCa.headHash}) does not match expected (${expected.headSeq}, ${expected.headHash})`,
      );
    }

    let caCert: ParsedCert;
    try {
      const caDer = decodeSinglePem(parsedCa.caCertPem, "CERTIFICATE", "invalid_schema");
      caCert = parseCertificate(caDer, "invalid_schema");
    } catch (err) {
      if (err instanceof C8sFail) return mapCaParseError(err);
      throw err;
    }
    if (!assertsCA(caCert) || !constantTimeEqual(caCert.spki, verifiedGenesis.caKeySpki)) {
      return failResult(
        "checkpoint_ca_spki_mismatch",
        "ca-evidence certificate is not a CA matching the verified genesis ca_key SPKI",
      );
    }

    const nowSecs = Math.floor(nowMs / 1000);
    const ageSecs = nowSecs - parsedCa.issuedAtSecs;
    if (ageSecs > maxAgeSecs) {
      return failResult(
        "checkpoint_stale",
        `ca-evidence is ${ageSecs}s old, exceeding max age ${maxAgeSecs}s`,
      );
    }
    if (ageSecs < -clockSkewSecs) {
      return failResult(
        "checkpoint_stale",
        `ca-evidence issued_at is ${-ageSecs}s ahead of clock (skew limit ${clockSkewSecs}s)`,
      );
    }

    // (f) Compute c8s-mesh-ca/v1 report_data binding.
    const expectedReportData = padReportData48To64(
      computeCaEvidenceReportData48({
        cluster: parsedCa.cluster,
        caSpki: caCert.spki,
        genesisHex: parsedCa.genesis,
        headSeq: parsedCa.headSeq,
        headHashHex: parsedCa.headHash,
        issuedAtSecs: parsedCa.issuedAtSecs,
      }),
    );

    // (g) Verify Intel TDX DCAP quote via injected verifier.
    let appraisal: QuoteAppraisal;
    try {
      appraisal = await policy.quoteVerifier({
        quote: parsedCa.quoteBytes,
        reportData: expectedReportData,
        teeType: "tdx",
        evidence: parsedCa.innerEvObj,
      });
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      return failResult("checkpoint_quote_invalid", `ca-evidence quote verification failed: ${detail}`);
    }
    if (!appraisal.ok) {
      const joined = (appraisal.problems ?? []).join("; ");
      if (
        appraisal.reportData !== undefined &&
        appraisal.reportData.length === 64 &&
        !constantTimeEqual(appraisal.reportData, expectedReportData)
      ) {
        return failResult(
          "checkpoint_report_data_mismatch",
          "ca-evidence quote report_data does not match c8s-mesh-ca/v1 binding",
        );
      }
      return failResult(
        "checkpoint_quote_invalid",
        `ca-evidence DCAP verification failed: ${joined || "unknown error"}`,
      );
    }
    if (
      appraisal.teeType !== "tdx" ||
      appraisal.reportData === undefined ||
      appraisal.reportData.length !== 64 ||
      appraisal.measurements === undefined ||
      appraisal.rtmr3 === undefined ||
      appraisal.rtmr3.length !== 48
    ) {
      return failResult(
        "checkpoint_quote_invalid",
        "ca-evidence quote appraisal missing required TDX measurements or report_data",
      );
    }
    if (!constantTimeEqual(appraisal.reportData, expectedReportData)) {
      return failResult(
        "checkpoint_report_data_mismatch",
        "ca-evidence quote report_data does not match c8s-mesh-ca/v1 binding",
      );
    }

    // (h) Enforce Intel TDX TCB status and advisories.
    if (appraisal.tcbStatus === undefined || !allowedTcbStatuses.includes(appraisal.tcbStatus)) {
      return failResult(
        "checkpoint_tcb_not_up_to_date",
        `ca-evidence Intel TDX TCB status "${appraisal.tcbStatus ?? "missing"}" is not in allowed set [${allowedTcbStatuses.join(", ")}]`,
      );
    }
    if (requireZeroAdvisories && appraisal.advisoryIds !== undefined && appraisal.advisoryIds.length > 0) {
      return failResult(
        "checkpoint_tcb_not_up_to_date",
        `ca-evidence Intel TDX quote carries disallowed advisories [${appraisal.advisoryIds.join(", ")}]`,
      );
    }
    const taTcbStatus = appraisal.tcbStatus;

    // (i) Pin measured (MRTD, RTMR1, RTMR2, RTMR3) against anchor.taImages (+ genesis accepted builds).
    const gotMrtd = appraisal.measurements.mrtd.toLowerCase();
    const gotRtmr1 = appraisal.measurements.rtmr1.toLowerCase();
    const gotRtmr2 = appraisal.measurements.rtmr2.toLowerCase();
    const gotRtmr3 = bytesToLowerHex(appraisal.rtmr3);
    if (!HEX_96.test(gotMrtd) || !HEX_96.test(gotRtmr1) || !HEX_96.test(gotRtmr2)) {
      return failResult("checkpoint_quote_invalid", "ca-evidence quote appraisal returned malformed TDX measurements");
    }

    const matchedPin = anchor.taImages.some((pin) =>
      matchesCheckpointTaPin(pin, gotMrtd, gotRtmr1, gotRtmr2, gotRtmr3, verifiedGenesis),
    );
    if (!matchedPin) {
      return failResult(
        "checkpoint_ta_image_unlisted",
        `ca-evidence TDX measurements (mrtd=${gotMrtd.slice(0, 16)}..., rtmr3=${gotRtmr3.slice(0, 16)}...) do not match any pinned TA image`,
      );
    }

    // (j) Return verified checkpoint facts.
    return {
      ok: true,
      checkpoint: {
        cluster: parsedCa.cluster,
        genesis: parsedCa.genesis,
        headSeq: parsedCa.headSeq,
        headHash: parsedCa.headHash,
        issuedAtSecs: parsedCa.issuedAtSecs,
        caSpkiSha256: sha256BareHex(caCert.spki),
        caEvidenceSha256: parsedCa.caEvidenceSha256,
        taMeasurements: {
          mrtd: gotMrtd,
          rtmr1: gotRtmr1,
          rtmr2: gotRtmr2,
          rtmr3: gotRtmr3,
        },
        taTcbStatus,
      },
    };
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return failResult("checkpoint_internal_error", detail);
  }
}
