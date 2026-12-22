import { emitStructuredLog, wideEventDurationMs, wideEventTimestamp, wideLogClock } from "@gray/config/wide-log";
import {
  bindingForKeysetValue,
  buildAttestationReport,
  bytesToLowerHex,
  reportJson,
  type AttestationReport,
  type Quoter,
  type SealedKeyset,
  type ServiceCapabilities,
} from "@gray/attest";
import type { JsonObject } from "@gray/json";
import { PEER_ATTEST_HEADER, provenAttestRelay } from "./peer-attach.ts";
import { DSTACK_V1_ATTESTATION_FORMAT, decodeDstackV1Attestation, type DstackV1ProblemCode } from "./v1-attestation.ts";

/** Closed-set reason codes for lane attestation assembly failures (decode, binding mismatch, or tee_type mismatch). */
export type AttestationFailureReason =
  | "decode_failed"
  | "report_data_echo_mismatch"
  | "quote_too_short"
  | "quote_report_data_mismatch"
  | "tee_type_mismatch";

/** Typed error preserving the exact diagnostic message while exposing closed-set structured audit fields. */
export class AttestationFailureError extends Error {
  readonly reason: AttestationFailureReason;
  readonly problemCodes: readonly DstackV1ProblemCode[];
  readonly teeType: string;
  readonly platformKind: string | null;

  constructor(
    reason: AttestationFailureReason,
    message: string,
    detail: {
      readonly problemCodes?: readonly DstackV1ProblemCode[];
      readonly teeType: string;
      readonly platformKind?: string | null;
    },
  ) {
    super(message);
    this.name = "AttestationFailureError";
    this.reason = reason;
    this.problemCodes = detail.problemCodes ?? [];
    this.teeType = detail.teeType;
    this.platformKind = detail.platformKind ?? null;
  }
}

function failAttestation(
  startedAt: number,
  reason: AttestationFailureReason,
  message: string,
  detail: {
    readonly problemCodes?: readonly DstackV1ProblemCode[];
    readonly teeType: string;
    readonly platformKind?: string | null;
  },
): never {
  const endedAt = wideLogClock.now();
  const problemCodes = detail.problemCodes ?? [];
  emitStructuredLog(
    {
      ts: wideEventTimestamp(endedAt),
      level: "error",
      event: "lane_attestation_failed",
      reason,
      problem_codes: problemCodes.length > 0 ? problemCodes.join(",") : null,
      tee_type: detail.teeType,
      platform_kind: detail.platformKind ?? null,
      duration_ms: wideEventDurationMs(startedAt, endedAt),
      outcome: "failed",
    },
    { stream: "error" },
  );
  throw new AttestationFailureError(reason, message, detail);
}

/**
 * `GET /v1/aci/attestation` (design v2 section C.1), moved from `workers/lane-m0/src/attestation.ts`
 * (m2): the keyset is now the lane process's one boot keyset (receipt key, intake key, TLS entry),
 * passed in instead of built here, and the rest is M0's code — including the review fixes that
 * landed in M0 after this copy was made: the quote's own report-data field is checked against the
 * requested slot (VERIFY-lane-m0 VG-11) and the report's `tee_type` against the decoded platform
 * (VG-06). `IMPLEMENTATION_NOTES.md` records the line-by-line diff of the two files.
 *
 * The evidence format this endpoint's `evidence` member follows:
 *
 * PAG asks the dstack guest agent's v0 `GetQuote` RPC, which hands back the bare TDX quote, the
 * `report_data` it bound and the VM config separately (`src/dstack.rs:264-299`), so its evidence
 * carries `quote`, `quote_report_data`, `event_log`, `vm_config` and `app_compose`
 * (`src/aggregator/service/e2ee.rs:172-191`). dstack 0.6's v1 `Attest` RPC returns one versioned
 * attestation blob (`docs/guest-api-v1.md`) that already holds the quote, the event log and the
 * `report_data` echo. The lane therefore serves the blob under `quote`, repeats the blob's echo under
 * `quote_report_data`, and tags the encoding: a verifier decodes the blob by this tag, checks the
 * quote's `report_data` against the ACI slot and the echo, and replays the event log to the quote's
 * RTMR3 (`@gray/lane-verify`). The duplication the tag avoids is the point: the blob stays one
 * signed-by-the-quote document, not a set of evidence fields that could disagree. Gray's deviation
 * from PAG is documented in `deploy/tee/IMPLEMENTATION_NOTES.md` §5 and the lane's notes.
 */
export const QUOTE_EVIDENCE_FORMAT = DSTACK_V1_ATTESTATION_FORMAT;

/** §4.2 evidence for a dstack v1 attestation blob and the echo it carries. */
export function quoteEvidence(attestation: Uint8Array, reportDataEcho: Uint8Array): JsonObject {
  return {
    quote: bytesToLowerHex(attestation),
    quote_report_data: bytesToLowerHex(reportDataEcho),
    attestation_format: QUOTE_EVIDENCE_FORMAT,
  };
}

/**
 * The lane serves inference itself (an aggregator in ACI's Appendix B sense: it forwards to the
 * vendor and signs a receipt), and it terminates no client-side E2EE version yet. Both are
 * policy-visible in the report, so they are set explicitly rather than left to the parser's defaults.
 * `serving: "aggregator"` is why every lane receipt carries `upstream.verified` with
 * `required: false` (ACI §7.5; design v2 §C.8).
 */
export const LANE_CAPABILITIES: ServiceCapabilities = Object.freeze({ supported_e2ee_versions: [], serving: "aggregator" });

/** What `GET /v1/aci/attestation` produced, with the binding a verifier recomputes. */
export interface AttestationAnswer {
  readonly report: AttestationReport;
  readonly json: string;
  /** The `report_data` the quote was taken over (the §3.2 statement digest). */
  readonly reportData: Uint8Array;
  readonly keysetDigest: string;
}

/** What the report builder needs from the deployment identity. */
export interface LaneAttestationOptions {
  /** The ACI `tee_type` of the report (§4.2). */
  readonly teeType: string;
  /** What the report says about where this build came from (§4.1). */
  readonly provenance: Parameters<typeof buildAttestationReport>[0]["provenance"];
}

/**
 * The 64-byte `report_data` field inside a TDX quote v4: bytes 568..632 of the quote body
 * (`dstack@0.6.1` `dstack-attest/src/attestation.rs` `TDX_QUOTE_REPORT_DATA_RANGE`; Intel's TDX
 * ECDSA quote format puts the TD Report there). The blob's `stack.data.report_data` is the agent's
 * *echo* of what it was asked to bind; this is the field the quote itself carries — the two are
 * checked independently, because a blob can carry a captured quote beside a rewritten echo
 * (VERIFY-lane-m0 VG-11).
 */
const TDX_QUOTE_REPORT_DATA_RANGE = { start: 568, end: 632 } as const;

/** The bytes of the quote's own report-data field, or null when the quote cannot carry one. */
function quoteReportData(quote: Uint8Array): Uint8Array | null {
  if (quote.length < TDX_QUOTE_REPORT_DATA_RANGE.end) return null;
  return quote.subarray(TDX_QUOTE_REPORT_DATA_RANGE.start, TDX_QUOTE_REPORT_DATA_RANGE.end);
}

/**
 * Assemble the report and take a fresh quote for it.
 *
 * The order matters: the binding is computed first, the quoter is asked to bind exactly that
 * `report_data` in the 64-byte slot, and `buildAttestationReport` refuses the quote if the slot does
 * not hash from this keyset and this nonce, so a quote minted for another nonce cannot be attached.
 *
 * The agent's answer is the MessagePack V1 `VersionedAttestation`, not a raw quote. The lane reads
 * the envelope only (version, TDX platform, a quote, an event log, the 64-byte echo) and refuses to
 * serve a report in three cases that would publish self-contradicting evidence:
 *
 * - the blob's `stack.data.report_data` echo is not the slot it asked for;
 * - the quote's own report-data field (`TDX_QUOTE_REPORT_DATA_RANGE`) is not that slot either — a
 *   blob whose echo was rewritten over a captured quote for another nonce (VG-11); and
 * - the report's configured `tee_type` is not the `platform.kind` the blob decoded to (VG-06): the
 *   report's `tee_type` is what a verifier selects its quote format from, and it must never
 *   contradict the evidence.
 *
 * These are necessary conditions, not quote appraisal: DCAP verification and the RTMR3 replay stay
 * the customer's job (`@gray/lane-verify`).
 */
export async function attestationFor(keyset: SealedKeyset, options: LaneAttestationOptions, nonce: string, quoter: Quoter): Promise<AttestationAnswer> {
  const startedAt = wideLogClock.now();
  const binding = bindingForKeysetValue(keyset.value, nonce);
  const attestation = await quoter.quote(binding.reportData);
  const decoded = decodeDstackV1Attestation(attestation);
  if (!decoded.ok) {
    const problems = decoded.problems.map((problem) => `${problem.code}: ${problem.message}`).join("; ");
    failAttestation(
      startedAt,
      "decode_failed",
      `the dstack guest agent returned no usable v1 attestation (${problems})`,
      { problemCodes: decoded.problems.map((problem) => problem.code), teeType: options.teeType },
    );
  }
  const slotHex = bytesToLowerHex(binding.slot);
  if (bytesToLowerHex(decoded.attestation.report_data) !== slotHex) {
    failAttestation(
      startedAt,
      "report_data_echo_mismatch",
      `the dstack attestation echoes ${bytesToLowerHex(decoded.attestation.report_data)}, not the 64-byte report_data slot this report asked for (${slotHex})`,
      { teeType: options.teeType, platformKind: decoded.attestation.platform_kind },
    );
  }
  const inQuote = quoteReportData(decoded.attestation.quote);
  if (inQuote === null || bytesToLowerHex(inQuote) !== slotHex) {
    failAttestation(
      startedAt,
      inQuote === null ? "quote_too_short" : "quote_report_data_mismatch",
      `the TDX quote's own report-data field ${inQuote === null ? "is not present (the quote is shorter than 632 bytes)" : `is ${bytesToLowerHex(inQuote)}`}, not the 64-byte slot this report asked for (${slotHex}): the blob's echo was rewritten over a quote for another binding`,
      { teeType: options.teeType, platformKind: decoded.attestation.platform_kind },
    );
  }
  if (options.teeType !== decoded.attestation.platform_kind) {
    // The reader only accepts `tdx`, so the configured value is checked at boot too — but the report's
    // `tee_type` is what a verifier selects its quote format from, and it must never contradict the
    // evidence (VG-06).
    failAttestation(
      startedAt,
      "tee_type_mismatch",
      `the configured tee_type ${options.teeType} contradicts the platform.kind ${decoded.attestation.platform_kind} the attestation decoded to`,
      { teeType: options.teeType, platformKind: decoded.attestation.platform_kind },
    );
  }
  const { report } = buildAttestationReport({
    keyset: keyset.keyset,
    nonce,
    reportData: binding.reportData,
    teeType: options.teeType,
    evidence: quoteEvidence(attestation, decoded.attestation.report_data),
    capabilities: LANE_CAPABILITIES,
    provenance: options.provenance,
  });
  return { report, json: reportJson(report), reportData: binding.reportData, keysetDigest: keyset.digest };
}

/** Max concurrent in-process TDX quote generations for the public (`GW-03`). */
export const ATTESTATION_MAX_CONCURRENT = 8;
/** Per-address token bucket, for a request that names its address in `cf-connecting-ip` (`GW-03`). */
export const ATTESTATION_IP_BURST = 10;
export const ATTESTATION_IP_REFILL_PER_SECOND = 1;
/**
 * The bucket every public request takes from. An entry sits behind Spectrum at the TCP level, so `cf-connecting-ip` is
 * whatever the client wrote: the per-address bucket shares the quotes out among honest clients, and only this one bounds.
 */
export const ATTESTATION_PUBLIC_BURST = 60;
export const ATTESTATION_PUBLIC_REFILL_PER_SECOND = 10;
/**
 * Quotes kept for stack VMs that prove who they are (peer-attach.ts `provenAttestRelay`): a VM attests each entry again
 * every 30 min or so, and without a report its pin of the entry ends within the hour and its sessions with it.
 */
export const ATTESTATION_PEER_MAX_CONCURRENT = 4;
export const ATTESTATION_PEER_BURST = 10;
export const ATTESTATION_PEER_REFILL_PER_SECOND = 1;
const ATTESTATION_MAX_IPS = 4_096;
const SHARED_BUCKET_KEY = "shared";

interface IpBucket {
  tokens: number;
  atMs: number;
}

/**
 * Extracts the rate-limit key for `GET /v1/aci/attestation`: uses `cf-connecting-ip` when set by
 * Cloudflare and otherwise maps to a single shared fallback bucket (never trusting client-spoofable
 * `x-forwarded-for`).
 */
export function clientIpOf(headers: Headers): string {
  const cf = headers.get("cf-connecting-ip")?.trim();
  if (cf) return cf;
  return SHARED_BUCKET_KEY;
}

/** A bucket's tokens at `nowMs`: `burst` for one never used. */
function tokensOf(bucket: IpBucket | undefined, burst: number, refillPerSecond: number, nowMs: number): number {
  return bucket === undefined ? burst : Math.min(burst, bucket.tokens + (Math.max(0, nowMs - bucket.atMs) / 1000) * refillPerSecond);
}

const waitSeconds = (tokens: number, refillPerSecond: number): number => Math.max(1, Math.ceil((1 - tokens) / refillPerSecond));

export interface AttestationGuardLimits {
  readonly maxConcurrent?: number;
  readonly burst?: number;
  readonly refillPerSecond?: number;
  readonly maxIps?: number;
  readonly publicBurst?: number;
  readonly publicRefillPerSecond?: number;
}

export type AttestationSlot =
  | { readonly ok: true; readonly release: () => void }
  | { readonly ok: false; readonly reason: "saturated" | "rate_limited"; readonly retryAfterSeconds: number };

/**
 * What bounds the TDX quotes `GET /v1/aci/attestation` makes (`GW-03`), so an unauthenticated flood cannot saturate the
 * dstack guest agent's quote socket: concurrency and token buckets for the public, and quotes of their own for proven
 * stack VMs, which the public cannot use up.
 */
export class AttestationGuard {
  readonly #limits: Required<AttestationGuardLimits>;
  #public: IpBucket | undefined;
  readonly #buckets = new Map<string, IpBucket>();
  readonly #peers = new Map<string, IpBucket>();
  #inFlight = 0;
  #peersInFlight = 0;

  constructor(limits: AttestationGuardLimits = {}) {
    this.#limits = {
      maxConcurrent: limits.maxConcurrent ?? ATTESTATION_MAX_CONCURRENT,
      burst: limits.burst ?? ATTESTATION_IP_BURST,
      refillPerSecond: limits.refillPerSecond ?? ATTESTATION_IP_REFILL_PER_SECOND,
      maxIps: limits.maxIps ?? ATTESTATION_MAX_IPS,
      publicBurst: limits.publicBurst ?? ATTESTATION_PUBLIC_BURST,
      publicRefillPerSecond: limits.publicRefillPerSecond ?? ATTESTATION_PUBLIC_REFILL_PER_SECOND,
    };
  }

  get inFlight(): number {
    return this.#inFlight + this.#peersInFlight;
  }

  /** A public request's quote. */
  acquire(headers: Headers, nowMs: number): AttestationSlot {
    const { maxConcurrent, burst, refillPerSecond, maxIps, publicBurst, publicRefillPerSecond } = this.#limits;
    if (this.#inFlight >= maxConcurrent) return { ok: false, reason: "saturated", retryAfterSeconds: 1 };
    const shared = tokensOf(this.#public, publicBurst, publicRefillPerSecond, nowMs);
    if (shared < 1) return { ok: false, reason: "rate_limited", retryAfterSeconds: waitSeconds(shared, publicRefillPerSecond) };
    const ip = clientIpOf(headers);
    if (ip !== SHARED_BUCKET_KEY) {
      const own = tokensOf(this.#buckets.get(ip), burst, refillPerSecond, nowMs);
      if (own < 1) return { ok: false, reason: "rate_limited", retryAfterSeconds: waitSeconds(own, refillPerSecond) };
      this.#buckets.delete(ip);
      if (this.#buckets.size >= maxIps) {
        const oldest = this.#buckets.keys().next().value;
        if (oldest !== undefined) this.#buckets.delete(oldest);
      }
      this.#buckets.set(ip, { tokens: own - 1, atMs: nowMs });
    }
    this.#public = { tokens: shared - 1, atMs: nowMs };
    this.#inFlight += 1;
    return { ok: true, release: once(() => (this.#inFlight -= 1)) };
  }

  /** A quote for a VM of `relay`, which proved it is one: only registered relays get here, so the map stays as small. */
  acquirePeer(relay: string, nowMs: number): AttestationSlot {
    if (this.#peersInFlight >= ATTESTATION_PEER_MAX_CONCURRENT) return { ok: false, reason: "saturated", retryAfterSeconds: 1 };
    const tokens = tokensOf(this.#peers.get(relay), ATTESTATION_PEER_BURST, ATTESTATION_PEER_REFILL_PER_SECOND, nowMs);
    if (tokens < 1) return { ok: false, reason: "rate_limited", retryAfterSeconds: waitSeconds(tokens, ATTESTATION_PEER_REFILL_PER_SECOND) };
    this.#peers.set(relay, { tokens: tokens - 1, atMs: nowMs });
    this.#peersInFlight += 1;
    return { ok: true, release: once(() => (this.#peersInFlight -= 1)) };
  }
}

function once(run: () => void): () => void {
  let done = false;
  return () => {
    if (done) return;
    done = true;
    run();
  };
}

/** The slot of one request for `nonce` at `entry`: a proven stack VM's own (peer-attach.ts `PEER_ATTEST_HEADER`), else the public's. */
export async function attestationSlot(guard: AttestationGuard, headers: Headers, entry: string, nonce: string, nowMs: number, bridgeKeysOf: (relay: string) => readonly string[] | null): Promise<AttestationSlot> {
  const relay = await provenAttestRelay(headers.get(PEER_ATTEST_HEADER), entry, nonce, nowMs, bridgeKeysOf);
  return relay === null ? guard.acquire(headers, nowMs) : guard.acquirePeer(relay, nowMs);
}
