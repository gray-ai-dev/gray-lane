/**
 * Types, closed failure codes, and explicit byte caps for C8s attestation verification
 * (`c8s/attest-lb/v1`, `ca-evidence`, published Trust Authority chain, and `ta-manifest`).
 *
 * Pure definitions: no I/O, no global clock, no network, no provider or company names.
 */
import type { QuoteVerifier } from "../attestation.ts";

export const C8S_VERIFIER_VERSION = "c8s-verify/1";
export const C8S_ATTEST_LB_VERSION = "c8s/attest-lb/v1";

/** Closed set of failure reason codes returned by {@link verifyC8sAttestation}. */
export const C8S_VERIFY_FAILURE_CODES = [
  "input_too_large",
  "invalid_json",
  "duplicate_json_key",
  "unknown_field",
  "invalid_schema",
  "trust_anchor_invalid",
  "log_signature_invalid",
  "log_equivocation",
  "ta_evidence_invalid",
  "ta_evidence_stale",
  "quote_verification_failed",
  "node_image_mismatch",
  "tcb_not_up_to_date",
  "nonce_mismatch",
  "transcript_mismatch",
  "identity_proof_invalid",
  "attest_lb_stale",
  "route_digest_mismatch",
  "rtmr3_mismatch",
  "policy_not_current",
  "workload_mismatch",
  "allowlist_mismatch",
  "verifier_internal_error",
] as const;

export type C8sVerifyFailureCode = (typeof C8S_VERIFY_FAILURE_CODES)[number];

/** Explicit hard byte and count bounds enforced fail-closed before parsing. */
export const C8S_LIMITS = Object.freeze({
  MAX_ATTEST_LB_BYTES: 512 * 1024,
  MAX_CA_EVIDENCE_BYTES: 1024 * 1024,
  /** Pages of one read. A reader holds one page at a time (`extendPublishedChain`), so no total in bytes is needed. */
  MAX_LOG_PAGES: 64,
  MAX_LOG_PAGE_BYTES: 8 * 1024 * 1024,
  MAX_LOG_ENTRY_BYTES: 2 * 1024 * 1024,
  MAX_LOG_ENTRIES: 4096,
  /** What a front door (C8s v0.144.0) puts in one page: it starts another past either, and always sends one entry. */
  SERVED_PAGE_ENTRIES: 32,
  SERVED_PAGE_BYTES: 4 * 1024 * 1024,
  /** Worker images one chain may pin at a time: a rolling upgrade needs two. */
  MAX_NODE_IMAGES: 4,
  MAX_ALLOWLIST_BYTES: 2 * 1024 * 1024,
  MAX_ROUTES_BYTES: 4 * 1024 * 1024,
  MAX_TA_MANIFEST_BYTES: 256 * 1024,
  MAX_TA_IMAGES_BYTES: 256 * 1024,
  MAX_OPERATOR_KEYS_BYTES: 64 * 1024,
  MAX_MEASURED_POLICIES: 256,
  MAX_SIGNATURE_CHARS: 256,
  MAX_CERT_DER_BYTES: 64 * 1024,
  DEFAULT_CA_EVIDENCE_MAX_AGE_SECS: 30 * 60,
  DEFAULT_CLOCK_SKEW_SECS: 5 * 60,
  DEFAULT_LEAF_VALIDITY_SKEW_MS: 5 * 60 * 1000,
});

/** Pinned Intel TDX measurements for one accepted Trust Authority guest image. */
export interface C8sTaImagePin {
  readonly name: string;
  readonly mrtd: string;
  readonly rtmr1: string;
  readonly rtmr2: string;
  /** Optional launch-file exact UTF-8 text pin (mutually exclusive with `launchFileDigest`). */
  readonly launchFile?: string;
  /** Optional launch-file SHA-384 hex digest (96 lowercase hex). */
  readonly launchFileDigest?: string;
}

/** Out-of-band trust anchors supplied by the caller. */
export interface C8sTrustAnchorSet {
  /** PEM bundle of trusted operator ECDSA public keys (`-----BEGIN PUBLIC KEY-----`). */
  readonly operatorKeysPem: string;
  /** Accepted Trust Authority TDX image pins (e.g. derived from Cosign-verified `ta-manifest.json`). */
  readonly taImages: readonly C8sTaImagePin[];
}

/** Monotonic Trust Authority chain floor persisted across checks / replicas to detect equivocation. */
export interface C8sChainFloor {
  /** SHA-256 hex (64 lowercase hex) of genesis entry (seq 0). */
  readonly genesis: string;
  /** Last accepted sequence number (>= 0). */
  readonly seq: number;
  /** SHA-256 hex (64 lowercase hex) of entry at `seq`. */
  readonly hash: string;
}

/** Raw wire documents supplied to the pure C8s verifier. */
export interface C8sDocuments {
  /** Raw bytes (or UTF-8 string) of `GET /.well-known/c8s/attest-lb?nonce=...`. */
  readonly attestLb: Uint8Array | string;
  /** Raw bytes (or UTF-8 string) of `GET /.well-known/c8s/ca-evidence`. */
  readonly caEvidence: Uint8Array | string;
  /** Ordered raw bytes (or UTF-8 strings) of `GET /.well-known/c8s/log` page(s), starting at seq 0. */
  readonly logPages: readonly (Uint8Array | string)[];
  /** Optional raw bytes of `GET /allowlist` to cross-check against the chain's active allowlist. */
  readonly allowlist?: Uint8Array | string;
}

/** Caller policy and injected quote verifier (zero I/O inside the verifier core). */
export interface C8sVerifyPolicy {
  /** Fresh 32-byte nonce sent to `/.well-known/c8s/attest-lb?nonce=...`. */
  readonly expectedNonce: Uint8Array;
  /**
   * Injected DCAP TDX quote verifier (e.g. `collateralQuoteVerifier` from `@gray/lane-verify/dcap-offline`).
   *
   * Security boundary: any bridge or cache that fetches Intel PCS/PCCS collateral for this verifier
   * is untrusted transport. Collateral integrity rests solely on Intel's signatures verified by
   * `@phala/dcap-qvl` inside the quote verifier.
   */
  readonly quoteVerifier: QuoteVerifier;
  /** Optional expected front-door workload name stamped on the mesh leaf (e.g. `c8s-router-...`). */
  readonly expectedFrontDoorWorkload?: string;
  /** Optional allowlist of accepted 64-hex route manifest digests in addition to chain verification. */
  readonly expectedRouteDigests?: readonly string[];
  /** Optional anti-equivocation floor from a previous verified checkpoint. */
  readonly chainFloor?: C8sChainFloor;
  /** Accepted Intel TDX TCB statuses; defaults strictly to `["UpToDate"]`. */
  readonly allowedTcbStatuses?: readonly string[];
  /** When true (default), any non-empty Intel TDX advisory list fails with `tcb_not_up_to_date`. */
  readonly requireZeroAdvisories?: boolean;
  /** Maximum age of `ca-evidence.issued_at` in whole seconds; defaults to 1800 (30m). */
  readonly caEvidenceMaxAgeSecs?: number;
  /** Maximum forward clock skew tolerated on `ca-evidence.issued_at` in whole seconds; defaults to 300 (5m). */
  readonly clockSkewSecs?: number;
  /** Backward clock-skew allowance on mesh leaf/CA `NotBefore` in ms; defaults to 300_000 (5m). */
  readonly leafValiditySkewMs?: number;
}

export interface C8sTdxMeasurements {
  readonly mrtd: string;
  readonly rtmr1: string;
  readonly rtmr2: string;
  readonly rtmr3: string;
}

/** How much of a limit that ends verification is used. Such a use only grows: the log for good, a journal until its node boots. */
export interface C8sLimitUse {
  readonly limit: "log_pages" | "log_entries" | "measured_policies";
  readonly used: number;
  readonly max: number;
}

/** One worker image the chain pins in force. */
export interface C8sNodeImageFact {
  /** The operator's own name for it. */
  readonly name: string;
  readonly mrtd: string;
  readonly rtmr1: string;
  readonly rtmr2: string;
  /** The signed C8s release it is the worker image of (known-images.ts), or null when nobody has compared it. */
  readonly release: string | null;
  /** Whether the front door's quote shows this image. Of the others no quote was seen: the operator's pin is all there is. */
  readonly frontDoor: boolean;
}

/** Exact cryptographic facts proved by a passing C8s verification. */
export interface VerifiedC8sSessionFacts {
  readonly verifierVersion: string;
  readonly clusterId: string;
  readonly genesisHash: string;
  readonly logCheckpoint: C8sChainFloor;
  readonly attestLbSha256: string;
  readonly caEvidenceSha256: string;
  /** SHA-256 of the front-door serving TLS leaf certificate (64 lowercase hex), bound by quote report_data. */
  readonly servingLeafSha256: string;
  /** SHA-256 of the mesh leaf certificate in `ta_cert_pem` (64 lowercase hex). */
  readonly meshLeafSha256: string;
  /** SHA-256 of the Trust Authority mesh CA certificate (64 lowercase hex). */
  readonly meshCaSha256: string;
  /** SHA-256 of the active route manifest (64 lowercase hex), bound by both chain and quote report_data. */
  readonly routeDigest: string;
  /** SHA-256 of the active allowlist JSON bytes (64 lowercase hex). */
  readonly allowlistSha256: string;
  /** SHA-256 of JCS-canonicalized caller trust anchor set (64 lowercase hex). */
  readonly trustAnchorSetDigest: string;
  readonly frontDoorMode: string;
  readonly frontDoorWorkload: string;
  readonly allowlistVersion: string;
  readonly nodeImageMeasurements: C8sTdxMeasurements;
  /** Every worker image pinned in force, at most `C8S_LIMITS.MAX_NODE_IMAGES`. */
  readonly nodeImages: readonly C8sNodeImageFact[];
  readonly limits: readonly C8sLimitUse[];
  readonly taMeasurements: C8sTdxMeasurements;
  readonly taIssuedAtSecs: number;
  readonly taTcbStatus: string;
  readonly frontDoorTcbStatus: string;
  readonly measuredPoliciesCount: number;
  readonly replayedPolicies: readonly string[];
  readonly leafNotBeforeMs: number;
  readonly leafNotAfterMs: number;
  readonly caNotBeforeMs: number;
  readonly caNotAfterMs: number;
  readonly validFromMs: number;
  readonly validUntilMs: number;
}

export type C8sVerifyResult =
  | { readonly ok: true; readonly facts: VerifiedC8sSessionFacts }
  | { readonly ok: false; readonly code: C8sVerifyFailureCode; readonly detail: string };

/** Internal typed failure caught at public API boundaries and converted to `{ ok: false, code, detail }`. */
export class C8sFail extends Error {
  readonly code: C8sVerifyFailureCode;
  constructor(code: C8sVerifyFailureCode, detail: string) {
    super(detail);
    this.name = "C8sFail";
    this.code = code;
  }
}

export function fail(code: C8sVerifyFailureCode, detail: string): never {
  throw new C8sFail(code, detail);
}
