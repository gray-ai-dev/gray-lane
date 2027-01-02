/**
 * Customer-side verification of one inference receipt against the bytes the customer sent.
 *
 * `@gray/attest` checks the signature, the keyset digest and the event-log shape, and compares the
 * recorded request/response body hashes with bytes the caller observed. This module adds the lane's
 * content claim: the request Gray forwarded is exactly `F(customer bytes, declared appends)`, where
 * `F` is the same `@gray/lane` function the gateway runs, after replaying any `request.modified`
 * events Gray declared. The steps are review.md §3.6's `receipt-5`:
 *
 * 1. no `relay_policy.applied` and no `request.modified` -> `request.forwarded.body_hash` must equal
 *    `request.received.body_hash`; a rewrite with no declaration fails;
 * 2. `relay_policy.applied` -> each appended template's text must hash to its recorded
 *    `text_sha256`, and `verifyForwarded(received, protocol, applied, forwarded_hash)` must hold;
 * 3. one or more `request.modified` events -> every op must be allowed by the published
 *    `gray-lane-rewrites-v1` policy, and `verifyForwardedWithChanges(received, protocol, events,
 *    forwarded_hash, applied)` must hold (Gray's ops in event order, then the appends);
 * 4. a `relay_policy.refused` receipt must not carry `request.forwarded` (the event-log check
 *    enforces this) and the refusal names a module hash and reason code;
 * 5. when the customer kept the raw response bytes, `response.returned.body_hash` must be their
 *    SHA-256, raw SSE framing included.
 *
 * A relay-stack receipt (plan S26, `isStackEventLog`) replaces steps 1–4 with one check per attempt:
 * the forwarded `body_jcs_sha256` must be the SHA-256 of the RFC 8785 form of the customer's bytes
 * after that attempt's `request.modified` ops and then its `relay_stack.appended` texts, in log order
 * (`@gray/lane`'s `replayForwarded`, the replay the main lane uses, hashed as `stackBodyDigest`, the
 * JCS egress uses). Egress accepts a relay's body by value (S18), so the raw `body_hash` is reported,
 * not recomputed. The texts come from the relay's published templates; an attempt whose texts were not
 * supplied is a SKIP, not a pass. The receipt names the attempt that served the answer (S32,
 * `served_attempt`), which the event-log check ties to that attempt's vendor digests; with the raw
 * response bytes, `response.returned`'s `events_sha256` must be the chain over the S19 digests of the
 * events in those bytes, or its `body_sha256` their S19 body digest, and the same value the served
 * attempt's `upstream.response` (a SKIP there for a buffered Codex answer, `codex_terminal_response`,
 * which no digest of the vendor's events determines, and for a stream the client left, `client_left`,
 * a prefix the chain cannot prove). For an answer the client left (1.7.1) the raw `body_hash`, which covers keep-alive
 * comments, is not compared, and response bytes shorter than what the entry queued that do not end the answer by its
 * protocol are `partial` (verdict `partial`), not a failure (`response-end.ts`). When Gray's record of the relay's calls stopped early, the receipt
 * says so (`relay_stack.feed_incomplete`, an attempt left open ending `unrecorded`), and the transcript
 * prints it as the `relay_record` line; such a receipt verifies like any other.
 *
 * The protocol is the receipt's `endpoint` path (`/v1/messages`, `/v1/chat/completions`,
 * `/v1/responses`, or a Gemini model's `/v1beta/models/<model>:generateContent` and
 * `:streamGenerateContent`), or an explicit override. Templates are supplied by id: the receipt deliberately
 * carries digests, not text (review.md §2.5).
 *
 * A receipt of a request that reached the VM through Gray's API (docs/design/one-address.md: `api_version`
 * `aci/1+gray-api` with `arrival: "gray_api"`, both signed) is genuine, and the client's TLS ended at Cloudflare there,
 * not in the VM. Every check runs as for an `aci/1` receipt, and one more, `client_connection`, fails: the client-to-VM
 * leg is not covered. `verdict` is then `not_end_to_end` when that is the only failure (`ok` stays false), so a caller
 * that reads `ok` alone fails closed and one that reads `verdict` can say what was and was not covered.
 *
 * A Gemini receipt is an entry's endpoint route's (docs/design/lane-provider-routes.md section 5): the lane has no
 * rewrite policy and no relay templates for Gemini, so Gray forwards the customer's bytes as they are, and step 1 is
 * the whole content check (a `request.modified` or `relay_policy` event fails it).
 *
 * A receipt of a standard API (docs/design/standard-media-at-entry.md section 2.4: embeddings, rerank, image generations
 * and edits, speech, transcriptions, translations, videos, System One) is an entry's endpoint route's too. Its declared
 * ops name `gray-lane-rewrites-v2`, and the content check is the replay of @gray/lane `replayApiChanges`, the code the
 * entry runs: member ops on a JSON body, or the two form ops (`set_form_field`, `remove_form_field`) on a
 * `multipart/form-data` body. A form is read by the boundary of its own first line (`--`, the boundary, CRLF as the
 * body's first bytes) and by nothing else: the receipt hashes bodies and carries no header, and the received body's
 * hash binds that line. A body that does not begin so (a preamble, a CRLF before the first boundary line) does not
 * replay, and the entry refuses such a form before it sends anything. A file's bytes are covered as every other byte
 * of the body is, by the two body hashes. No relay policy and no relay stack serves these APIs, so such an event
 * fails the receipt. A video job's retrieve and content requests are GETs with an empty body and no op.
 *
 * A text request's ops may name `gray-lane-rewrites-v2` instead of v1: v2 keeps v1's rules for the three text APIs, and
 * the replay is the same under either id. All ops of one receipt name one policy.
 *
 * A translated receipt (`request.translated`, docs/design/lane-provider-routes.md section 10) is an endpoint route's
 * whose request the entry translated onto another text API, Gemini included on either side. It replaces steps 1–3 with
 * the replay of @gray/lane `replayTranslated`, the code the gateway runs: the `request.modified` ops before the event
 * (gray-lane-rewrites-v1, on the customer's body in its API), the translation the event names, then the ops after it
 * (declared in that translation's own policy, on the translated body). The event names its translation by id
 * (`declared_in`): `gray-lane-translation-v2` (signed by default for requests using none of the v3, v4 or v5
 * additions), `gray-lane-translation-v3` (signed for Responses requests carrying top-level `client_metadata` without v4
 * features), `gray-lane-translation-v4` (signed for Gemini requests carrying `role: "model"` `functionResponse`-only
 * turns or Responses requests using `namespace` tools, offline `web_search` with `external_web_access: false`, or
 * function `defer_loading: false`), `gray-lane-translation-v5` (signed for Responses requests carrying a `web_search`
 * that may search the web, Messages requests carrying `context_management`, Gemini requests carrying
 * `functionResponse.parts`, and tool results carrying images sent to a Chat or Gemini upstream),
 * `gray-lane-translation-v6` (signed for standalone Anthropic `output_config.effort` without `thinking` and disabled
 * reasoning on verified non-mandatory GPT-5.4+/5.5/5.6/6.x models), `gray-lane-translation-v7` (signed for Responses
 * freeform `custom` tools, Anthropic adaptive thinking on Claude 4.7+/5.x/Fable/Mythos models, legacy Anthropic
 * placeholder `max_tokens` preservation, Chat leading-system / consecutive-user merging, and mid-turn system folding),
 * `gray-lane-translation-v8` (signed for Anthropic Messages `thinking.display` `"summarized"` / `"omitted"` / `null`,
 * tool `defer_loading` / `eager_input_streaming`, `messages[].role === "system"`, `tool_use.caller`, and `tool_result`
 * `tool_reference` blocks), `gray-lane-translation-v9` (signed for Anthropic Messages `thinking.display: "updates"` and top-level `safeguards`), or
 * `gray-lane-translation-v1` (signed by earlier entries), each replayed with its own frozen rules. A receipt is
 * replayed under the translation it names and no other.
 * The forwarded hash must be that replay's, the event's `from` the
 * API the receipt's endpoint names, its `dropped` the replay's names plus at most the client headers the receipt cannot
 * show (`HEADER_DROPPED`), and every `upstream.verified` must name a provider's own API (`provider_api_not_tee`): Gray
 * translates for endpoint routes only. The answer's translation back is not replayed; `response.returned` hashes the
 * bytes the customer got, as on every endpoint route's receipt.
 */
import { FIDES_CVM_PROTOCOL } from "./fides/types.ts";
import { get, isObject, parsePlain, parseSerde, parseSerdeBytes, type Json, type JsonObject } from "@gray/json";
import {
  ACI_API_VERSION,
  ALGO_ED25519,
  EVENT_ATTEMPT_REFUSED,
  EVENT_ATTEMPT_STARTED,
  EVENT_PEER_FORWARDED,
  EVENT_RELAY_POLICY_APPLIED,
  EVENT_RELAY_POLICY_REFUSED,
  EVENT_RELAY_STACK_APPENDED,
  EVENT_RELAY_STACK_APPENDED_TEXTS,
  EVENT_RELAY_STACK_CHANGED,
  EVENT_RELAY_STACK_CHANGES_OVERFLOW,
  EVENT_RELAY_STACK_FEED_INCOMPLETE,
  EVENT_RELAY_STACK_MODEL,
  EVENT_REQUEST_CONTINUATION_EXPANDED,
  EVENT_REQUEST_DIALECT,
  EVENT_REQUEST_FORWARDED,
  EVENT_REQUEST_MODIFIED,
  EVENT_REQUEST_RECEIVED,
  EVENT_REQUEST_TRANSLATED,
  EVENT_RESPONSE_RETURNED,
  STACK_RESPONSE_REWRITE_POLICIES,
  STACK_RESPONSE_REWRITE_POLICY_ID_FORM,
  EVENT_UPSTREAM_RESPONSE,
  EVENT_UPSTREAM_VERIFIED,
  KNOWN_EVENT_TYPES,
  PRICE_OVERFLOW_DISCLOSURE_REASONS,
  RECEIPT_API_VERSION_GRAY_API,
  RECEIPT_ARRIVAL_GRAY_API,
  RELAY_POLICY_REASON_CODES,
  STACK_CHECK_REFUSAL_CODES,
  STACK_DIAL_REFUSAL_CODES,
  STACK_TLS_HELLOS,
  TRANSLATION_POLICIES,
  StackEventsChain,
  adoptKeyset,
  bodyHash,
  checkEventLog,
  ed25519VerifyHex,
  eventType,
  findEvent,
  findEvents,
  isDigestField,
  isFormOp,
  isJcsValue,
  isPriceOverflowDisclosureReason,
  isStackEventLog,
  lowerHexBytes,
  parseReceipt,
  receiptSigningInput,
  relayPolicyAppliedSchema,
  relayStackAppendedSchema,
  relayStackAppendedTextsSchema,
  relayStackChangedSchema,
  relayStackChangesOverflowSchema,
  relayStackModelSchema,
  requestContinuationExpandedSchema,
  requestDialectSchema,
  requestModifiedSchema,
  requestTranslatedSchema,
  sealKeyset,
  sha256BareHex,
  utf8Bytes,
  verifyReceipt,
  type KeyedPublicKey,
  type ReceiptDocument,
  type ReceiptPriceGuard,
  type RelayAppend,
  type RelayAppendedText,
  type RelayStackChanges,
  type RelayStackChangesOverflow,
  type RelayStackModel,
  type RequestModifiedEvent,
  type SealedKeyset,
  type StackTlsHello,
  type TranslatedApi,
  type UpstreamDialect,
  type WorkloadKeyset,
} from "@gray/attest";
import {
  isBedrockRuntimeHost,
  GRAY_LANE_REWRITES_V1,
  GRAY_LANE_REWRITES_V1_ID,
  GRAY_LANE_REWRITES_V2,
  GRAY_LANE_REWRITES_V2_ID,
  GRAY_LANE_REWRITES_V3_ID,
  GRAY_LANE_REWRITES_V4_ID,
  GRAY_LANE_REWRITES_V5_ID,
  GRAY_LANE_TRANSLATION_V10_ID,
  HEADER_DROPPED,
  StackEventDigester,
  TRANSLATED_CACHE_SALT_PATH,
  dialectEncoder,
  formBodyBoundary,
  isLaneProtocol,
  isPositionForProtocol,
  isRewriteApi,
  replayApiChanges,
  replayTranslated,
  rewriteRuleFor,
  ruleAllowsValue,
  stackBodyDigest,
  textPolicyOf,
  translationPolicyById,
  stackVendorBodyDigest,
  stackVendorEventsSha256,
  textSha256Hex,
  type AppliedAppend,
  type LaneProtocol,
  type LaneResponseRewrite,
  type LaneRewritePolicy,
  type RewriteApi,
} from "@gray/lane";
import {
  replayForwarded,
  verifyForwarded,
  verifyForwardedWithChanges,
} from "@gray/lane/receipt";
import {
  ATTESTED_SESSIONS_PER_RECEIPT_MAX,
  SESSION_ID_PATTERN,
  verifyAttestedSessionBytes,
  earlierAnchorText,
  verifyAttestedUpstreamSession,
  type VerifiedAttestedUpstream,
  type VerifiedFidesUpstream,
} from "./c8s/session.ts";
import type { QuoteVerifier } from "./attestation.ts";
import type { FidesUpstreamAnchor } from "./fides/anchor.ts";
import { parseFidesEvidenceBundle, verifyFidesSessionEvidence } from "./fides/evidence-record.ts";
import { FIDES_SESSION_VERSION } from "./fides/session.ts";
import { applyRelayChanges } from "./relay-patch.ts";
import type { AttestedUpstreamAnchor } from "./release-list.ts";
import { isWholeJsonBody, readStreamEnd } from "./response-end.ts";
import { PACKAGE_VERSION } from "./version.ts";

/** A registered template's text, looked up by the id the receipt names. */
export interface TemplateText {
  readonly template_id: string;
  readonly text: string;
}

/**
 * `expired`: only `verifyPeerReceipts`'s `peer:<n>:fetch`, for a record the entry no longer holds because the outer
 * receipt is past the entry's retention (`PEER_RECORD_RETENTION_BOUND_SECONDS`). Not a pass, and not a failed check.
 * `partial`: a partial answer (`client_left`), truncated provider edits without an overflow commitment, or a missing
 * mandatory transparency check on a release carrying `receipt_events: ["relay_stack_v2"]`. Not a pass, and not a failed check.
 * `unsupported`: a genuinely signed receipt that uses a receipt version, translation policy, rewrite policy, refusal
 * code, price_guard reason, or event kind this verifier does not know. Not a pass, and not a failed check; any
 * cryptographic or content failure beats it.
 */
export type ReceiptCheckStatus = "pass" | "fail" | "skip" | "expired" | "partial" | "unsupported";

export interface ReceiptCheck {
  readonly id: string;
  readonly status: ReceiptCheckStatus;
  readonly detail: string;
  /**
   * 1.26.0: on every `partial` line, why it leaves the answer PARTIAL (`partialReasonOfChecks` merges them). The verdict
   * comes from the lines' status; this field is what names the reason, so rewording a line cannot lose it.
   */
  readonly partialReason?: PartialReason;
}

export type FetchAttestedSessionResult =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false; readonly reason: string; readonly retryable?: boolean };

export type AttestedSessionFetcher = (sessionId: string) => Promise<FetchAttestedSessionResult>;

/**
 * 1.26.0: what an entry kept of a `fides-cvm/v1` verification (a `fides-evidence-bundle/1` text), fetched for one
 * session. `not_kept`: the entry kept it once but no longer does (past its retention); `not_served`: the entry keeps it
 * but does not give it out; any other reason is a failure to read it.
 */
export type FidesEvidenceFetcher = (sessionId: string) => Promise<FetchAttestedSessionResult>;

export interface VerifyResponseReceiptOptions {
  /** The exact request body the customer sent. */
  readonly receivedBody: Uint8Array;
  /** The texts of the templates the receipt may name; a missing id fails the check. */
  readonly templates: readonly TemplateText[];
  /** The keyset established by an attestation report (sealed preferred: its digest is checked). */
  readonly keyset: WorkloadKeyset | SealedKeyset;
  /** The keyset's ACI digest, when the caller knows it independently of the keyset object. */
  readonly expectedKeysetDigest?: string;
  /** The raw response bytes the customer received, SSE framing included, when kept. */
  readonly responseBytes?: Uint8Array;
  /**
   * For a peer-routed SSE inner receipt: the entry may inject `: keep-alive\n\n` SSE comments
   * into the customer's stream while the stack VM's inner `response.returned.body_hash` hashes
   * the bytes without entry keep-alives (L6). When true and `response.returned` carries
   * `events_sha256`, skip the raw `body_hash` check in `verifyReceipt` while still verifying
   * `response_events_sha256` and `response_served_attempt` (including declared `rewrites`) against
   * `responseBytes`. Non-stream inner receipts (`body_sha256`) still verify raw `body_hash`.
   */
  readonly allowKeepAliveComments?: boolean;
  /** Override the protocol the receipt's endpoint implies. */
  readonly protocol?: ReceiptProtocol;
  /**
   * S52/S55: the relay image of the attested lane (`AttestationVerification.stackBoot`'s sealed image), or
   * null for a default-layout lane. Given, the receipt's `relay_image` must be exactly it (a stack lane's
   * receipt names its boot's image, a default lane's names none); absent, the member is not checked.
   */
  readonly expectedRelayImage?: string | null;
  /**
   * Optional expanded request body plaintext when the entry applied zero-retention continuation expansion
   * (`request.continuation_expanded`). When given, its SHA-256 must match `expanded_body_sha256` and
   * post-expansion rewrites are replayed against it.
   */
  readonly expandedBody?: Uint8Array;
  /**
   * When an outer attested entry applied zero-retention continuation expansion before forwarding the body
   * over a peer hop, the inner receipt's `request.received` commits to that expanded body (optionally after
   * `peer.forwarded.modified` ops) instead of raw `receivedBody`.
   */
  readonly outerContinuationExpanded?: {
    readonly expandedBodySha256: string;
    readonly modified?: readonly RequestModifiedEvent[];
  };
  /**
   * 1.10.0: enforce stack receipt transparency checks based on the attested release's explicit
   * `receipt_events: ["relay_stack_v2"]` marker (`releaseRequiresStackTransparency`). When true, an
   * overflowed `relay_stack.changed` without `relay_stack.changes_overflow` or a forwarded attempt
   * missing `relay_stack.model` or required template text produces a `partial` verdict (exit 5) with
   * `partialReason` instead of a silent skip.
   */
  readonly requireStackTransparency?: boolean;
  /**
   * 1.13.0: the `receipt_events` markers of the attested release whose VM signed this receipt (a stack VM's inner
   * receipt, `verifyPeerReceipts`). A response rewrite policy this verifier does not know is UNSUPPORTED ("update
   * gray-lane-verify") only when that release publishes its id here; otherwise the receipt FAILs, so a receipt cannot
   * turn an answer it cannot tie into UNSUPPORTED by naming a policy no release published. Absent: none published.
   */
  readonly publishedReceiptEvents?: readonly string[];
  /** Signed attested-upstream trust anchors from the release list, used to verify `upstream.verified` sessions. */
  readonly attestedUpstreams?: readonly AttestedUpstreamAnchor[];
  /** Pre-supplied canonical `c8s-session/1` JSON documents keyed by 64-hex `session_id`. */
  readonly attestedSessions?: ReadonlyMap<string, string> | Readonly<Record<string, string>>;
  /** Optional lazy fetcher for canonical `c8s-session/1` JSON documents absent from `attestedSessions`. */
  readonly fetchAttestedSession?: AttestedSessionFetcher;
  /** 1.26.0: `fides-evidence-bundle/1` texts by `fides-session/1` session id, checked with `verifyFidesSessionEvidence`. */
  readonly fidesEvidence?: ReadonlyMap<string, string> | Readonly<Record<string, string>>;
  /** 1.26.0: fetches the bundle of a session absent from `fidesEvidence`. */
  readonly fetchFidesEvidence?: FidesEvidenceFetcher;
  /**
   * 1.26.0: a DCAP quote verifier over the Intel collateral an entry kept, at a given time (in Node,
   * `collateralQuoteVerifier`). Without it a fides session's evidence is not checked and its line stays PARTIAL.
   */
  readonly fidesQuoteVerifierFor?: (collateral: Json, nowSecs: number) => QuoteVerifier;
}

/** What a `request.continuation_expanded` event records for a zero-retention continuation turn. */
export interface ReceiptContinuationExpanded {
  readonly mode: "zero_retention";
  readonly previous_response_id_expanded: boolean;
  readonly item_references_expanded: bigint;
  readonly include_encrypted_reasoning_added: boolean;
  readonly expanded_body_sha256: string;
}

export interface AppendedTextRecord {
  readonly template_id: string;
  readonly position: string;
  readonly text_sha256: string;
}

/** The check that fails for a receipt of a request that arrived through Gray's API, and only for it. */
export const CLIENT_CONNECTION_CHECK = "client_connection";

/**
 * `pass`: every check passed. `not_end_to_end`: the receipt is valid and every check but `client_connection` passed:
 * the request arrived through Gray's API, so the client's connection did not end in the attested VM. `partial`:
 * no check but `client_connection` failed, and no unsupported feature appeared, and a partial response or missing/truncated
 * stack transparency check occurred. `unsupported`: the signature and keyset digest verified, no other check failed,
 * and the receipt uses a receipt version, translation policy, rewrite policy, refusal code, price_guard reason, or
 * event kind this verifier does not know.
 * `fail`: any other. Precedence: `fail` > `unsupported` > `partial` > `not_end_to_end` > `pass`.
 */
export type ResponseReceiptVerdict = "pass" | "not_end_to_end" | "partial" | "unsupported" | "fail";

/** The verdict of a list of checks (`ResponseReceiptVerdict`). */
export function receiptVerdictOf(checks: readonly ReceiptCheck[]): ResponseReceiptVerdict {
  const failed = checks.filter((check) => check.status === "fail");
  if (failed.some((check) => check.id !== CLIENT_CONNECTION_CHECK)) return "fail";
  if (checks.some((check) => check.status === "unsupported")) return "unsupported";
  if (checks.some((check) => check.status === "partial")) return "partial";
  return failed.length === 0 ? "pass" : "not_end_to_end";
}

/**
 * Why a receipt verdict is `partial` (exit code 5):
 * - `client_response_short`: the client left mid-answer (`served_as: client_left`) with fewer bytes than queued;
 * - `relay_changes_truncated`: `relay_stack.changed` omitted values or dropped entries without a verifiable
 *   `relay_stack.changes_overflow` commitment;
 * - `mandatory_check_missing`: a mandatory check for an attested release with `receipt_events: ["relay_stack_v2"]`
 *   (such as `relay_stack.model` or an appended template's text) was absent so full replay could not complete;
 * - `peer_receipt_withheld`: the entry answered that it withholds an attempt's record, so that attempt was not checked;
 * - `upstream_checked_by_entry`: a `fides-cvm/v1` session matched the release list, but the machine's measurements,
 *   TLS key and GPUs against the owner-signed allowlist were checked by the entry, not by this verifier, which holds
 *   the allowlist's digest and not its text.
 */
export type PartialReason =
  | "client_response_short"
  | "mandatory_check_missing"
  | "relay_changes_truncated"
  | "peer_receipt_withheld"
  | "upstream_checked_by_entry";

/**
 * What the response bytes of a `partial` verdict were (1.7.1): the receipt says the client left
 * (`served_as: client_left`, attempt `served_attempt`), and the bytes held, `bytes_received` long and holding
 * `events_received` events (null for a buffered answer), do not end the answer and do not reproduce the digest of what
 * the entry queued.
 */
export interface PartialResponse {
  readonly served_as: "client_left";
  readonly served_attempt: string;
  readonly bytes_received: number;
  readonly events_received: number | null;
}

export interface ResponseReceiptVerification {
  /** Every check passed; false for a receipt of a request that arrived through Gray's API (see `verdict`). */
  readonly ok: boolean;
  readonly verdict: ResponseReceiptVerdict;
  readonly checks: readonly ReceiptCheck[];
  readonly receiptId: string | null;
  readonly keysetDigest: string | null;
  readonly receivedBodyHash: string | null;
  readonly forwardedBodyHash: string | null;
  readonly responseBodyHash: string | null;
  readonly protocol: ReceiptProtocol | null;
  readonly relayPolicy: "applied" | "refused" | "absent";
  readonly appended: readonly AppendedTextRecord[];
  /** Gray's declared `request.modified` events, in log order (a v1 receipt; a stack receipt has them per attempt). */
  readonly modified: readonly RequestModifiedEvent[];
  /** The relay-stack view of a stack receipt (S26), or null for a v1 receipt. */
  readonly stack: StackReceiptSummary | null;
  /** S52: the receipt's `relay_image` (the stack boot's relay image), or null when it names none. */
  readonly relayImage: string | null;
  /** The receipt's `arrival` (`gray_api`: the request reached the VM through Gray's API), or null when it names none. */
  readonly arrival: string | null;
  /**
   * The translation the receipt names (`request.translated`): Gray sent the request to the provider on another text API
   * than the customer's. Null for a receipt that names none.
   */
  readonly translation: ReceiptTranslation | null;
  /**
   * The dialect the receipt names (`request.dialect`): Gray sent the request to the provider's API in its own dialect
   * (an Amazon Bedrock Converse body), encoded from the Responses body by the frozen encoder it names. Null for a
   * receipt that names none.
   */
  readonly dialect: ReceiptDialect | null;
  /**
   * Zero-retention continuation expansion (`request.continuation_expanded`) applied inside the attested entry TEE.
   * Null when the receipt carries no such event.
   */
  readonly continuationExpanded: ReceiptContinuationExpanded | null;
  /** The response bytes were shorter than what the entry queued for a client that left (verdict `partial`), or null. */
  readonly partialResponse: PartialResponse | null;
  /** Non-null iff `verdict === "partial"`: distinguishes short client reads from missing/truncated stack checks. */
  readonly partialReason: PartialReason | null;
  /** Verified attested-upstream sessions cited by `upstream.verified` (`result: "verified"`), or `[]` when absent or on failure. */
  readonly attestedUpstreams: readonly VerifiedAttestedUpstream[];
  /** Signed top-level `price_guard` disclosure (`reason`, `multiple_bps`), or null when absent or on verification failure. */
  readonly priceGuard: ReceiptPriceGuard | null;
}

/** What a translated receipt's `request.translated` says, as the receipt records it (the checks say whether it replays). */
export interface ReceiptTranslation {
  /** The API the customer sent the request on. */
  readonly from: TranslatedApi;
  /** The API Gray sent it to the provider on. */
  readonly to: TranslatedApi;
  /** The customer's fields the translated request does not carry, by name, sorted. */
  readonly dropped: readonly string[];
  /** The output cap Gray wrote into the translated body, or null when it wrote none. */
  readonly output_cap: bigint | null;
}

/** What a dialect receipt's `request.dialect` says, as the receipt records it (the checks say whether it replays). */
export interface ReceiptDialect {
  readonly dialect: UpstreamDialect;
  readonly declared_in: string;
  /** The customer's fields the encoded request does not carry, by name, sorted. */
  readonly dropped: readonly string[];
  /** The salted commitment to the route's upstream model (@gray/lane `bedrockModelCommitment`); the receipt names no ARN. */
  readonly upstream_model_commitment: string;
}

/** One upstream attempt of a relay-stack receipt, as the receipt records it. */
export interface StackAttemptRecord {
  /** The attempt number (1, 2, …), as decimal text. The receipt names no relay account or proxy. */
  readonly n: string;
  /** `answered`: a vendor response head; `no_response`: forwarded, no head; `refused`: egress refused it. */
  readonly outcome: "answered" | "no_response" | "refused";
  readonly refused_code: string | null;
  /** The header a `stack_header_refused` or `stack_identity_mismatch` names (its name only), or null. */
  readonly refused_header: string | null;
  readonly status: string | null;
  readonly end_reason: string | null;
  /** The vendor-side digests of the attempt's answer (`upstream.response`), when egress had them. */
  readonly upstream_events_sha256: string | null;
  readonly upstream_body_sha256: string | null;
  /** `request.forwarded.body_hash` (the relay's bytes), or null when egress refused before accepting the call. */
  readonly forwarded_body_hash: string | null;
  /** `request.forwarded.body_jcs_sha256`, the digest the customer recomputes. */
  readonly forwarded_body_jcs_sha256: string | null;
  readonly modified: readonly RequestModifiedEvent[];
  readonly appended: readonly RelayAppend[];
  /**
   * The relay's own changes to the request in this attempt (`relay_stack.changed`,
   * docs/relay-request-changes.md), or null when it forwarded the request as Gray declared it.
   */
  readonly changed: RelayStackChanges | null;
  /**
   * Overflow accounting and canonical SHA-256 commitments (`relay_stack.changes_overflow`) when `changed`
   * omitted values or dropped entries, or null when absent.
   */
  readonly changes_overflow: RelayStackChangesOverflow | null;
  /** Egress-verified requested and upstream model names (`relay_stack.model`), or null when absent. */
  readonly model: RelayStackModel | null;
  /**
   * `request.forwarded.tls_hello`: `relay` when the TLS handshake with the vendor had the shape the relay's software
   * showed the egress (a call made in a vendor tunnel), null when it was the egress's own.
   */
  readonly tls_hello: StackTlsHello | null;
}

/** What a stack receipt's `response.returned` says the client got. */
export interface StackReceiptSummary {
  readonly attempts: readonly StackAttemptRecord[];
  readonly status: string | null;
  readonly events_sha256: string | null;
  readonly body_sha256: string | null;
  readonly dropped: readonly { readonly seq: string; readonly kind: string }[];
  readonly replaced_error: boolean | null;
  /** The attempt whose events, body or vendor error the client got (S32), or null for Gray's own error only. */
  readonly served_attempt: string | null;
  readonly served_as: string | null;
  /**
   * Gray's declared changes to the served attempt's answer (`response.returned.rewrites`, gray-lane-response-rewrites-v1):
   * each event's seq (null for a body), the op and its path. Empty when the client got the vendor's answer as it was.
   */
  readonly rewrites: readonly { readonly seq: string | null; readonly op: string; readonly path: string }[];
  /**
   * Why Gray's record of the relay's calls stopped before egress's end (`relay_stack.feed_incomplete`):
   * `record_refused` or `feed_ended`; null when the record is whole.
   */
  readonly feed_incomplete: string | null;
  /** Deduplicated appended template preimages embedded in `relay_stack.appended_texts` (empty when absent). */
  readonly appended_texts: readonly RelayAppendedText[];
  /** Count of appended template texts omitted past the `relay_stack.appended_texts` byte/item budget (0n when absent). */
  readonly appended_texts_omitted: bigint;
}

/** A standard API the entry serves on a provider's own API (docs/design/standard-media-at-entry.md section 2.1). */
export type StandardApi = Exclude<RewriteApi, LaneProtocol | "gemini">;

/**
 * A protocol a lane receipt may name: the lane relays' three; Gemini's generation API, which the entry serves on
 * endpoint routes only (docs/design/lane-provider-routes.md sections 2 and 7); and the standard APIs, endpoint routes
 * only as well.
 */
export type ReceiptProtocol = LaneProtocol | "gemini" | StandardApi;

/** The standard APIs' paths (@gray/protocol `endpointPath`). */
const STANDARD_API_PATHS: readonly (readonly [string, StandardApi])[] = [
  ["/v1/embeddings", "open_ai_embeddings"],
  ["/v1/rerank", "rerank"],
  ["/v1/images/generations", "open_ai_image_generations"],
  ["/v1/images/edits", "open_ai_image_edits"],
  ["/v1/audio/speech", "open_ai_speech"],
  ["/v1/audio/transcriptions", "open_ai_transcriptions"],
  ["/v1/audio/translations", "open_ai_translations"],
  ["/v1/videos", "open_ai_videos"],
  ["/v1/systemone", "system_one"],
];

/** A video job's retrieve and content paths: `/v1/videos/<id>` and `/v1/videos/<id>/content`, the id in the standard's clause 11.10 grammar. */
const VIDEO_JOB_PATH = /\/v1\/videos\/(?!\.{1,2}(?:\/|$))[A-Za-z0-9_.:-]{1,256}(?:\/content)?$/;

/**
 * A Gemini path as the gateway serves it (`servedProtocol`, `countTokensProtocol`): `/v1beta/models/<model>` or,
 * without the `models` segment, `/v1beta/<org>/<model>`, then `:generateContent`, `:streamGenerateContent` or
 * `:countTokens`. A model id may hold a '/'.
 */
const GEMINI_PATH = /\/v1beta\/(?:models\/[^:]+|[^:/]+\/[^:]+):(?:generateContent|streamGenerateContent|countTokens)$/;

/** The protocol an ACI receipt's `endpoint` path implies, or null for an endpoint this lane does not serve. */
export function protocolForEndpoint(endpoint: string): ReceiptProtocol | null {
  const path = endpoint.split(/[?#]/, 1)[0] ?? "";
  if (path.endsWith("/v1/messages") || path.endsWith("/v1/messages/count_tokens")) return "anthropic_messages";
  if (path.endsWith("/v1/chat/completions")) return "open_ai_chat";
  if (path.endsWith("/v1/responses")) return "open_ai_responses";
  if (GEMINI_PATH.test(path)) return "gemini";
  const standard = STANDARD_API_PATHS.find(([suffix]) => path.endsWith(suffix));
  if (standard !== undefined) return standard[1];
  if (VIDEO_JOB_PATH.test(path)) return "open_ai_videos";
  return null;
}

/**
 * Verify a served receipt from the text the customer received, through `@gray/json`'s serde reader
 * (the exact reader `@gray/attest`'s `parseReceiptText` uses: integers stay `bigint`). This is the
 * entry point the CLI uses so that receipts with an unknown future `api_version` and changed fields
 * still reach signature and keyset verification before classifying as `unsupported` vs `fail`.
 */
export async function verifyResponseReceiptText(text: string, options: VerifyResponseReceiptOptions): Promise<ResponseReceiptVerification> {
  const parseFail = (message: string): ResponseReceiptVerification => ({
    ok: false,
    verdict: "fail",
    checks: [fail("receipt_parse", message)],
    receiptId: null,
    keysetDigest: null,
    receivedBodyHash: null,
    forwardedBodyHash: null,
    responseBodyHash: null,
    protocol: null,
    relayPolicy: "absent",
    appended: [],
    modified: [],
    stack: null,
    relayImage: null,
    arrival: null,
    translation: null,
    dialect: null,
    continuationExpanded: null,
    partialResponse: null,
    partialReason: null,
    attestedUpstreams: [],
    priceGuard: null,
  });
  if (typeof text !== "string") return parseFail("not JSON text: the served value is not a string");
  let value: Json;
  try {
    value = parseSerde(text);
  } catch (error) {
    return parseFail(`not JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  return verifyResponseReceipt(value, options);
}

/**
 * Verify one served receipt against the customer's own request bytes.
 *
 * It never throws on a bad receipt: every problem is a failed check, so a caller can print all of
 * them. It does throw only for a caller error it cannot interpret (a malformed template list is
 * reported as a check, not thrown).
 */
export async function verifyResponseReceipt(receipt: Json, options: VerifyResponseReceiptOptions): Promise<ResponseReceiptVerification> {
  const checks: ReceiptCheck[] = [];
  const supplied = sealedKeyset(options.keyset);
  const state = {
    receiptId: null as string | null,
    keysetDigest: null as string | null,
    receivedBodyHash: null as string | null,
    forwardedBodyHash: null as string | null,
    responseBodyHash: null as string | null,
    protocol: null as ReceiptProtocol | null,
    relayPolicy: "absent" as ResponseReceiptVerification["relayPolicy"],
    appended: [] as AppendedTextRecord[],
    modified: [] as RequestModifiedEvent[],
    stack: null as StackReceiptSummary | null,
    relayImage: null as string | null,
    arrival: null as string | null,
    translation: null as ReceiptTranslation | null,
    dialect: null as ReceiptDialect | null,
    continuationExpanded: null as ReceiptContinuationExpanded | null,
    partialResponse: null as PartialResponse | null,
    partialReason: null as PartialReason | null,
    attestedUpstreams: [] as VerifiedAttestedUpstream[],
    priceGuard: null as ReceiptPriceGuard | null,
  };
  const result = (): ResponseReceiptVerification => {
    const verdict = receiptVerdictOf(checks);
    const ok = checks.every((check) => check.status !== "fail" && check.status !== "partial" && check.status !== "unsupported");
    return {
      ok,
      verdict,
      checks,
      ...state,
      partialReason: verdict === "partial" ? state.partialReason : null,
      attestedUpstreams: verdict !== "fail" && verdict !== "unsupported" ? state.attestedUpstreams : [],
      priceGuard: verdict !== "fail" && verdict !== "unsupported" ? state.priceGuard : null,
    };
  };

  // F-01: only a document that canonicalizes under the ACI subset may be checked. `verifyReceipt`
  // reports a non-canonicalizable value as `invalid_document` but still returns the parsed document,
  // so a caller that only looked at signature problems could call a float in an unknown member a
  // "signature pass". Refuse it before any check, and never report a signature pass for it.
  if (!isJcsValue(receipt)) {
    checks.push(fail("receipt_parse", "the receipt is not an ACI canonicalizable JSON document (floats and integers outside i64/u64 are refused)"));
    checks.push(fail("receipt_signature", "not checked: the document is not canonical"));
    return result();
  }

  if (!supplied.ok) {
    checks.push(fail("keyset", supplied.message));
    checks.push(skip("receipt_signature", "not checked: the supplied keyset is not usable"));
    return result();
  }
  const sealed = supplied.sealed;

  // F-02: when the caller knows the keyset digest independently (from attestation), the supplied
  // keyset object must hash to exactly that digest. Otherwise an unrelated key could sign a receipt
  // naming the genuine digest while the receipt key is looked up in the unrelated keyset.
  const expectedDigest = options.expectedKeysetDigest;
  if (expectedDigest !== undefined) {
    if (!isDigestField(expectedDigest)) {
      checks.push(fail("keyset_digest", "expectedKeysetDigest is not sha256: plus 32 bytes of lower-case hex"));
      checks.push(skip("receipt_signature", "not checked: the expected keyset digest is malformed"));
      return result();
    }
    if (expectedDigest !== sealed.digest) {
      checks.push(fail("keyset_digest", `the supplied keyset hashes to ${sealed.digest}, the expected keyset is ${expectedDigest}`));
      checks.push(skip("receipt_signature", "not checked: the supplied keyset is not the expected keyset"));
      return result();
    }
  }
  const keysetDigest = expectedDigest ?? sealed.digest;

  const returnedEvent = isObject(receipt) && Array.isArray(get(receipt, "event_log"))
    ? findEvent(get(receipt, "event_log") as readonly Json[], EVENT_RESPONSE_RETURNED)
    : undefined;
  // 1.7.1: an answer the client left (`served_as: client_left`, not replaced) in a stack receipt whose response digest
  // `stackChecks` compares. `body_hash` is every byte the entry queued, keep-alive comments included, and a client that
  // left holds fewer, so the raw hash is not compared here (it would fail the receipt before the digest is read);
  // `events_sha256` or `body_sha256` is compared in its place, and a mismatch there is a failure or `partial`.
  const clientLeft = clientLeftStackAnswer(receipt, returnedEvent, options.protocol);
  const checkRawResponseBody =
    options.responseBytes !== undefined &&
    !clientLeft &&
    !(options.allowKeepAliveComments === true && typeof get(returnedEvent, "events_sha256") === "string");
  const unknownPriceGuardReason = detectUnknownPriceGuardReason(receipt);
  const verifyExpect = {
    workloadKeysetDigest: keysetDigest,
    ...(options.outerContinuationExpanded === undefined ? { requestBody: options.receivedBody } : {}),
    ...(checkRawResponseBody ? { responseBody: options.responseBytes } : {}),
  };
  const verification = unknownPriceGuardReason !== null && isObject(receipt)
    ? await verifyReceiptWithUnknownPriceGuard(receipt, sealed.keyset.receipt_signing_keys, verifyExpect)
    : await verifyReceipt(receipt, sealed.keyset.receipt_signing_keys, verifyExpect);
  const document = verification.document;
  if (document === null) {
    // A receipt with a future `api_version` (e.g. `aci/2`) whose schema changed fails `parseReceipt`
    // before `verifyReceipt` checks its signature. Verify the JCS signature and keyset digest directly
    // so genuinely signed future versions return `unsupported` while forged/mismatched ones still FAIL.
    const unknownEnvelope = await checkUnknownVersionEnvelope(receipt, sealed, keysetDigest);
    if (unknownEnvelope !== null) {
      state.receiptId = unknownEnvelope.receiptId;
      state.keysetDigest = unknownEnvelope.keysetDigest;
      checks.push(...unknownEnvelope.checks);
      return result();
    }
    checks.push(...receiptChecks(verification, null, options, checkRawResponseBody, null));
    return result();
  }
  state.receiptId = document.receipt_id;
  state.keysetDigest = document.workload_keyset_digest;
  state.receivedBodyHash = bodyHashOf(document, EVENT_REQUEST_RECEIVED);
  state.forwardedBodyHash = bodyHashOf(document, EVENT_REQUEST_FORWARDED);
  state.responseBodyHash = bodyHashOf(document, EVENT_RESPONSE_RETURNED);
  state.relayImage = document.relay_image;
  state.arrival = document.arrival ?? null;
  state.priceGuard = unknownPriceGuardReason !== null ? null : (document.price_guard ?? null);
  const implied = protocolForEndpoint(document.endpoint);
  state.protocol = options.protocol ?? implied;

  const has = (code: string): boolean => verification.problems.some((problem) => problem.code === code);
  const cryptoOk =
    !has("invalid_document") &&
    !has("keyset_digest_mismatch") &&
    !has("unknown_receipt_key") &&
    !has("unsupported_signature_algo") &&
    !has("bad_signature");
  // Unknown receipt version (e.g. `aci/2`) with verified signature and keyset digest: return UNSUPPORTED
  // without running v1 event/body checks that do not apply to a future format. Forged signatures and wrong
  // keyset digests fall through to `receiptChecks` and FAIL.
  if (
    cryptoOk &&
    document.api_version !== ACI_API_VERSION &&
    document.api_version !== RECEIPT_API_VERSION_GRAY_API &&
    UNKNOWN_VERSION_FORM.test(document.api_version)
  ) {
    checks.push(unsupportedCheck("receipt_version", `receipt version ${cleanToken(document.api_version)}`));
    checks.push(pass("keyset_digest", document.workload_keyset_digest));
    checks.push(pass("receipt_signature", document.key_id));
    return result();
  }

  const eventCompat = cryptoOk ? detectUnsupportedEvents(document.event_log, new Set(options.publishedReceiptEvents ?? [])) : null;
  checks.push(...receiptChecks(verification, document, options, checkRawResponseBody, eventCompat));
  if (clientLeft && options.responseBytes !== undefined) checks.push(clientLeftRawCheck(options.responseBytes, state.responseBodyHash));

  if (checks.some((check) => check.status === "unsupported")) {
    if (unknownPriceGuardReason !== null && cryptoOk && !checks.some((check) => check.status === "fail" && check.id !== CLIENT_CONNECTION_CHECK)) {
      checks.push(unsupportedCheck("price_guard", `price_guard reason ${cleanToken(unknownPriceGuardReason)}`));
    }
    if (options.expectedRelayImage !== undefined) checks.push(relayImageCheck(document.relay_image, options.expectedRelayImage));
    return result();
  }
  if (eventCompat !== null && eventCompat.malformedUnknown !== null) return result();

  // Content checks are meaningful only once every cryptographic check passed: a tampered event log
  // or a document that did not canonicalize could otherwise make a plausible-looking append list
  // pass a check it should fail (F-01).
  if (!verification.ok) return result();

  if (unknownPriceGuardReason !== null) {
    checks.push(unsupportedCheck("price_guard", `price_guard reason ${cleanToken(unknownPriceGuardReason)}`));
  } else if (document.price_guard !== undefined) {
    checks.push(
      pass(
        "price_guard",
        `${document.price_guard.reason} (${(Number(document.price_guard.multiple_bps) / 10_000).toFixed(2)}x)`,
      ),
    );
  }

  state.attestedUpstreams = await verifyAttestedUpstreamsInReceipt({
    events: document.event_log,
    servedAt: document.served_at,
    options,
    checks,
  });
  const unmet = requiredUpstreamUnmet(document.event_log);
  if (unmet !== null) checks.push(unmet);
  // A fides session whose machine this verifier could not check again from the entry's evidence leaves the answer PARTIAL:
  // its line says so in its field, whatever its words.
  state.partialReason = mergePartialReason(state.partialReason, partialReasonOfChecks(checks));

  if (state.protocol === null) {
    checks.push(fail("protocol", `the receipt endpoint ${JSON.stringify(document.endpoint)} is not a lane protocol`));
    return result();
  }
  const translatedAt = document.event_log.findIndex((event) => eventType(event) === EVENT_REQUEST_TRANSLATED);
  const expandedRaw = findEvent(document.event_log, EVENT_REQUEST_CONTINUATION_EXPANDED);
  let continuationExpanded: ReceiptContinuationExpanded | null = null;
  if (expandedRaw !== undefined) {
    const checkedExpanded = checkContinuationExpandedEvent(expandedRaw, state.protocol, options.receivedBody, options.expandedBody);
    checks.push(checkedExpanded.check);
    if (!checkedExpanded.ok) return result();
    continuationExpanded = checkedExpanded.event;
    state.continuationExpanded = checkedExpanded.event;
  }
  // A request the entry translated onto another text API, Gemini included on either side. The event-log check held the
  // event to once, in a single-forward log, between request.received and request.forwarded, with no relay policy.
  if (translatedAt >= 0) {
    checks.push(pass("protocol", state.protocol));
    if (options.expectedRelayImage !== undefined) checks.push(relayImageCheck(document.relay_image, options.expectedRelayImage));
    translationChecks({ document, at: translatedAt, protocol: state.protocol, forwardedHash: state.forwardedBodyHash, continuationExpanded, options, checks, state, attested: state.attestedUpstreams });
    return result();
  }
  // A request the entry sent in its endpoint's own dialect (an Amazon Bedrock Converse body). The event-log check held
  // the event to once, in a single-forward log, after every request.modified and before request.forwarded, with no
  // relay policy and no translation.
  const dialectAt = document.event_log.findIndex((event) => eventType(event) === EVENT_REQUEST_DIALECT);
  if (dialectAt >= 0) {
    checks.push(pass("protocol", state.protocol));
    if (options.expectedRelayImage !== undefined) checks.push(relayImageCheck(document.relay_image, options.expectedRelayImage));
    dialectChecks({ document, at: dialectAt, protocol: state.protocol, forwardedHash: state.forwardedBodyHash, continuationExpanded, options, checks, state });
    return result();
  }
  if (state.protocol === "gemini") {
    checks.push(pass("protocol", "gemini"));
    if (options.expectedRelayImage !== undefined) checks.push(relayImageCheck(document.relay_image, options.expectedRelayImage));
    state.modified = geminiChecks(document.endpoint, document.event_log, state.forwardedBodyHash, state.receivedBodyHash, options, checks);
    return result();
  }
  if (!isLaneProtocol(state.protocol)) {
    if (!isRewriteApi(state.protocol)) {
      checks.push(fail("protocol", `unknown protocol ${JSON.stringify(state.protocol)}`));
      return result();
    }
    checks.push(pass("protocol", state.protocol));
    if (options.expectedRelayImage !== undefined) checks.push(relayImageCheck(document.relay_image, options.expectedRelayImage));
    state.modified = standardApiChecks({ api: state.protocol, events: document.event_log, forwardedHash: state.forwardedBodyHash, receivedHash: state.receivedBodyHash, options, checks });
    return result();
  }
  const protocol = state.protocol;
  checks.push(pass("protocol", protocol));
  if (options.expectedRelayImage !== undefined) checks.push(relayImageCheck(document.relay_image, options.expectedRelayImage));

  if (isStackEventLog(document.event_log)) {
    // A stack receipt forwards once per attempt; the single-forward hash fields mean nothing here.
    state.forwardedBodyHash = null;
    const stack = stackChecks(document.event_log, protocol, options, checks, continuationExpanded);
    state.stack = stack.summary;
    state.partialResponse = stack.partial;
    state.partialReason = mergePartialReason(state.partialReason, stack.partialReason);
    return result();
  }

  const modifiedJson = findEvents(document.event_log, EVENT_REQUEST_MODIFIED);
  const modified: RequestModifiedEvent[] = [];
  for (const raw of modifiedJson) {
    const parsedModified = requestModifiedSchema.safeParse(raw);
    if (!parsedModified.success) {
      checks.push(fail("request_modified", parsedModified.error.issues.map((issue) => issue.message).join("; ")));
      return result();
    }
    modified.push(parsedModified.data as RequestModifiedEvent);
  }
  state.modified = modified;
  if (modified.length > 0) checks.push(pass("request_modified", `${modified.length} declared op(s)`));
  if (modified.some((op) => op.op === "remove_member" && op.path === "/provider")) checks.push(routingPreferenceCheck(options.receivedBody, document.event_log));

  const appliedEvent = findEvent(document.event_log, EVENT_RELAY_POLICY_APPLIED);
  const refusedEvent = findEvent(document.event_log, EVENT_RELAY_POLICY_REFUSED);
  const applied: AppliedAppend[] = [];
  let relayApplied = false;
  if (appliedEvent !== undefined) {
    state.relayPolicy = "applied";
    relayApplied = true;
    const parsed = relayPolicyAppliedSchema.safeParse(appliedEvent);
    if (!parsed.success) {
      checks.push(fail("relay_policy.applied", parsed.error.issues.map((issue) => issue.message).join("; ")));
      return result();
    }
    state.appended = parsed.data.appended.map((record) => ({ ...record }));
    checks.push(pass("relay_policy.applied", `policy version ${String(parsed.data.policy_version)}; ${state.appended.length} append(s)`));
    const texts = templateMap(options.templates);
    if (!texts.ok) {
      checks.push(fail("templates", texts.message));
      return result();
    }
    let textsOk = true;
    for (const record of parsed.data.appended) {
      const text = texts.byId.get(record.template_id);
      if (text === undefined) {
        checks.push(fail(`appended_text:${checkIdPart(record.template_id)}`, "the caller supplied no text for this template id"));
        textsOk = false;
        continue;
      }
      if (!text.isWellFormed()) {
        checks.push(fail(`appended_text:${checkIdPart(record.template_id)}`, "the template text is not well formed"));
        textsOk = false;
        continue;
      }
      const actual = textSha256Hex(text);
      if (actual !== record.text_sha256) {
        checks.push(fail(`appended_text:${checkIdPart(record.template_id)}`, `text_sha256 is ${record.text_sha256}, the supplied text hashes to ${actual}`));
        textsOk = false;
        continue;
      }
      if (!isPositionForProtocol(protocol, record.position)) {
        checks.push(fail(`appended_position:${checkIdPart(record.template_id)}`, `${record.position} is not a ${protocol} position`));
        textsOk = false;
        continue;
      }
      checks.push(pass(`appended_text:${checkIdPart(record.template_id)}`, actual));
      applied.push({ template_id: record.template_id, position: record.position, text_sha256: record.text_sha256, text });
    }
    if (!textsOk) return result();
  } else if (refusedEvent !== undefined) {
    state.relayPolicy = "refused";
    if (state.forwardedBodyHash !== null) {
      checks.push(fail("relay_policy.refused", "a refused receipt must not carry request.forwarded"));
    } else {
      checks.push(pass("relay_policy.refused", "nothing was forwarded"));
    }
    return result();
  } else {
    state.relayPolicy = "absent";
    checks.push(skip("relay_policy", "the receipt carries no relay_policy event"));
  }

  const forwardedHash = state.forwardedBodyHash;
  if (forwardedHash === null) {
    checks.push(fail("request_forwarded_hash", "a non-refused receipt must carry request.forwarded"));
    return result();
  }
  const forwardedBare = forwardedHash.startsWith("sha256:") ? forwardedHash.slice("sha256:".length) : forwardedHash;
  if (continuationExpanded !== null) {
    const baseBody = options.expandedBody;
    if (baseBody !== undefined) {
      if (modified.length > 0) {
        const policy = textPolicyOf(modified);
        if (verifyForwardedWithChanges(baseBody, protocol, modified, forwardedBare, applied, policy)) {
          checks.push(pass("forwarded_body_hash", `${forwardedHash} = SHA-256(${modified.length} declared op(s) then F(expanded, declared appends)); zero-retention continuation expansion applied inside the attested entry TEE`));
        } else {
          checks.push(fail("forwarded_body_hash", `${forwardedHash} is not SHA-256(expanded + declared request.modified ops + declared appends)`));
        }
      } else if (relayApplied) {
        if (verifyForwarded(baseBody, protocol, applied, forwardedBare)) {
          checks.push(pass("forwarded_body_hash", `${forwardedHash} = SHA-256(F(expanded, declared appends)); zero-retention continuation expansion applied inside the attested entry TEE`));
        } else {
          checks.push(fail("forwarded_body_hash", `${forwardedHash} is not SHA-256(F(expanded, declared appends))`));
        }
      } else if (forwardedHash !== continuationExpanded.expanded_body_sha256) {
        checks.push(fail("forwarded_body_hash", `no relay_policy.applied and no request.modified, but forwarded ${forwardedHash} != expanded_body_sha256 ${continuationExpanded.expanded_body_sha256}`));
      } else {
        checks.push(pass("forwarded_body_hash", `${forwardedHash} equals request.continuation_expanded.expanded_body_sha256 (zero-retention continuation expansion applied inside the attested entry TEE)`));
      }
    } else if (modified.length === 0 && !relayApplied) {
      if (forwardedHash !== continuationExpanded.expanded_body_sha256) {
        checks.push(fail("forwarded_body_hash", `no relay_policy.applied and no request.modified, but forwarded ${forwardedHash} != expanded_body_sha256 ${continuationExpanded.expanded_body_sha256}`));
      } else {
        checks.push(pass("forwarded_body_hash", `${forwardedHash} equals request.continuation_expanded.expanded_body_sha256 (zero-retention continuation expansion applied inside the attested entry TEE)`));
      }
    } else {
      // Gray's declared changes apply to the expanded body, which stays sealed in the entry: without its bytes nothing
      // is replayed, so nothing is compared. The ops are still held to their policy.
      const policy = textPolicyOf(modified);
      const bad = disallowedOps(policy, protocol, modified);
      const what = [
        ...(modified.length > 0 ? [`${modified.length} declared op(s) (each one ${policy.id} allows)`] : []),
        ...(relayApplied ? [`${applied.length} declared append(s)`] : []),
      ].join(" and ");
      if (bad.length > 0) {
        checks.push(fail("forwarded_body_hash", `declared request.modified op(s) disallowed by ${policy.id}: ${bad.join("; ")}`));
      } else {
        checks.push(
          skip(
            "forwarded_body_hash",
            `not compared: ${forwardedHash} is ${what} over the expanded body ${continuationExpanded.expanded_body_sha256}, which stays sealed in the entry, so they are not replayed`,
          ),
        );
      }
    }
    return result();
  }
  if (modified.length > 0) {
    // The ops replay under the policy they name: v1, or v2 when every one names it (v2 keeps v1's rules for the text APIs).
    const policy = textPolicyOf(modified);
    if (verifyForwardedWithChanges(options.receivedBody, protocol, modified, forwardedBare, applied, policy)) {
      checks.push(pass("forwarded_body_hash", `${forwardedHash} = SHA-256(${modified.length} declared op(s) then F(received, declared appends))`));
    } else {
      checks.push(fail("forwarded_body_hash", `${forwardedHash} is not SHA-256(received + declared request.modified ops + declared appends)`));
    }
  } else if (relayApplied) {
    if (verifyForwarded(options.receivedBody, protocol, applied, forwardedBare)) {
      checks.push(pass("forwarded_body_hash", `${forwardedHash} = SHA-256(F(received, declared appends))`));
    } else {
      checks.push(fail("forwarded_body_hash", `${forwardedHash} is not SHA-256(F(received, declared appends))`));
    }
  } else if (forwardedHash !== state.receivedBodyHash) {
    checks.push(fail("forwarded_body_hash", `no relay_policy.applied and no request.modified, but forwarded ${forwardedHash} != received ${String(state.receivedBodyHash)}`));
  } else {
    checks.push(pass("forwarded_body_hash", "no rewrites; forwarded hash equals received hash"));
  }

  return result();
}

/**
 * A Gemini receipt's content check (an entry's endpoint route): no relay stack and no relay policy. On generation
 * (`:generateContent`, `:streamGenerateContent`) no declared op is allowed and forwarded bytes must equal received
 * bytes. On `:countTokens`, Gray may declare `gray-lane-rewrites-v2` member ops on `/generateContentRequest/model`
 * when rewriting the nested model field; those replay via `replayApiChanges`.
 */
function geminiChecks(
  endpoint: string,
  events: readonly Json[],
  forwardedHash: string | null,
  receivedHash: string | null,
  options: VerifyResponseReceiptOptions,
  checks: ReceiptCheck[],
): RequestModifiedEvent[] {
  if (isStackEventLog(events)) {
    checks.push(fail("gemini", "a Gemini receipt is never a relay stack's"));
    return [];
  }
  const countTokens = (endpoint.split(/[?#]/, 1)[0] ?? "").endsWith(":countTokens");
  const forbidden = countTokens
    ? [EVENT_RELAY_POLICY_APPLIED, EVENT_RELAY_POLICY_REFUSED]
    : [EVENT_REQUEST_MODIFIED, EVENT_RELAY_POLICY_APPLIED, EVENT_RELAY_POLICY_REFUSED];
  const declared = forbidden.filter((type) => findEvent(events, type) !== undefined);
  if (declared.length > 0) {
    checks.push(
      fail(
        "gemini",
        countTokens
          ? `no relay policy runs on a Gemini body, but the receipt carries ${declared.join(", ")}`
          : `the lane declares no rewrite and no relay policy on a Gemini body, but the receipt carries ${declared.join(", ")}`,
      ),
    );
    return [];
  }
  const modified: RequestModifiedEvent[] = [];
  if (countTokens) {
    for (const raw of findEvents(events, EVENT_REQUEST_MODIFIED)) {
      const parsed = requestModifiedSchema.safeParse(raw);
      if (!parsed.success) {
        checks.push(fail("request_modified", parsed.error.issues.map((issue) => issue.message).join("; ")));
        return modified;
      }
      modified.push(parsed.data as RequestModifiedEvent);
    }
    const misdeclared = modified
      .filter((op) => op.declared_in !== GRAY_LANE_REWRITES_V2.id || isFormOp(op.op))
      .map((op) => (isFormOp(op.op) ? `${op.op} ${op.path} is a form op on a JSON body` : `${op.op} ${op.path} is declared in ${op.declared_in}, not ${GRAY_LANE_REWRITES_V2.id}`));
    if (misdeclared.length > 0) checks.push(fail("request_modified", misdeclared.join("; ")));
    else if (modified.length > 0) checks.push(pass("request_modified", `${modified.length} declared op(s) on your JSON body (${GRAY_LANE_REWRITES_V2.id})`));
    if (forwardedHash === null) {
      checks.push(fail("request_forwarded_hash", "a non-refused receipt must carry request.forwarded"));
      return modified;
    }
    if (modified.length === 0) {
      if (forwardedHash !== receivedHash) checks.push(fail("forwarded_body_hash", `no request.modified, but forwarded ${forwardedHash} != received ${String(receivedHash)}`));
      else checks.push(pass("forwarded_body_hash", "no rewrites; forwarded hash equals received hash"));
      return modified;
    }
    if (misdeclared.length > 0) {
      checks.push(fail("forwarded_body_hash", `${forwardedHash} is not checked: the declared ops do not replay under ${GRAY_LANE_REWRITES_V2.id}`));
      return modified;
    }
    const replayed = replayApiChanges(options.receivedBody, "gemini", modified);
    const what = `${modified.length} declared op(s) on your JSON body`;
    if (replayed === null) checks.push(fail("forwarded_body_hash", `${forwardedHash} is not SHA-256(${what}): they do not replay on the received body`));
    else if (bodyHash(replayed) === forwardedHash) checks.push(pass("forwarded_body_hash", `${forwardedHash} = SHA-256(${what})`));
    else checks.push(fail("forwarded_body_hash", `${forwardedHash} is not SHA-256(${what}), which is ${bodyHash(replayed)}`));
    return modified;
  }
  if (forwardedHash === null) {
    checks.push(fail("request_forwarded_hash", "a non-refused receipt must carry request.forwarded"));
  } else if (forwardedHash !== receivedHash) {
    checks.push(fail("forwarded_body_hash", `no relay_policy.applied and no request.modified, but forwarded ${forwardedHash} != received ${String(receivedHash)}`));
  } else {
    checks.push(pass("forwarded_body_hash", "no rewrites; forwarded hash equals received hash"));
  }
  return [];
}

/**
 * A standard API's content checks (docs/design/standard-media-at-entry.md section 2.4), an entry's endpoint route's:
 *
 * - `standard_api`: no relay stack and no relay policy serves these APIs, so such an event fails the receipt;
 * - `request_modified`: every op names gray-lane-rewrites-v2, and they are all member ops (a JSON body) or all form ops
 *   (a form);
 * - `routing_preference`, when an op removed the customer's `provider` from a JSON body;
 * - `forwarded_body_hash`: with no op the forwarded hash is the received one; with ops, SHA-256 of `replayApiChanges`
 *   over the received bytes is `request.forwarded.body_hash`. A form is read by the boundary of its first line; a body
 *   that does not begin with a boundary line does not replay.
 *
 * Returns the declared ops, for the transcript and the machine output.
 */
function standardApiChecks(input: {
  readonly api: StandardApi;
  readonly events: readonly Json[];
  readonly forwardedHash: string | null;
  readonly receivedHash: string | null;
  readonly options: VerifyResponseReceiptOptions;
  readonly checks: ReceiptCheck[];
}): RequestModifiedEvent[] {
  const { api, events, forwardedHash, options, checks } = input;
  if (isStackEventLog(events)) {
    checks.push(fail("standard_api", `a ${api} receipt is never a relay stack's`));
    return [];
  }
  const relay = [EVENT_RELAY_POLICY_APPLIED, EVENT_RELAY_POLICY_REFUSED].filter((type) => findEvent(events, type) !== undefined);
  if (relay.length > 0) {
    checks.push(fail("standard_api", `no relay policy runs on a ${api} request, but the receipt carries ${relay.join(", ")}`));
    return [];
  }
  const modified: RequestModifiedEvent[] = [];
  for (const raw of findEvents(events, EVENT_REQUEST_MODIFIED)) {
    const parsed = requestModifiedSchema.safeParse(raw);
    if (!parsed.success) {
      checks.push(fail("request_modified", parsed.error.issues.map((issue) => issue.message).join("; ")));
      return modified;
    }
    modified.push(parsed.data as RequestModifiedEvent);
  }
  const form = modified.filter((op) => isFormOp(op.op)).length;
  const misdeclared = modified.filter((op) => op.declared_in !== GRAY_LANE_REWRITES_V2.id).map((op) => `${op.op} ${op.path} is declared in ${op.declared_in}, not ${GRAY_LANE_REWRITES_V2.id}`);
  if (form !== 0 && form !== modified.length) misdeclared.push("the receipt declares member ops and form ops: a body is JSON or a form");
  if (misdeclared.length > 0) checks.push(fail("request_modified", misdeclared.join("; ")));
  else if (modified.length > 0) checks.push(pass("request_modified", `${modified.length} declared op(s) on your ${form === 0 ? "JSON body" : "form"} (${GRAY_LANE_REWRITES_V2.id})`));
  if (modified.some((op) => op.op === "remove_member" && op.path === "/provider")) checks.push(routingPreferenceCheck(options.receivedBody, events));

  if (forwardedHash === null) {
    checks.push(fail("request_forwarded_hash", "a non-refused receipt must carry request.forwarded"));
    return modified;
  }
  if (modified.length === 0) {
    if (forwardedHash !== input.receivedHash) checks.push(fail("forwarded_body_hash", `no request.modified, but forwarded ${forwardedHash} != received ${String(input.receivedHash)}`));
    else checks.push(pass("forwarded_body_hash", "no rewrites; forwarded hash equals received hash"));
    return modified;
  }
  if (misdeclared.length > 0) {
    checks.push(fail("forwarded_body_hash", `${forwardedHash} is not checked: the declared ops do not replay under ${GRAY_LANE_REWRITES_V2.id}`));
    return modified;
  }
  // The receipt hashes bodies and carries no header: a form is read by the boundary of its own first line.
  if (form > 0 && formBodyBoundary(options.receivedBody) === null) {
    checks.push(fail("forwarded_body_hash", `${forwardedHash} is not checked: the receipt declares changes to a multipart form, and the received body does not begin with a boundary line (two hyphens, the boundary, CRLF)`));
    return modified;
  }
  const replayed = replayApiChanges(options.receivedBody, api, modified);
  const what = `${modified.length} declared op(s) on your ${form === 0 ? "JSON body" : "form, read by the boundary of its first line"}`;
  if (replayed === null) checks.push(fail("forwarded_body_hash", `${forwardedHash} is not SHA-256(${what}): they do not replay on the received body`));
  else if (bodyHash(replayed) === forwardedHash) checks.push(pass("forwarded_body_hash", `${forwardedHash} = SHA-256(${what})`));
  else checks.push(fail("forwarded_body_hash", `${forwardedHash} is not SHA-256(${what}), which is ${bodyHash(replayed)}`));
  return modified;
}

/**
 * A dialect receipt's content check (`request.dialect`, the Bedrock design adjustments, section 3 item 8): the forwarded
 * hash must be SHA-256 of `E(F)`, where `F` is the Responses body Gray would forward to any other Responses route (your
 * body, or the continuation's expansion when you supply it, with Gray's declared ops) and `E` the frozen encoder the
 * event names (@gray/lane `DIALECT_ENCODERS`). The event's `dropped` must be the encoder's; every attempt went to a
 * provider's own API (`provider_api_not_tee`). The answer's conversion back is not replayed: `response.returned` hashes
 * the bytes you got, as on every endpoint route's receipt. The route's upstream model is named by its commitment only.
 */
function dialectChecks(input: {
  readonly document: ReceiptDocument;
  readonly at: number;
  readonly protocol: ReceiptProtocol;
  readonly forwardedHash: string | null;
  readonly continuationExpanded: ReceiptContinuationExpanded | null;
  readonly options: VerifyResponseReceiptOptions;
  readonly checks: ReceiptCheck[];
  readonly state: { dialect: ReceiptDialect | null; modified: RequestModifiedEvent[] };
}): void {
  const { document, at, protocol, options, checks } = input;
  const events = document.event_log;
  const parsed = requestDialectSchema.safeParse(events[at]);
  if (!parsed.success) {
    checks.push(fail("dialect", parsed.error.issues.map((issue) => issue.message).join("; ")));
    return;
  }
  const event = parsed.data;
  input.state.dialect = { dialect: event.dialect, declared_in: event.declared_in, dropped: [...event.dropped], upstream_model_commitment: event.upstream_model_commitment };
  // A Converse body is encoded from a Responses body: the dialect is a Responses route's.
  if (protocolForEndpoint(document.endpoint) !== "open_ai_responses") {
    checks.push(fail("dialect", `the receipt names the ${event.dialect} dialect, which Gray uses on an open_ai_responses route only, but its endpoint ${JSON.stringify(document.endpoint)} is not one`));
    return;
  }
  if (protocol !== "open_ai_responses") {
    checks.push(fail("dialect", `the receipt names the ${event.dialect} dialect for open_ai_responses, not ${protocol} (--protocol)`));
    return;
  }
  const encoder = dialectEncoder(event.declared_in);
  if (encoder === null) {
    checks.push(fail("dialect", `the receipt names the encoder ${event.declared_in}, which this verifier does not carry`));
    return;
  }
  checks.push(pass("dialect", `Gray sent the request in the ${event.dialect} dialect (${event.declared_in}); the upstream model is committed as ${event.upstream_model_commitment}`));
  if (findEvent(events, EVENT_RELAY_POLICY_APPLIED) !== undefined || findEvent(events, EVENT_RELAY_POLICY_REFUSED) !== undefined) {
    checks.push(fail("dialect", "a dialect receipt carries a relay_policy event: Gray uses a dialect for endpoint routes only"));
    return;
  }

  const modified: RequestModifiedEvent[] = [];
  for (const raw of findEvents(events, EVENT_REQUEST_MODIFIED)) {
    const parsedModified = requestModifiedSchema.safeParse(raw);
    if (!parsedModified.success) {
      checks.push(fail("request_modified", parsedModified.error.issues.map((issue) => issue.message).join("; ")));
      return;
    }
    modified.push(parsedModified.data as RequestModifiedEvent);
  }
  input.state.modified = modified;
  if (modified.length > 0) checks.push(pass("request_modified", `${modified.length} declared op(s) on the Responses body`));
  if (modified.some((op) => op.op === "remove_member" && op.path === "/provider")) checks.push(routingPreferenceCheck(options.receivedBody, events));

  const upstreams = findEvents(events, EVENT_UPSTREAM_VERIFIED);
  const elsewhere = upstreams.find((upstream) => get(upstream, "reason") !== PROVIDER_API_NOT_TEE);
  if (upstreams.length === 0) {
    checks.push(fail("dialect_route", "the receipt records no upstream.verified, so no provider's API: Gray uses a dialect for a provider's own API only"));
  } else if (elsewhere !== undefined) {
    const reason = get(elsewhere, "reason");
    checks.push(fail("dialect_route", `Gray uses a dialect for a provider's own API only (${PROVIDER_API_NOT_TEE}), but an attempt's upstream.verified reason is ${typeof reason === "string" ? reason : "(none)"}`));
  } else {
    const host = get(upstreams[0]!, "upstream_name");
    checks.push(pass("dialect_route", `the request went to a provider's own API${typeof host === "string" ? ` (${host})` : ""}`));
  }

  const forwardedHash = input.forwardedHash;
  if (forwardedHash === null) {
    checks.push(fail("request_forwarded_hash", "a non-refused receipt must carry request.forwarded"));
    return;
  }
  // F: the continuation's expansion when the receipt names one (its bytes stay sealed in the entry unless you supply
  // them), else your own body; then Gray's declared ops, as on every Responses receipt.
  let base: Uint8Array | undefined = options.receivedBody;
  let baseName = "your body";
  if (input.continuationExpanded !== null) {
    base = options.expandedBody;
    baseName = "the expanded body";
    if (base === undefined) {
      checks.push(skip("forwarded_body_hash", `not compared: ${forwardedHash} encodes the expanded body ${input.continuationExpanded.expanded_body_sha256}, which stays sealed in the entry, so it is not replayed`));
      return;
    }
  }
  const policy = textPolicyOf(modified);
  const responses = modified.length === 0 ? base : replayForwarded(base, "open_ai_responses", modified, [], policy);
  if (responses === null) {
    checks.push(fail("forwarded_body_hash", `${forwardedHash} is not checked: Gray's declared ops do not replay on ${baseName}`));
    return;
  }
  const encoded = encoder(responses);
  if (!encoded.ok) {
    checks.push(fail("forwarded_body_hash", `${forwardedHash} is not checked: ${event.declared_in} refuses ${baseName} (${encoded.code} at ${encoded.param === "" ? "the body" : encoded.param})`));
    return;
  }
  const what = `${event.declared_in}(${modified.length} declared op(s) on ${baseName})`;
  const actual = bodyHash(encoded.bytes);
  if (actual === forwardedHash) checks.push(pass("forwarded_body_hash", `${forwardedHash} = SHA-256(${what})`));
  else checks.push(fail("forwarded_body_hash", `${forwardedHash} is not SHA-256(${what}), which is ${actual}`));
  const same = encoded.dropped.length === event.dropped.length && encoded.dropped.every((name, i) => name === event.dropped[i]);
  if (same) checks.push(pass("dialect_dropped", encoded.dropped.length === 0 ? "the encoded body carries every field of yours" : `the encoder drops ${encoded.dropped.join(", ")}`));
  else checks.push(fail("dialect_dropped", `the receipt lists [${event.dropped.join(", ")}] as dropped; the encoder drops [${encoded.dropped.join(", ")}]`));
}

/**
 * A translated receipt's content checks (docs/design/lane-provider-routes.md section 10), over a single-forward log the
 * event-log check accepted with one `request.translated` at `at`:
 *
 * - `translation`: the event's `from` is the API the receipt's endpoint names (and `--protocol`, when given);
 * - `request_modified`: the ops before the event are gray-lane-rewrites-v1's, the ones after it the translation's own;
 * - `routing_preference`, when an op before it removed the customer's `provider`;
 * - `translation_route`: every attempt went to a provider's own API (`provider_api_not_tee`), the only route Gray
 *   translates for under v1 to v9; under gray-lane-translation-v10 instead, every attempt's upstream is an attested
 *   `fides-cvm/v1` machine whose check passed above, the translation is onto Chat, and Gray wrote exactly one
 *   `cache_salt` (one `insert_member /cache_salt` after the event); see {@link attestedTranslationRoute};
 * - `forwarded_body_hash`: SHA-256 of `replayTranslated` over the received bytes is `request.forwarded.body_hash`;
 * - `translation_dropped`: the event lists every name the replay drops, and beside them only client headers
 *   (`HEADER_DROPPED`), which the receipt does not carry.
 */
function translationChecks(input: {
  readonly document: ReceiptDocument;
  readonly at: number;
  readonly protocol: ReceiptProtocol;
  readonly forwardedHash: string | null;
  readonly continuationExpanded: ReceiptContinuationExpanded | null;
  readonly options: VerifyResponseReceiptOptions;
  readonly checks: ReceiptCheck[];
  readonly state: { translation: ReceiptTranslation | null; modified: RequestModifiedEvent[] };
  /** The attested upstreams whose checks passed (empty when one failed): `verifyAttestedUpstreamsInReceipt`'s answer. */
  readonly attested: readonly VerifiedAttestedUpstream[];
}): void {
  const { document, at, protocol, options, checks } = input;
  const events = document.event_log;
  const parsed = requestTranslatedSchema.safeParse(events[at]);
  if (!parsed.success) {
    checks.push(fail("translation", parsed.error.issues.map((issue) => issue.message).join("; ")));
    return;
  }
  const event = parsed.data;
  const { from, to } = event;
  const cap = event.output_cap ?? null;
  input.state.translation = { from, to, dropped: [...event.dropped], output_cap: cap };
  const capText = cap === null ? "" : `, output cap ${cap.toString()} written by Gray`;

  const implied = protocolForEndpoint(document.endpoint);
  if (implied !== from) {
    checks.push(fail("translation", `the receipt says Gray translated the request from ${from}, but its endpoint ${JSON.stringify(document.endpoint)} is ${implied ?? "no text API"}'s`));
    return;
  }
  if (protocol !== from) {
    checks.push(fail("translation", `the receipt translated the request from ${from}, not from ${protocol} (--protocol)`));
    return;
  }
  checks.push(pass("translation", `Gray translated the request from ${from} to ${to} (${event.declared_in})${capText}; dropped: ${event.dropped.length === 0 ? "none" : event.dropped.join(", ")}`));

  // Gray's ops on the customer's body come before the translation, its ops on the translated body after it.
  const before: RequestModifiedEvent[] = [];
  const after: RequestModifiedEvent[] = [];
  for (const [index, raw] of events.entries()) {
    if (eventType(raw) !== EVENT_REQUEST_MODIFIED) continue;
    const parsedModified = requestModifiedSchema.safeParse(raw);
    if (!parsedModified.success) {
      checks.push(fail("request_modified", parsedModified.error.issues.map((issue) => issue.message).join("; ")));
      return;
    }
    (index < at ? before : after).push(parsedModified.data as RequestModifiedEvent);
  }
  input.state.modified = [...before, ...after];
  const misdeclared = [
    ...before.filter((op) => op.declared_in !== GRAY_LANE_REWRITES_V1.id).map((op) => `${op.op} ${op.path} before request.translated is declared in ${op.declared_in}, not ${GRAY_LANE_REWRITES_V1.id}`),
    ...after.filter((op) => op.declared_in !== event.declared_in).map((op) => `${op.op} ${op.path} after request.translated is declared in ${op.declared_in}, not ${event.declared_in}`),
  ];
  if (misdeclared.length > 0) checks.push(fail("request_modified", misdeclared.join("; ")));
  else if (before.length + after.length > 0) checks.push(pass("request_modified", `${before.length} declared op(s) on your body (${GRAY_LANE_REWRITES_V1.id}), ${after.length} on the translated body (${event.declared_in})`));
  if (before.some((op) => op.op === "remove_member" && op.path === "/provider")) checks.push(routingPreferenceCheck(options.receivedBody, events));

  const upstreams = findEvents(events, EVENT_UPSTREAM_VERIFIED);
  const elsewhere = upstreams.find((upstream) => get(upstream, "reason") !== PROVIDER_API_NOT_TEE);
  if (event.declared_in === GRAY_LANE_TRANSLATION_V10_ID) {
    checks.push(attestedTranslationRoute(to, after, upstreams, input.attested));
  } else if (upstreams.length === 0) {
    checks.push(fail("translation_route", "the receipt records no upstream.verified, so no provider's API: Gray translates for a provider's own API only"));
  } else if (elsewhere !== undefined) {
    const reason = get(elsewhere, "reason");
    checks.push(fail("translation_route", `Gray translates for a provider's own API only (${PROVIDER_API_NOT_TEE}), but an attempt's upstream.verified reason is ${typeof reason === "string" ? reason : "(none)"}`));
  } else {
    const host = get(upstreams[0]!, "upstream_name");
    checks.push(pass("translation_route", `the request went to a provider's own API${typeof host === "string" ? ` (${host})` : ""}, the only route Gray translates for`));
  }

  const forwardedHash = input.forwardedHash;
  if (forwardedHash === null) {
    checks.push(fail("request_forwarded_hash", "a non-refused receipt must carry request.forwarded"));
    return;
  }
  let base: Uint8Array | undefined = options.receivedBody;
  let baseName = "the received body";
  if (input.continuationExpanded !== null) {
    base = options.expandedBody;
    baseName = "the expanded body";
    if (base === undefined) {
      // Without the sealed expanded bytes, validate that the named translation policy is known and every declared
      // `before`/`after` op is permitted by its respective policy before skipping byte replay (mirroring `dialectChecks`).
      const postPolicy = translationPolicyById(event.declared_in);
      if (postPolicy === null) {
        checks.push(fail("forwarded_body_hash", `${forwardedHash} is not checked: ${event.declared_in} is not a translation this code carries`));
        return;
      }
      const badBefore = isLaneProtocol(from) ? disallowedOps(GRAY_LANE_REWRITES_V1, from, before) : before.length > 0 ? [`Gray declares no op on a ${from} body`] : [];
      const badAfter = isLaneProtocol(to) ? disallowedOps(postPolicy, to, after) : after.length > 0 ? [`Gray declares no op on a ${to} body`] : [];
      const bad = [...badBefore, ...badAfter];
      if (bad.length > 0) {
        checks.push(fail("forwarded_body_hash", `declared request.modified op(s) disallowed: ${bad.join("; ")}`));
        return;
      }
      checks.push(
        skip(
          "forwarded_body_hash",
          `not compared: ${forwardedHash} translates the expanded body ${input.continuationExpanded.expanded_body_sha256}, which stays sealed in the entry, so it is not replayed`,
        ),
      );
      return;
    }
  }
  const replay = replayTranslated(base, { endpoint: document.endpoint, from, to, declaredIn: event.declared_in, ...(cap === null ? {} : { outputCap: cap }) }, before, after);
  const what = `${before.length} declared op(s), the translation from ${from} to ${to}${cap === null ? "" : ` with output cap ${cap.toString()}`}, ${after.length} declared op(s)${input.continuationExpanded === null ? "" : " on the expanded body"}`;
  if (!replay.ok) {
    checks.push(fail("forwarded_body_hash", `${forwardedHash} is not checked: ${baseName} does not replay (${replay.reason})`));
    return;
  }
  const actual = bodyHash(replay.forwarded);
  if (actual === forwardedHash) checks.push(pass("forwarded_body_hash", `${forwardedHash} = SHA-256(${what})`));
  else checks.push(fail("forwarded_body_hash", `${forwardedHash} is not SHA-256(${what}), which is ${actual}`));

  // The names the replay drops are all listed; beside them the event may list only client headers, which it cannot show.
  const listed = new Set(event.dropped);
  const unlisted = replay.dropped.filter((name) => !listed.has(name));
  const unexplained = event.dropped.filter((name) => !replay.dropped.includes(name) && !HEADER_DROPPED.includes(name));
  if (unlisted.length > 0 || unexplained.length > 0) {
    const parts = [
      ...(unlisted.length === 0 ? [] : [`the translation drops ${unlisted.join(", ")}, which the receipt does not list`]),
      ...(unexplained.length === 0 ? [] : [`the receipt lists ${unexplained.join(", ")}, which the translation of your body keeps and no client header explains`]),
    ];
    checks.push(fail("translation_dropped", parts.join("; ")));
  } else {
    const headers = event.dropped.filter((name) => !replay.dropped.includes(name));
    const body = replay.dropped.length === 0 ? "the translated body carries every field of yours" : `the replay drops ${replay.dropped.join(", ")}`;
    checks.push(pass("translation_dropped", `${body}${headers.length === 0 ? "" : `; ${headers.join(", ")}: a client header Gray did not forward, which the receipt cannot show`}`));
  }
}

/**
 * `translation_route` under gray-lane-translation-v10, which Gray signs on a route to an attested upstream alone: the
 * translation is onto Chat; Gray's ops after it write exactly one `cache_salt`, by `insert_member` (the policy holds it
 * to 22 bytes, the replay to the forwarded bytes); and every attempt's `upstream.verified` is `result: "verified"`,
 * `required: true` (the request asked for an attested upstream and could go nowhere else), on a `fides-cvm/v1` machine
 * whose check passed (`attested`). A provider's own API, a failed or missing check, or a `c8s-session/1` upstream
 * fails. A receipt lists the attempt whose answer was delivered. An earlier attempt that failed (an error or a broken
 * connection) is not listed; its request can only have reached a machine that was pinned when it was sent.
 */
function attestedTranslationRoute(
  to: string,
  after: readonly RequestModifiedEvent[],
  upstreams: readonly Json[],
  attested: readonly VerifiedAttestedUpstream[],
): ReceiptCheck {
  const v10 = GRAY_LANE_TRANSLATION_V10_ID;
  if (to !== "open_ai_chat") return fail("translation_route", `${v10} translates onto Chat alone, but this receipt translated onto ${to}`);
  const salts = after.filter((op) => op.path === TRANSLATED_CACHE_SALT_PATH);
  if (salts.length !== 1 || salts[0]!.op !== "insert_member") {
    return fail("translation_route", `${v10} writes exactly one cache_salt by insert_member after the translation; this receipt declares ${salts.length === 0 ? "none" : salts.map((op) => op.op).join(", ")}`);
  }
  if (upstreams.length === 0) return fail("translation_route", `the receipt records no upstream.verified: ${v10} is signed for an attested upstream only`);
  const unverified = upstreams.find((upstream) => get(upstream, "result") !== "verified");
  if (unverified !== undefined) {
    const reason = get(unverified, "reason");
    return fail("translation_route", `${v10} is signed for an attested upstream only, but an attempt's upstream.verified is not verified (reason ${typeof reason === "string" ? cleanToken(reason) : "(none)"})`);
  }
  const optional = upstreams.find((upstream) => get(upstream, "required") !== true);
  if (optional !== undefined) return fail("translation_route", `${v10} is signed for a request that requires an attested upstream, but an attempt's upstream.verified has required ${JSON.stringify(get(optional, "required") ?? null)}`);
  if (attested.length !== upstreams.length) return fail("translation_route", `${v10} is signed for an attested upstream only, and not every attempt's upstream check passed (see attested_upstream)`);
  const other = attested.find((upstream) => upstream.protocol !== FIDES_CVM_PROTOCOL);
  if (other !== undefined) return fail("translation_route", `${v10} is signed for a ${FIDES_CVM_PROTOCOL} upstream only, but an attempt went to ${cleanToken(other.protocol)} anchor ${cleanToken(other.anchorId)}`);
  const anchors = [...new Set(attested.map((upstream) => upstream.anchorId))].map(cleanToken).join(", ");
  return pass("translation_route", `every attempt went to an attested ${FIDES_CVM_PROTOCOL} upstream (anchor ${anchors}), the only route Gray signs ${v10} for; Gray wrote one cache_salt`);
}

/**
 * `upstream_required`: a receipt that carries `request.forwarded` and an `upstream.verified` with `required: true` whose
 * result is not `verified` fails, whatever its API, translation, reason or session: the request required a confidential
 * machine and the receipt ties it to none, and the same log would come from an entry that served an answer from a machine
 * it had not verified (ruled 2026-12-29). A refusal without `request.forwarded` and a check with `required: false` keep
 * what they read; null when nothing of the kind is in the log.
 */
function requiredUpstreamUnmet(events: readonly Json[]): ReceiptCheck | null {
  if (findEvent(events, EVENT_REQUEST_FORWARDED) === undefined) return null;
  const unmet = findEvents(events, EVENT_UPSTREAM_VERIFIED).filter((event) => get(event, "required") === true && get(event, "result") !== "verified");
  if (unmet.length === 0) return null;
  const reasons = [...new Set(unmet.map((event) => {
    const reason = get(event, "reason");
    return typeof reason === "string" ? cleanToken(reason) : "none given";
  }))].join(", ");
  return fail(
    "upstream_required",
    `the request required a confidential machine, and the entry could not tie it to a verified one (reason ${reasons}). If the request ended in an error, no answer came from a verified machine; if you received an answer, do not trust it as confidential.`,
  );
}

/** Domain tag of `relay_stack.changes_overflow.changes_sha256` (matches `deploy/tee/egress/stack_changes.go`). */
const STACK_CHANGES_HASH_DOMAIN = "gray-relay-stack-changes/v1\0";

/** Computes `SHA-256("gray-relay-stack-changes/v1\0" || raw(bodyChangesSha256) || raw(headerChangesSha256))`. */
export function stackChangesOverflowDigest(bodyChangesSha256: string, headerChangesSha256: string): string | null {
  const body = lowerHexBytes(bodyChangesSha256);
  const header = lowerHexBytes(headerChangesSha256);
  if (body === null || body.length !== 32 || header === null || header.length !== 32) return null;
  const domain = utf8Bytes(STACK_CHANGES_HASH_DOMAIN);
  const combined = new Uint8Array(domain.length + 64);
  combined.set(domain, 0);
  combined.set(body, domain.length);
  combined.set(header, domain.length + 32);
  return sha256BareHex(combined);
}

/** Merges two `PartialReason` values with deterministic severity precedence. */
export function mergePartialReason(current: PartialReason | null, next: PartialReason | null): PartialReason | null {
  if (current === null) return next;
  if (next === null) return current;
  const rank = (r: PartialReason): number =>
    r === "peer_receipt_withheld" ? 4 : r === "relay_changes_truncated" ? 3 : r === "mandatory_check_missing" ? 2 : r === "client_response_short" ? 1 : 0;
  return rank(next) > rank(current) ? next : current;
}

/** The partial reason the `partial` lines carry in their field (merged as the answer merges reasons); null for none. */
export function partialReasonOfChecks(checks: readonly ReceiptCheck[]): PartialReason | null {
  let reason: PartialReason | null = null;
  for (const check of checks) {
    if (check.status === "partial" && check.partialReason !== undefined) reason = mergePartialReason(reason, check.partialReason);
  }
  return reason;
}

/** Reads the top-level `"model"` string from a customer request JSON body (matching egress `validStackModelName`). */
function extractRequestedModel(body: Uint8Array): { readonly ok: true; readonly model: string | null } | { readonly ok: false } {
  let decoded: string;
  try {
    decoded = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(body);
  } catch {
    return { ok: false };
  }
  let parsed: unknown;
  try {
    parsed = parsePlain(decoded);
  } catch {
    return { ok: false };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return { ok: false };
  const model = (parsed as Record<string, unknown>).model;
  if (typeof model !== "string") return { ok: true, model: null };
  if (!model.isWellFormed() || /[\u0000-\u001f\u007f]/.test(model)) return { ok: true, model: null };
  const len = utf8Bytes(model).length;
  if (len < 1 || len > 512) return { ok: true, model: null };
  return { ok: true, model };
}

/**
 * The relay-stack checks (S26) over a log `checkEventLog` already accepted: one forwarded-body check
 * per attempt that has a `request.forwarded`, then the response digest when the customer kept the
 * bytes. Returns what the receipt records, for the transcript and the machine output.
 */
function stackChecks(
  events: readonly Json[],
  protocol: LaneProtocol,
  options: VerifyResponseReceiptOptions,
  checks: ReceiptCheck[],
  continuationExpanded: ReceiptContinuationExpanded | null,
): { readonly summary: StackReceiptSummary; readonly partial: PartialResponse | null; readonly partialReason: PartialReason | null } {
  const attempts: MutableAttempt[] = [];
  let feedIncomplete: string | null = null;
  let appendedTexts: RelayAppendedText[] = [];
  let appendedTextsOmitted = 0n;
  let receiptCarriesTransparencyEvents = false;
  for (const event of events) {
    const type = eventType(event);
    const current = attempts.at(-1);
    if (type === EVENT_RELAY_STACK_FEED_INCOMPLETE) {
      feedIncomplete = stringMember(event, "reason");
    } else if (type === EVENT_RELAY_STACK_APPENDED_TEXTS) {
      receiptCarriesTransparencyEvents = true;
      const parsed = relayStackAppendedTextsSchema.safeParse(event);
      if (parsed.success) {
        appendedTexts = parsed.data.texts.map((entry) => ({ ...entry }));
        appendedTextsOmitted = parsed.data.omitted;
      }
    } else if (type === EVENT_ATTEMPT_STARTED) {
      attempts.push({
        n: String(get(event, "n")),
        outcome: "refused",
        refused_code: null,
        refused_header: null,
        status: null,
        end_reason: null,
        upstream_events_sha256: null,
        upstream_body_sha256: null,
        forwarded_body_hash: null,
        forwarded_body_jcs_sha256: null,
        modified: [],
        appended: [],
        changed: null,
        changes_overflow: null,
        model: null,
        tls_hello: null,
      });
    } else if (current === undefined) {
      continue;
    } else if (type === EVENT_REQUEST_MODIFIED) {
      const parsed = requestModifiedSchema.safeParse(event);
      if (parsed.success) current.modified.push(parsed.data as RequestModifiedEvent);
    } else if (type === EVENT_RELAY_STACK_APPENDED) {
      const parsed = relayStackAppendedSchema.safeParse(event);
      if (parsed.success) current.appended.push(...parsed.data.appended.map((record) => ({ ...record })));
    } else if (type === EVENT_RELAY_STACK_CHANGED) {
      const parsed = relayStackChangedSchema.safeParse(event);
      if (parsed.success) {
        const { type: _type, n: _n, ...changes } = parsed.data;
        current.changed = changes as RelayStackChanges;
      }
    } else if (type === EVENT_RELAY_STACK_CHANGES_OVERFLOW) {
      receiptCarriesTransparencyEvents = true;
      const parsed = relayStackChangesOverflowSchema.safeParse(event);
      if (parsed.success) {
        const { type: _type, n: _n, ...overflow } = parsed.data;
        current.changes_overflow = overflow as RelayStackChangesOverflow;
      }
    } else if (type === EVENT_RELAY_STACK_MODEL) {
      receiptCarriesTransparencyEvents = true;
      const parsed = relayStackModelSchema.safeParse(event);
      if (parsed.success) {
        current.model = { requested_model: parsed.data.requested_model, upstream_model: parsed.data.upstream_model };
      }
    } else if (type === EVENT_REQUEST_FORWARDED) {
      current.forwarded_body_hash = stringMember(event, "body_hash");
      current.forwarded_body_jcs_sha256 = stringMember(event, "body_jcs_sha256");
      const hello = get(event, "tls_hello");
      current.tls_hello = typeof hello === "string" && (STACK_TLS_HELLOS as readonly string[]).includes(hello) ? (hello as StackTlsHello) : null;
    } else if (type === EVENT_UPSTREAM_RESPONSE) {
      const status = get(event, "status");
      current.outcome = typeof status === "bigint" ? "answered" : "no_response";
      current.status = typeof status === "bigint" ? status.toString() : null;
      current.end_reason = String(get(event, "end_reason"));
      current.upstream_events_sha256 = stringMember(event, "events_sha256");
      current.upstream_body_sha256 = stringMember(event, "body_sha256");
    } else if (type === EVENT_ATTEMPT_REFUSED) {
      current.outcome = "refused";
      current.refused_code = String(get(event, "code"));
      current.refused_header = stringMember(event, "header");
    }
  }

  const strictTransparency = options.requireStackTransparency === true || receiptCarriesTransparencyEvents;
  let partialReason: PartialReason | null = null;
  const embeddedByKey = new Map<string, RelayAppendedText>();
  for (const entry of appendedTexts) {
    embeddedByKey.set(`${entry.template_id}\0${entry.position}\0${entry.text_sha256}`, entry);
  }

  const texts = templateMap(options.templates);
  if (!texts.ok) checks.push(fail("templates", texts.message));
  const byId: ReadonlyMap<string, string> = texts.ok ? texts.byId : new Map();
  const expandedDigest = continuationExpanded?.expanded_body_sha256 ?? options.outerContinuationExpanded?.expandedBodySha256 ?? null;
  const replayBase = continuationExpanded !== null && options.expandedBody !== undefined ? options.expandedBody : options.receivedBody;
  const canInspectRequestedModel = expandedDigest === null || options.expandedBody !== undefined;
  const expectedRequestedModel = canInspectRequestedModel ? extractRequestedModel(replayBase) : null;

  for (const attempt of attempts) {
    const id = `attempt:${attempt.n}`;
    checks.push(pass(id, attemptSummary(attempt)));
    if (attempt.forwarded_body_jcs_sha256 === null) continue;
    checks.push(pass(`${id}:relay_changes`, changesSummary(attempt.changed)));
    // Reported only when it differs from the egress's own handshake, like a change.
    if (attempt.tls_hello !== null) checks.push(pass(`${id}:tls_hello`, "the TLS handshake with the vendor had the shape the provider's software showed the egress (a vendor tunnel), not the egress's own"));

    if (attempt.model !== null) {
      if (expectedRequestedModel !== null && expectedRequestedModel.ok && attempt.model.requested_model !== expectedRequestedModel.model) {
        checks.push(
          fail(
            `${id}:relay_model`,
            `relay_stack.model requested_model is ${String(attempt.model.requested_model)}, received request body model is ${String(expectedRequestedModel.model)}`,
          ),
        );
      } else {
        checks.push(pass(`${id}:relay_model`, `requested ${attempt.model.requested_model ?? "(none)"} -> upstream ${attempt.model.upstream_model}`));
      }
    } else if (strictTransparency) {
      checks.push(partialCheck(`${id}:relay_model`, "missing mandatory relay_stack.model event for attested release", "mandatory_check_missing"));
      partialReason = mergePartialReason(partialReason, "mandatory_check_missing");
    }

    const applied: AppliedAppend[] = [];
    const missing: string[] = [];
    let textsOk = true;
    for (const record of attempt.appended) {
      const suppliedText = byId.get(record.template_id);
      const embedded = embeddedByKey.get(`${record.template_id}\0${record.position}\0${record.text_sha256}`);
      const checkId = `${id}:appended_text:${checkIdPart(record.template_id)}`;
      if (suppliedText !== undefined && embedded !== undefined && suppliedText !== embedded.text) {
        checks.push(fail(checkId, "supplied --templates text disagrees with receipt relay_stack.appended_texts preimage"));
        textsOk = false;
        continue;
      }
      const text = suppliedText ?? embedded?.text;
      if (text === undefined) {
        missing.push(checkIdPart(record.template_id));
        continue;
      }
      const actual = text.isWellFormed() ? textSha256Hex(text) : null;
      if (actual !== record.text_sha256) {
        checks.push(fail(checkId, actual === null ? "the template text is not well formed" : `text_sha256 is ${record.text_sha256}, the supplied text hashes to ${actual}`));
        textsOk = false;
      } else if (!isPositionForProtocol(protocol, record.position)) {
        checks.push(fail(checkId, `${record.position} is not a ${protocol} position`));
        textsOk = false;
      } else {
        checks.push(pass(checkId, suppliedText !== undefined ? actual : `${actual} (from receipt relay_stack.appended_texts)`));
        applied.push({ template_id: record.template_id, position: record.position, text_sha256: record.text_sha256, text });
      }
    }
    if (!textsOk) continue;
    if (missing.length > 0) {
      const detail = `not checked: no text supplied for the provider's template(s) ${missing.join(", ")} (--templates)${appendedTextsOmitted > 0n ? `; receipt relay_stack.appended_texts omitted ${appendedTextsOmitted} text(s)` : ""}`;
      if (strictTransparency) {
        checks.push(partialCheck(`${id}:forwarded_body_jcs_sha256`, detail, "mandatory_check_missing"));
        partialReason = mergePartialReason(partialReason, "mandatory_check_missing");
      } else {
        checks.push(skip(`${id}:forwarded_body_jcs_sha256`, detail));
      }
      continue;
    }
    if (appendedTextsOmitted > 0n && strictTransparency) {
      checks.push(partialCheck(`${id}:appended_texts`, `receipt relay_stack.appended_texts omitted ${appendedTextsOmitted} text(s)`, "mandatory_check_missing"));
      partialReason = mergePartialReason(partialReason, "mandatory_check_missing");
    }
    const expected = attempt.forwarded_body_jcs_sha256;
    const changed = attempt.changed;
    if (expandedDigest !== null && options.expandedBody === undefined) {
      const policy = textPolicyOf(attempt.modified);
      const bad = disallowedOps(policy, protocol, attempt.modified);
      if (bad.length > 0) {
        checks.push(fail(`${id}:forwarded_body_jcs_sha256`, `declared request.modified op(s) disallowed by ${policy.id}: ${bad.join("; ")}`));
      } else {
        checks.push(
          skip(
            `${id}:forwarded_body_jcs_sha256`,
            `not compared: the attempt's body (${expected}) is built on the expanded body ${expandedDigest}, which stays sealed in the entry, so its ${attempt.modified.length} op(s) and ${applied.length} append(s) are not replayed`,
          ),
        );
      }
      continue;
    }
    // Only the body entries change the body: changed headers alone leave the declared replay as it is.
    const changedOverflowed = changed !== null && (changed.omitted > 0n || (changed.values === "omitted" && changed.body.length > 0));
    if (attempt.changes_overflow !== null) {
      const ov = attempt.changes_overflow;
      const expectedCombined = stackChangesOverflowDigest(ov.body_changes_sha256, ov.header_changes_sha256);
      if (expectedCombined === null || expectedCombined !== ov.changes_sha256) {
        checks.push(
          fail(
            `${id}:relay_changes_overflow`,
            `changes_sha256 is ${ov.changes_sha256}, expected ${String(expectedCombined)} from body_changes_sha256 and header_changes_sha256`,
          ),
        );
        continue;
      }
      if (ov.body_jcs_sha256 !== expected) {
        checks.push(
          fail(
            `${id}:relay_changes_overflow`,
            `body_jcs_sha256 is ${ov.body_jcs_sha256}, request.forwarded body_jcs_sha256 is ${expected}`,
          ),
        );
        continue;
      }
      const listedBody = BigInt(changed?.body.length ?? 0);
      const listedHeaders = BigInt(changed?.headers.length ?? 0);
      if (
        ov.total_body_changes < listedBody ||
        ov.total_header_changes < listedHeaders ||
        ov.omitted_body_changes > ov.total_body_changes ||
        ov.omitted_header_changes > ov.total_header_changes ||
        (changed !== null && (listedBody + ov.omitted_body_changes !== ov.total_body_changes || listedHeaders + ov.omitted_header_changes !== ov.total_header_changes))
      ) {
        checks.push(
          fail(
            `${id}:relay_changes_overflow`,
            `overflow counts inconsistent with listed changes (body ${listedBody}+${ov.omitted_body_changes} vs total ${ov.total_body_changes}; headers ${listedHeaders}+${ov.omitted_header_changes} vs total ${ov.total_header_changes})`,
          ),
        );
        continue;
      }
      checks.push(
        pass(
          `${id}:relay_changes_overflow`,
          `body ${ov.total_body_changes} (${ov.omitted_body_changes} omitted, +${ov.omitted_body_added_bytes}/-${ov.omitted_body_removed_bytes} B omitted), headers ${ov.total_header_changes} (${ov.omitted_header_changes} omitted); changes_sha256 ${ov.changes_sha256}`,
        ),
      );
      if (changedOverflowed) {
        checks.push(
          skip(
            `${id}:forwarded_body_jcs_sha256`,
            `not recomputed: the receipt does not carry the values of the deployment's changes; they are bound by the verified relay_stack.changes_overflow commitment ${ov.changes_sha256} (body_jcs_sha256 ${expected})`,
          ),
        );
        continue;
      }
    }
    if (changedOverflowed) {
      const why = changed.omitted > 0n ? `leaves ${changed.omitted} change(s) out` : "names the changed paths but not their values";
      const detail = `not checked: the deployment changed the request and the receipt ${why}, so the forwarded body cannot be recomputed`;
      if (strictTransparency) {
        checks.push(partialCheck(`${id}:forwarded_body_jcs_sha256`, `${detail} (missing relay_stack.changes_overflow commitment)`, "relay_changes_truncated"));
        partialReason = mergePartialReason(partialReason, "relay_changes_truncated");
      } else {
        checks.push(skip(`${id}:forwarded_body_jcs_sha256`, detail));
      }
      continue;
    }
    const relayEntries = changed === null ? 0 : changed.body.length;
    const what = `${attempt.modified.length} op(s) then ${applied.length} append(s)${changed === null ? "" : ` then the deployment's ${relayEntries} change(s)`}`;
    const declared = replayForwarded(replayBase, protocol, attempt.modified, applied);
    const replay = declared === null || changed === null || relayEntries === 0 ? declared : applyRelayChanges(declared, changed.body);
    const actual = replay === null ? null : stackBodyDigest(replay);
    if (actual === null) {
      checks.push(fail(`${id}:forwarded_body_jcs_sha256`, `the declared ${what} do not replay on the received body`));
    } else if (actual === expected) {
      checks.push(pass(`${id}:forwarded_body_jcs_sha256`, `${expected} = SHA-256(JCS(received + ${what}))`));
    } else {
      checks.push(fail(`${id}:forwarded_body_jcs_sha256`, `body_jcs_sha256 is ${expected}, JCS(received + ${what}) hashes to ${actual}`));
    }
  }

  // S26: where Gray's record of the relay's calls stopped. The signature and the event-log check passed,
  // so this is what Gray says it knows; the receipt lists no attempt after this point.
  if (feedIncomplete !== null) {
    const why = feedIncomplete === "record_refused" ? "egress sent a record Gray's entry could not accept" : "the record from egress ended before its last entry";
    const last = attempts.at(-1);
    checks.push(pass("relay_record", `incomplete (${feedIncomplete}): ${why}; it stops ${last === undefined ? "before any attempt" : `after attempt ${last.n}`}, and any later attempt is not listed`));
  }

  const returned = findEvent(events, EVENT_RESPONSE_RETURNED);
  const eventsSha256 = stringMember(returned, "events_sha256");
  const bodySha256 = stringMember(returned, "body_sha256");
  const dropped = returned === undefined ? undefined : get(returned, "dropped");
  const replaced = returned === undefined ? undefined : get(returned, "replaced_error");
  const status = returned === undefined ? undefined : get(returned, "status");
  const servedNumber = returned === undefined ? undefined : get(returned, "served_attempt");
  const servedAttempt = typeof servedNumber === "bigint" ? servedNumber.toString() : null;
  const servedAs = stringMember(returned, "served_as");
  const served = servedAttempt === null ? undefined : attempts.find((attempt) => attempt.n === servedAttempt);
  // The event-log check held each entry to its shape (op, path, policy, seq ascending); the rule itself is checked below.
  const rewritesValue = returned === undefined ? undefined : get(returned, "rewrites");
  const rewrites: LaneResponseRewrite[] = Array.isArray(rewritesValue)
    ? rewritesValue.map((entry) => {
        const seq = get(entry, "seq");
        return { ...(typeof seq === "bigint" ? { seq: Number(seq) } : {}), op: get(entry, "op") === "fill_output" ? "fill_output" : "remove_member", path: String(get(entry, "path")), declaredIn: String(get(entry, "declared_in")) };
      })
    : [];
  const rewritesText = rewrites.map((rewrite) => `${rewrite.seq === undefined ? "" : `event ${rewrite.seq}: `}${rewrite.op} ${rewrite.path}`).join(", ");
  // The event-log check already tied an un-replaced answer to `served` (S32); this reports the tie.
  if (servedAttempt === null && servedAs === "client_left") {
    checks.push(pass("served_attempt", "none: the client left before any answer (client_left)"));
  } else if (servedAttempt === null) {
    checks.push(pass("served_attempt", "none: the client got only Gray's own error"));
  } else if (replaced === true) {
    checks.push(pass("served_attempt", `attempt ${servedAttempt}'s events, then Gray's error (replaced_error): not tied to the vendor's answer`));
  } else if (servedAs === "client_left") {
    checks.push(pass("served_attempt", `attempt ${servedAttempt}: the client left; partial answer, not tied (client_left)`));
  } else if (servedAs === "codex_terminal_response") {
    if (protocol === "open_ai_responses") {
      checks.push(pass("served_attempt", `attempt ${servedAttempt}: the terminal response object of its Codex event stream ${String(served?.upstream_events_sha256)} (codex_terminal_response)`));
    } else {
      checks.push(fail("served_attempt", `a codex_terminal_response answers a Responses request, not ${protocol}`));
    }
  } else if (rewrites.length > 0) {
    const policies = [...new Set(rewrites.map((rewrite) => rewrite.declaredIn))].join(", ");
    checks.push(pass("served_attempt", `attempt ${servedAttempt}: its upstream.response's answer with Gray's declared rewrites (${policies}: ${rewritesText}); the bytes received tie it (response_served_attempt)`));
  } else if (served === undefined) {
    // A peer log (an entry's outer receipt): the attempt is a provider's VM's, whose inner receipt holds its upstream.response.
    checks.push(skip("served_attempt", `not checked here: a provider's VM answered attempt ${servedAttempt} over the peer hop, and its inner receipt ties the answer (--peers)`));
  } else {
    const member = eventsSha256 !== null ? "events_sha256" : "body_sha256";
    checks.push(pass("served_attempt", `attempt ${servedAttempt}: the client's ${member} and status ${String(status)} are its upstream.response's`));
  }

  const response = options.responseBytes;
  // 1.7.1: the client left mid-answer (an attempt named, not replaced): bytes shorter than what the entry queued are
  // `partial`, unless they end the answer by its protocol, which a prefix the client was cut off in cannot.
  const leftMidAnswer = servedAs === "client_left" && replaced === false && servedAttempt !== null;
  let partial: PartialResponse | null = null;
  if (response === undefined) {
    checks.push(skip("response_stack_digest", "not checked: pass the raw response bytes (--response)"));
    if (rewrites.length > 0) checks.push(skip("response_served_attempt", `not checked: the answer carries Gray's declared rewrites (${rewritesText}), which only the bytes received tie to attempt ${servedAttempt}`));
  } else {
    let received: string | null = null;
    const shorter = `the entry recorded served_as: client_left (attempt ${String(servedAttempt)}): the client left before it read everything the entry queued, and these ${response.length} bytes are shorter than what the entry queued, so the response digest cannot be recomputed from them alone`;
    if (eventsSha256 !== null) {
      const digester = new StackEventDigester();
      const chain = new StackEventsChain();
      for (const digest of [...digester.write(response), ...digester.close()]) chain.push(digest);
      received = chain.hex();
      const mismatch = `events_sha256 is ${eventsSha256}, the ${chain.count()} event(s) received chain to ${received}`;
      if (received === eventsSha256) checks.push(pass("response_events_sha256", `${eventsSha256} over ${chain.count()} event(s)`));
      else if (!leftMidAnswer) checks.push(fail("response_events_sha256", mismatch));
      else {
        const end = readStreamEnd(protocol, response);
        if (end.terminal !== null) {
          checks.push(fail("response_events_sha256", `${mismatch}; the bytes end the stream (${end.terminal}), so they are not a part of it the client was cut off in`));
        } else {
          checks.push(partialCheck("response_events_sha256", `${shorter}: ${mismatch}, and no ${protocol} terminal event`, "client_response_short"));
          partial = { served_as: "client_left", served_attempt: servedAttempt, bytes_received: response.length, events_received: chain.count() };
          partialReason = mergePartialReason(partialReason, "client_response_short");
        }
      }
    } else if (bodySha256 !== null) {
      received = stackBodyDigest(response);
      const mismatch = `body_sha256 is ${bodySha256}, the body received digests to ${received}`;
      if (received === bodySha256) checks.push(pass("response_body_sha256", bodySha256));
      else if (!leftMidAnswer) checks.push(fail("response_body_sha256", mismatch));
      else if (isWholeJsonBody(response)) {
        checks.push(fail("response_body_sha256", `${mismatch}; the body received is a whole JSON text, so it is not a part of the answer the client was cut off in`));
      } else {
        checks.push(partialCheck("response_body_sha256", `${shorter}: ${mismatch}, and it is not a whole JSON text`, "client_response_short"));
        partial = { served_as: "client_left", served_attempt: servedAttempt, bytes_received: response.length, events_received: null };
        partialReason = mergePartialReason(partialReason, "client_response_short");
      }
    }
    if (served !== undefined && replaced === false && received !== null) {
      if (servedAs === "codex_terminal_response") {
        checks.push(skip("response_served_attempt", `not checked: attempt ${servedAttempt}'s event digests do not determine the terminal response object (codex_terminal_response)`));
      } else if (servedAs === "client_left") {
        checks.push(skip("response_served_attempt", `not checked: the client left; partial answer, not tied to attempt ${servedAttempt} (client_left)`));
      } else {
        const vendor = eventsSha256 !== null ? served.upstream_events_sha256 : served.upstream_body_sha256;
        if (rewrites.length === 0) {
          if (vendor === received) checks.push(pass("response_served_attempt", `the bytes received are attempt ${servedAttempt}'s vendor answer`));
          else checks.push(fail("response_served_attempt", `the bytes received digest to ${received}, attempt ${servedAttempt}'s vendor answer to ${String(vendor)}`));
        } else {
          // Each declared rewrite undone on the bytes received (the member put back as null), the vendor's digests again.
          const undone =
            eventsSha256 !== null
              ? stackVendorEventsSha256(protocol, response, rewrites)
              : (() => {
                  const digest = rewrites.length === 1 ? stackVendorBodyDigest(protocol, rewrites[0]!, response) : null;
                  return digest === null ? ({ ok: false, seq: null, why: "the body is not what the declared rewrite makes of a body" } as const) : ({ ok: true, sha256: digest } as const);
                })();
          if (!undone.ok) checks.push(fail("response_served_attempt", `Gray's declared rewrites do not undo on the bytes received: ${undone.why}`));
          else if (undone.sha256 === vendor) checks.push(pass("response_served_attempt", `the bytes received are attempt ${servedAttempt}'s vendor answer with Gray's declared rewrites (${rewritesText})`));
          else checks.push(fail("response_served_attempt", `the bytes received, the declared rewrites undone, digest to ${undone.sha256}, attempt ${servedAttempt}'s vendor answer to ${String(vendor)}`));
        }
      }
    }
  }

  const summary: StackReceiptSummary = {
    attempts,
    status: typeof status === "bigint" ? status.toString() : null,
    events_sha256: eventsSha256,
    body_sha256: bodySha256,
    dropped: Array.isArray(dropped) ? dropped.map((entry) => ({ seq: String(get(entry, "seq")), kind: String(get(entry, "kind")) })) : [],
    replaced_error: typeof replaced === "boolean" ? replaced : null,
    served_attempt: servedAttempt,
    served_as: servedAs,
    rewrites: rewrites.map((rewrite) => ({ seq: rewrite.seq === undefined ? null : String(rewrite.seq), op: rewrite.op, path: rewrite.path })),
    feed_incomplete: feedIncomplete,
    appended_texts: appendedTexts,
    appended_texts_omitted: appendedTextsOmitted,
  };
  return { summary, partial, partialReason };
}

/**
 * 1.7.1: the receipt is a relay stack's whose answer the client left (`served_as: client_left`, `replaced_error:
 * false`) and whose response digest `stackChecks` compares: a lane protocol, the request not translated. Read before the
 * signature is checked, so it only decides which check compares the response bytes; on any other receipt the raw
 * `body_hash` is compared as before. A receipt that is not what it says here fails its own checks.
 */
function clientLeftStackAnswer(receipt: Json, returned: Json | undefined, override: ReceiptProtocol | undefined): boolean {
  if (returned === undefined || get(returned, "served_as") !== "client_left" || get(returned, "replaced_error") !== false) return false;
  const events = get(receipt, "event_log");
  if (!Array.isArray(events) || !isStackEventLog(events) || events.some((event) => eventType(event) === EVENT_REQUEST_TRANSLATED)) return false;
  const endpoint = get(receipt, "endpoint");
  const protocol = override ?? (typeof endpoint === "string" ? protocolForEndpoint(endpoint) : null);
  return protocol !== null && isLaneProtocol(protocol);
}

/**
 * `response_returned_hash` of an answer the client left: a pass when the bytes are exactly what the entry queued, else
 * not compared, since a client that left holds fewer bytes and keep-alive comments the entry queued are in it.
 */
function clientLeftRawCheck(response: Uint8Array, recorded: string | null): ReceiptCheck {
  if (recorded !== null && bodyHash(response) === recorded) return pass("response_returned_hash", recorded);
  return skip(
    "response_returned_hash",
    `not compared: the client left (client_left), and body_hash ${String(recorded)} is every byte the entry queued for it, keep-alive comments included; the response's events_sha256 or body_sha256 is compared instead`,
  );
}

type MutableAttempt = {
  -readonly [K in keyof StackAttemptRecord]: StackAttemptRecord[K] extends readonly (infer T)[] ? T[] : StackAttemptRecord[K];
};

/**
 * What an account-health refusal (plan S40, S32a) means, in words a customer reads beside its code. Neither names
 * the relay's account: the receipt carries none.
 */
const REFUSAL_MEANINGS: ReadonlyMap<string, string> = new Map([
  ["stack_account_cooling", "the deployment's account was resting after a vendor limit or error, so no vendor was called; the deployment may retry on another account"],
  ["stack_high_risk_beta_refused", "the deployment added a high-risk anthropic-beta flag not sent by the client, so no vendor was called"],
  ["stack_identity_mismatch", "the deployment sent a client-identity header whose value is not the one registered for its account, so no vendor was called"],
]);

/** The relay changes one transcript line lists before it says how many more there are. */
const CHANGES_LISTED = 16;

/**
 * What the relay changed in an attempt, for the transcript: `unchanged`, or each changed body path and
 * header name with its op and bytes, the body's totals, and whether the receipt carries the values. The
 * paths and names are the relay's (signed, never trusted as text: the transcript escapes them).
 */
function changesSummary(changed: RelayStackChanges | null): string {
  if (changed === null) return "unchanged: the deployment forwarded the request as Gray declared it";
  const bytes = (entry: { readonly removed_bytes: bigint; readonly added_bytes: bigint }): string =>
    [entry.removed_bytes > 0n ? `-${entry.removed_bytes}` : "", entry.added_bytes > 0n ? `+${entry.added_bytes}` : ""].filter((part) => part !== "").join(" ") || "0";
  const listed = [
    ...changed.body.map((entry) => `${entry.op} body ${entry.path} (${bytes(entry)} bytes)`),
    ...changed.headers.map((entry) => `${entry.op} header ${entry.name} (${bytes(entry)} bytes)`),
  ];
  const unlisted = Math.max(0, listed.length - CHANGES_LISTED);
  const parts = listed.slice(0, CHANGES_LISTED);
  if (unlisted > 0) parts.push(`${unlisted} more listed`);
  if (changed.omitted > 0n) parts.push(`${changed.omitted} more not in the receipt`);
  return `changed by the deployment: ${parts.join("; ")}; body +${changed.added_bytes} -${changed.removed_bytes} bytes in all; values ${changed.values === "included" ? "included" : "not included"}`;
}

function attemptSummary(attempt: StackAttemptRecord): string {
  // body_hash is the relay's exact bytes: reported, not recomputed (the customer checks body_jcs_sha256).
  // The receipt names no relay account or proxy (owner, 10-29), so neither is printed.
  const sent = `forwarded body_hash ${String(attempt.forwarded_body_hash)}`;
  // `unrecorded`: Gray never got egress's end of this attempt, so how the vendor's answer ended is unknown.
  if (attempt.end_reason === "unrecorded") {
    const head = attempt.outcome === "answered" ? `vendor answered ${String(attempt.status)}` : "no vendor response recorded";
    return `${sent}, ${head}; how it ended is not recorded (unrecorded)`;
  }
  if (attempt.outcome === "answered") return `${sent}, vendor answered ${String(attempt.status)} (${String(attempt.end_reason)})`;
  if (attempt.outcome === "no_response") return `${sent}, no vendor response (${String(attempt.end_reason)})`;
  const refusal = attempt.refused_header === null ? String(attempt.refused_code) : `${String(attempt.refused_code)}: ${attempt.refused_header}`;
  const meaning = REFUSAL_MEANINGS.get(String(attempt.refused_code));
  if (attempt.forwarded_body_hash === null) return `refused by egress (${refusal})${meaning === undefined ? "" : `: ${meaning}`}`;
  return `${sent}, vendor not reached (${String(attempt.refused_code)})`;
}

function stringMember(event: Json | undefined, name: string): string | null {
  const value = event === undefined ? undefined : get(event, name);
  return typeof value === "string" ? value : null;
}

/** `@gray/attest`'s problems of the version and `arrival` rule. */
const VERSION_PROBLEMS: readonly string[] = ["unsupported_api_version", "version_without_arrival", "arrival_without_version", "unsupported_arrival"];

/** `upstream.verified`'s reason for an attempt at a provider's own API (gateway lane/hooks.ts `PROVIDER_NOT_TEE`). */
const PROVIDER_API_NOT_TEE = "provider_api_not_tee";

/**
 * docs/design/one-address.md: the receipt says Gray took the customer's routing preference out of the body
 * (`remove_member /provider`), so the preference is in the received bytes and the verifier reads it. Where it asked for
 * verifiable routes (`provider.trusted_hosts: true`, or `provider.verifiable: true`, its earlier name, which the gateway
 * reads as the same preference since 2026-12-15), every attempt the receipt records must be at a trusted host: a route
 * to an official vendor from inside the VM, or an AWS Bedrock runtime host (`bedrock-runtime.<region>.amazonaws.com`,
 * a listed region; @gray/lane `isBedrockRuntimeHost`), which the owner put in the same tier on 2026-12-16. Any other
 * provider's own API (`upstream.verified` with `provider_api_not_tee`) fails. The Bedrock host is the one the VM's
 * egress dialed and verified; whether that endpoint had passed Gray's model invocation logging check when it was
 * chosen is Gray's routing decision, which the receipt does not record, so this check cannot see it.
 * The preference's other members (`only`, `order`, ...) name routes the receipt does not, so they are not checked here,
 * and neither is a preference sent in the `x-gray-routing` header or stored as a key's default, which the receipt does
 * not carry.
 */
function routingPreferenceCheck(receivedBody: Uint8Array, events: readonly Json[]): ReceiptCheck {
  let body: Json;
  try {
    body = parseSerdeBytes(receivedBody);
  } catch {
    return fail("routing_preference", "the receipt removed /provider, but the received body is not JSON");
  }
  const provider = isObject(body) ? get(body, "provider") : undefined;
  if (provider === undefined) return fail("routing_preference", "the receipt removed /provider, but the received body has none");
  // Either name asks for it: a check that read one name only would pass a request sent under the other unchecked.
  if (!isObject(provider) || (get(provider, "trusted_hosts") !== true && get(provider, "verifiable") !== true)) {
    return pass("routing_preference", "the body's routing preference asks for no verifiable route");
  }
  const untrusted = findEvents(events, EVENT_UPSTREAM_VERIFIED).filter((event) => {
    if (get(event, "reason") !== PROVIDER_API_NOT_TEE) return false;
    const host = get(event, "upstream_name");
    return typeof host !== "string" || !isBedrockRuntimeHost(host);
  });
  if (untrusted.length > 0) {
    const host = get(untrusted[0]!, "upstream_name");
    return fail("routing_preference", `the body asked for verifiable routes, but an attempt went to a provider's API${typeof host === "string" ? ` (${host})` : ""}`);
  }
  return pass("routing_preference", "the body asked for verifiable routes, and every attempt the receipt records is at one");
}

const KNOWN_EVENT_TYPES_SET: ReadonlySet<string> = new Set<string>(KNOWN_EVENT_TYPES);
const UNKNOWN_VERSION_FORM = /^[A-Za-z0-9][A-Za-z0-9._+/:-]{0,63}$/;
const FORWARD_COMPAT_ID_FORM = /^[a-z][a-z0-9._-]{0,127}$/;
const REFUSED_HEADER_FORM = /^[a-z0-9!#$%&'*+.^_`|~-]{1,128}$/;

interface UnsupportedEventAnalysis {
  readonly unsupportedOnly: boolean;
  readonly what: string;
  readonly malformedUnknown: string | null;
}

const KNOWN_REWRITE_POLICIES: ReadonlySet<string> = new Set([
  GRAY_LANE_REWRITES_V1_ID,
  GRAY_LANE_REWRITES_V2_ID,
  GRAY_LANE_REWRITES_V3_ID,
  GRAY_LANE_REWRITES_V4_ID,
  GRAY_LANE_REWRITES_V5_ID,
]);
const FUTURE_REWRITE_POLICY_ID_FORM = /^gray-lane-rewrites-v[1-9][0-9]*$/;

function isUnknownFutureRewritePolicy(declaredIn: Json | undefined): declaredIn is string {
  return typeof declaredIn === "string" && FUTURE_REWRITE_POLICY_ID_FORM.test(declaredIn) && !KNOWN_REWRITE_POLICIES.has(declaredIn);
}

/**
 * Inspect a cryptographically verified `aci/1` receipt's `event_log` for forward-compatible additions
 * this verifier does not know:
 * - unknown event kinds (never silently ignored);
 * - unknown future rewrite policies (`request.modified.declared_in`, `peer.forwarded.modified[].declared_in`);
 * - unknown translation policies (`request.translated.declared_in`);
 * - unknown refusal codes (`attempt.refused.code`, `relay_policy.refused.reason_code`);
 * - unknown response rewrite policies (`response.returned.rewrites[].declared_in`) that the signing VM's attested release
 *   publishes in `receipt_events` (`published`); an unpublished one FAILs. Gray changed the answer under rules
 *   this verifier cannot undo, so it cannot tie the answer to the vendor's, and says so rather than call it altered.
 *
 * Replaces only those unknown values with valid stand-ins and runs `checkEventLog` on the sanitized log
 * so any real structural/schema defect still produces `FAIL` rather than `UNSUPPORTED`.
 */
function detectUnsupportedEvents(events: readonly Json[], published: ReadonlySet<string>): UnsupportedEventAnalysis | null {
  const reasons: string[] = [];
  const sanitized: Json[] = [];
  let inAttempt = false;
  let forwardedInAttempt = false;
  let malformedUnknown: string | null = null;

  for (let index = 0; index < events.length; index += 1) {
    const event = events[index] as Json;
    const type = eventType(event);
    if (type === undefined) {
      sanitized.push(event);
      continue;
    }
    if (!KNOWN_EVENT_TYPES_SET.has(type)) {
      if (index > 0 && FORWARD_COMPAT_ID_FORM.test(type)) {
        reasons.push(`event kind ${cleanToken(type)}`);
        // Omit unknown event kind from structural replay so surrounding known events are still validated.
      } else {
        malformedUnknown = `event ${index} has malformed unknown event type ${JSON.stringify(cleanToken(type))}`;
        sanitized.push(event);
      }
      continue;
    }
    if (type === EVENT_REQUEST_MODIFIED) {
      const declaredIn = get(event, "declared_in");
      if (isUnknownFutureRewritePolicy(declaredIn)) {
        reasons.push(`rewrite policy ${cleanToken(declaredIn)} in request.modified`);
        sanitized.push({ ...(event as JsonObject), declared_in: GRAY_LANE_REWRITES_V1_ID });
        continue;
      }
    } else if (type === EVENT_PEER_FORWARDED) {
      const modified = get(event, "modified");
      if (Array.isArray(modified)) {
        const unknown = modified.map((entry) => get(entry, "declared_in")).filter(isUnknownFutureRewritePolicy);
        const invalid = modified.find((entry) => {
          const d = get(entry, "declared_in");
          return typeof d === "string" && !KNOWN_REWRITE_POLICIES.has(d) && !isUnknownFutureRewritePolicy(d);
        });
        if (invalid !== undefined && malformedUnknown === null) {
          malformedUnknown = `event ${index} (peer.forwarded) names an unknown or malformed rewrite policy ${JSON.stringify(cleanToken(String(get(invalid, "declared_in"))))}`;
        }
        if (unknown.length > 0) {
          for (const policy of new Set(unknown)) reasons.push(`rewrite policy ${cleanToken(policy)} in peer.forwarded`);
          const standIn = modified.map((entry) => {
            if (!isObject(entry) || !isUnknownFutureRewritePolicy(get(entry, "declared_in"))) return entry;
            return { ...entry, declared_in: GRAY_LANE_REWRITES_V1_ID } as Json;
          });
          sanitized.push({ ...(event as JsonObject), modified: standIn });
          continue;
        }
      }
    } else if (type === EVENT_REQUEST_TRANSLATED) {
      const declaredIn = get(event, "declared_in");
      if (
        typeof declaredIn === "string" &&
        FORWARD_COMPAT_ID_FORM.test(declaredIn) &&
        !(TRANSLATION_POLICIES as readonly string[]).includes(declaredIn)
      ) {
        reasons.push(`translation policy ${cleanToken(declaredIn)} in request.translated`);
        sanitized.push({ ...(event as JsonObject), declared_in: TRANSLATION_POLICIES[0] });
        continue;
      }
    } else if (type === EVENT_RELAY_POLICY_REFUSED) {
      const reasonCode = get(event, "reason_code");
      if (
        typeof reasonCode === "string" &&
        FORWARD_COMPAT_ID_FORM.test(reasonCode) &&
        !(RELAY_POLICY_REASON_CODES as readonly string[]).includes(reasonCode)
      ) {
        reasons.push(`refusal code ${cleanToken(reasonCode)} in relay_policy.refused`);
        sanitized.push({ ...(event as JsonObject), reason_code: RELAY_POLICY_REASON_CODES[0] });
        continue;
      }
    } else if (type === EVENT_ATTEMPT_REFUSED) {
      const code = get(event, "code");
      const knownCheck = (STACK_CHECK_REFUSAL_CODES as readonly string[]).includes(String(code));
      const knownDial = (STACK_DIAL_REFUSAL_CODES as readonly string[]).includes(String(code));
      if (typeof code === "string" && FORWARD_COMPAT_ID_FORM.test(code) && !knownCheck && !knownDial) {
        const path = get(event, "path");
        const header = get(event, "header");
        const pathOk = path === undefined || (typeof path === "string" && path.length >= 1 && path.length <= 256 && path.startsWith("/"));
        const headerOk = header === undefined || (typeof header === "string" && REFUSED_HEADER_FORM.test(header));
        if (pathOk && headerOk) {
          reasons.push(`refusal code ${cleanToken(code)} in attempt.refused`);
          const standIn: Record<string, Json> = { ...(event as JsonObject) };
          standIn.code = inAttempt && forwardedInAttempt ? STACK_DIAL_REFUSAL_CODES[0] : STACK_CHECK_REFUSAL_CODES[0];
          delete standIn.path;
          delete standIn.header;
          sanitized.push(standIn);
          inAttempt = false;
          forwardedInAttempt = false;
          continue;
        }
      }
      inAttempt = false;
      forwardedInAttempt = false;
    } else if (type === EVENT_RESPONSE_RETURNED) {
      const rewrites = get(event, "rewrites");
      if (Array.isArray(rewrites)) {
        const future = (policy: Json | undefined): policy is string =>
          typeof policy === "string" && FORWARD_COMPAT_ID_FORM.test(policy) && !(STACK_RESPONSE_REWRITE_POLICIES as readonly string[]).includes(policy);
        const unknown = rewrites.map((entry) => get(entry, "declared_in")).filter(future);
        // Only a policy the attested release publishes is a newer verifier's to undo; any other is not Gray's to name.
        // An id must have the policy form too: the release's feature markers (relay_stack_v2) are listed beside them.
        const unpublished = unknown.find((policy) => !STACK_RESPONSE_REWRITE_POLICY_ID_FORM.test(policy) || !published.has(policy));
        if (unpublished !== undefined && malformedUnknown === null) {
          const why = STACK_RESPONSE_REWRITE_POLICY_ID_FORM.test(unpublished)
            ? "this verifier does not know it, and the signing VM's attested release lists no such receipt_events marker"
            : "not a response rewrite policy id";
          malformedUnknown = `event ${index} (response.returned) names a response rewrite policy its attested release does not publish: ${JSON.stringify(cleanToken(unpublished))} (${why})`;
        }
        if (unknown.length > 0) {
          for (const policy of new Set(unknown)) reasons.push(`response rewrite policy ${cleanToken(policy)} in response.returned`);
          // Each entry of an unknown policy stands in as a known one, so the rest of the log (and any malformed entry
          // beside it) is still held to its shape.
          const standIn = rewrites.map((entry) => {
            if (!future(get(entry, "declared_in"))) return entry;
            const seq = get(entry, "seq");
            return { ...(seq === undefined ? {} : { seq }), op: "remove_member", path: "/usage/iterations", declared_in: STACK_RESPONSE_REWRITE_POLICIES[0] } as Json;
          });
          sanitized.push({ ...(event as JsonObject), rewrites: standIn });
          continue;
        }
      }
    } else if (type === EVENT_ATTEMPT_STARTED) {
      inAttempt = true;
      forwardedInAttempt = false;
    } else if (type === EVENT_REQUEST_FORWARDED) {
      if (inAttempt) forwardedInAttempt = true;
    } else if (type === EVENT_UPSTREAM_RESPONSE) {
      inAttempt = false;
      forwardedInAttempt = false;
    }
    sanitized.push(event);
  }

  if (malformedUnknown !== null) {
    return { unsupportedOnly: false, what: "", malformedUnknown };
  }
  if (reasons.length === 0) return null;
  const remainingIssues = checkEventLog(sanitized);
  if (remainingIssues.length > 0) {
    return { unsupportedOnly: false, what: "", malformedUnknown: null };
  }
  const unique = [...new Set(reasons)];
  return { unsupportedOnly: true, what: unique.join("; "), malformedUnknown: null };
}

/**
 * Detect a top-level `price_guard` whose `reason` is a well-formed identifier unknown to this
 * version of `gray-lane-verify` (forward compatibility for future disclosure reasons).
 *
 * All structural constraints on `price_guard` (`multiple_bps` u64 strictly above 10000, strict
 * two-key object) stay owned by `@gray/attest`'s canonical `receiptDocumentSchema` when
 * `verifyReceiptWithUnknownPriceGuard` parses `{ ...price_guard, reason: <known stand-in> }`, so
 * malformed `price_guard` objects still fail closed with `FAIL` without duplicating schema rules.
 */
function detectUnknownPriceGuardReason(receipt: Json): string | null {
  if (!isObject(receipt)) return null;
  const priceGuard = get(receipt, "price_guard");
  if (!isObject(priceGuard)) return null;
  const reason = get(priceGuard, "reason");
  if (typeof reason !== "string" || !FORWARD_COMPAT_ID_FORM.test(reason) || isPriceOverflowDisclosureReason(reason)) {
    return null;
  }
  return reason;
}

/**
 * Build a stand-in receipt replacing only `price_guard.reason` with a known closed reason while
 * preserving every other member of `price_guard` (and the receipt) verbatim so `@gray/attest`'s
 * canonical `receiptDocumentSchema` enforces all structural rules without duplicating schema code.
 */
function standInReceiptForUnknownPriceGuard(receipt: JsonObject): JsonObject {
  return {
    ...receipt,
    price_guard: {
      ...(get(receipt, "price_guard") as JsonObject),
      reason: PRICE_OVERFLOW_DISCLOSURE_REASONS[0],
    },
  };
}

/**
 * Parse receipt JSON text strictly with `@gray/attest`'s `parseReceipt`, substituting a known
 * stand-in `price_guard.reason` when `price_guard` carries a well-formed unknown future reason so
 * outer receipts still expose their peer attempts without duplicating schema rules. Always returns
 * the ORIGINAL parsed `Json` value (never the stand-in).
 */
export function parseReceiptTextForPeers(text: string): { readonly ok: true; readonly value: Json } | { readonly ok: false } {
  let value: Json;
  try {
    value = parseSerde(text);
  } catch {
    return { ok: false };
  }
  if (!isJcsValue(value)) return { ok: false };
  const candidate = detectUnknownPriceGuardReason(value) !== null && isObject(value)
    ? standInReceiptForUnknownPriceGuard(value)
    : value;
  return parseReceipt(candidate).ok ? { ok: true, value } : { ok: false };
}

/**
 * Whether a receipt's `unsupported` verdict comes strictly from an unknown top-level
 * `price_guard.reason` (not an unknown receipt version, event kind, translation policy, or
 * rewrite policy). Top-level `price_guard` does not change outer/peer event-log semantics, so
 * callers still verify peer receipts and fail closed (exit 1) if any peer check fails.
 */
export function isPriceGuardOnlyUnsupported(receipt: Pick<ResponseReceiptVerification, "verdict" | "checks">): boolean {
  if (receipt.verdict !== "unsupported") return false;
  const unsupported = receipt.checks.filter((check) => check.status === "unsupported");
  return unsupported.length > 0 && unsupported.every((check) => check.id === "price_guard");
}

/**
 * Verify a receipt carrying an unknown future `price_guard.reason`: preserves every member of
 * `price_guard` except substituting a known stand-in `reason` so `@gray/attest`'s strict schema
 * validates all structural rules (`multiple_bps` > 10000, no extra keys), event-log rules, keyset
 * digest, and body hashes, then re-verifies the Ed25519 signature strictly over the ORIGINAL
 * `receipt` bytes (including its real `price_guard.reason` and `multiple_bps`).
 */
async function verifyReceiptWithUnknownPriceGuard(
  receipt: JsonObject,
  receiptKeys: readonly KeyedPublicKey[],
  expect: {
    readonly workloadKeysetDigest: string;
    readonly requestBody?: Uint8Array;
    readonly responseBody?: Uint8Array;
  },
): Promise<Awaited<ReturnType<typeof verifyReceipt>>> {
  const base = await verifyReceipt(standInReceiptForUnknownPriceGuard(receipt), receiptKeys, expect);
  if (base.document === null) return base;

  const problems = base.problems.filter((problem) => problem.code !== "bad_signature");
  const key = receiptKeys.find((entry) => entry.key_id === base.document!.key_id);
  if (key !== undefined && key.algo === ALGO_ED25519 && !problems.some((problem) => problem.code === "invalid_document")) {
    let signingInput: Uint8Array | null = null;
    try {
      signingInput = receiptSigningInput(receipt);
    } catch (error) {
      problems.push({ code: "invalid_document", message: error instanceof Error ? error.message : String(error) });
    }
    if (signingInput !== null && !(await ed25519VerifyHex(key.public_key, signingInput, base.document.signature))) {
      problems.push({ code: "bad_signature", message: `the signature does not verify under ${key.key_id}` });
    }
  }
  return { ok: problems.length === 0, problems, document: base.document };
}

/**
 * When `parseReceipt` rejects a future `api_version` document (e.g. `aci/2` with changed fields),
 * verify its keyset digest and Ed25519 signature over the canonical JCS bytes directly. Returns
 * `null` when the document is not an unknown receipt version (normal parse failure).
 */
async function checkUnknownVersionEnvelope(
  receipt: Json,
  sealed: SealedKeyset,
  keysetDigest: string,
): Promise<{ readonly receiptId: string | null; readonly keysetDigest: string | null; readonly checks: readonly ReceiptCheck[] } | null> {
  if (!isObject(receipt)) return null;
  const apiVersion = get(receipt, "api_version");
  if (
    typeof apiVersion !== "string" ||
    !UNKNOWN_VERSION_FORM.test(apiVersion) ||
    apiVersion === ACI_API_VERSION ||
    apiVersion === RECEIPT_API_VERSION_GRAY_API
  ) {
    return null;
  }
  const checks: ReceiptCheck[] = [];
  const rawReceiptId = get(receipt, "receipt_id");
  const receiptId = typeof rawReceiptId === "string" ? rawReceiptId : null;
  const digest = get(receipt, "workload_keyset_digest");
  const keyId = get(receipt, "key_id");
  const signature = get(receipt, "signature");

  let cryptoOk = true;
  if (typeof digest !== "string" || digest !== keysetDigest) {
    cryptoOk = false;
    checks.push(fail("keyset_digest", `receipt names ${String(digest)}, keyset is ${keysetDigest}`));
  } else {
    checks.push(pass("keyset_digest", digest));
  }

  const key = typeof keyId === "string" ? sealed.keyset.receipt_signing_keys.find((entry) => entry.key_id === keyId) : undefined;
  if (key === undefined) {
    cryptoOk = false;
    checks.push(fail("receipt_signature", `the keyset lists no receipt key ${String(keyId)}`));
  } else if (key.algo !== ALGO_ED25519) {
    cryptoOk = false;
    checks.push(fail("receipt_signature", `unsupported receipt key algorithm: ${key.algo}`));
  } else if (typeof signature !== "string") {
    cryptoOk = false;
    checks.push(fail("receipt_signature", "missing or non-string signature"));
  } else {
    let signingInput: Uint8Array | null = null;
    try {
      signingInput = receiptSigningInput(receipt);
    } catch (error) {
      cryptoOk = false;
      checks.push(fail("receipt_signature", error instanceof Error ? error.message : String(error)));
    }
    if (signingInput !== null && !(await ed25519VerifyHex(key.public_key, signingInput, signature))) {
      cryptoOk = false;
      checks.push(fail("receipt_signature", `the signature does not verify under ${key.key_id}`));
    } else if (signingInput !== null) {
      checks.push(pass("receipt_signature", key.key_id));
    }
  }

  if (cryptoOk) {
    checks.unshift(unsupportedCheck("receipt_version", `receipt version ${cleanToken(apiVersion)}`));
  } else {
    checks.unshift(fail("receipt_version", `not ${ACI_API_VERSION}: ${cleanToken(apiVersion)}`));
  }
  return { receiptId, keysetDigest: typeof digest === "string" ? digest : null, checks };
}

function receiptChecks(
  verification: Awaited<ReturnType<typeof verifyReceipt>>,
  document: ReceiptDocument | null,
  options: VerifyResponseReceiptOptions,
  checkRawResponseBody: boolean,
  eventCompat: UnsupportedEventAnalysis | null,
): ReceiptCheck[] {
  const checks: ReceiptCheck[] = [];
  if (document === null) {
    const problem = verification.problems[0];
    checks.push(fail("receipt_parse", problem?.message ?? "the receipt did not parse"));
    return checks;
  }
  const has = (code: string): boolean => verification.problems.some((problem) => problem.code === code);
  const problemOf = (code: string): string => verification.problems.find((problem) => problem.code === code)?.message ?? "";

  // F-01: `verifyReceipt` returns the parsed document beside an `invalid_document` problem when the
  // signing input cannot be canonicalized. The signature was never checked in that case, so this is
  // a parse failure and a signature failure, never a pass.
  if (has("invalid_document")) {
    checks.push(fail("receipt_parse", problemOf("invalid_document")));
    checks.push(fail("receipt_signature", "not checked: the document is not canonical"));
    return checks;
  }

  // docs/design/one-address.md: `aci/1`, or `aci/1+gray-api` with `arrival: "gray_api"`; anything else fails here.
  const versionProblem = verification.problems.find((problem) => VERSION_PROBLEMS.includes(problem.code));
  if (versionProblem !== undefined) checks.push(fail("receipt_version", versionProblem.message));
  else checks.push(pass("receipt_version", document.api_version));
  // A genuine receipt of a request that arrived through Gray's API: the client's TLS ended at Cloudflare.
  if (versionProblem === undefined && document.arrival === RECEIPT_ARRIVAL_GRAY_API) {
    checks.push(fail(CLIENT_CONNECTION_CHECK, "the request arrived through Gray's API: the client's TLS ended at Cloudflare, not in the attested VM, so the client-to-VM leg is not covered"));
  }

  if (has("keyset_digest_mismatch")) checks.push(fail("keyset_digest", problemOf("keyset_digest_mismatch")));
  else checks.push(pass("keyset_digest", document.workload_keyset_digest));

  const signatureProblems = verification.problems.filter((problem) =>
    ["unknown_receipt_key", "unsupported_signature_algo", "bad_signature"].includes(problem.code),
  );
  if (signatureProblems.length > 0) {
    checks.push(fail("receipt_signature", signatureProblems.map((problem) => problem.message).join("; ")));
  } else {
    checks.push(pass("receipt_signature", document.key_id));
  }

  if (eventCompat !== null && eventCompat.malformedUnknown !== null) {
    checks.push(fail("event_log", eventCompat.malformedUnknown));
  } else if (eventCompat !== null && eventCompat.unsupportedOnly) {
    checks.push(unsupportedCheck("event_log", eventCompat.what));
  } else if (has("invalid_event_log")) {
    checks.push(fail("event_log", problemOf("invalid_event_log")));
  } else {
    checks.push(pass("event_log", `${document.event_log.length} events`));
  }

  if (options.outerContinuationExpanded !== undefined) {
    const receivedHash = bodyHashOf(document, EVENT_REQUEST_RECEIVED);
    const outer = options.outerContinuationExpanded;
    if (outer.modified === undefined || outer.modified.length === 0) {
      if (receivedHash === outer.expandedBodySha256) {
        checks.push(pass("request_received_hash", `${receivedHash} (matches outer request.continuation_expanded.expanded_body_sha256)`));
      } else {
        checks.push(fail("request_received_hash", `request.received.body_hash is ${String(receivedHash)}, outer request.continuation_expanded.expanded_body_sha256 is ${outer.expandedBodySha256}`));
      }
    } else if (options.expandedBody !== undefined) {
      const protocol = options.protocol ?? protocolForEndpoint(document.endpoint);
      const policy = textPolicyOf(outer.modified);
      const replayed = protocol !== null && isLaneProtocol(protocol) ? replayForwarded(options.expandedBody, protocol, outer.modified, [], policy) : null;
      const expected = replayed === null ? null : bodyHash(replayed);
      if (expected !== null && receivedHash === expected) {
        checks.push(pass("request_received_hash", `${receivedHash} (replayed from outer expanded body with ${outer.modified.length} declared entry op(s))`));
      } else {
        checks.push(fail("request_received_hash", `request.received.body_hash is ${String(receivedHash)}, expected ${String(expected)} after outer declared op(s)`));
      }
    } else if (receivedHash !== null && isDigestField(receivedHash)) {
      checks.push(
        skip(
          "request_received_hash",
          `not compared: ${receivedHash} is the entry's ${outer.modified.length} declared op(s) over the expanded body ${outer.expandedBodySha256}, which stays sealed in the entry, so they are not replayed`,
        ),
      );
    } else {
      checks.push(fail("request_received_hash", `request.received.body_hash is missing or malformed: ${String(receivedHash)}`));
    }
  } else if (has("request_body_mismatch")) checks.push(fail("request_received_hash", problemOf("request_body_mismatch")));
  else if (options.receivedBody !== undefined) checks.push(pass("request_received_hash", bodyHashOf(document, EVENT_REQUEST_RECEIVED) ?? "missing"));

  if (checkRawResponseBody) {
    if (has("response_body_mismatch")) checks.push(fail("response_returned_hash", problemOf("response_body_mismatch")));
    else checks.push(pass("response_returned_hash", bodyHashOf(document, EVENT_RESPONSE_RETURNED) ?? "missing"));
  }
  return checks;
}

/**
 * Validates one `request.continuation_expanded` event against its schema and cross-checks its
 * claimed expansions against the customer's raw `receivedBody` JSON (and optional `expandedBody`).
 */
export function checkContinuationExpandedEvent(
  rawEvent: Json,
  protocol: ReceiptProtocol | null,
  receivedBody: Uint8Array,
  expandedBody?: Uint8Array,
): { readonly ok: true; readonly event: ReceiptContinuationExpanded; readonly check: ReceiptCheck } | { readonly ok: false; readonly check: ReceiptCheck } {
  const parsed = requestContinuationExpandedSchema.safeParse(rawEvent);
  if (!parsed.success) {
    return { ok: false, check: fail("continuation_expanded", parsed.error.issues.map((issue) => issue.message).join("; ")) };
  }
  const data = parsed.data;
  if (protocol !== "open_ai_responses") {
    return { ok: false, check: fail("continuation_expanded", `request.continuation_expanded applies only to open_ai_responses, not ${String(protocol)}`) };
  }
  let body: Json;
  try {
    body = parseSerdeBytes(receivedBody);
  } catch {
    return { ok: false, check: fail("continuation_expanded", "the received request body is not valid JSON") };
  }
  if (!isObject(body)) {
    return { ok: false, check: fail("continuation_expanded", "the received request body is not a JSON object") };
  }
  if (data.previous_response_id_expanded) {
    const prev = get(body, "previous_response_id");
    if (typeof prev !== "string" || prev.length === 0) {
      return {
        ok: false,
        check: fail("continuation_expanded", "receipt claims previous_response_id_expanded, but the received request has no non-empty string previous_response_id"),
      };
    }
  }
  if (data.item_references_expanded > 0n) {
    const input = get(body, "input");
    let count = 0n;
    if (Array.isArray(input)) {
      for (const entry of input) {
        if (isObject(entry) && get(entry, "type") === "item_reference") count += 1n;
      }
    }
    if (count < data.item_references_expanded) {
      return {
        ok: false,
        check: fail(
          "continuation_expanded",
          `receipt claims ${data.item_references_expanded} item_references_expanded, but the received request has ${count} item_reference input entries`,
        ),
      };
    }
  }
  if (expandedBody !== undefined) {
    const actual = bodyHash(expandedBody);
    if (actual !== data.expanded_body_sha256) {
      return {
        ok: false,
        check: fail("continuation_expanded", `expanded_body_sha256 is ${data.expanded_body_sha256}, supplied expandedBody hashes to ${actual}`),
      };
    }
  }
  const parts: string[] = [];
  if (data.previous_response_id_expanded) parts.push("previous_response_id");
  if (data.item_references_expanded > 0n) parts.push(`${data.item_references_expanded} item_reference(s)`);
  if (data.include_encrypted_reasoning_added) parts.push("include encrypted reasoning");
  const event: ReceiptContinuationExpanded = {
    mode: data.mode,
    previous_response_id_expanded: data.previous_response_id_expanded,
    item_references_expanded: data.item_references_expanded,
    include_encrypted_reasoning_added: data.include_encrypted_reasoning_added,
    expanded_body_sha256: data.expanded_body_sha256,
  };
  return {
    ok: true,
    event,
    check: pass(
      "continuation_expanded",
      `zero-retention continuation expansion applied inside the attested entry TEE (${parts.join(", ")}); pre-rewrite expanded body ${data.expanded_body_sha256}`,
    ),
  };
}

function disallowedOps(policy: LaneRewritePolicy, protocol: LaneProtocol, ops: readonly RequestModifiedEvent[]): string[] {
  const bad: string[] = [];
  for (const op of ops) {
    if (op.declared_in !== policy.id) {
      bad.push(`${op.op} ${op.path} declared_in ${op.declared_in} != ${policy.id}`);
      continue;
    }
    const rule = rewriteRuleFor(policy, protocol, { op: op.op, path: op.path });
    if (rule === undefined) {
      bad.push(`${op.op} ${op.path} is not allowed for ${protocol}`);
      continue;
    }
    if (op.value_sha256 !== undefined || !ruleAllowsValue(rule, op.value)) {
      bad.push(`${op.op} ${op.path} carries a value disallowed by ${policy.id}`);
    }
  }
  return bad;
}

type SealedKeysetResult =
  | { readonly ok: true; readonly sealed: SealedKeyset }
  | { readonly ok: false; readonly message: string };

/**
 * The keyset's digest is always recomputed from the object the caller supplied, never taken from a
 * `SealedKeyset.digest` field: a caller (or a test double) can construct an object whose digest and
 * keyset disagree, and the whole point of the expected-digest check is that the value the receipt
 * keys are looked up in is the value that hashes to the expected digest (F-02).
 *
 * A `SealedKeyset` carries the served value (`value`), which preserves unknown members and is what
 * the ACI digest covers. A bare `WorkloadKeyset` has only the typed model, so `sealKeyset` hashes
 * that; unknown members cannot be supplied in that form by construction.
 */
function sealedKeyset(keyset: WorkloadKeyset | SealedKeyset): SealedKeysetResult {
  if (isSealedKeyset(keyset)) {
    const adopted = adoptKeyset(keyset.value);
    if (adopted === null) return { ok: false, message: "the supplied sealed keyset value is not a valid ACI keyset" };
    return { ok: true, sealed: adopted };
  }
  return { ok: true, sealed: sealKeyset(keyset) };
}

function isSealedKeyset(keyset: WorkloadKeyset | SealedKeyset): keyset is SealedKeyset {
  return "keyset" in keyset && "bytes" in keyset && "digest" in keyset;
}

/** S52/S55: the receipt names the attested lane's relay image, or none for a default-layout lane. */
function relayImageCheck(named: string | null, expected: string | null): ReceiptCheck {
  if (expected === null) {
    return named === null ? pass("relay_image", "a default-layout lane's receipt names no provider image") : fail("relay_image", `the receipt names provider image ${named}, but the attested lane is not a deployment lane`);
  }
  if (named === null) return fail("relay_image", `the receipt names no provider image; the attested lane runs ${expected}`);
  return named === expected ? pass("relay_image", named) : fail("relay_image", `the receipt names provider image ${named}; the attested lane runs ${expected}`);
}

function bodyHashOf(document: ReceiptDocument, type: string): string | null {
  const event = findEvent(document.event_log, type);
  const hash = event === undefined ? undefined : get(event, "body_hash");
  return typeof hash === "string" ? hash : null;
}

type TemplateMap =
  | { readonly ok: true; readonly byId: ReadonlyMap<string, string> }
  | { readonly ok: false; readonly message: string };

function templateMap(templates: readonly TemplateText[]): TemplateMap {
  if (!Array.isArray(templates)) return { ok: false, message: "templates is not an array" };
  const byId = new Map<string, string>();
  for (const entry of templates) {
    if (!isObject(entry as unknown as Json)) return { ok: false, message: "a template entry is not an object" };
    if (typeof entry.template_id !== "string" || entry.template_id === "") return { ok: false, message: "a template entry has no template_id" };
    if (typeof entry.text !== "string") return { ok: false, message: `template ${entry.template_id} has no text` };
    const previous = byId.get(entry.template_id);
    if (previous !== undefined && previous !== entry.text) {
      return { ok: false, message: `template ${entry.template_id} is supplied with two different texts` };
    }
    byId.set(entry.template_id, entry.text);
  }
  return { ok: true, byId };
}

/**
 * Render an untrusted template id into a check id that is one printable token: anything outside
 * `[A-Za-z0-9_.:-]` becomes `_`. A signed receipt can carry a template id with newlines or terminal
 * escapes, and check ids are printed by the CLI transcript (F-12).
 */
function checkIdPart(text: string): string {
  return text.replace(/[^A-Za-z0-9_.:-]/g, "_");
}

function pass(id: string, detail: string): ReceiptCheck {
  return { id, status: "pass", detail };
}

function fail(id: string, detail: string): ReceiptCheck {
  return { id, status: "fail", detail };
}

function skip(id: string, detail: string): ReceiptCheck {
  return { id, status: "skip", detail };
}

/** A PARTIAL line, always with its reason: the compiler refuses a new one without. */
function partialCheck(id: string, detail: string, partialReason: PartialReason): ReceiptCheck {
  return { id, status: "partial", detail, partialReason };
}

function cleanToken(text: string): string {
  const escaped = text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, (ch) => `\\u${(ch.codePointAt(0) ?? 0).toString(16).padStart(4, "0")}`);
  return escaped.length > 80 ? `${escaped.slice(0, 77)}...` : escaped;
}

function unsupportedCheck(id: string, what: string): ReceiptCheck {
  return { id, status: "unsupported", detail: `this receipt uses ${what} that gray-lane-verify ${PACKAGE_VERSION} does not know; update gray-lane-verify` };
}

type SuppliedSessionLookup =
  | { readonly state: "found"; readonly text: string }
  | { readonly state: "invalid"; readonly detail: string }
  | { readonly state: "absent" };

function lookupSuppliedAttestedSession(
  sessions: ReadonlyMap<string, string> | Readonly<Record<string, string>> | undefined,
  sessionId: string,
): SuppliedSessionLookup {
  if (sessions === undefined) return { state: "absent" };
  if (
    sessions instanceof Map ||
    (typeof sessions === "object" &&
      sessions !== null &&
      typeof (sessions as ReadonlyMap<string, unknown>).get === "function" &&
      typeof (sessions as ReadonlyMap<string, unknown>).has === "function")
  ) {
    const map = sessions as ReadonlyMap<string, unknown>;
    if (!map.has(sessionId)) return { state: "absent" };
    const value = map.get(sessionId);
    if (typeof value !== "string") {
      return {
        state: "invalid",
        detail: `invalid_utf8: supplied attestedSessions entry for ${sessionId} is not a string`,
      };
    }
    return { state: "found", text: value };
  }
  if (typeof sessions !== "object" || sessions === null || Array.isArray(sessions)) {
    return {
      state: "invalid",
      detail: "invalid_utf8: supplied attestedSessions is not a map or plain object",
    };
  }
  if (!Object.hasOwn(sessions, sessionId)) return { state: "absent" };
  const value = (sessions as Readonly<Record<string, unknown>>)[sessionId];
  if (typeof value !== "string") {
    return {
      state: "invalid",
      detail: `invalid_utf8: supplied attestedSessions entry for ${sessionId} is not a string`,
    };
  }
  return { state: "found", text: value };
}

/** The largest `upstream.verified.sent_at`: a u64, as the entry's writer (@gray/attest) allows. */
const SENT_AT_MAX = (1n << 64n) - 1n;

type ResolvedSessionText =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false; readonly detail: string };

/**
 * A `fides-cvm/v1` session's line. With the evidence the entry kept (supplied or fetched) and a quote verifier, the
 * machine is checked again (`verifyFidesSessionEvidence`): PASS, or FAIL when it does not hold. Without it the line
 * stays PARTIAL (`upstream_checked_by_entry`), and says why: not supplied, no longer kept by the entry, or not served.
 */
async function fidesEvidenceCheck(
  checkId: string,
  v: VerifiedFidesUpstream,
  sessionText: string,
  anchors: readonly AttestedUpstreamAnchor[],
  options: VerifyResponseReceiptOptions,
): Promise<ReceiptCheck> {
  const head = `fides-cvm/v1 anchor=${v.anchorId} model=${v.modelId} allowlist_version=${v.allowlistVersion} session=${v.sessionId.slice(0, 12)}...`;
  const partial = (why: string): ReceiptCheck =>
    partialCheck(checkId, `${head}: anchor, allowlist version and build match the release list; ${why}; the machine's measurements were checked by the entry, not by this verifier (upstream_checked_by_entry)`, "upstream_checked_by_entry");
  let bundleText: string | null = null;
  const supplied = options.fidesEvidence;
  if (supplied !== undefined) {
    const value = supplied instanceof Map ? supplied.get(v.sessionId) : Object.hasOwn(supplied, v.sessionId) ? (supplied as Readonly<Record<string, string>>)[v.sessionId] : undefined;
    if (typeof value === "string") bundleText = value;
  }
  if (bundleText === null && options.fetchFidesEvidence !== undefined) {
    let fetched: FetchAttestedSessionResult;
    try {
      fetched = await options.fetchFidesEvidence(v.sessionId);
    } catch (error) {
      fetched = { ok: false, reason: error instanceof Error ? error.message : String(error) };
    }
    if (!fetched.ok) {
      if (fetched.reason === "not_kept") return partial("the entry no longer keeps this session's evidence (it is kept about a month)");
      if (fetched.reason === "not_served") return partial("the entry keeps this session's evidence but does not give it out");
      return partial(`its evidence could not be read (${cleanToken(fetched.reason)})`);
    }
    bundleText = fetched.text;
  }
  if (bundleText === null) {
    const others = supplied === undefined ? 0 : supplied instanceof Map ? supplied.size : Object.keys(supplied).length;
    return partial(others > 0 ? "the evidence supplied is for another session, not this one" : "no evidence of the entry's was supplied");
  }
  if (options.fidesQuoteVerifierFor === undefined) return partial("this verifier has no TDX quote verifier to check the evidence with");
  const bundle = parseFidesEvidenceBundle(bundleText);
  if (bundle === null) return fail(checkId, `fides_evidence_invalid: ${head}: the entry's evidence is not a fides-evidence-bundle/1`);
  const read = await verifyAttestedSessionBytes(v.sessionId, sessionText);
  const anchor = anchors.find((a): a is FidesUpstreamAnchor => a.protocol === FIDES_CVM_PROTOCOL && a.id === v.anchorId);
  if (!read.ok || read.document.version !== FIDES_SESSION_VERSION || anchor === undefined) {
    return fail(checkId, `fides_evidence_invalid: ${head}: the session or its anchor could not be read again`);
  }
  const out = await verifyFidesSessionEvidence({
    sessionId: v.sessionId,
    document: read.document,
    record: bundle.record,
    pieces: bundle.pieces,
    anchor,
    quoteVerifierFor: options.fidesQuoteVerifierFor,
  });
  if (!out.ok) return fail(checkId, `${out.code}: ${head}: ${out.detail}`);
  const at = new Date(read.document.not_before_ms).toISOString();
  return pass(
    checkId,
    `${head}: checked again from the evidence the entry kept: the allowlist under the anchor's owner keys, the machine's TDX measurements, TLS key, configuration, build and GPUs, as of ${at}; that its challenge was fresh, and that no newer allowlist or equivocation was seen, are the entry's word`,
  );
}

/**
 * Verifies every `upstream.verified` event carrying `result: "verified"` (both `required: true`
 * and `required: false`) against its content-addressed `c8s-session/1` document, the receipt's
 * signed `served_at`, and `options.attestedUpstreams`. Invoked only after the outer receipt's
 * cryptographic checks pass, before protocol-specific branches.
 */
async function verifyAttestedUpstreamsInReceipt(input: {
  readonly events: readonly Json[];
  readonly servedAt: bigint;
  readonly options: VerifyResponseReceiptOptions;
  readonly checks: ReceiptCheck[];
}): Promise<VerifiedAttestedUpstream[]> {
  const { events, servedAt, options, checks } = input;
  const verifiedEvents = findEvents(events, EVENT_UPSTREAM_VERIFIED).filter(
    (ev) => get(ev, "result") === "verified",
  );
  if (verifiedEvents.length === 0) return [];

  const checkIdFor = (index: number): string =>
    verifiedEvents.length === 1 ? "attested_upstream" : `attested_upstream:${index + 1}`;

  type ParsedEventEntry =
    | {
        readonly ok: true;
        readonly checkId: string;
        readonly sessionId: string;
        readonly modelId: string;
        readonly required: boolean;
        readonly cacheScopeSha256?: string;
        readonly sentAt?: bigint;
      }
    | { readonly ok: false; readonly checkId: string; readonly detail: string };

  const parsedEntries: ParsedEventEntry[] = [];
  const uniqueSessionIds = new Set<string>();
  for (let index = 0; index < verifiedEvents.length; index += 1) {
    const ev = verifiedEvents[index]!;
    const checkId = checkIdFor(index);
    const sessionId = get(ev, "session_id");
    const modelId = get(ev, "model_id");
    const required = get(ev, "required");
    const cacheScopeSha256 = get(ev, "cache_scope_sha256");
    const sentAt = get(ev, "sent_at");
    if (typeof sessionId !== "string" || !SESSION_ID_PATTERN.test(sessionId)) {
      parsedEntries.push({
        ok: false,
        checkId,
        detail: "invalid_session_id: upstream.verified event has missing or malformed 64-hex session_id",
      });
      continue;
    }
    if (typeof modelId !== "string" || modelId.length === 0) {
      parsedEntries.push({
        ok: false,
        checkId,
        detail: "invalid_event: upstream.verified event has missing or empty model_id",
      });
      continue;
    }
    if (typeof required !== "boolean") {
      parsedEntries.push({
        ok: false,
        checkId,
        detail: "invalid_event: upstream.verified event has non-boolean required flag",
      });
      continue;
    }
    if (cacheScopeSha256 !== undefined && (typeof cacheScopeSha256 !== "string" || !SESSION_ID_PATTERN.test(cacheScopeSha256))) {
      parsedEntries.push({
        ok: false,
        checkId,
        detail: "invalid_cache_scope_sha256: upstream.verified event has malformed 64-hex cache_scope_sha256",
      });
      continue;
    }
    if (sentAt !== undefined && (typeof sentAt !== "bigint" || sentAt < 0n || sentAt > SENT_AT_MAX)) {
      parsedEntries.push({
        ok: false,
        checkId,
        detail: "invalid_sent_at: upstream.verified event has a sent_at that is not a u64 of whole seconds",
      });
      continue;
    }
    uniqueSessionIds.add(sessionId);
    parsedEntries.push({
      ok: true,
      checkId,
      sessionId,
      modelId,
      required,
      ...(cacheScopeSha256 !== undefined ? { cacheScopeSha256 } : {}),
      ...(sentAt !== undefined ? { sentAt } : {}),
    });
  }

  if (uniqueSessionIds.size > ATTESTED_SESSIONS_PER_RECEIPT_MAX) {
    checks.push(
      fail(
        "attested_upstream",
        `too_many_attested_sessions: receipt references more than ${ATTESTED_SESSIONS_PER_RECEIPT_MAX} attested upstream sessions (${uniqueSessionIds.size} unique)`,
      ),
    );
    return [];
  }

  const resolvedBySessionId = new Map<string, ResolvedSessionText>();
  const resolveSessionText = async (sessionId: string): Promise<ResolvedSessionText> => {
    const cached = resolvedBySessionId.get(sessionId);
    if (cached !== undefined) return cached;

    const supplied = lookupSuppliedAttestedSession(options.attestedSessions, sessionId);
    let resolved: ResolvedSessionText;
    if (supplied.state === "found") {
      resolved = { ok: true, text: supplied.text };
    } else if (supplied.state === "invalid") {
      resolved = { ok: false, detail: supplied.detail };
    } else if (options.fetchAttestedSession !== undefined) {
      try {
        const fetched = await options.fetchAttestedSession(sessionId);
        if (!fetched.ok) {
          resolved = {
            ok: false,
            detail: `session_fetch_failed: failed to fetch attested upstream session ${sessionId} (${cleanToken(fetched.reason)})`,
          };
        } else if (typeof fetched.text !== "string") {
          resolved = {
            ok: false,
            detail: `invalid_utf8: fetched attested upstream session ${sessionId} is not a string`,
          };
        } else {
          resolved = { ok: true, text: fetched.text };
        }
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        resolved = {
          ok: false,
          detail: `session_fetch_failed: failed to fetch attested upstream session ${sessionId} (${cleanToken(message)})`,
        };
      }
    } else {
      resolved = {
        ok: false,
        detail: `session_missing: attested upstream session document missing for ${sessionId}`,
      };
    }
    resolvedBySessionId.set(sessionId, resolved);
    return resolved;
  };

  const attestedUpstreams = options.attestedUpstreams ?? [];
  const verifiedList: VerifiedAttestedUpstream[] = [];
  let allOk = true;

  for (const entry of parsedEntries) {
    if (!entry.ok) {
      allOk = false;
      checks.push(fail(entry.checkId, entry.detail));
      continue;
    }
    const resolved = await resolveSessionText(entry.sessionId);
    if (!resolved.ok) {
      allOk = false;
      checks.push(fail(entry.checkId, resolved.detail));
      continue;
    }
    const verified = await verifyAttestedUpstreamSession({
      event: {
        sessionId: entry.sessionId,
        modelId: entry.modelId,
        required: entry.required,
        ...(entry.cacheScopeSha256 !== undefined ? { cacheScopeSha256: entry.cacheScopeSha256 } : {}),
        ...(entry.sentAt !== undefined ? { sentAt: entry.sentAt } : {}),
      },
      servedAt,
      canonicalText: resolved.text,
      attestedUpstreams,
    });
    if (!verified.ok) {
      allOk = false;
      checks.push(fail(entry.checkId, `${verified.code}: ${verified.detail}`));
      continue;
    }
    verifiedList.push(verified.verified);
    if (verified.verified.protocol === FIDES_CVM_PROTOCOL) {
      const line = await fidesEvidenceCheck(entry.checkId, verified.verified, resolved.text, attestedUpstreams, options);
      if (line.status === "fail") allOk = false;
      checks.push(line);
      continue;
    }
    checks.push(
      pass(
        entry.checkId,
        `cluster=${verified.verified.providerCluster} anchor=${verified.verified.anchorId} model=${verified.verified.modelId} seq=${verified.verified.logSeq} session=${verified.verified.sessionId.slice(0, 12)}...${verified.verified.cacheScopeSha256 !== undefined ? ` cache_scope=${verified.verified.cacheScopeSha256.slice(0, 12)}...` : ""}${verified.verified.earlierAnchor !== undefined ? `; ${earlierAnchorText(verified.verified.earlierAnchor)}` : ""}`,
      ),
    );
  }

  return allOk ? verifiedList : [];
}
