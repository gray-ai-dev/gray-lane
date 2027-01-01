import { PEER_FAILED_CODES, type PeerFailedCode } from "@gray/attest";
import { STACK_FAULT_WHYS, type StackFaultBy, type StackFaultWhy } from "./stack-health.ts";

/**
 * The stack VM's refusals before any frame (section 4.5 checks 1 to 6, and the header that is not an envelope), each
 * with its status. None registers anything at egress, so every one is `dialed: false`.
 */
export const PEER_REFUSAL_STATUS = Object.freeze({
  /** The `x-gray-peer` header is missing or not an envelope, or the follow-up's path names another rid. */
  peer_malformed: 400,
  /** Check 1: no entry the stack VM verified signed it (or it rebooted and lost its table): hello again. */
  peer_unknown: 401,
  /** Check 2: `aud` is another keyset's digest. */
  peer_audience: 403,
  /** Checks 3 and 4: `issued_ms` outside the window, a nonce seen, or `(entry, rid, n)` seen. */
  peer_replayed: 409,
  /** Check 5: the body's SHA-256 is not `received_sha256`. */
  peer_body_mismatch: 400,
  /** Check 6: the stack configuration has no such route of its relay. */
  route_unconfigured: 404,
  /** Check 6: the route is another relay's. */
  foreign_relay: 403,
  /** Internal error on the stack VM before dialing any vendor (e.g. body scanner trap): never blame the relay. */
  entry_internal: 500,
} as const);
export type PeerRefusalCode = keyof typeof PEER_REFUSAL_STATUS;
export const PEER_REFUSAL_CODES = Object.keys(PEER_REFUSAL_STATUS) as [PeerRefusalCode, ...PeerRefusalCode[]];

/** Why an attempt was not made: the lane's `stackPlan` codes a backend can still meet after its envelope checks. */
export const PEER_PLAN_CODES = ["config_unready", "no_relay_binding", "body_not_held", "upstream_not_official", "protocol", "stream_options_unusable", "body_over_stack_limit", "stack_rewrite_refused"] as const;
/**
 * The stack VM's trust gate refused the vendor's answer: before its commit (`relay_failed`: a vendor was dialed, nothing
 * was released; sent only to an entry that named `gate_refused`), or after it (`cut`: sent only to an entry that named
 * `gate_cut`). Not a fault of the relay's container or of egress, so not one of `STACK_FAULT_WHYS`, which the trace,
 * egress and the console's health lists read as one.
 */
export const PEER_GATE_REFUSED = "upstream_trust_policy_rejected";

/**
 * Canonical owner (`by`) of each `StackFaultWhy` word, shared by the gateway (`lane/stack-fault.ts`)
 * and `gray-jobs` (`request-index.ts`). A partner-reported `fault.by` can never exculpate a fault
 * whose canonical owner here is `"relay"` or `"egress"`.
 */
export const STACK_FAULT_OWNER: Readonly<Record<StackFaultWhy, StackFaultBy>> = Object.freeze({
  answer_too_large: "relay",
  attempt_after_release: "relay",
  attempt_ended: "gray",
  body_mismatch: "relay",
  body_unrecorded: "relay",
  egress_control: "gray",
  egress_limit: "egress",
  end_hold_bound: "relay",
  entry_closed: "gray",
  entry_internal: "gray",
  event_hold_bound: "relay",
  event_missing: "relay",
  event_mismatch: "relay",
  event_unrecorded: "relay",
  feed_invalid: "relay",
  first_byte_limit: "gray",
  no_event: "relay",
  no_vendor_answer: "relay",
  queued_unrecorded: "relay",
  relay_closed: "relay",
  relay_declined: "relay",
  relay_end_bound: "relay",
  relay_error_as_success: "relay",
  relay_error_status: "relay",
  relay_no_body: "relay",
  relay_stream_invalid: "relay",
  relay_transport: "relay",
  timeout: "gray",
  vendor_reset: "vendor",
});

/**
 * Canonical classification of every stack-VM / peer-hop `not_dialed` reason code.
 *
 * Single source of truth for the gateway's `peerFailed` availability accounting:
 * - `"route_availability_failure"`: the stack relay or VM failed without dialing the vendor.
 *   Counts as a route availability failure (`supplier_failure` -> `route_performance_hours.f`,
 *   ranking, breaker, uptime) ONLY — never `provider_failure` (does not blame the upstream vendor)
 *   and never billing. Unknown or missing codes fail closed to this class.
 * - `"relay_declined"`: the relay's declared pre-dial decline (`503 relay_declined` /
 *   `429 stack_account_cooling`). Excluded from `f` / breaker / ranking; tracked separately for
 *   sustained multi-workspace decline unavailability when there is no success in the window.
 * - `"entry_egress_refusal"`: entry, egress, client-request (including relay-local 4xx on
 *   `relay_error_status`), or trust-gate refusal before any relay failure. Excluded from route
 *   availability failures.
 * - `"peer_hop_infra"`: our-side entry-to-VM hop transport, TLS, timeout, pin, session, abort, or
 *   audience mismatch (`peer_connect_failed`, `peer_timeout`, `peer_tls_failed`,
 *   `peer_session_missing`, `peer_session_refused`, `peer_session_full`, `peer_unpinned`, `peer_pin_mismatch`,
 *   `peer_aborted`, `peer_audience`). Excluded from route availability failures so entry-side
 *   or ambiguous hop issues never hide a route, while keeping route activity and attempt code
 *   records intact.
 */

/**
 * Go egress's own refusals on `/peer/` (`deploy/tee/egress/errors.go`, `peer.go`), held in parity
 * by `deploy/tee/egress/stack_health_lists_test.go`.
 */
export const EGRESS_PEER_REFUSAL_CODES = [
  "egress_route_refused",
  "egress_method_refused",
  "egress_target_refused",
  "egress_host_refused",
  "egress_path_refused",
  "egress_spec_refused",
  "egress_body_too_large",
  "egress_body_invalid",
  "egress_internal",
  "egress_limit",
  "peer_attest_refused",
] as const;
export type EgressPeerRefusalCode = (typeof EGRESS_PEER_REFUSAL_CODES)[number];

/**
 * Go egress's unsent peer-hop dial/session failures (`deploy/tee/egress/errors.go`, `peer.go`),
 * shared with `workers/gateway/src/lane/peer-client.ts` and held in parity with Go egress.
 */
export const EGRESS_PEER_UNSENT_CODES = [
  "peer_unpinned",
  "peer_connect_failed",
  "peer_tls_failed",
  "peer_pin_mismatch",
  "peer_timeout",
  "peer_session_missing",
  "peer_session_refused",
  "peer_session_full",
] as const;
export type EgressPeerUnsentCode = (typeof EGRESS_PEER_UNSENT_CODES)[number];

/**
 * Go egress's refusals of a relay's own call (S16, S18, S32: `deploy/tee/egress/errors.go`), held in parity by
 * `deploy/tee/egress/stack_health_lists_test.go`: the body or headers the relay's software sent differ from the
 * client's request where the relay standard keeps them (`stack_rewrite_refused`, `stack_header_refused`,
 * `stack_high_risk_beta_refused`, the retired `stack_identity_mismatch`), or the relay sent it to an account of another
 * vendor (`stack_route_refused`). The client's request did not cause any of them: a relay that passes one on before any
 * vendor call answers for its route, and the stack VM sends no `relay_status` for it (`lane/backend.ts`), so the entry
 * counts it against the route and goes to the next one rather than refusing the request.
 */
export const EGRESS_RELAY_CHANGE_REFUSAL_CODES = [
  "stack_rewrite_refused",
  "stack_header_refused",
  "stack_high_risk_beta_refused",
  "stack_identity_mismatch",
  "stack_route_refused",
] as const;
export type EgressRelayChangeRefusalCode = (typeof EGRESS_RELAY_CHANGE_REFUSAL_CODES)[number];
const EGRESS_RELAY_CHANGE_REFUSAL_SET: ReadonlySet<string> = new Set(EGRESS_RELAY_CHANGE_REFUSAL_CODES);

/**
 * The stack VM's `end.code` when Gray's own S18 check failed on a relay's call before any vendor call: egress's feed
 * marks that `stack_rewrite_refused` without a path `check_failed` (an input of the entry's failed the check, or the
 * check answered other than its acceptance), and the relay's body was never judged. Not the relay's fault and not the
 * request's: the entry tries the next route and counts the attempt against nothing (`entry_egress_refusal`), and the
 * stack VM alerts (`lane_stack_check_failed`). Sent only to an entry that reads `check_failed`; an older one gets
 * `egress_control`, which it reads the same way.
 */
export const EGRESS_CHECK_FAILED_CODE = "egress_check_failed" as const;

/**
 * The stack VM's `end.code` when egress refused a continued Responses request because the relay put an earlier turn's
 * media into it by address (the feed's `restored_media`): no vendor was called, and it is no violation of the relay's.
 * The entry counts it against nothing and tells the client why (`restoredMediaRefused`); `route_attempts[].code` holds it,
 * so the refusals can be counted per relay. Sent only to an entry that reads `restored_media`; an older one gets
 * `relay_error_status`, as for any refusal of the relay's change.
 */
export const EGRESS_RESTORED_MEDIA_CODE = "egress_restored_media" as const;

/** Whether `code`, a `refused` record's code in egress's feed, is a refusal of what the relay changed (`EGRESS_RELAY_CHANGE_REFUSAL_CODES`). */
export function isEgressRelayChangeRefusal(code: string | null | undefined): code is EgressRelayChangeRefusalCode {
  return typeof code === "string" && EGRESS_RELAY_CHANGE_REFUSAL_SET.has(code);
}

/**
 * The word a receipt's `peer.failed` records for an unsent hop code. `peer_session_full` (peerlink's capacity refusal:
 * every session of the boot at its stream cap, or the stack VM's accept backlog full) is recorded as
 * `peer_session_refused`, and `entry_internal` (stack VM internal refusal before dialing any vendor) is recorded as
 * `peer_invalid`, which are the words every published verifier takes: `PEER_FAILED_CODES` (and `lane-verify`'s grammar
 * with it) stays as it is. The routing reads the wire code. Every other code is its own word.
 * lane/IMPLEMENTATION_NOTES.md "peer.failed for a full session".
 */
export function peerFailedReceiptCode<C extends string>(code: C): C | "peer_session_refused" | "peer_invalid" {
  if (code === "peer_session_full") return "peer_session_refused";
  if (code === "entry_internal") return "peer_invalid";
  return code;
}

/** Stack VM's 503 overload refusal before any frame (`workers/gateway/src/lane/backend.ts` `peerOverloaded`). */
export const PEER_OVERLOADED_CODE = "peer_overloaded" as const;
/** Relay's declared pre-dial decline (`503 relay_declined` / `429 stack_account_cooling`). */
export const RELAY_DECLINED_CODE = "relay_declined" as const;

export const STACK_NOT_DIALED_CLASSES = ["route_availability_failure", "relay_declined", "entry_egress_refusal", "peer_hop_infra"] as const;
export type StackNotDialedClass = (typeof STACK_NOT_DIALED_CLASSES)[number];

export type PeerPlanCode = (typeof PEER_PLAN_CODES)[number];

export type KnownStackNotDialedCode =
  | EgressPeerRefusalCode
  | EgressPeerUnsentCode
  | PeerFailedCode
  | PeerRefusalCode
  | PeerPlanCode
  | StackFaultWhy
  | typeof PEER_GATE_REFUSED
  | typeof PEER_OVERLOADED_CODE
  | typeof EGRESS_CHECK_FAILED_CODE
  | typeof EGRESS_RESTORED_MEDIA_CODE;

/**
 * Exhaustive classification table for every producer code across Go egress (`EGRESS_PEER_REFUSAL_CODES`,
 * `EGRESS_PEER_UNSENT_CODES`), `@gray/attest` (`PEER_FAILED_CODES`), `@gray/lane-wire` (`PEER_REFUSAL_CODES`,
 * `PEER_PLAN_CODES`, `STACK_FAULT_WHYS`, `PEER_GATE_REFUSED`), and the stack backend (`PEER_OVERLOADED_CODE`).
 * Adding a new producer code to any source list without classifying it here fails typecheck.
 */
export const STACK_NOT_DIALED_CLASS: Readonly<Record<KnownStackNotDialedCode, StackNotDialedClass>> = Object.freeze({
  // --- Declared relay decline (tracked separately for sustained multi-workspace decline unavailability) ---
  relay_declined: "relay_declined",

  // --- Our-side entry->VM peer hop / pin / session / abort / audience issues (excluded from route availability failures) ---
  peer_connect_failed: "peer_hop_infra",
  peer_timeout: "peer_hop_infra",
  peer_tls_failed: "peer_hop_infra",
  peer_session_missing: "peer_hop_infra",
  peer_session_refused: "peer_hop_infra",
  peer_session_full: "peer_hop_infra",
  peer_unpinned: "peer_hop_infra",
  peer_pin_mismatch: "peer_hop_infra",
  peer_aborted: "peer_hop_infra",
  peer_audience: "peer_hop_infra",
  // The stack VM has no room for the body: a state of the VM, which says nothing of the route.
  peer_overloaded: "peer_hop_infra",

  // --- Entry / egress / request / policy refusals (excluded from route availability failures) ---
  egress_route_refused: "entry_egress_refusal",
  egress_method_refused: "entry_egress_refusal",
  egress_target_refused: "entry_egress_refusal",
  egress_host_refused: "entry_egress_refusal",
  egress_path_refused: "entry_egress_refusal",
  egress_spec_refused: "entry_egress_refusal",
  egress_body_too_large: "entry_egress_refusal",
  egress_body_invalid: "entry_egress_refusal",
  egress_internal: "entry_egress_refusal",
  egress_limit: "entry_egress_refusal",
  peer_attest_refused: "entry_egress_refusal",
  body_not_held: "entry_egress_refusal",
  protocol: "entry_egress_refusal",
  stream_options_unusable: "entry_egress_refusal",
  body_over_stack_limit: "entry_egress_refusal",
  stack_rewrite_refused: "entry_egress_refusal",
  peer_malformed: "entry_egress_refusal",
  peer_replayed: "entry_egress_refusal",
  peer_body_mismatch: "entry_egress_refusal",
  attempt_ended: "entry_egress_refusal",
  egress_control: "entry_egress_refusal",
  egress_check_failed: "entry_egress_refusal",
  egress_restored_media: "entry_egress_refusal",
  entry_closed: "entry_egress_refusal",
  entry_internal: "entry_egress_refusal",
  timeout: "entry_egress_refusal",
  upstream_trust_policy_rejected: "entry_egress_refusal",

  // --- Route availability failures (relay / VM / route misconfiguration failures without dialing vendor) ---
  upstream_not_official: "route_availability_failure",
  config_unready: "route_availability_failure",
  no_relay_binding: "route_availability_failure",
  peer_unknown: "route_availability_failure",
  route_unconfigured: "route_availability_failure",
  foreign_relay: "route_availability_failure",
  peer_failed_after_send: "route_availability_failure",
  peer_invalid: "route_availability_failure",
  answer_too_large: "route_availability_failure",
  attempt_after_release: "route_availability_failure",
  body_mismatch: "route_availability_failure",
  body_unrecorded: "route_availability_failure",
  end_hold_bound: "route_availability_failure",
  event_hold_bound: "route_availability_failure",
  event_missing: "route_availability_failure",
  event_mismatch: "route_availability_failure",
  event_unrecorded: "route_availability_failure",
  feed_invalid: "route_availability_failure",
  first_byte_limit: "entry_egress_refusal",
  no_event: "route_availability_failure",
  no_vendor_answer: "route_availability_failure",
  queued_unrecorded: "route_availability_failure",
  relay_closed: "route_availability_failure",
  relay_end_bound: "route_availability_failure",
  relay_error_as_success: "route_availability_failure",
  relay_error_status: "route_availability_failure",
  relay_no_body: "route_availability_failure",
  relay_stream_invalid: "route_availability_failure",
  relay_transport: "route_availability_failure",
  vendor_reset: "route_availability_failure",
});

/** Every known producer code in `STACK_NOT_DIALED_CLASS`, in declaration order. */
export const KNOWN_STACK_NOT_DIALED_CODES: readonly KnownStackNotDialedCode[] = Object.freeze([
  ...new Set<KnownStackNotDialedCode>([
    ...EGRESS_PEER_REFUSAL_CODES,
    ...EGRESS_PEER_UNSENT_CODES,
    ...PEER_FAILED_CODES,
    ...PEER_REFUSAL_CODES,
    ...PEER_PLAN_CODES,
    ...STACK_FAULT_WHYS,
    PEER_GATE_REFUSED,
    PEER_OVERLOADED_CODE,
    EGRESS_CHECK_FAILED_CODE,
    EGRESS_RESTORED_MEDIA_CODE,
  ]),
]);

/** Closed code written to `route_attempts.code` when egress proves a `relay_declined` answer was pacing/rate-limit saturation. */
export const RELAY_PACING_DECLINED_CODE = "relay_pacing_declined" as const;
/** Closed code written when a stack relay returns a local HTTP error status without dialing the upstream vendor. */
export const RELAY_ERROR_STATUS_CODE = "relay_error_status" as const;
/** Closed code attached on Z24 model-check 200 OK answers so contract failures carry an explicit attempt code (N3). */
export const UPSTREAM_ANSWERED_CODE = "upstream_answered" as const;

/**
 * Closed-list attempt codes for Z24+ upstream/vendor attempt outcomes (non-`not_dialed` failures on both
 * direct and stack routes, plus `upstream_answered` on model-check 200 answers) so every Z24 failure
 * carries an explicit closed-list attempt code while pre-Z24 entries emit none (N3 soak guard).
 */
export const UPSTREAM_ATTEMPT_CODES = [
  "upstream_5xx",
  "upstream_429",
  "upstream_transport",
  "upstream_auth",
  "upstream_answer_defect",
  "upstream_refused",
  "upstream_error",
  UPSTREAM_ANSWERED_CODE,
] as const;
export type UpstreamAttemptCode = (typeof UPSTREAM_ATTEMPT_CODES)[number];
const UPSTREAM_ATTEMPT_CODE_SET: ReadonlySet<string> = new Set(UPSTREAM_ATTEMPT_CODES);

/** Closed fallback code written to `route_attempts.code` when an unrecognized `not_dialed` code arrives. */
export const ROUTE_ATTEMPT_UNKNOWN_CODE = "unknown" as const;

/**
 * Closed-list unsent refusal codes for attested-upstream attempts. Kept separate from
 * `EGRESS_PEER_UNSENT_CODES` and `STACK_NOT_DIALED_CLASS` (which track Go `/peer/` parity) and
 * merged only into `ROUTE_ATTEMPT_CODES`.
 */
export const EGRESS_ATTESTED_UNSENT_CODES = [
  "attested_unpinned",
  "attested_pin_mismatch",
  "attested_redirect_refused",
  "attested_tls_failed",
  "attested_attest_refused",
  "attested_translation_unsupported",
  "attested_equivocated_quarantined",
] as const;
export type EgressAttestedUnsentCode = (typeof EGRESS_ATTESTED_UNSENT_CODES)[number];
const EGRESS_ATTESTED_UNSENT_CODE_SET: ReadonlySet<string> = new Set(EGRESS_ATTESTED_UNSENT_CODES);

/** Canonical closed allowlist for `request_logs.route_attempts[].code`: never free text. */
export type RouteAttemptCode =
  | KnownStackNotDialedCode
  | UpstreamAttemptCode
  | EgressAttestedUnsentCode
  | typeof RELAY_PACING_DECLINED_CODE
  | typeof ROUTE_ATTEMPT_UNKNOWN_CODE;
export const ROUTE_ATTEMPT_CODES: readonly [RouteAttemptCode, ...RouteAttemptCode[]] = Object.freeze([
  ...KNOWN_STACK_NOT_DIALED_CODES,
  ...UPSTREAM_ATTEMPT_CODES,
  ...EGRESS_ATTESTED_UNSENT_CODES,
  RELAY_PACING_DECLINED_CODE,
  ROUTE_ATTEMPT_UNKNOWN_CODE,
] as unknown as [RouteAttemptCode, ...RouteAttemptCode[]]);

/** Whether `v` is a canonical closed-list `route_attempts[].code` value. */
export function isRouteAttemptCode(v: unknown): v is RouteAttemptCode {
  return (
    typeof v === "string" &&
    (Object.hasOwn(STACK_NOT_DIALED_CLASS, v) ||
      UPSTREAM_ATTEMPT_CODE_SET.has(v) ||
      EGRESS_ATTESTED_UNSENT_CODE_SET.has(v) ||
      v === RELAY_PACING_DECLINED_CODE ||
      v === ROUTE_ATTEMPT_UNKNOWN_CODE)
  );
}

/**
 * Coerces a raw `not_dialed` / attempt code into the closed `ROUTE_ATTEMPT_CODES` allowlist.
 * Returns `undefined` when absent or empty, the exact canonical code when known, and `"unknown"`
 * for any non-empty value outside the allowlist so free text is never emitted.
 */
export function canonicalRouteAttemptCode(code: string | null | undefined): RouteAttemptCode | undefined {
  if (typeof code !== "string" || code.length === 0) return undefined;
  return isRouteAttemptCode(code) ? code : ROUTE_ATTEMPT_UNKNOWN_CODE;
}

/**
 * Classifies a stack peer `not_dialed` outcome for route availability accounting.
 *
 * - If egress marked the refusal as its own (`egress === "capacity" | "refused"`), returns `"entry_egress_refusal"`.
 * - If the relay answered a local 4xx on `relay_error_status`, treats it as request-caused (`"entry_egress_refusal"`).
 * - Known codes are looked up in `STACK_NOT_DIALED_CLASS`.
 * - Unknown, empty, or missing codes fail closed to `"route_availability_failure"`.
 */
export function classifyStackNotDialed(
  code: string | null | undefined,
  egress?: "capacity" | "refused" | null,
  relayStatus?: number | null,
): StackNotDialedClass {
  if (egress === "capacity" || egress === "refused") return "entry_egress_refusal";
  if (
    code === "relay_error_status" &&
    typeof relayStatus === "number" &&
    Number.isInteger(relayStatus) &&
    relayStatus >= 400 &&
    relayStatus <= 499
  ) {
    return "entry_egress_refusal";
  }
  if (typeof code === "string" && Object.hasOwn(STACK_NOT_DIALED_CLASS, code)) {
    return STACK_NOT_DIALED_CLASS[code as KnownStackNotDialedCode];
  }
  return "route_availability_failure";
}
