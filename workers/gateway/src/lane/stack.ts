import { emitStructuredLog } from "@gray/config/wide-log";
import {
  EVENT_RELAY_STACK_APPENDED,
  EVENT_RELAY_STACK_CHANGED,
  RELAY_APPEND_POSITIONS,
  RELAY_CHANGE_OPS,
  RELAY_CHANGE_VALUES,
  RELAY_STACK_APPENDED_TEXTS_MAX_BYTES,
  RELAY_STACK_APPENDED_TEXTS_MAX_ITEMS,
  STACK_EGRESS_END_REASONS,
  STACK_TLS_HELLOS,
  attemptRefusedEvent,
  attemptStartedEvent,
  bodyHash,
  checkEventLog,
  jcsBytes,
  relayStackAppendedEvent,
  relayStackAppendedTextsEvent,
  relayStackChangedEvent,
  relayStackChangesOverflowEvent,
  relayStackModelEvent,
  requestModifiedEvent,
  requestReceivedEvent,
  sha256BareHex,
  stackEventsSha256,
  stackHeadersSha256,
  type StackResponseRewrite,
  stackRequestForwardedEvent,
  stackResponseReturnedEvent,
  upstreamResponseEvent,
  utf8Bytes,
  type ReceiptBuilder,
  type RelayAppend,
  type RelayAppendedText,
  type RelayChangeOp,
  type RelayStackChanges,
  type RelayStackChangesOverflow,
  type RelayStackModel,
  type RequestModifiedOp,
  type StackDroppedKind,
  type StackEndReason,
  type StackFeedIncompleteReason,
  type StackRefusalCode,
  type StackServedAs,
  type StackTlsHello,
} from "@gray/attest";
import { ApiError, ERROR_BODY_LIMIT } from "@gray/errors";
import {
  STACK_COOLING_KINDS,
  STACK_PACING_STATUS_MAX_ACCOUNTS,
  STACK_PACING_STATUS_PATH,
  STACK_PACING_STATUS_TIMEOUT_MS,
  heldFeed,
  pacingRetryAfterMsFromFeed,
  type PacingFeedAttemptShape,
  type StackCoolingKind,
  type StackPoolVerdict,
} from "./pacing-verdict.ts";
export {
  STACK_COOLING_KINDS,
  STACK_PACING_STATUS_MAX_ACCOUNTS,
  STACK_PACING_STATUS_PATH,
  STACK_PACING_STATUS_TIMEOUT_MS,
  heldFeed,
  pacingRetryAfterMsFromFeed,
  type PacingFeedAttemptShape,
  type StackCoolingKind,
  type StackPoolVerdict,
};
import { get, isObject, parseStrict, parseStrictBytes, type Json, type JsonObject } from "@gray/json";
import {
  FILL_OUTPUT_PATH,
  GRAY_LANE_RESPONSE_REWRITES_V1_ID,
  GRAY_LANE_RESPONSE_REWRITES_V2_ID,
  GRAY_LANE_REWRITES_V1,
  isPositionForProtocol,
  stackBodyDigest,
  stackBodyRewrite,
  stackEventDigest,
  stackEventRewrite,
  stackStoreOff,
  type AppendedText,
  type LaneProtocol,
  type StackRewritten,
} from "@gray/lane";
import {
  STACK_ATTEMPT_CLASSES,
  PEER_GATE_REFUSED,
  isEgressRelayChangeRefusal,
  STACK_VENDOR_CODES,
  STACK_VIOLATION_HEADER_FIELD_PATTERN,
  isValidStackViolationBodyField,
  stackPassedClientHeaders,
  type StackAttemptClass,
  type StackFaultBy,
  type StackFaultWhy,
  type StackVendorCode,
  type StackViolationToolUrlField,
} from "@gray/lane-wire";
import type { StackTrace, StackTraceAttempt } from "@gray/request-index";
import { SseDecoder, SseFrames, type SseEvent } from "@gray/protocol";
import type { StreamTimers } from "../client.ts";
import { OutputFill } from "../output-fill.ts";
import { base64Bytes } from "../crypto.ts";
import type { StackCaller, StackRelayAppend, StackRelayConfig, StackRelayRoute, StackVendor, StackViolationFound } from "./stack-config.ts";
import { StackDecodeError, stackDecodedBody } from "./stack-coding.ts";
import { STACK_FAULT_OWNER, relayFaulted, stackFaultWhy, type FaultLike } from "./stack-fault.ts";
import { STACK_CLIENT_HEADER, STACK_CONVERSATION_HEADER, STACK_ROUTE_MODEL_HEADER } from "./stack-rewrite.ts";
import { LANE_BODY_RAW_MAX_BYTES, PEER_DEFAULT_MAX_BODY_BYTES, RELAY_MAX_BODY_BYTES_HEADER, STACK_BODY_MAX_BYTES } from "./body-limits.ts";

/**
 * The entry's stack mode (docs/confidential-lane-supply-implementation.md S22–S27): one call to the
 * relay's own container is one `InferenceRun` attempt, and what of the container's answer reaches the
 * client is decided here, event by event, against the record of what the vendor sent.
 *
 * A call, in order (S23):
 *
 * 1. `PUT /v1/stack/requests/{rid}` on egress's control API: the client's bytes, raw query and own
 *    headers ({@link stackClientHeaders}), the route's vendor, the `RewriteSpec` the route's mapping and the
 *    relay's config allow, the attempt count and the request's deadline (S15, S32).
 * 2. `GET /v1/stack/requests/{rid}/events`: the feed of S17 records, read in the background for the
 *    whole call ({@link StackFeed}), each record checked against the receipt's shapes as it comes.
 * 3. `POST http://10.231.10.3:3000/<the protocol's path>?<the client's query>` on `RELAY` with the
 *    client's body with the required changes applied (`stack-rewrite.ts`), its own headers ({@link stackRelayHeaders}), `authorization: Bearer
 *    <inbound_token>` and `X-Gray-Request: <rid>`.
 *
 * The answer (S24). Nothing the container makes up may reach the client: an event is released only
 * when the feed holds an `event` record with the same S19 digest at the next position of the current
 * attempt, and what is released is Gray's own framing (`event:` with the event's type, its `data` text
 * as the container sent it, split into `data:` lines, a blank line). The container's own framing, its
 * `id`/`retry` fields and comments never reach the client; its data text does, verbatim, because an
 * honest container's is the vendor's own (re-serialising it would change bytes for nothing, and JCS
 * rounds an integer past 2^53). A non-stream answer is released as the container's body bytes once
 * their S19 digest (JCS) equals the feed's `body` record. Which of the two the answer is comes from
 * egress's `response` record (`stream`, S21b), never from the container's headers, all of which are
 * ignored but `Content-Encoding`; a container whose answer is the other kind fails closed. A coded answer (the
 * vendor's coded bytes passed through, S20) is decoded first, with egress's bounds (`stack-coding.ts`): the events
 * and the body are those of the decoded bytes, and the client gets them uncoded, as from an uncoded answer.
 *
 * What the container may add and Gray drops: comments (the decoder never makes them events) and one
 * usage-only Chat chunk (`"choices":[]` with `usage`, the measured new-api behaviour the relay standard
 * names). A retry inside the container is followed (a new `attempt` record resets the position) only
 * while nothing of the answer was released. Anything else ends the answer: a mismatched, injected,
 * dropped or reordered event, a new attempt after a released event, an SSE field other than
 * `event`/`data`/`id`/`retry` (`@gray/protocol` `SseDecoder`, the decoder the conformance tool uses), or
 * an event whose record does not arrive within the hold bound (UPSTREAM_SILENCE_MS; ERROR_BODY_WAIT_MS
 * when nothing the feed shows can record it, `#match`).
 *
 * The receipt (S26) is written from the feeds of a request's calls and what its client got
 * ({@link addStackReceipt}).
 *
 * When the container's answer cannot be released (an error status, a fault before the first event,
 * a transport failure) the feed decides what the client gets ({@link StackCall.outcome}): the vendor's
 * own status and body when the last vendor attempt answered an error (`error_body`), Gray's fixed
 * `lane_relay_failed` when a vendor attempt was dialed and nothing of it can be released, and "not
 * dialed" when no attempt reached a vendor, which is the only case another route may be tried (S25).
 * "Not dialed" is decided only once the rid ended at egress (DELETE) and the feed reached `done` (S32):
 * until then the container may still make a vendor call egress accepts.
 */

/** The relay container's origin on `relay_in` (S2, S4 `GRAY_RELAY_LISTEN`); `RELAY` is bound to it. */
export const STACK_RELAY_ORIGIN = "http://10.231.10.3:3000";

/**
 * The control API's origin on the `EGRESS` binding. Egress routes `/v1/stack/` before any Host rule
 * (deploy/tee/egress/server.go `ServeHTTP`), so the host only names the call in workerd's own logs.
 */
export const STACK_EGRESS_ORIGIN = "http://egress";

/** The header that carries the rid through the container to egress (S16, S21.3). */
export const STACK_REQUEST_HEADER = "x-gray-request";

/** The lane's fixed error for a relay container whose answer Gray cannot release (S24). */
export const LANE_RELAY_FAILED = "lane_relay_failed";

/** The fault word, and the attempt's recorded code, of a container's decline before any vendor call (`relayDeclined`). */
export const RELAY_DECLINED = "relay_declined";

/**
 * The recorded code of an attempt whose vendor answered 400 to the body the relay's software changed, when another
 * operator's route then served the request (`InferenceRun.relayChangeRefused`): its route's failure.
 */
export const RELAY_CHANGE_REFUSED = "relay_change_refused";

/**
 * 502 `lane_relay_failed`: the container's answer broke off (its connection, its status, egress's budget), as an upstream's may.
 * The sentence is the catalog's (the errors package test pins them equal) and makes two promises, both checked on
 * 2026-12-15. "Not charged": this 502 goes out only while nothing of the answer was released, and its hold is released
 * free; once part of a stream went out, the stream ends with an error event that carries the code and not this sentence,
 * and that hold is released free too (settlement-delivery.ts: a failed stream is charged only when the shard was
 * unavailable for a settle, which never carries this code). "Safe to retry": the client received no part of the answer, so
 * it ran no tool call from it, and Gray runs none itself; a retry repeats only what the provider ran for the request,
 * its hosted search, file search or sandboxed code, while remote MCP and web_fetch tools are refused on this route
 * (`STACK_REFUSED_TOOL_CLASSES`).
 */
export function laneRelayFailed(): ApiError {
  return new ApiError(502, LANE_RELAY_FAILED).withMessage("The response was interrupted before it finished. You were not charged, and it is safe to retry.");
}

/**
 * The lane's error for a relay whose answer failed Gray's check (S24): the container passed on an answer that is not
 * the one egress recorded from its provider. Not a break a repeat fixes: the same relay changes the same answer the same
 * way, so `x-should-retry` is false, and the attempt counts against the relay's route as any failed answer.
 */
export const UPSTREAM_ANSWER_REFUSED = "upstream_answer_refused";

/** What failed Gray's check, in a few words for the customer, by the fault's word (`StackFault.why`). */
const REFUSED_WHYS: ReadonlyMap<StackFaultWhy, string> = new Map<StackFaultWhy, string>([
  ["event_mismatch", "an event that differs from the one its provider sent"],
  ["event_unrecorded", "an event its provider did not send"],
  ["event_hold_bound", "an event its provider did not send"],
  ["event_missing", "it left out events its provider sent"],
  ["no_event", "events with no provider answer behind them"],
  ["attempt_after_release", "a second provider attempt after part of the first had been passed on"],
  ["body_mismatch", "a body that differs from the one its provider sent"],
  ["body_unrecorded", "a body with no provider answer behind it"],
  ["relay_stream_invalid", "a stream that is not valid event-stream text"],
]);

/** 502 `upstream_answer_refused`, naming what failed the check (`why`, a fault word). */
export function upstreamAnswerRefused(why: string | null): ApiError {
  const what = (why === null ? undefined : REFUSED_WHYS.get(why as StackFaultWhy)) ?? "an answer that is not its provider's";
  return new ApiError(502, UPSTREAM_ANSWER_REFUSED)
    .withMessage(
      `The relay's software did not pass on its provider's answer as the provider sent it (${what}), so Gray refused it there. You are not charged for it. The same relay would change the answer the same way, so sending the request again may fail the same way.`,
    )
    .noRetry();
}

/**
 * The lane's own error for an attempt a stack fault ended, by the fault: `upstream_answer_refused` for an answer that
 * failed Gray's check, `lane_relay_failed` for any other fault of the relay's container or of egress's budget; null for
 * the vendor's own end and Gray's own bounds, which keep their codes (lane/stack-fault.ts, the fault matrix). `fault` is
 * the stack VM's (a peer attempt's `end` trace) or the entry's own call's; `code` an `end.code` when no trace came with it
 * (a stack VM before S43's traces, or one that could not build its trace), whose owner the word names (`STACK_FAULT_OWNER`).
 */
export function laneFaultCode(fault: FaultLike | null, code: string | null = null): typeof UPSTREAM_ANSWER_REFUSED | typeof LANE_RELAY_FAILED | null {
  const why = stackFaultWhy(fault?.why) ?? stackFaultWhy(code);
  if (why === null) return fault !== null && relayFaulted(fault) ? LANE_RELAY_FAILED : null;
  if (REFUSED_WHYS.has(why)) return UPSTREAM_ANSWER_REFUSED;
  return relayFaulted({ by: fault?.by ?? STACK_FAULT_OWNER[why], why }) ? LANE_RELAY_FAILED : null;
}

/** What `peerEndVerdict` reads of a peer attempt's end: the lane's own code, its trust gate's refusal, its own limit, or nothing. */
export type PeerVerdict =
  | { readonly kind: "lane"; readonly code: typeof UPSTREAM_ANSWER_REFUSED | typeof LANE_RELAY_FAILED }
  | { readonly kind: "gate" }
  | { readonly kind: "own_limit" }
  | { readonly kind: "none" };

/**
 * The stack VM's verdict on a peer attempt that ended badly, the one reading of it the entry's paths share (`peerFailed`,
 * `peerUncommitted`, the stream's relay, a buffered answer): a fault of the relay's or of its answer (`laneFaultCode` of the
 * trace's last fault, else of `end.code`) is the lane's own code; else `end.code` `PEER_GATE_REFUSED` is its trust gate's
 * refusal of the vendor's answer (GL-23), on a `cut` end, or on an end the caller already read as a failure before
 * anything was released (`outcome` absent: a `relay_failed` outcome); else `end.own_limit` is a limit of Gray's own on the
 * stack VM, which counts against no route; anything else is no verdict, and the caller keeps its own reading. `end` is
 * null when none came.
 */
export function peerEndVerdict(fault: FaultLike | null, end: { readonly outcome?: string; readonly code?: string | null; readonly own_limit?: true | undefined } | null): PeerVerdict {
  const code = laneFaultCode(fault, end?.code ?? null);
  if (code !== null) return { kind: "lane", code };
  if (end !== null && end.code === PEER_GATE_REFUSED && (end.outcome === undefined || end.outcome === "cut")) return { kind: "gate" };
  if (end?.own_limit === true) return { kind: "own_limit" };
  return { kind: "none" };
}

/**
 * Egress refused the rid's registration for its capacity: 503 `stack_requests_full` (its count of rids, or its stack
 * budget cannot take the rid's size) or 503 `egress_limit` (its body budget). Nothing reached a vendor.
 */
export function registrationCapacityRefused(status: number, code: string | null | undefined): boolean {
  return status === 503 && (code === "stack_requests_full" || code === "egress_limit");
}

/** A refused registration's outcome: not dialed, `egress_limit` when it was egress's capacity. */
function registrationRefused(status: number, code: string | null | undefined): StackOutcome {
  return registrationCapacityRefused(status, code) ? { kind: "not_dialed", code: "egress_limit" } : { kind: "not_dialed" };
}

/** The ApiError of `laneFaultCode`'s answer. */
export function laneFaultError(code: typeof UPSTREAM_ANSWER_REFUSED | typeof LANE_RELAY_FAILED, why: string | null): ApiError {
  return code === UPSTREAM_ANSWER_REFUSED ? upstreamAnswerRefused(why) : laneRelayFailed();
}

/**
 * Gray's keep-alive on a stack relay's stream (S32): an SSE comment for every protocol, where the main
 * lane gives an Anthropic client the API's own `ping` event (client.ts `keepAliveFrame`). Comments are
 * not events (S19), so the client's chain stays the vendor's.
 */
export const STACK_KEEP_ALIVE: Uint8Array = new TextEncoder().encode(": keep-alive\n\n");

/** The path each protocol is served at on the container (the relay standard, rule 1). */
export const STACK_RELAY_PATHS: Readonly<Record<LaneProtocol, string>> = Object.freeze({
  anthropic_messages: "/v1/messages",
  open_ai_chat: "/v1/chat/completions",
  open_ai_responses: "/v1/responses",
});

/**
 * The client's own headers a stack request carries (owner, 2026-11-18: Gray sets no client-identity header of its own;
 * the client's go through unchanged): `@gray/lane-wire`'s one closed rule (`stack-client-headers.ts`), by lower-case
 * name in name order, each value as fetch's `Headers` reads it (a repeated header joined with ", "). The client's
 * user-agent, `x-app`, `x-stainless-*`, the protocol's `anthropic-*` or `openai-*` headers (its behaviour headers
 * among them) and its session and request ids; never the customer's Gray credential, cookies, hop-by-hop or framing
 * headers, Gray's `x-gray-*`, or what an address or a proxy adds. The same set is the container's, the peer hop's and
 * the registration's `headers` (S32), from which egress starts the vendor's header set.
 */
export function stackClientHeaders(client: Headers, protocol: LaneProtocol): Record<string, string> {
  return stackPassedClientHeaders(protocol, client);
}

/**
 * The headers of the container call: the client's own ({@link stackClientHeaders}), the inbound token, the rid, the
 * config route it serves (`X-Gray-Route-Model`: the body's `model` is the upstream one, `stack-rewrite.ts`) and the
 * request's conversation (`X-Gray-Conversation`, absent when the client named no session), and the client's class
 * (`X-Gray-Client`, absent from an entry that names none).
 */
export function stackRelayHeaders(client: Headers, protocol: LaneProtocol, inboundToken: string, rid: string, routeModel: string, conversation?: string, clientClass?: string): Headers {
  const headers = new Headers(stackClientHeaders(client, protocol));
  headers.set("content-type", "application/json");
  headers.set("authorization", `Bearer ${inboundToken}`);
  headers.set(STACK_REQUEST_HEADER, rid);
  headers.set(STACK_ROUTE_MODEL_HEADER, routeModel);
  if (conversation !== undefined) headers.set(STACK_CONVERSATION_HEADER, conversation);
  if (clientClass !== undefined) headers.set(STACK_CLIENT_HEADER, clientClass);
  return headers;
}

/**
 * The client headers an entry forwards over the peer hop (docs/confidential-lane-stack-routing.md section 4.5): the
 * client's own ({@link stackClientHeaders}), the set the stack VM's attempt reads from its request (it applies the same
 * rule again), and no other: never the client's credential.
 */
export function stackPeerHeaders(client: Headers, protocol: LaneProtocol): Record<string, string> {
  return stackClientHeaders(client, protocol);
}

/**
 * The client's raw query (S32), without its `?`: sliced out of the request's URL text rather than
 * rebuilt through `URL`, so no escape is decoded or re-encoded (as `egressUrlOf` keeps a path); "" when
 * there is none.
 */
export function stackRawQuery(url: string): string {
  const at = url.indexOf("?");
  if (at < 0) return "";
  const hash = url.indexOf("#", at);
  return url.slice(at + 1, hash < 0 ? undefined : hash);
}

// ---------------------------------------------------------------------------------------------
// The registration (S15, S18, S23).
// ---------------------------------------------------------------------------------------------

/** S18's `RewriteSpec`, as the entry registers it. */
export interface StackRewriteSpec {
  readonly model: { readonly to: string };
  readonly cap?: { readonly field: string; readonly max: number };
  readonly set?: readonly { readonly path: string; readonly value: Json }[];
  readonly remove?: readonly string[];
  readonly append?: readonly StackRelayAppend[];
  /**
   * The receipt describes the relay's own changes (`relay_stack.changed`), so egress accepts them (docs/relay-request-
   * changes.md). Absent for a customer who chose relays that change nothing: egress then refuses any body change and
   * sends the vendor Gray's own headers.
   */
  readonly relay_changes?: true;
}

/**
 * The `RewriteSpec` of one stack route (S23): the route's upstream model; the config route's cap,
 * exactly as the relay was told it (C2-config's rule: never a per-request lower one, since the relay
 * can only obey its config); the sets egress requires (`store: false` on every OpenAI Chat and Responses route, so
 * nothing is stored under the relay's account, and on an OpenAI-compatible vendor's route whose row says it stores
 * (`stackStoreOff`; a vendor without stored completions is sent no `store` of Gray's); D129's Codex `stream: true` on a `chatgpt_codex` route; Chat's
 * `include_usage` on a stream, which Gray bills by); every removal
 * the published v1 policy lets a relay make for the protocol (the relay standard's rule 4 table); and
 * the relay's registered appends at the protocol's two positions. Egress refuses a spec whose append
 * names another protocol's position, so the appends are filtered by protocol, never rewritten. With
 * `relay_changes` the relay's own changes are accepted and described in the receipt, unless the customer opted out.
 */
export function stackRewriteSpec(input: {
  readonly protocol: LaneProtocol;
  readonly upstreamModel: string;
  readonly route: StackRelayRoute;
  readonly stream: boolean;
  readonly appends: readonly StackRelayAppend[];
  /** False for a customer who chose relays that change nothing (routing preference `relay_changes: "exclude"`). */
  readonly relayChanges: boolean;
  /** True for Anthropic `/v1/messages/count_tokens`: omits `cap` and `set`. */
  readonly countTokens?: boolean;
}): StackRewriteSpec {
  const { protocol } = input;
  const count = input.countTokens === true;
  const set: { path: string; value: Json }[] = [];
  if (!count) {
    // No OpenAI request is stored under a relay's account (docs/relay-request-changes.md P2), Codex's included (D129).
    if ((protocol === "open_ai_chat" || protocol === "open_ai_responses") && stackStoreOff(input.route.vendor)) set.push({ path: "/store", value: false });
    if (protocol === "open_ai_responses" && input.route.vendor === "chatgpt_codex") set.push({ path: "/stream", value: true });
    if (protocol === "open_ai_chat" && input.stream) set.push({ path: "/stream_options/include_usage", value: true });
  }
  const remove = GRAY_LANE_REWRITES_V1.protocols[protocol].filter((rule) => rule.op === "remove_member").map((rule) => rule.path);
  const append = input.appends.filter((entry) => isPositionForProtocol(protocol, entry.position));
  return {
    model: { to: input.upstreamModel },
    ...(!count && input.route.cap !== null ? { cap: { field: input.route.cap.field, max: input.route.cap.max } } : {}),
    ...(set.length === 0 ? {} : { set }),
    ...(remove.length === 0 ? {} : { remove }),
    ...(append.length === 0 ? {} : { append }),
    ...(input.relayChanges ? { relay_changes: true as const } : {}),
  };
}

/**
 * The config route a snapshot route is served by (section 8): the same requested model, protocol and
 * vendor, and the same upstream model, or null. A route whose config entry is missing or names another
 * upstream model is one the relay's container would route differently from Gray's snapshot (a version
 * between the two), so no attempt goes there.
 */
export function stackRouteOf(config: StackRelayConfig, route: { readonly model: string; readonly upstreamModel: string; readonly protocol: LaneProtocol; readonly vendor: StackVendor }): StackRelayRoute | null {
  return config.routes.find((r) => r.requested_model === route.model && r.protocol === route.protocol && r.vendor === route.vendor && r.upstream_model === route.upstreamModel) ?? null;
}


/** A rid: 128 random bits in lower hex (§1). */
export function newStackRid(): string {
  return crypto.randomUUID().replaceAll("-", "");
}

// ---------------------------------------------------------------------------------------------
// The feed (S17).
// ---------------------------------------------------------------------------------------------

/** One vendor attempt of the call as the feed reports it. */
export interface StackFeedAttempt {
  readonly n: number;
  /** The `attempt` record: absent for a call refused before egress accepted it. */
  accepted: {
    readonly accountId: string;
    readonly proxyId: string | null;
    readonly method: string;
    readonly path: string;
    readonly querySha256: string;
    readonly headersSha256: string;
    readonly bodySha256: string;
    /** SHA-256 of the forwarded body's JCS form (S26 `body_jcs_sha256`). */
    readonly bodyJcsSha256: string;
    /** The `request.modified` ops egress reported (S18), as written. */
    readonly ops: readonly JsonObject[];
    readonly appended: readonly RelayAppend[];
    /**
     * The relay's own changes egress reported (its record's `changed`, docs/relay-request-changes.md), or null when
     * it changed nothing outside the declared rules: the receipt's `relay_stack.changed`.
     */
    readonly changed: RelayStackChanges | null;
    /**
     * Structured overflow summary and pre-truncation SHA-256 commitments (`changes_overflow`) when `changed`
     * omitted values or dropped entries past the 8 KiB cap; null otherwise.
     */
    readonly changesOverflow: RelayStackChangesOverflow | null;
    /** Verified UTF-8 preimages of templates appended in this attempt (`appended_texts`), empty when absent. */
    readonly appendedTexts: readonly RelayAppendedText[];
    /** Requested and upstream `/model` names verified by egress (`model`), or null when absent from the feed. */
    readonly model: RelayStackModel | null;
    /**
     * The record's `tls_hello`: `relay` when the call was made in a vendor tunnel, so the vendor's TLS handshake had
     * the shape of the relay's software (egress mirror_hello.go); null otherwise. The receipt's
     * `request.forwarded.tls_hello`.
     */
    readonly tlsHello: StackTlsHello | null;
  } | null;
  /**
   * The `refused` record: before acceptance (a check code, with the account egress resolved, null for
   * `stack_credential_unknown`), or after it (a dial code: the vendor was never reached, D72).
   */
  refused: {
    readonly code: string;
    readonly path: string | null;
    readonly header: string | null;
    readonly accountId: string | null;
    readonly proxyId: string | null;
    readonly coolingKind?: StackCoolingKind;
    readonly retryAfterMs?: number;
    /** Closed URL-bearing kept-tool class (`mcp` or `web_fetch`) emitted by egress on `/tools` refusals. */
    readonly toolClass?: StackRefusedToolClass;
    /** True when egress ran URL-bearing kept-tool classification on this `/tools` refusal (`tools_url_subfields`). */
    readonly toolsUrlSubfields?: true;
    /** True when Gray's own S18 check failed on the call (`check_failed`): the relay's body was never judged. */
    readonly checkFailed?: true;
    /** True when the call was refused for an earlier turn's media the relay sent by address (`restored_media`). */
    readonly restoredMedia?: true;
  } | null;
  /**
   * The `response` record. `stream` is egress's own decision whether it digests the answer event by event
   * (S17, S21b): the one source of whether the container's answer is read as a stream.
   */
  response: { readonly status: number; readonly headers: Readonly<Record<string, string>>; readonly stream: boolean } | null;
  /** The S19 digests of the vendor's events, in `seq` order. */
  readonly events: string[];
  body: { readonly digest: string; readonly bytes: number } | null;
  errorBody: Uint8Array | null;
  /**
   * The body egress forwarded to the vendor, the relay's changes included (`forwarded`, asked for by a backend's
   * registration only: docs/design/relay-debug-sharing.md): its bytes, or null bytes when egress left them out for its
   * budget; null without the record.
   */
  forwarded: { readonly bytes: Uint8Array | null; readonly size: number } | null;
  end: { readonly reason: StackEndReason; readonly bytes: number } | null;
  /**
   * How the call ended (S34 `STACK_ATTEMPT_CLASSES`), as egress wrote it on the last record (`end` or
   * `refused`), and the vendor error's code egress read (S35, `end` only; null for a 2xx answer).
   */
  class: StackAttemptClass | null;
  vendorCode: StackVendorCode | null;
  /** Egress's word on the connection the call went out on (`end.conn_reused`); null when it got none, or none was said. */
  connReused: boolean | null;
  /** The entry's clock as it took the attempt's first record, its `response` and its last record (S43). */
  readonly at: number;
  responseAt: number | null;
  endedAt: number | null;
}

const LOWER_HEX_32 = /^[0-9a-f]{64}$/;

/** Closed URL-bearing kept-tool classes egress emits on `refused` feed records for `/tools` refusals. */
export const STACK_REFUSED_TOOL_CLASSES = ["mcp", "web_fetch"] as const;
export type StackRefusedToolClass = (typeof STACK_REFUSED_TOOL_CLASSES)[number];

const STACK_REFUSED_TOOL_CLASS_FIELD: Readonly<Record<StackRefusedToolClass, StackViolationToolUrlField>> = {
  mcp: "/tools/mcp",
  web_fetch: "/tools/web_fetch",
};

function refusedToolClassOf(value: Json | undefined): StackRefusedToolClass | undefined {
  if (typeof value !== "string") return undefined;
  return (STACK_REFUSED_TOOL_CLASSES as readonly string[]).includes(value) ? (value as StackRefusedToolClass) : undefined;
}

function coolingKindOf(value: Json | undefined): StackCoolingKind | undefined {
  if (typeof value !== "string") return undefined;
  return (STACK_COOLING_KINDS as readonly string[]).includes(value) ? (value as StackCoolingKind) : undefined;
}

function positiveIntOf(value: Json | undefined): number | undefined {
  const n = typeof value === "bigint" ? Number(value) : value;
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 1 ? n : undefined;
}

/** The longest answer that names accounts (`name_unused`): every account a question may hold, each id at egress's 128 bytes, quoted. */
const NAMED_STATUS_MAX_BYTES = STACK_PACING_STATUS_MAX_ACCOUNTS * (128 + 3) + 256;

/**
 * One `POST /v1/stack/pacing/status` for `accounts` and `model`: egress's answer object, or null on any error, non-200,
 * an answer that is not one JSON object or longer than its bound, or past `STACK_PACING_STATUS_TIMEOUT_MS`. Never trusts container headers.
 */
async function postStackPacingStatus(
  egress: (url: string, init: RequestInit) => Promise<Response>,
  accounts: readonly string[],
  model: string,
  caller: StackCaller,
  timers: StreamTimers,
  countTokens = false,
  nameUnused = false,
): Promise<JsonObject | null> {
  if (accounts.length === 0 || accounts.length > STACK_PACING_STATUS_MAX_ACCOUNTS) return null;
  const controller = new AbortController();
  const timer = timers.setTimeout(() => controller.abort("pacing_status_timeout"), STACK_PACING_STATUS_TIMEOUT_MS);
  try {
    const response = await egress(`${STACK_EGRESS_ORIGIN}${STACK_PACING_STATUS_PATH}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ accounts: [...accounts], model, client_class: caller.clientClass, protocol: caller.protocol, requested_model: caller.requestedModel, ...(countTokens ? { count_tokens: true } : {}), ...(nameUnused ? { name_unused: true } : {}) }),
      signal: controller.signal,
    });
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => {});
      return null;
    }
    const raw = await readAtMost(response.body, nameUnused ? NAMED_STATUS_MAX_BYTES : DECLINE_READ_MAX_BYTES);
    if (raw === null) return null;
    const parsed = parseStrictBytes(raw);
    return isObject(parsed) ? parsed : null;
  } catch {
    return null;
  } finally {
    timers.clearTimeout(timer);
  }
}

/**
 * All-active-accounts check (`POST /v1/stack/pacing/status`): asks egress (never trusting container headers) whether
 * every active account for `(vendor, model)` is currently blocked by pacing or rate-limit cooling (`wait`, the earliest
 * opening), or held (`held`). Bounded by `STACK_PACING_STATUS_TIMEOUT_MS` and fails closed to `null` on any error,
 * non-200, or an answer of another shape. `countTokens` asks for a token count: egress then reads the accounts' slots for
 * counts in place of their answers' (stack_pacing.go `acquireCount`).
 */
export async function queryStackPacingStatus(
  egress: (url: string, init: RequestInit) => Promise<Response>,
  accounts: readonly string[],
  model: string,
  caller: StackCaller,
  timers: StreamTimers,
  countTokens = false,
): Promise<StackPoolVerdict | null> {
  const parsed = await postStackPacingStatus(egress, accounts, model, caller, timers, countTokens);
  if (parsed === null) return null;
  const held = get(parsed, "held");
  if (held !== undefined && typeof held !== "boolean") return null;
  if (get(parsed, "blocked") === false) return held === true ? { kind: "held" } : null;
  if (get(parsed, "blocked") !== true || held === true) return null;
  const kind = coolingKindOf(get(parsed, "kind"));
  const waitMs = positiveIntOf(get(parsed, "retry_after_ms"));
  if ((kind !== "pacing" && kind !== "rate_limit") || waitMs === undefined) return null;
  return { kind: "wait", ms: waitMs };
}

/**
 * How many of `accounts` egress says could take a call for `model` now (`free` of `POST /v1/stack/pacing/status`: no
 * enforced cooling entry, no pacing wait), for an attempt's `end.account_fault`. Null, and the member left out, on any
 * failure of the check (`postStackPacingStatus`), and when the answer has no `free` (an egress before it) or one that is
 * not a whole number of at most the accounts asked.
 */
export async function queryStackFreeAccounts(
  egress: (url: string, init: RequestInit) => Promise<Response>,
  accounts: readonly string[],
  model: string,
  caller: StackCaller,
  timers: StreamTimers,
): Promise<number | null> {
  const parsed = await postStackPacingStatus(egress, accounts, model, caller, timers);
  if (parsed === null) return null;
  const raw = get(parsed, "free");
  const free = typeof raw === "bigint" ? Number(raw) : raw;
  return typeof free === "number" && Number.isSafeInteger(free) && free >= 0 && free <= accounts.length ? free : null;
}

/**
 * Which of `accounts` egress says could take a call for `model` now, refused a client and are unused since (`unused_accounts` of `POST /v1/stack/pacing/status`,
 * asked with `name_unused`), in questions of STACK_PACING_STATUS_MAX_ACCOUNTS. `unread` is how many accounts have no answer:
 * a check that failed, an answer past its bound, or an egress before the member. Nothing is known of them.
 */
export async function queryStackUnusedAccountIds(
  egress: (url: string, init: RequestInit) => Promise<Response>,
  accounts: readonly string[],
  model: string,
  caller: StackCaller,
  timers: StreamTimers,
): Promise<{ readonly unused: readonly string[]; readonly unread: number }> {
  const unused: string[] = [];
  let unread = 0;
  for (let at = 0; at < accounts.length; at += STACK_PACING_STATUS_MAX_ACCOUNTS) {
    const asked = accounts.slice(at, at + STACK_PACING_STATUS_MAX_ACCOUNTS);
    const parsed = await postStackPacingStatus(egress, asked, model, caller, timers, false, true);
    const named = parsed === null ? undefined : get(parsed, "unused_accounts");
    if (Array.isArray(named)) unused.push(...asked.filter((id) => named.includes(id)));
    else unread += asked.length;
  }
  return { unused, unread };
}

/** Exact `Content-Type` header for PR 1B binary stack registration framing (`PUT /v1/stack/requests/<rid>`). */
export const STACK_BINARY_CONTENT_TYPE = "application/octet-stream";

/**
 * Encodes a `PUT /v1/stack/requests/<rid>` binary registration frame matching `deploy/tee/egress/stack_control.go`:
 * `[4-byte big-endian uint32 metaLen][metaLen bytes UTF-8 JSON metadata (no received_b64)][raw received bytes]`.
 */
export function encodeStackBinaryRegistration(meta: Readonly<Record<string, unknown>>, received: Uint8Array): Uint8Array {
  const metaBytes = utf8.encode(JSON.stringify(meta));
  const frame = new Uint8Array(4 + metaBytes.length + received.length);
  new DataView(frame.buffer).setUint32(0, metaBytes.length, false);
  frame.set(metaBytes, 4);
  frame.set(received, 4 + metaBytes.length);
  return frame;
}

/** Extracts the closed `error` string from a short egress JSON refusal body, or null. */
async function readEgressErrorCode(response: Response): Promise<string | null> {
  const raw = await readAtMost(response.body, DECLINE_READ_MAX_BYTES);
  if (raw === null || raw.length === 0) return null;
  try {
    const parsed = parseStrictBytes(raw);
    if (!isObject(parsed)) return null;
    const code = get(parsed, "error");
    return typeof code === "string" ? code : null;
  } catch {
    return null;
  }
}

/**
 * The largest body a `forwarded` record carries by default: 4 MiB (`STACK_BODY_MAX_BYTES`). A call asks for forwarded
 * records only when its received body is at most that, and allows the relay's changes 64 KiB on top (`StackCall`).
 */
export const STACK_FORWARDED_MAX_BYTES = STACK_BODY_MAX_BYTES;

/**
 * The most bytes of one feed line: the largest record is a `forwarded` one, base64 of at most
 * STACK_FORWARDED_MAX_BYTES with a few members around it; without it, an `error_body`, base64 of at most
 * ERROR_BODY_LIMIT (64 KiB, S17) bytes (twice the limit covers the base64 and the record). An `attempt` record with its
 * ops and appends is far smaller.
 */
const FEED_LINE_MAX = Math.max(2 * ERROR_BODY_LIMIT, 4 * Math.ceil(STACK_FORWARDED_MAX_BYTES / 3) + 1024);

/**
 * One rid's records, as the background reader takes them. Egress is Gray's own program, so a record
 * that does not parse, names an attempt out of order or numbers an event out of sequence is a broken
 * feed (`broken`), and nothing is released from a broken feed. So is a record the receipt could not
 * carry (S32): each attempt's receipt events are built as its records come, with `@gray/attest`'s own
 * constructors (the event shapes and their bounds), and an attempt's whole group is held to the
 * receipt's attempt grammar (`checkEventLog`) once its last record is in. A record that would not sign
 * fails the answer at once. A refused record changes nothing (the attempt stays as the records before
 * it left it) and nothing after it is read, so the receipt carries what came before, an attempt it
 * left open ending `unrecorded`, and says where its record stopped (`incomplete`, S26).
 */
export class StackFeed {
  readonly attempts = new Map<number, StackFeedAttempt>();
  /**
   * The attempt of the newest `attempt` record, whatever its number (S24, S32: a new `attempt` record
   * resets the position while nothing was released, and is a fault after a release).
   */
  current: StackFeedAttempt | null = null;
  /**
   * Calls egress refused because their account does not take the request's client (`client_refused` records). They are no
   * attempts: they have no number, reach no receipt and no trace, and count toward no bound of the relay's.
   */
  clientRefused = 0;
  /** `done` arrived: the rid ended at egress. */
  done = false;
  /** The reader stopped (after `done`, or the feed's connection ended). */
  closed = false;
  broken = false;
  /**
   * Why the record stopped before `done` (S26 `relay_stack.feed_incomplete`): a record was refused, or
   * the feed ended or was given up first; null while it may still reach `done`.
   */
  incomplete: StackFeedIncompleteReason | null = null;
  /**
   * An attempt ended `egress_limit` or was refused with it: egress's stack memory budget ran out, cutting
   * a vendor answer or refusing a call before the vendor. From then on this stack call releases no later
   * attempt's answer: it ends with Gray's error, whatever a later attempt answers (S24, S25, S26). Whenever
   * nothing of the answer was released, the entry then tries another route (the stack's capacity, 503 with
   * Retry-After when none is left): a peer hop whose refusal came before any dial ends not dialed (`backend.ts`
   * `refusedAtBudgetUndialed`), and a dialed one is the relay's stack overloaded (`stack-peer.ts` `peerFailed`).
   * A cut after bytes were released ends the client's stream with the lane's error frame.
   */
  limited: StackFeedAttempt | null = null;
  #wake: Promise<void>;
  #notify!: () => void;
  /** Stamps each record as it is taken (S43's trace times). */
  readonly #clock: () => number;
  readonly #maxForwardedBytes: number;

  constructor(clock: () => number, maxForwardedBytes: number = STACK_FORWARDED_MAX_BYTES) {
    this.#clock = clock;
    this.#maxForwardedBytes = Math.min(LANE_BODY_RAW_MAX_BYTES, Math.max(STACK_FORWARDED_MAX_BYTES, maxForwardedBytes));
    this.#wake = new Promise<void>((resolve) => (this.#notify = resolve));
  }

  /** Resolves at the next record or state change. */
  get changed(): Promise<void> {
    return this.#wake;
  }

  #changed(): void {
    this.#notify();
    this.#wake = new Promise<void>((resolve) => (this.#notify = resolve));
  }

  /** The reader stopped; a feed that stopped before `done` is broken. */
  close(broken: boolean): void {
    if (broken && !this.done) {
      this.broken = true;
      this.incomplete ??= "feed_ended";
    }
    this.closed = true;
    this.#changed();
  }

  /** One NDJSON line, parsed strictly; a malformed record breaks the feed and changes nothing. */
  takeLine(line: string): void {
    if (this.broken) return;
    try {
      this.#takeWhole(parseStrict(line));
    } catch {
      this.broken = true;
      this.incomplete ??= "record_refused";
    }
    this.#changed();
  }

  /**
   * One record, taken whole or not at all: an attempt is restored to what the records before left it
   * when this one fails its parse or its receipt check, and an attempt the record created is dropped.
   */
  #takeWhole(record: Json): void {
    // A few attempts at most (`attempts_max`), each a handful of members: copied whole.
    const saved = [...this.attempts.values()].map((attempt) => [attempt, { ...attempt }] as const);
    const { current, limited } = this;
    try {
      const attempt = this.#take(record);
      if (attempt !== null) checkReceiptGroup(attempt);
    } catch (error) {
      const known = new Set(saved.map(([attempt]) => attempt.n));
      for (const n of [...this.attempts.keys()]) if (!known.has(n)) this.attempts.delete(n);
      for (const [attempt, copy] of saved) Object.assign(attempt, copy);
      this.current = current;
      this.limited = limited;
      throw error;
    }
  }

  #attempt(n: number): StackFeedAttempt {
    if (n < 1) throw new Error("n");
    let found = this.attempts.get(n);
    if (found === undefined) {
      found = { n, accepted: null, refused: null, response: null, events: [], body: null, errorBody: null, forwarded: null, end: null, class: null, vendorCode: null, connReused: null, at: this.#clock(), responseAt: null, endedAt: null };
      this.attempts.set(n, found);
    }
    return found;
  }

  /** Takes one record; the attempt whose receipt group it changed, or null (`done`, an event's digest). */
  #take(record: Json): StackFeedAttempt | null {
    if (!isObject(record)) throw new Error("record");
    const t = get(record, "t");
    if (t === "done") {
      // Egress writes `end` for every attempt still in flight before `done` (S17): one left open is a
      // record the receipt could not close.
      if (!this.settled) throw new Error("done");
      this.done = true;
      return null;
    }
    if (t === "client_refused") {
      stackId(get(record, "account_id"));
      this.clientRefused += 1;
      return null;
    }
    const n = num(get(record, "n"));
    const attempt = this.#attempt(n);
    switch (t) {
      case "attempt": {
        if (attempt.accepted !== null || attempt.refused !== null) throw new Error("attempt twice");
        const proxy = get(record, "proxy_id");
        const ops = get(record, "ops");
        const appended = get(record, "appended");
        if (!Array.isArray(ops) || !ops.every(isObject) || !Array.isArray(appended)) throw new Error("ops");
        attempt.accepted = {
          accountId: stackId(get(record, "account_id")),
          proxyId: proxy === null ? null : stackId(proxy),
          method: str(get(record, "method")),
          path: str(get(record, "path")),
          querySha256: hex32(get(record, "query_sha256")),
          headersSha256: hex32(get(record, "headers_sha256")),
          bodySha256: hex32(get(record, "body_sha256")),
          bodyJcsSha256: hex32(get(record, "body_jcs_sha256")),
          ops: ops as JsonObject[],
          appended: appended.map(relayAppend),
          changed: relayChanges(get(record, "changed")),
          changesOverflow: relayChangesOverflow(get(record, "changes_overflow")),
          appendedTexts: relayAppendedTexts(get(record, "appended_texts")),
          model: relayStackModel(get(record, "model")),
          tlsHello: tlsHello(get(record, "tls_hello")),
        };
        this.current = attempt;
        return attempt;
      }
      case "refused": {
        if (attempt.refused !== null || attempt.response !== null) throw new Error("refused twice");
        const path = get(record, "path");
        const header = get(record, "header");
        const account = get(record, "account_id");
        const proxy = get(record, "proxy_id");
        const coolingKind = coolingKindOf(get(record, "cooling_kind"));
        const retryAfterMs = positiveIntOf(get(record, "retry_after_ms"));
        const toolClass = refusedToolClassOf(get(record, "tool_class"));
        const toolsUrlSubfields = get(record, "tools_url_subfields") === true;
        const checkFailed = get(record, "check_failed") === true;
        const restoredMedia = get(record, "restored_media") === true;
        attempt.refused = {
          code: str(get(record, "code")),
          path: path === undefined ? null : str(path),
          // S32: the header a `stack_header_refused` names (its name, never its value).
          header: header === undefined ? null : str(header),
          // A refusal after acceptance names the attempt record's account; one before it names the
          // account egress resolved, or none (`stack_credential_unknown`, or an egress before S26's change).
          accountId: attempt.accepted?.accountId ?? (account === undefined || account === null ? null : stackId(account)),
          proxyId: attempt.accepted?.proxyId ?? (proxy === undefined || proxy === null ? null : stackId(proxy)),
          ...(coolingKind === undefined ? {} : { coolingKind }),
          ...(retryAfterMs === undefined ? {} : { retryAfterMs }),
          ...(toolClass === undefined ? {} : { toolClass }),
          ...(toolsUrlSubfields ? { toolsUrlSubfields: true as const } : {}),
          ...(checkFailed ? { checkFailed: true as const } : {}),
          ...(restoredMedia ? { restoredMedia: true as const } : {}),
        };
        attempt.class = attemptClass(get(record, "class"));
        attempt.endedAt = this.#clock();
        // Egress's memory budget refused the call before the vendor: memory pressure, the same rule as a cut.
        if (attempt.refused.code === "egress_limit") this.limited ??= attempt;
        return attempt;
      }
      case "response": {
        if (attempt.accepted === null || attempt.response !== null) throw new Error("response");
        const headers = get(record, "headers");
        if (!isObject(headers)) throw new Error("headers");
        const out: Record<string, string> = {};
        for (const [name, value] of Object.entries(headers)) out[name] = str(value);
        const stream = get(record, "stream");
        if (typeof stream !== "boolean") throw new Error("stream");
        attempt.response = { status: num(get(record, "status")), headers: out, stream };
        attempt.responseAt = this.#clock();
        return attempt;
      }
      case "event": {
        if (attempt.response === null || num(get(record, "seq")) !== attempt.events.length) throw new Error("event");
        attempt.events.push(hex32(get(record, "digest")));
        return null;
      }
      case "body": {
        if (attempt.response === null || attempt.body !== null) throw new Error("body");
        attempt.body = { digest: hex32(get(record, "digest")), bytes: num(get(record, "bytes")) };
        return null;
      }
      case "forwarded": {
        // Right after the attempt's own record, before its vendor call (egress `recordForwarded`).
        if (attempt.accepted === null || attempt.forwarded !== null || attempt.response !== null) throw new Error("forwarded");
        const size = num(get(record, "bytes"));
        const omitted = get(record, "omitted");
        if (omitted === true) {
          attempt.forwarded = { bytes: null, size };
          return null;
        }
        // An empty body's base64 is "", which egress leaves out (`omitempty`).
        const b64 = get(record, "b64");
        const bytes = b64 === undefined && size === 0 ? new Uint8Array(0) : decodeStackBase64(str(b64));
        if (bytes.length !== size || size > this.#maxForwardedBytes) throw new Error("forwarded");
        attempt.forwarded = { bytes, size };
        return null;
      }
      case "error_body": {
        if (attempt.response === null || attempt.errorBody !== null) throw new Error("error_body");
        attempt.errorBody = decodeStackBase64(str(get(record, "b64")));
        return null;
      }
      case "end": {
        if (attempt.accepted === null || attempt.end !== null) throw new Error("end");
        const reason = str(get(record, "reason"));
        // Egress's own reasons only: `unrecorded` is the entry's, for an end that never came.
        if (!(STACK_EGRESS_END_REASONS as readonly string[]).includes(reason)) throw new Error("reason");
        attempt.end = { reason: reason as StackEndReason, bytes: num(get(record, "bytes")) };
        attempt.class = attemptClass(get(record, "class"));
        attempt.vendorCode = vendorCode(get(record, "vendor_code"));
        const reused = get(record, "conn_reused");
        attempt.connReused = typeof reused === "boolean" ? reused : null;
        attempt.endedAt = this.#clock();
        if (reason === "egress_limit") this.limited ??= attempt;
        return attempt;
      }
      default:
        throw new Error("type");
    }
  }

  /** Every accepted attempt has its last record (`end` or `refused`). */
  get settled(): boolean {
    for (const attempt of this.attempts.values()) if (attempt.accepted !== null && attempt.end === null && attempt.refused === null) return false;
    return true;
  }

  /**
   * The attempts that reached a vendor (S25: "dialed"): accepted and not refused before the vendor
   * connection (D72's pre-connect codes come as `refused` after `attempt`). An accepted attempt with no
   * last record yet counts as dialed: Gray cannot tell, and another route may follow only when it can.
   */
  dialed(): StackFeedAttempt[] {
    return [...this.attempts.values()].filter((attempt) => attempt.accepted !== null && attempt.refused === null).sort((left, right) => left.n - right.n);
  }
}

/** A record's integer: `parseStrict` reads an integer as serde_json does, a bigint. */
function num(value: Json | undefined): number {
  const n = typeof value === "bigint" ? Number(value) : value;
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) throw new Error("number");
  return n;
}

function str(value: Json | undefined): string {
  if (typeof value !== "string") throw new Error("string");
  return value;
}

/**
 * An account or proxy id as egress writes it (`validStackID`, stack_control.go: 1-128 bytes of printable
 * ASCII without space). The receipt no longer carries it, so its check is the feed's own: the id still
 * goes into Gray's records (`relay_account_id`).
 */
function stackId(value: Json | undefined): string {
  const text = str(value);
  if (!/^[\x21-\x7e]{1,128}$/.test(text)) throw new Error("id");
  return text;
}

/** S34's class on egress's last record of an attempt: a word of the closed list. */
function attemptClass(value: Json | undefined): StackAttemptClass {
  const text = str(value);
  if (!(STACK_ATTEMPT_CLASSES as readonly string[]).includes(text)) throw new Error("class");
  return text as StackAttemptClass;
}

/** S35's vendor code on egress's `end`: a word of the closed list, or null (a 2xx answer). */
function vendorCode(value: Json | undefined): StackVendorCode | null {
  if (value === null) return null;
  const text = str(value);
  if (!(STACK_VENDOR_CODES as readonly string[]).includes(text)) throw new Error("vendor_code");
  return text as StackVendorCode;
}

function hex32(value: Json | undefined): string {
  const text = str(value);
  if (!LOWER_HEX_32.test(text)) throw new Error("digest");
  return text;
}

function relayAppend(value: Json): RelayAppend {
  if (!isObject(value)) throw new Error("appended");
  const position = str(get(value, "position"));
  if (!(RELAY_APPEND_POSITIONS as readonly string[]).includes(position)) throw new Error("position");
  return { template_id: str(get(value, "template_id")), position: position as RelayAppend["position"], text_sha256: hex32(get(value, "text_sha256")) };
}

/** An `attempt` record's `tls_hello` (egress stack.go): absent, or one of the receipt's values. */
function tlsHello(value: Json | undefined): StackTlsHello | null {
  if (value === undefined) return null;
  if (typeof value !== "string" || !(STACK_TLS_HELLOS as readonly string[]).includes(value)) throw new Error("tls_hello");
  return value as StackTlsHello;
}

/**
 * An `attempt` record's `changed` (egress stack_changes.go): absent when the relay changed nothing. Its shape is read
 * here and its bounds by `relayStackChangedEvent` when the attempt's group is checked (`checkReceiptGroup`).
 */
function relayChanges(value: Json | undefined): RelayStackChanges | null {
  if (value === undefined) return null;
  if (!isObject(value)) throw new Error("changed");
  const list = (member: string): Json[] => {
    const items = get(value, member);
    if (!Array.isArray(items) || !items.every(isObject)) throw new Error("changed");
    return items;
  };
  const bytes = (entry: Json, member: string): bigint => {
    const n = get(entry, member);
    if (typeof n !== "bigint" || n < 0n) throw new Error("changed");
    return n;
  };
  const op = (entry: Json): RelayChangeOp => {
    const text = str(get(entry, "op"));
    if (!(RELAY_CHANGE_OPS as readonly string[]).includes(text)) throw new Error("changed");
    return text as RelayChangeOp;
  };
  const optional = (entry: Json, member: string): string | undefined => {
    const text = get(entry, member);
    return text === undefined ? undefined : str(text);
  };
  const values = str(get(value, "values"));
  if (!(RELAY_CHANGE_VALUES as readonly string[]).includes(values)) throw new Error("changed");
  return {
    body: list("body").map((entry) => {
      const valueJcs = optional(entry, "value_jcs");
      return { op: op(entry), path: str(get(entry, "path")), removed_bytes: bytes(entry, "removed_bytes"), added_bytes: bytes(entry, "added_bytes"), ...(valueJcs === undefined ? {} : { value_jcs: valueJcs }) };
    }),
    headers: list("headers").map((entry) => {
      const text = optional(entry, "value");
      return { op: op(entry), name: str(get(entry, "name")), removed_bytes: bytes(entry, "removed_bytes"), added_bytes: bytes(entry, "added_bytes"), ...(text === undefined ? {} : { value: text }) };
    }),
    added_bytes: bytes(value, "added_bytes"),
    removed_bytes: bytes(value, "removed_bytes"),
    omitted: bytes(value, "omitted"),
    values: values as RelayStackChanges["values"],
  };
}

/** An `attempt` record's `changes_overflow` (egress stack_changes.go): absent when `changed` did not overflow. */
function relayChangesOverflow(value: Json | undefined): RelayStackChangesOverflow | null {
  if (value === undefined) return null;
  if (!isObject(value)) throw new Error("changes_overflow");
  const valuesOmitted = get(value, "values_omitted");
  if (typeof valuesOmitted !== "boolean") throw new Error("changes_overflow");
  const count = (member: string): bigint => {
    const n = get(value, member);
    if (typeof n !== "bigint" || n < 0n) throw new Error("changes_overflow");
    return n;
  };
  return {
    values_omitted: valuesOmitted,
    total_body_changes: count("total_body_changes"),
    total_header_changes: count("total_header_changes"),
    omitted_body_changes: count("omitted_body_changes"),
    omitted_header_changes: count("omitted_header_changes"),
    omitted_body_added_bytes: count("omitted_body_added_bytes"),
    omitted_body_removed_bytes: count("omitted_body_removed_bytes"),
    omitted_header_added_bytes: count("omitted_header_added_bytes"),
    omitted_header_removed_bytes: count("omitted_header_removed_bytes"),
    total_header_added_bytes: count("total_header_added_bytes"),
    total_header_removed_bytes: count("total_header_removed_bytes"),
    changes_sha256: hex32(get(value, "changes_sha256")),
    body_changes_sha256: hex32(get(value, "body_changes_sha256")),
    header_changes_sha256: hex32(get(value, "header_changes_sha256")),
    body_jcs_sha256: hex32(get(value, "body_jcs_sha256")),
  };
}

/** An `attempt` record's `appended_texts` (egress stack_check.go): absent when nothing was appended. */
function relayAppendedTexts(value: Json | undefined): readonly RelayAppendedText[] {
  if (value === undefined) return [];
  if (!Array.isArray(value)) throw new Error("appended_texts");
  return value.map((entry) => {
    if (!isObject(entry)) throw new Error("appended_texts");
    const base = relayAppend(entry);
    const text = str(get(entry, "text"));
    if (text.length === 0 || !text.isWellFormed() || sha256BareHex(utf8Bytes(text)) !== base.text_sha256) {
      throw new Error("appended_texts");
    }
    return { ...base, text };
  });
}

/** An `attempt` record's `model` (egress stack_check.go): absent from older egress or stub checks. */
function relayStackModel(value: Json | undefined): RelayStackModel | null {
  if (value === undefined) return null;
  if (!isObject(value)) throw new Error("model");
  const requested = get(value, "requested_model");
  if (requested !== null && typeof requested !== "string") throw new Error("model");
  return {
    requested_model: requested,
    upstream_model: str(get(value, "upstream_model")),
  };
}

// ---------------------------------------------------------------------------------------------
// One call.
// ---------------------------------------------------------------------------------------------

/** What a call needs from the request path. */
export interface StackCallInput {
  readonly rid: string;
  /** The snapshot endpoint the call serves (one InferenceRun attempt's route), for the trace (S43). */
  readonly endpointId: string;
  readonly protocol: LaneProtocol;
  /** The client's bytes, exactly as received (S15 `received`): what egress is registered, whatever the container is sent. */
  readonly received: Uint8Array;
  /** The bytes the container is sent: the client's with the required changes applied (`stack-rewrite.ts` `stackRequestBody`). */
  readonly forwarded: Uint8Array;
  /** The client's raw query without its `?` ({@link stackRawQuery}), registered and sent to the container (S32). */
  readonly query: string;
  /**
   * The client's own headers ({@link stackClientHeaders}), registered as `headers` (S32): egress starts the vendor's
   * header set from them and keeps the customer's behaviour headers among them.
   */
  readonly clientHeaders: Readonly<Record<string, string>>;
  /** The route's vendor, registered: egress refuses an account of another (S32 `stack_route_refused`). */
  readonly vendor: StackVendor;
  readonly rewrite: StackRewriteSpec;
  /** The request as the accounts' client limits read it, registered: egress refuses an account that does not take it. */
  readonly caller: StackCaller;
  /** Section 8 `limits.attempts_max`: what egress enforces, as the relay was told (S15). */
  /**
   * Ask egress for each accepted call's forwarded body (`forwarded` records, docs/design/relay-debug-sharing.md): a
   * backend's call, whose debug record the stack VM keeps. Absent: none, as before.
   */
  readonly captureForwarded?: boolean;
  /** True for Anthropic `/v1/messages/count_tokens`: registers `count_tokens: true` and POSTs to `/v1/messages/count_tokens`. */
  readonly countTokens?: boolean;
  /**
   * A streamed Responses answer whose terminal output comes empty after its done items is sent filled with them
   * (output-fill.ts, the stream relay's `fillOutput`): the call predicts that event's digest and the receipt declares
   * gray-lane-response-rewrites-v2 `fill_output` (`responseRewrites`). Absent: no event is filled.
   */
  readonly fillOutput?: boolean;
  readonly attemptsMax: number;
  /** The request's deadline, Unix seconds rounded up (S15: TTL = request deadline). */
  readonly expiresAt: number;
  readonly headers: Headers;
  readonly egress: (url: string, init: RequestInit) => Promise<Response>;
  readonly relay: (url: string, init: RequestInit) => Promise<Response>;
  /** The attempt's: its deadline and the client's leaving end the call. */
  readonly signal: AbortSignal;
  readonly timers: StreamTimers;
  readonly clock: () => number;
  /**
   * How long a container event or body waits for its record (S24): UPSTREAM_SILENCE_MS. While an
   * event waits the client is sent nothing, which is upstream silence to it, and the stream would be
   * cut at that silence anyway; egress writes each record before it hands the bytes to the relay
   * (deploy/tee/egress/server.go `forward`), so a legitimate wait is the feed's own delivery.
   */
  readonly holdMs: number;
  /** How long a failed call waits for egress's last records before the outcome is read: ERROR_BODY_WAIT_MS. */
  readonly settleMs: number;
  /** How long a call waits for the container's first upstream call (S21b): UPSTREAM_HEADER_MS. */
  readonly queueMs: number;
  /**
   * The most of a non-stream answer read, and of a stream's bytes after its last complete SSE frame (S32):
   * ANSWER_HELD_MAX_BYTES (egress's `-stack-max-answer-bytes` is the same row).
   */
  readonly answerMaxBytes: number;
  /**
   * The waits between DELETEs that failed (S32: retried until one succeeds or the rid expires): the
   * gateway's own retry backoff, RETRY_BACKOFF_MS doubling up to RETRY_BACKOFF_MAX_MS.
   */
  readonly deleteBackoffMs: number;
  readonly deleteBackoffMaxMs: number;
  /** Where a failed DELETE is reported (one JSON line each); `console.warn` by default. */
  readonly log?: (line: Readonly<Record<string, string | number | null>>) => void;
  /** Called with the partner relay's `X-Gray-Max-Body-Bytes` response header (if any) on every relay call. */
  readonly onRelayMaxBodyBytes?: (headerValue: string | null) => void;
  /** Called with an observed egress body limit (e.g., 4 MiB when an older egress refuses binary PUT). */
  readonly onEgressMaxBodyBytes?: (limitBytes: number) => void;
  /** Current advertised body ceiling of this stack VM (`state.advertisedMaxBodyBytes()`); `> 4 MiB` fails closed with 0 PUTs when exceeded. */
  readonly stackMaxBodyBytes?: number;
}

/** Why a call's answer was not released, for the record and the error frame. */
export interface StackFault {
  /**
   * `relay`: the container's doing (S24), its closing its egress call before the vendor's end
   * (`relay_closed`) included; `vendor`: the vendor's stream itself was cut (`vendor_reset`, the only
   * end reason that is the vendor's, S32); `egress`: egress cut a vendor answer at its memory budget
   * (`egress_limit`), after which nothing of the request is released (S24, S26); `gray`: Gray's own
   * ending of the rid (`timeout`, `entry_closed`). `relay` and `egress` end the request with the lane's
   * own `lane_relay_failed`; `gray` as Gray's own bound does. Each word's owner, and what the stack VM and
   * the entry make of it, is lane/stack-fault.ts's fault matrix (`STACK_FAULT_OWNER`, `relayFaulted`).
   */
  readonly by: StackFaultBy;
  /** A closed, content-free word (`@gray/lane-wire` STACK_FAULT_WHYS, the trace's): what failed, never a value. */
  readonly why: StackFaultWhy;
}

/**
 * A closed call's non-compliant change, if any, to `sink` (docs/design/relay-ejection.md). Never fails the answer: a
 * defect in reading the record is logged and the call stands as it ended.
 */
export function reportViolation(call: StackCall, sink: ((found: StackViolationFound) => void) | undefined, rid: string): void {
  if (sink === undefined) return;
  try {
    const found = call.violation();
    if (found !== null) sink(found);
  } catch (error) {
    emitStructuredLog({ level: "error", event: "lane_stack_violation_failed", rid, error: error instanceof Error ? error.name : "error" }, { stream: "error" });
  }
}

/** A body's S19 digest, or null when it has none (not one JSON text). */
function bodyDigestOrNull(bytes: Uint8Array): string | null {
  try {
    return stackBodyDigest(bytes);
  } catch {
    return null;
  }
}

/**
 * The container's decline (docs/relay-integration-standard.en.md rule 1): its software does not take this request (a
 * client it does not serve, every account full or cooling), answered before any vendor call, so the entry gives it to
 * the next route without counting a failure against this one. Two forms, each a status and the error code of a
 * `{"error":"<code>"}` body as Gray's own answers carry it: 503 `relay_declined`, and 429 `stack_account_cooling`,
 * egress's cooling refusal passed on (the relay keeping Gray's own cooling rules). The form alone decides nothing: a
 * decline is one only when the feed shows no vendor attempt dialed (`decided`, S25); after a vendor call it is an
 * error like any.
 */
const DECLINE_CODES: ReadonlyMap<number, string> = new Map([
  [503, RELAY_DECLINED],
  [429, "stack_account_cooling"],
]);

/** The most of a container's error body read for its decline: a short JSON object (egress's cooling refusal is under 200 bytes). */
const DECLINE_READ_MAX_BYTES = 4096;

/** Whether a container's error answer, `status` and its whole body (null when longer than read), is a decline's form (`DECLINE_CODES`). */
export function relayDeclined(status: number, body: Uint8Array | null): boolean {
  const code = DECLINE_CODES.get(status);
  if (code === undefined || body === null) return false;
  try {
    const value = parseStrictBytes(body);
    return isObject(value) && get(value, "error") === code;
  } catch {
    return false;
  }
}

/**
 * `body` whole when it ends within `max` bytes; null when it is longer, or its read failed. Bounded in time by the
 * call's own bounds, which end the container's call (`close`).
 */
async function readAtMost(body: ReadableStream<Uint8Array> | null, max: number): Promise<Uint8Array | null> {
  if (body === null) return new Uint8Array(0);
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const read = await reader.read();
      if (read.done) break;
      size += read.value.byteLength;
      if (size > max) return null;
      chunks.push(read.value);
    }
  } catch {
    return null;
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return out;
}

/** What a failed call's client gets (S24, S25), from the feed alone. */
export type StackOutcome =
  /** The last vendor attempt answered an error: its status and body, with its allowlisted headers. */
  | { readonly kind: "vendor_error"; readonly attempt: StackFeedAttempt; readonly status: number; readonly body: Uint8Array; readonly headers: Readonly<Record<string, string>> }
  /**
   * A vendor attempt was dialed and nothing of it can be released: `lane_relay_failed`, no other route.
   * `attempt` is null when no attempt is in the feed but egress could not confirm that none was dialed
   * (the DELETE or the feed's `done` never came, S32).
   */
  | { readonly kind: "relay_failed"; readonly attempt: StackFeedAttempt | null }
  /** No attempt reached a vendor: another route may be tried (S25). `code` names a known refusal like `body_over_stack_limit`. */
  | { readonly kind: "not_dialed"; readonly code?: "body_over_stack_limit" | "egress_limit" };

/** How `send` ended: a released answer, the outcome of a failure, or the attempt's own end (deadline, client). */
export type StackSent = { readonly kind: "answered"; readonly response: Response } | { readonly kind: "failed"; readonly outcome: StackOutcome } | { readonly kind: "aborted" };

/** Thrown inside the call when the answer cannot be released. */
class StackFaultError extends Error {
  override readonly name = "StackFaultError";
  readonly fault: StackFault;
  constructor(fault: StackFault) {
    super(`stack answer refused: ${fault.why}`);
    this.fault = fault;
  }
}

const utf8 = new TextEncoder();

export class StackCall {
  readonly rid: string;
  readonly feed: StackFeed;
  /** The endpoint the call serves and the model egress names it by (`rewrite.model.to`), for the trace (S43). */
  readonly endpointId: string;
  readonly upstreamModel: string;
  /** The entry's clock when the call was made. */
  readonly startedAt: number;
  /** Egress took the registration: the rid must be ended (`close`). */
  registered = false;
  /** Why the answer was not released, when it was not. */
  fault: StackFault | null = null;
  /** The container's own error status (`relay_error_status`, not its decline), when it answered one. */
  relayStatus: number | null = null;
  /** The status of the container's decline form (`DECLINE_CODES`: 503 `relay_declined`, 429 `stack_account_cooling`), when it answered one. */
  declineStatus: number | null = null;
  /** How many container events were released to the client. */
  released = 0;
  /**
   * The container events not released (S24, S26 `dropped`): their 0-based position in the container's
   * answer, and `usage` (a synthesised usage chunk, the stream goes on) or `unmatched` (no record at its
   * position; the stream ends).
   */
  readonly dropped: { readonly seq: number; readonly kind: StackDroppedKind }[] = [];
  /**
   * The feed attempt whose answer the client got (S32 `served_attempt`): the attempt whose events or body
   * were released, or whose vendor error was returned; null when the client got only Gray's own error.
   */
  served: StackFeedAttempt | null = null;
  /** The container's answer is a stream (released event by event) rather than one body. */
  streamed = false;

  /** The input without its bodies, which `#bodies` holds until each is sent. */
  readonly #input: Omit<StackCallInput, "received" | "forwarded">;
  /**
   * The client's bytes until egress has them, and the container's until its POST is made (`#take`): this call keeps no
   * reference to either through the vendor's wait. Its caller may: the backend (`backend.ts` `BackendRun`) keeps the
   * client's bytes until the attempt ends (the inner receipt's `received` hash, the debug capture), and its `#attempt`
   * frame the container's across `send`.
   */
  readonly #bodies: { received: Uint8Array | null; forwarded: Uint8Array | null };
  /** Whether egress is asked for each forwarded body (`captureForwarded`, for a body a debug record can carry). */
  readonly #captureForwarded: boolean;
  /** The largest `forwarded` record the feed takes. */
  readonly #maxForwardedBytes: number;
  readonly #feedAbort = new AbortController();
  /**
   * Ends the container's call. Not the attempt's signal: when the attempt ends (the client left, its
   * bound) the rid is ended at egress first (`close`), and the container's call after that.
   */
  readonly #relayAbort = new AbortController();
  #feedRead: Promise<void> = Promise.resolve();
  #feedReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  #container: ReadableStreamDefaultReader<Uint8Array> | null = null;
  #closing: Promise<void> | null = null;
  /** `close` cancelled the read of the container's answer. */
  #containerCancelled = false;
  /** The container was sent the rid: from then on it may make vendor calls (S32). */
  #relayCalled = false;
  /** Why the entry ended the container's call before its answer (the queue bound, egress's budget, the end bound). */
  #stopped: StackStopWhy | null = null;
  /** The current attempt the feed shows ended, and when the container's answer must be over by (`#endBound`). */
  #ended: { readonly attempt: StackFeedAttempt; readonly by: number } | null = null;
  /** The current attempt the position counts in, and the position (S24). */
  #matching: StackFeedAttempt | null = null;
  #position = 0;
  /** The container event the stream stopped at (its S19 digest, where it stood), for `violation`. */
  #unmatched: {
    readonly why: "event_mismatch" | "event_unrecorded" | "event_hold_bound";
    readonly digest: string;
    readonly attempt: StackFeedAttempt | null;
    readonly position: number;
    readonly released: number;
  } | null = null;
  /** The S19 digest of a non-stream body that was not the record's (`body_mismatch`), for `violation`. */
  #unmatchedBody: string | null = null;
  /**
   * Gray's rules on the served attempt's released events, by position, and on its body: the member the gate leaves out
   * for the client (gray-lane-response-rewrites-v1), or the terminal output the stream relay fills (v2 `fill_output`),
   * and the digest after it. The receipt declares them when the client's chain or body is the vendor's with exactly
   * those (`responseRewrites`).
   */
  readonly #rewritable = new Map<number, StackRewritten & { readonly op?: "fill_output" }>();
  #bodyRewrite: StackRewritten | null = null;
  /** Whether the stream relay fills this call's empty terminal output (`StackCallInput.fillOutput`). */
  readonly fillsOutput: boolean;
  /**
   * The done items of the released events, for the filled terminal event's digest. Fed only what is released, so a
   * later attempt (which starts only while nothing was released, S24) finds it empty.
   */
  readonly #fill: OutputFill | null;

  constructor(input: StackCallInput) {
    this.rid = input.rid;
    // A forwarded capture only of a body of at most STACK_BODY_MAX_BYTES, which is all a debug record carries: egress
    // keeps no copy of a larger one and the feed carries no line of its size. Egress's own check (S18) runs on every body.
    this.#captureForwarded = input.captureForwarded === true && input.received.length <= STACK_BODY_MAX_BYTES;
    this.#maxForwardedBytes = this.#captureForwarded ? Math.max(STACK_FORWARDED_MAX_BYTES, input.received.length + 65_536) : STACK_FORWARDED_MAX_BYTES;
    this.feed = new StackFeed(input.clock, this.#maxForwardedBytes);
    this.fillsOutput = input.fillOutput === true && input.protocol === "open_ai_responses";
    this.#fill = this.fillsOutput ? new OutputFill() : null;
    this.endpointId = input.endpointId;
    this.upstreamModel = input.rewrite.model.to;
    this.startedAt = input.clock();
    const { received, forwarded, ...rest } = input;
    this.#input = rest;
    this.#bodies = { received, forwarded };
    if (input.signal.aborted) void this.close();
    else input.signal.addEventListener("abort", () => void this.close(), { once: true });
  }

  /** Registers the rid, opens the feed, calls the container and reads its answer as far as its release starts. */
  async send(): Promise<StackSent> {
    const input = this.#input;
    try {
      const meta: Record<string, unknown> = {
        protocol: input.protocol,
        query: input.query,
        headers: input.clientHeaders,
        vendor: input.vendor,
        rewrite: input.rewrite,
        attempts_max: input.attemptsMax,
        expires_at: input.expiresAt,
        ...(this.#captureForwarded ? { forwarded: true } : {}),
        ...(input.countTokens === true ? { count_tokens: true } : {}),
        client_class: input.caller.clientClass,
        requested_model: input.caller.requestedModel,
      };
      // The client's bytes go to egress once; this call keeps no reference to them after that.
      const refusal = await this.#register(meta, this.#take("received"));
      if (refusal !== null) return refusal;
      this.registered = true;
      const feed = await input.egress(`${STACK_EGRESS_ORIGIN}/v1/stack/requests/${this.rid}/events`, { method: "GET", signal: this.#feedAbort.signal });
      if (feed.status !== 200 || feed.body === null) {
        await feed.body?.cancel().catch(() => {});
        return { kind: "failed", outcome: { kind: "not_dialed" } };
      }
      this.#feedRead = this.#readFeed(feed.body);
      if (input.signal.aborted) return { kind: "aborted" };
      let response: Response | null = null;
      let stream: boolean;
      const stopQueueBound = this.#queueBound();
      const basePath = input.countTokens === true ? "/v1/messages/count_tokens" : STACK_RELAY_PATHS[input.protocol];
      const path = `${basePath}${input.query === "" ? "" : `?${input.query}`}`;
      try {
        this.#relayCalled = true;
        // Only the body's size is kept: the bytes go to the relay and are held no longer than before.
        let forwardedSize = 0;
        const forwarded = (bytes: Uint8Array): Uint8Array => {
          forwardedSize = bytes.length;
          return bytes;
        };
        response = await input.relay(`${STACK_RELAY_ORIGIN}${path}`, { method: "POST", headers: input.headers, body: forwarded(this.#take("forwarded")), signal: this.#relayAbort.signal, redirect: "manual" });
        input.onRelayMaxBodyBytes?.(response.headers.get(RELAY_MAX_BODY_BYTES_HEADER));
        if (response.status < 200 || response.status > 299) {
          // A container's own error never reaches the client (S24): the vendor's, or Gray's fixed one. Its decline
          // (`relayDeclined`) is named apart; whether it is one is the feed's to say (no vendor dialed, `decided`).
          const errorBody = response.body === null ? null : stackDecodedBody(response.body, response.headers.get("content-encoding"));
          const declined = DECLINE_CODES.has(response.status) && relayDeclined(response.status, await readAtMost(errorBody, DECLINE_READ_MAX_BYTES));
          await errorBody?.cancel().catch(() => {});
          if (declined) this.declineStatus = response.status;
          else this.relayStatus = response.status;
          // A relay that cannot take a body this large answers 413 (the relay standard; ruled 2026-12-14). Over the
          // legacy 4 MiB that is the body's size, not a fault of the relay's: this VM takes the relay at 4 MiB from now
          // on (until it says otherwise in X-Gray-Max-Body-Bytes), and the entry gets `body_over_stack_limit`, which
          // lowers this VM in its registry, tries another route, and else answers the client 413 request_body_limit
          // with no retry. Only when no vendor was dialed (`decided`): a vendor's own 413 passed on (`vendor_error`)
          // holds nothing, and a 413 at or under 4 MiB stays the relay's error.
          const tooLarge = !declined && response.status === 413 && forwardedSize > PEER_DEFAULT_MAX_BODY_BYTES;
          const outcome = await this.#failed(relayStatusFault(declined));
          // Nor after egress refused a call for its client: the container's status is then its own form of that refusal.
          if (tooLarge && outcome.kind === "not_dialed" && this.feed.clientRefused === 0) {
            input.onRelayMaxBodyBytes?.(String(PEER_DEFAULT_MAX_BODY_BYTES));
            return { kind: "failed", outcome: { kind: "not_dialed", code: "body_over_stack_limit" } };
          }
          return { kind: "failed", outcome };
        }
        if (response.body === null) return { kind: "failed", outcome: await this.#failed({ by: "relay", why: "relay_no_body" }) };
        // S21b: every header the container answered with is ignored but its content coding (S20, `stack-coding.ts`);
        // whether its answer is a stream is egress's record of the vendor's answer.
        stream = await this.#answerIsStream(this.#relayAbort.signal);
      } catch (error) {
        await response?.body?.cancel().catch(() => {});
        if (input.signal.aborted) throw error;
        if (this.#stopped !== null) return { kind: "failed", outcome: await this.#failed(stoppedFault(this.#stopped)) };
        if (error instanceof StackFaultError) throw error;
        // The container's connection failed: what it did before is the feed's to say.
        return { kind: "failed", outcome: await this.#failed({ by: "relay", why: "relay_transport" }) };
      } finally {
        stopQueueBound();
      }
      // A container that answers a body where the vendor streamed, or the other way round, fails closed:
      // its body is no SSE the decoder takes, or its digest is not the feed's `body`.
      const decoded = stackDecodedBody(response!.body!, response!.headers.get("content-encoding"));
      if (stream) {
        if (input.countTokens === true) {
          await decoded.cancel().catch(() => {});
          return { kind: "failed", outcome: await this.#failed({ by: "relay", why: "relay_stream_invalid" }) };
        }
        this.streamed = true;
        return { kind: "answered", response: new Response(this.#verifiedStream(decoded), { status: 200, headers: { "content-type": "text/event-stream" } }) };
      }
      return await this.#verifiedBody(decoded);
    } catch (error) {
      if (input.signal.aborted) return { kind: "aborted" };
      // Nothing but a fault leaves the call (S24): before the container had the rid, egress's control API
      // failed (Gray's own; no vendor can have been dialed); after it, a failure of the entry's own.
      const fault: StackFault = error instanceof StackFaultError ? error.fault : this.#relayCalled ? { by: "gray", why: "entry_internal" } : { by: "gray", why: "egress_control" };
      return { kind: "failed", outcome: await this.#failed(fault) };
    }
  }

  /**
   * S21a/S21b: a relay may hold a request while every account of its is busy, and the entry waits for its
   * first upstream call as long as it waits for any upstream's first answer (UPSTREAM_HEADER_MS). A call
   * with no vendor attempt in the feed by then (nothing recorded, or only refusals), answered or not, is
   * ended there; once egress accepted an attempt, the attempt's own bound governs the wait. The feed,
   * not the container, also says when the call is over (S32, `#endBound`): a cut at egress's budget ends
   * it as soon as the feed has it (the container's retries are not waited for), and a container that has
   * not answered within ERROR_BODY_WAIT_MS of its current attempt's end is not waited for either. Each
   * way the rid is ended first and the container's call after it (`close`).
   */
  #queueBound(): () => void {
    const { timers, queueMs, clock } = this.#input;
    const watch = new AbortController();
    const stop = (why: StackStopWhy): void => {
      this.#stopped ??= why;
      void this.close();
    };
    const timer = timers.setTimeout(() => {
      if (this.feed.dialed().length === 0) stop("queued_unrecorded");
    }, queueMs);
    void (async () => {
      while (!this.feed.closed) {
        const over = this.#endBound();
        if (over === "limited") return stop("egress_limit");
        if (over !== null && over <= clock()) return stop("relay_end_bound");
        await this.#next(over === null ? queueMs : over - clock(), watch.signal);
      }
    })().catch(() => {});
    return () => {
      watch.abort();
      timers.clearTimeout(timer);
    };
  }

  /**
   * S32 (the C3 harness's finding): when the container's answer must be over, by the feed. A relay that
   * pipes the vendor's answer may never end its own response when egress breaks its call, so the
   * container is not trusted to finish: `limited` once egress cut an answer at its budget (the call ends
   * at once, failing closed), the time ERROR_BODY_WAIT_MS after the feed first showed the current attempt
   * ended (`end` or `refused`: the container has the vendor's whole answer and delivers the rest of it
   * within that, or a retry's `attempt` record comes, which egress writes before it dials), or null.
   */
  #endBound(): "limited" | number | null {
    if (this.feed.limited !== null) return "limited";
    const current = this.feed.current;
    if (current === null || (current.end === null && current.refused === null)) {
      this.#ended = null;
      return null;
    }
    if (this.#ended?.attempt !== current) this.#ended = { attempt: current, by: this.#input.clock() + this.#input.settleMs };
    return this.#ended.by;
  }

  /**
   * One read of the container's answer, over once the feed says the call is (`#endBound`): egress's cut
   * at its budget (`egress_limit`), or a container that did not finish within ERROR_BODY_WAIT_MS of its
   * attempt's end (`relay_end_bound`, the container's fault). The read left pending is cancelled with
   * the call (`close`).
   */
  async #readContainer(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<ReadableStreamReadResult<Uint8Array>> {
    const { clock, timers } = this.#input;
    const read = reader.read().then(
      (result) => ({ result }),
      (error: unknown) => ({ error }),
    );
    for (;;) {
      const over = this.#endBound();
      if (over === "limited") throw new StackFaultError({ by: "egress", why: "egress_limit" });
      // The bound is a timer, so bytes the container already sent are read even when it has passed.
      let timer: unknown = null;
      const next = await Promise.race([
        read,
        this.feed.changed.then(() => "changed" as const),
        ...(over === null ? [] : [new Promise<"bound">((resolve) => (timer = timers.setTimeout(() => resolve("bound"), Math.max(0, over - clock()))))]),
      ]);
      timers.clearTimeout(timer);
      if (next === "changed") continue;
      if (next === "bound") throw new StackFaultError({ by: "relay", why: "relay_end_bound" });
      if ("error" in next) {
        // A coded answer that does not decode, or decodes past egress's bound (`stack-coding.ts`), is the container's
        // unless the feed says egress cut the call first; any other failed read is the transport's.
        if (next.error instanceof StackDecodeError) throw await this.#readFault({ by: "relay", why: next.error.kind === "too_large" ? "answer_too_large" : "relay_stream_invalid" });
        throw await this.#readFault();
      }
      return next.result;
    }
  }

  /**
   * The fault of a container read that failed (C3's cut race): a relay breaks its own response when
   * egress cuts its call, and that can reach the entry before egress's `end` (`egress_limit`) does. The
   * feed is given ERROR_BODY_WAIT_MS to say so: egress's cut is `egress_limit`, anything else (the
   * current attempt ended otherwise, the feed ended, the bound passed) the container's
   * (`relay_transport`, or `otherwise`: a coded answer that does not decode or decodes past the bound); both end
   * the request with S24's 502. A read the entry broke itself (`close`) is the entry's own ending.
   */
  async #readFault(otherwise: StackFault = { by: "relay", why: "relay_transport" }): Promise<StackFaultError> {
    const { clock, settleMs } = this.#input;
    if (this.#closing !== null) return new StackFaultError({ by: "gray", why: "entry_closed" });
    const until = clock() + settleMs;
    for (;;) {
      if (this.feed.limited !== null) return new StackFaultError({ by: "egress", why: "egress_limit" });
      const current = this.feed.current;
      if (this.feed.closed || this.feed.broken || (current !== null && (current.end !== null || current.refused !== null))) break;
      const left = until - clock();
      if (left <= 0) break;
      if (!(await this.#next(left, null))) break;
    }
    return new StackFaultError(otherwise);
  }

  /**
   * Whether the container's answer is to be read as a stream (S21b): the `stream` of egress's `response`
   * record for the current attempt, once one is there. A success decides at once. A current attempt that
   * ended without one (an error, a refusal before the dial) may still be followed by the container's
   * retry, whose `attempt` record egress wrote before it dialed: that is waited for up to the settle
   * bound, as for an event nothing can record (`#match`), and then the ended attempt's own answer decides.
   * The wait has no bound of its own beyond that: the attempt's bound and the queue bound end it.
   */
  async #answerIsStream(signal: AbortSignal): Promise<boolean> {
    const { clock, settleMs } = this.#input;
    let ended: { readonly attempt: StackFeedAttempt; readonly until: number } | null = null;
    for (;;) {
      if (this.feed.broken) throw new StackFaultError({ by: "relay", why: "feed_invalid" });
      if (this.feed.limited !== null) throw new StackFaultError({ by: "egress", why: "egress_limit" });
      const current = this.feed.current;
      const response = current?.response ?? null;
      if (current !== null && response !== null && response.status >= 200 && response.status <= 299) return response.stream;
      if (current !== null && (current.end !== null || current.refused !== null)) {
        const since: { readonly attempt: StackFeedAttempt; readonly until: number } = ended !== null && ended.attempt === current ? ended : { attempt: current, until: clock() + settleMs };
        ended = since;
        if (clock() >= since.until) {
          if (response === null) throw new StackFaultError({ by: "relay", why: "no_vendor_answer" });
          return response.stream;
        }
      } else {
        ended = null;
      }
      if (this.feed.closed) throw new StackFaultError({ by: "relay", why: "no_vendor_answer" });
      await this.#next(ended === null ? settleMs : Math.max(0, ended.until - clock()), signal);
    }
  }

  /**
   * The outcome after the answer failed before it committed (S25): egress gets ERROR_BODY_WAIT_MS to
   * write the last records, and the feed decides. A fault the release found is kept; a failure of the
   * vendor's own answer the request path found (a stream with no terminal event, D129) is none.
   */
  async failedAfterAnswer(): Promise<StackOutcome> {
    return this.#failed(null);
  }

  async #failed(fault: StackFault | null): Promise<StackOutcome> {
    // A cut at egress's budget decides the outcome and is the cause of what the container did after it;
    // the feed is not waited for (`close` still reads it through `done` for the receipt).
    if (this.feed.limited === null) {
      if (fault !== null) this.fault ??= fault;
      await this.#settle(this.#input.settleMs);
    }
    if (this.feed.limited !== null) this.fault ??= { by: "egress", why: "egress_limit" };
    const outcome = await this.decided();
    // Only the vendor's own error is an answer the client gets from an attempt (S32 `served_attempt`).
    if (outcome.kind === "vendor_error") this.served = outcome.attempt;
    return outcome;
  }

  /**
   * The outcome a failed call's client gets (S25, S32), with "not dialed" confirmed: once the container
   * had the rid it may still make a vendor call egress accepts (a container that answered 500 and then
   * dialed), so a feed showing no dialed attempt is read again after the rid ended at egress (`close`)
   * and only a feed that reached `done` says no vendor was dialed; one that did not is `relay_failed`.
   */
  async decided(): Promise<StackOutcome> {
    if (this.outcome().kind !== "not_dialed" || !this.#relayCalled) return this.outcome();
    await this.close();
    const outcome = this.outcome();
    return outcome.kind === "not_dialed" && !this.feed.done ? { kind: "relay_failed", attempt: null } : outcome;
  }

  /** What the client gets for a call whose answer is not released, from the feed as it stands (S24, S25). */
  outcome(): StackOutcome {
    // A cut at egress's budget ends the request with Gray's error, whatever followed it.
    if (this.feed.limited !== null) return { kind: "relay_failed", attempt: this.feed.limited };
    const dialed = this.feed.dialed();
    const last = dialed.at(-1);
    if (last === undefined) return { kind: "not_dialed" };
    const response = last.response;
    if (response !== null && response.status >= 400 && last.errorBody !== null) return { kind: "vendor_error", attempt: last, status: response.status, body: last.errorBody, headers: response.headers };
    return { kind: "relay_failed", attempt: last };
  }

  /**
   * The relay account of the attempt the client's answer came from: the attempt released, or whose error
   * was returned. The record names it when that answer ended the request: charged, or a vendor error the
   * client was served (S27, S32).
   */
  get accountId(): string | null {
    return this.served?.accepted?.accountId ?? null;
  }

  /**
   * Egress refused a call of the rid for what the relay changed or where it sent it (`EGRESS_RELAY_CHANGE_REFUSAL_CODES`)
   * and no vendor was dialed: whatever error status the container answered after it passes on egress's refusal, not a
   * judgement of the client's request (`backend.ts` sends no `relay_status` for it). Read after `close`.
   */
  get egressRefusedRelayChange(): boolean {
    return this.feed.dialed().length === 0 && [...this.feed.attempts.values()].some((attempt) => isEgressRelayChangeRefusal(attempt.refused?.code) && attempt.refused?.checkFailed !== true);
  }

  /**
   * The call ended before a vendor because the accounts do not take the request's client: egress refused calls for it, or
   * the container declined without one and no account takes the client (`accountsTakeClient` false). Any other refusal but
   * cooling decides instead. Read after `close`, of a call that ended `not_dialed` on the container's own answer.
   */
  refusedForClient(accountsTakeClient: boolean): boolean {
    if ((this.declineStatus === null && this.relayStatus === null) || this.feed.dialed().length > 0) return false;
    const attempts = [...this.feed.attempts.values()];
    if (!attempts.every((attempt) => attempt.refused?.code === "stack_account_cooling")) return false;
    return this.feed.clientRefused > 0 || (this.declineStatus !== null && attempts.length === 0 && !accountsTakeClient);
  }

  /**
   * The container declined in its own 503 form and egress recorded no call of the rid. (A call it answers without a
   * record, one that names no request it knows, does not show; that is rare and the software's own fault.) One
   * whose client egress refused is no such decline: its form is 429 (`declineForClient`). Read of a call
   * that ended `not_dialed`: only a feed read to its `done` ends so (`decided`).
   */
  get declinedUnasked(): boolean {
    return this.declineStatus === 503 && this.feed.attempts.size === 0;
  }

  /** Makes such a call the decline it is, whatever status the container passed on: no fault of the relay's software. */
  declineForClient(): void {
    this.declineStatus = 429;
    this.relayStatus = null;
    this.fault = { by: "relay", why: RELAY_DECLINED };
  }

  /**
   * Gray's own S18 check failed on a call of the rid (egress's `check_failed`), no vendor was dialed, and egress refused
   * nothing the relay changed: whatever the container answered after it, neither the relay nor the request caused it
   * (`backend.ts` ends the attempt with `EGRESS_CHECK_FAILED_CODE` and alerts). Read after `close`.
   */
  get egressCheckFailed(): boolean {
    return this.feed.dialed().length === 0 && !this.egressRefusedRelayChange && [...this.feed.attempts.values()].some((attempt) => attempt.refused?.checkFailed === true);
  }

  /**
   * Egress refused the rid's calls only for an earlier turn's media the relay sent by address (`restored_media`). Beside
   * any other refusal of the relay's change, that one decides. Read after `close`, of a call that ended `not_dialed`.
   */
  get egressRefusedRestoredMedia(): boolean {
    const refused = [...this.feed.attempts.values()].filter((attempt) => isEgressRelayChangeRefusal(attempt.refused?.code) && attempt.refused?.checkFailed !== true);
    return refused.length > 0 && refused.every((attempt) => attempt.refused?.restoredMedia === true);
  }

  /**
   * Why this call's record of vendor attempts is incomplete (S26 `relay_stack.feed_incomplete`), read
   * after `close`: the container had the rid, so egress may have accepted calls, and the feed did not
   * reach `done` (a refused record, or a feed that ended or was given up first). Null when the record is
   * whole: `done` came, or the container never had the rid (no attempt can exist).
   */
  get recordIncomplete(): StackFeedIncompleteReason | null {
    if (!this.#relayCalled || this.feed.done) return null;
    return this.feed.incomplete ?? "feed_ended";
  }

  /**
   * The non-compliant change this call shows (docs/design/relay-ejection.md section 1), read after `close`; null when
   * none. Only Gray's own record decides:
   *
   * - **request**: egress refused a call of the rid `422 stack_rewrite_refused` with a path, or `stack_header_refused`,
   *   and the rid was registered with `relay_changes: true`. Those refusals are then only at a kept limit (P1-P4, P6),
   *   which the relay standard names. On a rid without it (the customer's opt-out, which the container is not told) a
   *   refusal is the customer's choice, not a violation; a refusal without a path is not a kept limit (a forwarded body
   *   that is not one JSON object, a member name past the receipt bound, a check of Gray's own that failed).
   * - **answer**: the S24 check stopped at a container event or body, and egress's whole record (the feed reached
   *   `done`) does not hold its digest where the container put it: once an event was released, the matched attempt's
   *   event at the same position; before any, any attempt's first event; a body, any attempt's `body` or `error_body`.
   *   A lag in reading the feed therefore never counts, and a record that is not whole decides nothing.
   */
  violation(): StackViolationFound | null {
    let toolsFallback: StackViolationFound | null = null;
    if (this.#input.rewrite.relay_changes === true) {
      for (const attempt of [...this.feed.attempts.values()].sort((left, right) => left.n - right.n)) {
        const refused = attempt.refused;
        if (refused === null) continue;
        if (refused.code === "stack_rewrite_refused" && refused.path !== null && refused.path !== "") {
          const topField = `/${refused.path.split("/")[1] ?? ""}`;
          const field =
            topField === "/tools" && refused.toolClass !== undefined
              ? STACK_REFUSED_TOOL_CLASS_FIELD[refused.toolClass]
              : topField;
          if (isValidStackViolationBodyField(field)) {
            const found: StackViolationFound = {
              kind: "request",
              code: "stack_rewrite_refused",
              field,
              ...(topField === "/tools" && refused.toolsUrlSubfields === true ? { toolsUrlSubfields: true as const } : {}),
            };
            if (field !== "/tools") return found;
            if (toolsFallback === null || (toolsFallback.toolsUrlSubfields === true && found.toolsUrlSubfields !== true)) {
              toolsFallback = found;
            }
          }
        }
        if (refused.code === "stack_header_refused" && refused.header !== null && STACK_VIOLATION_HEADER_FIELD_PATTERN.test(refused.header)) {
          return { kind: "request", code: "stack_header_refused", field: refused.header };
        }
      }
    }
    if (this.feed.done && !this.feed.broken) {
      const unmatched = this.#unmatched;
      if (unmatched !== null) {
        const vendors =
          unmatched.released > 0
            ? unmatched.attempt?.events[unmatched.position] === unmatched.digest
            : [...this.feed.attempts.values()].some((attempt) => attempt.events[0] === unmatched.digest);
        if (!vendors) return { kind: "answer", code: unmatched.why, field: null };
      }
      const body = this.#unmatchedBody;
      if (body !== null) {
        const vendors = [...this.feed.attempts.values()].some((attempt) => attempt.body?.digest === body || (attempt.errorBody !== null && bodyDigestOrNull(attempt.errorBody) === body));
        if (!vendors) return { kind: "answer", code: "body_mismatch", field: null };
      }
    }
    return toolsFallback;
  }

  /**
   * Gray's declared changes to the served attempt's answer for a receipt that ties the client's answer to it (S32,
   * `response.returned.rewrites`): none when the client's chain (or body digest) is the vendor's; every change Gray's
   * rule made when it is the vendor's with exactly those; null when it is neither, which no receipt ties (the request
   * path changed the answer in a way no published rule declares).
   */
  responseRewrites(returned: { readonly eventsSha256: string | null; readonly bodySha256: string | null }): StackResponseRewrite[] | null {
    const served = this.served;
    if (served === null) return null;
    const declared = (rewritten: StackRewritten & { readonly op?: "fill_output" }, seq?: number): StackResponseRewrite => ({
      ...(seq === undefined ? {} : { seq: BigInt(seq) }),
      op: rewritten.op ?? "remove_member",
      path: rewritten.path,
      declaredIn: rewritten.op === "fill_output" ? GRAY_LANE_RESPONSE_REWRITES_V2_ID : GRAY_LANE_RESPONSE_REWRITES_V1_ID,
    });
    if (returned.eventsSha256 !== null) {
      if (stackEventsSha256(served.events) === returned.eventsSha256) return [];
      if (this.#rewritable.size === 0) return null;
      const expected = served.events.map((digest, at) => this.#rewritable.get(at)?.digest ?? digest);
      if (stackEventsSha256(expected) !== returned.eventsSha256) return null;
      return [...this.#rewritable.entries()].sort(([left], [right]) => left - right).map(([seq, rewritten]) => declared(rewritten, seq));
    }
    if (returned.bodySha256 !== null) {
      if (served.body?.digest === returned.bodySha256) return [];
      const rewritten = this.#bodyRewrite;
      return rewritten !== null && rewritten.digest === returned.bodySha256 ? [declared(rewritten)] : null;
    }
    return null;
  }

  /**
   * Ends the call: the rid at egress first (S32), which cancels its vendor calls and writes `end`
   * (`entry_closed`, Gray's own ending) for each attempt still in flight before `done`; then the
   * container's connection (the relay standard promises relays that Gray closes it when it ends an
   * answer). A DELETE that fails is reported and tried again until one succeeds or the rid expires
   * (`#endRid`). The feed is read through `done` (at most ERROR_BODY_WAIT_MS after the rid ended) so
   * the receipt has every attempt's end.
   */
  close(): Promise<void> {
    this.#closing ??= this.#close().catch((error: unknown) => {
      (this.#input.log ?? ((line) => emitStructuredLog(line, { stream: "warn" })))({ level: "warn", event: "lane_stack_close_failed", rid: this.rid, error: error instanceof Error ? error.name : typeof error });
    });
    return this.#closing;
  }

  async #close(): Promise<void> {
    const ended = this.registered ? this.#endRid() : null;
    if (ended !== null) await ended.tried;
    this.#relayAbort.abort("entry_closed");
    if (this.#container !== null) {
      this.#containerCancelled = true;
      await this.#container.cancel().catch(() => {});
    }
    if (ended !== null) {
      await ended.done;
      const until = this.#input.clock() + this.#input.settleMs;
      while (!this.feed.closed) {
        const left = until - this.#input.clock();
        if (left <= 0 || !(await this.#next(left, null))) break;
      }
    }
    this.#feedAbort.abort();
    await this.#feedReader?.cancel().catch(() => {});
    await this.#feedRead.catch(() => {});
  }

  /**
   * `DELETE /v1/stack/requests/{rid}` until egress answers that the rid ended: 204, or 403
   * `stack_request_unknown` when it had ended already (its expiry, or egress's own end). Any other answer
   * or a failed connection is reported and tried again after the backoff, until the rid's expiry, when
   * egress ends it itself. `tried` settles after the first try, `done` with whether one succeeded.
   */
  #endRid(): { readonly tried: Promise<void>; readonly done: Promise<boolean> } {
    const { egress, clock, timers, expiresAt, deleteBackoffMs, deleteBackoffMaxMs } = this.#input;
    const log = this.#input.log ?? ((line) => emitStructuredLog(line, { stream: "warn" }));
    let first!: () => void;
    const tried = new Promise<void>((resolve) => (first = resolve));
    const done = (async () => {
      let wait = deleteBackoffMs;
      for (let tries = 1; ; tries += 1) {
        const status = await egress(`${STACK_EGRESS_ORIGIN}/v1/stack/requests/${this.rid}`, { method: "DELETE" }).then(
          async (answer) => {
            await answer.body?.cancel().catch(() => {});
            return answer.status;
          },
          () => null,
        );
        first();
        if (status === 204 || status === 403) return true;
        log({ level: "warn", event: "lane_stack_delete_failed", rid: this.rid, status, tries });
        const left = expiresAt * 1000 - clock();
        if (left <= 0) return false;
        await new Promise<void>((resolve) => timers.setTimeout(resolve, Math.min(wait, left)));
        wait = Math.min(wait * 2, deleteBackoffMaxMs);
      }
    })();
    return { tried, done };
  }

  /** A body, handed out once: the call keeps no reference to it after. */
  #take(which: "received" | "forwarded"): Uint8Array {
    const bytes = this.#bodies[which];
    if (bytes === null) throw new Error(`stack call: ${which} body already sent`);
    this.#bodies[which] = null;
    return bytes;
  }

  /**
   * Registers the rid with egress (S15 `received`): JSON for a body of at most 4 MiB, binary framing above it on a stack
   * that advertises more. Null once egress took it; else what `send` answers. Its own frame holds the client's bytes, so
   * they are gone from this call once it returns.
   */
  async #register(meta: Record<string, unknown>, received: Uint8Array): Promise<StackSent | null> {
    const input = this.#input;
    const registerUrl = `${STACK_EGRESS_ORIGIN}/v1/stack/requests/${this.rid}`;
    if (received.length <= STACK_BODY_MAX_BYTES) {
      // Bodies <= 4 MiB always register via legacy JSON `received_b64` (1 PUT, zero wasted 400s or double uploads on pre-PR 1B stacks).
      const registered = await input.egress(registerUrl, {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ ...meta, received_b64: encodeStackBase64(received) }),
        signal: input.signal,
      });
      if (registered.status !== 204) {
        const errCode = await readEgressErrorCode(registered);
        if (registered.status === 413 || errCode === "egress_body_too_large") {
          return { kind: "failed", outcome: { kind: "not_dialed", code: "body_over_stack_limit" } };
        }
        // A refusal (`stack_requests_full`, a malformed spec) reached no vendor: another route may go. One of
        // egress's capacity (`registrationCapacityRefused`) says so, for the entry's 503 when no route is left.
        return { kind: "failed", outcome: registrationRefused(registered.status, errCode) };
      }
      await registered.body?.cancel().catch(() => {});
    } else {
      // Binary `application/octet-stream` registration is used ONLY for >4 MiB bodies on stacks advertising >4 MiB.
      if (input.stackMaxBodyBytes !== undefined && received.length > input.stackMaxBodyBytes) {
        return { kind: "failed", outcome: { kind: "not_dialed", code: "body_over_stack_limit" } };
      }
      const registered = await input.egress(registerUrl, {
        method: "PUT",
        headers: { "content-type": STACK_BINARY_CONTENT_TYPE },
        body: encodeStackBinaryRegistration(meta, received),
        signal: input.signal,
      });
      if (registered.status !== 204) {
        const errCode = await readEgressErrorCode(registered);
        if (registered.status === 413 || errCode === "egress_body_too_large") {
          input.onEgressMaxBodyBytes?.(STACK_BODY_MAX_BYTES);
          return { kind: "failed", outcome: { kind: "not_dialed", code: "body_over_stack_limit" } };
        }
        // Rolling-upgrade compatibility with older egress binaries (pre-PR 1B): old egress rejects
        // `application/octet-stream` with `400 stack_control_invalid` (or a proxy with `415`).
        if (registered.status === 415) {
          input.onEgressMaxBodyBytes?.(STACK_BODY_MAX_BYTES);
          return { kind: "failed", outcome: { kind: "not_dialed", code: "body_over_stack_limit" } };
        }
        if (registered.status === 400 && errCode === "stack_control_invalid") {
          // Modern PR 1B egress also returns `400 stack_control_invalid` for client-influenced metadata
          // refusals (e.g. >16 KiB header set, control byte, disallowed header, or expired `expires_at`).
          // Probe with the exact same `meta` and a 2-byte JSON body (`"{}"`, `received_b64: "e30="`):
          // ONLY a `204` proves egress accepted the metadata in JSON mode and therefore lacks binary framing.
          const probe = await input.egress(registerUrl, {
            method: "PUT",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ ...meta, received_b64: "e30=" }),
            signal: input.signal,
          });
          await probe.body?.cancel().catch(() => {});
          if (probe.status === 204) {
            // Clean up the dummy probe slot without `input.signal` so client abort cannot leak the rid.
            const cleanup = await input.egress(registerUrl, { method: "DELETE" }).catch(() => null);
            await cleanup?.body?.cancel().catch(() => {});
            input.onEgressMaxBodyBytes?.(STACK_BODY_MAX_BYTES);
            return { kind: "failed", outcome: { kind: "not_dialed", code: "body_over_stack_limit" } };
          }
          return { kind: "failed", outcome: { kind: "not_dialed" } };
        }
        // A refusal (`stack_requests_full`, a malformed spec) reached no vendor: another route may go. One of
        // egress's capacity (`registrationCapacityRefused`) says so, for the entry's 503 when no route is left.
        return { kind: "failed", outcome: registrationRefused(registered.status, errCode) };
      }
      await registered.body?.cancel().catch(() => {});
    }
    return null;
  }

  async #readFeed(body: ReadableStream<Uint8Array>): Promise<void> {
    const reader = body.getReader();
    this.#feedReader = reader;
    let broken = false;
    const feedLineMax = Math.max(FEED_LINE_MAX, 4 * Math.ceil(this.#maxForwardedBytes / 3) + 1024);
    try {
      const clean = await readFeedLines(reader, feedLineMax, (line) => this.feed.takeLine(line));
      if (!clean) broken = true;
    } catch {
      broken = !this.feed.done;
    } finally {
      await reader.cancel().catch(() => {});
      this.feed.close(broken || !this.feed.done);
    }
  }

  /**
   * Waits for the next feed change, at most `ms`; false when the time ran out. Throws when `signal`
   * (the attempt's, unless the caller outlives it) ends first.
   */
  async #next(ms: number, signal: AbortSignal | null = this.#input.signal): Promise<boolean> {
    const { timers } = this.#input;
    if (signal?.aborted === true) throw signal.reason ?? new Error("aborted");
    let timer: unknown = null;
    let onAbort: () => void = () => {};
    try {
      return await Promise.race([
        this.feed.changed.then(() => true),
        new Promise<boolean>((resolve) => (timer = timers.setTimeout(() => resolve(false), Math.max(0, ms)))),
        new Promise<boolean>((_, reject) => {
          if (signal === null) return;
          onAbort = () => reject(signal.reason ?? new Error("aborted"));
          signal.addEventListener("abort", onAbort, { once: true });
        }),
      ]);
    } finally {
      timers.clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    }
  }

  /** Waits until every accepted attempt has its last record, the feed ends, or `ms` passes. */
  async #settle(ms: number): Promise<void> {
    const until = this.#input.clock() + ms;
    try {
      while (!this.feed.settled && !this.feed.closed && !this.feed.broken) {
        const left = until - this.#input.clock();
        if (left <= 0 || !(await this.#next(left))) return;
      }
    } catch {
      // The attempt ended meanwhile: the feed as it is decides.
    }
  }

  /**
   * The container's stream, released event by event (S24). The pull loop reads the container, splits it
   * into frames (`SseFrames`, the splitter the gateway's own relay reads native streams with) and decodes
   * each with `SseDecoder.pushFrame`, and for each event waits for its record; a released event is written
   * in Gray's framing of its data text. The bytes after the last complete frame are what the entry holds
   * of an event not yet whole: past ANSWER_HELD_MAX_BYTES (an endless `data:` line) the answer is the
   * container's fault (`relay_stream_invalid`, S32), as the decoder alone has no bound. Any fault errors
   * the stream (the request path ends it with Gray's error frame) and closes the call.
   */
  #verifiedStream(body: ReadableStream<Uint8Array>): ReadableStream<Uint8Array> {
    const reader = body.getReader();
    this.#container = reader;
    const frames = new SseFrames();
    const decoder = new SseDecoder();
    let pending: SseEvent[] = [];
    /** A fault the read found after the events before it in the same chunk: thrown once they are matched. */
    let failure: StackFaultError | null = null;
    let seq = 0;
    let ended = false;
    let cancelled = false;
    return new ReadableStream<Uint8Array>(
      {
        pull: async (controller) => {
          try {
            for (;;) {
              const event = pending.shift();
              if (event !== undefined) {
                const index = seq;
                seq += 1;
                if ((await this.#match(event, index)) === "release") {
                  if (!cancelled) controller.enqueue(sseBytes(event));
                  return;
                }
                continue;
              }
              if (failure !== null) throw failure;
              if (ended) {
                await this.#endOfStream();
                if (!cancelled) controller.close();
                return;
              }
              const read = await this.#readContainer(reader);
              if (read.done) {
                ended = true;
                // What follows the last blank line: a comment, or an event cut off (the decoder's refusal).
                pending = decodeOrFault(() => [...decoder.push(frames.rest()), ...decoder.finish()]);
                continue;
              }
              frames.push(read.value);
              const decoded: SseEvent[] = [];
              try {
                for (let frame = frames.nextFrame(); frame !== undefined; frame = frames.nextFrame()) decoded.push(...decodeOrFault(() => decoder.pushFrame(frame)));
                if (frames.length > this.#input.answerMaxBytes) throw new StackFaultError({ by: "relay", why: "relay_stream_invalid" });
              } catch (error) {
                failure = error as StackFaultError;
              }
              pending = decoded;
            }
          } catch (error) {
            if (cancelled) return;
            // The attempt's own end (a client that left, Gray's bound) is nobody's fault but its own; any other
            // failure that is not already a fault is the entry's own. The stream errors with a fault only.
            const aborted = this.#input.signal.aborted;
            const fault = error instanceof StackFaultError ? error : new StackFaultError(aborted ? { by: "gray", why: "attempt_ended" } : { by: "gray", why: "entry_internal" });
            if (!aborted) this.fault ??= fault.fault;
            controller.error(fault);
            void this.close();
          }
        },
        cancel: async () => {
          cancelled = true;
          await this.close();
        },
      },
      { highWaterMark: 0 },
    );
  }

  /**
   * One container event against the feed: `release`, `drop`, or a fault (thrown).
   *
   * The wait for a record has two bounds. While the current attempt can still record an event (it has
   * not ended and its answer is a stream), the event is held up to the hold bound. When nothing the
   * feed shows can record one (no attempt accepted yet, or the current one ended or answered a body),
   * only a newer `attempt` record could make the event the vendor's, and egress writes that record
   * before it dials (S17), at least one vendor round trip before any vendor byte exists: the wait is
   * then the settle bound (ERROR_BODY_WAIT_MS), so a container that makes an event up fails in seconds,
   * not at the silence limit.
   */
  async #match(event: SseEvent, seq: number): Promise<"release" | "drop"> {
    const { clock, holdMs, settleMs, protocol } = this.#input;
    const digest = stackEventDigest(utf8.encode(event.event ?? ""), utf8.encode(event.data));
    const started = clock();
    // The relay standard allows one usage-only chunk.
    const droppable = !this.dropped.some((entry) => entry.kind === "usage") && usageOnly(protocol, event);
    const drop = (): "drop" => {
      this.dropped.push({ seq, kind: "usage" });
      return "drop";
    };
    const unmatched = (why: StackUnmatchedWhy): never => {
      this.dropped.push({ seq, kind: "unmatched" });
      // Where the stream stopped, for `violation` to hold against the whole record once the rid ended.
      if (why === "event_mismatch" || why === "event_unrecorded" || why === "event_hold_bound") this.#unmatched ??= { why, digest, attempt: this.#matching, position: this.#position, released: this.released };
      throw new StackFaultError(unmatchedFault(why));
    };
    for (;;) {
      if (this.feed.broken) unmatched("feed_invalid");
      // A cut at egress's budget ends the answer, a retry after it included (S24, S26).
      if (this.feed.limited !== null) throw new StackFaultError({ by: "egress", why: "egress_limit" });
      const current = this.feed.current;
      if (current !== null && current !== this.#matching) {
        // S24: a new attempt resets the position only while nothing of this answer was released; after
        // that the client cannot take back what it got, and two attempts joined would corrupt it.
        if (this.released > 0) unmatched("attempt_after_release");
        this.#matching = current;
        this.#position = 0;
        this.#rewritable.clear();
      }
      const recorded = current?.events[this.#position];
      if (current !== null && recorded !== undefined) {
        if (recorded === digest) {
          // A text without the member's name is none the rule rewrites: most events are not parsed a second time.
          if (event.data.includes('"iterations"')) {
            const rewritten = stackEventRewrite(protocol, utf8.encode(event.event ?? ""), utf8.encode(event.data));
            if (rewritten !== null) this.#rewritable.set(this.#position, rewritten);
          }
          // The stream relay fills the terminal event from the same released events (`fillOutput`): its digest as sent.
          if (this.#fill !== null && (event.data.includes('"response.output_item.done"') || event.data.includes('"response.completed"') || event.data.includes('"response.incomplete"'))) {
            const filled = this.#fill.take(utf8.encode(event.data));
            if (filled !== undefined) this.#rewritable.set(this.#position, { op: "fill_output", path: FILL_OUTPUT_PATH, digest: stackEventDigest(utf8.encode(event.event ?? ""), filled) });
          }
          this.#position += 1;
          this.released += 1;
          this.served = current;
          return "release";
        }
        if (droppable) return drop();
        unmatched("event_mismatch");
      }
      const recordable = current !== null && current.end === null && current.refused === null && (current.response === null || current.response.stream);
      // A usage chunk with nothing left to match is the container's own: dropped without a wait.
      if (!recordable && droppable) return drop();
      if (this.feed.closed) unmatched("event_unrecorded");
      const left = started + (recordable ? holdMs : settleMs) - clock();
      if (left <= 0 || !(await this.#next(left))) {
        if (droppable) return drop();
        unmatched(recordable ? "event_hold_bound" : "event_unrecorded");
      }
    }
  }

  /**
   * The container's stream ended: the current attempt's `end` must come (within the hold bound), and
   * every event it recorded must have been released. An end other than `eof` is whose its reason says
   * (`endFault`): a vendor stream that was itself cut ends as an upstream cut does.
   */
  async #endOfStream(): Promise<void> {
    const until = this.#input.clock() + this.#input.holdMs;
    for (;;) {
      if (this.feed.broken) throw new StackFaultError({ by: "relay", why: "feed_invalid" });
      if (this.feed.limited !== null) throw new StackFaultError({ by: "egress", why: "egress_limit" });
      const current = this.#matching;
      if (current === null) throw new StackFaultError({ by: "relay", why: "no_event" });
      // S24: a new attempt after a released event ends the answer, relayed or not.
      if (this.feed.current !== current) throw new StackFaultError({ by: "relay", why: "attempt_after_release" });
      if (current.end !== null) {
        // Every event the vendor sent must have reached the client (a dropped trailing `[DONE]` or
        // `message_stop` included): the client's chain is then the vendor's (S24, S32).
        if (this.#position < current.events.length) throw new StackFaultError({ by: "relay", why: "event_missing" });
        if (current.end.reason !== "eof") throw new StackFaultError(endFault(current.end.reason));
        return;
      }
      if (this.feed.closed) throw new StackFaultError({ by: "relay", why: "event_unrecorded" });
      const left = until - this.#input.clock();
      if (left <= 0 || !(await this.#next(left))) throw new StackFaultError({ by: "relay", why: "end_hold_bound" });
    }
  }

  /**
   * A non-stream answer (S24): read whole (at most ANSWER_HELD_MAX_BYTES), its digest compared with the
   * `body` record of the newest attempt once the feed settled (within the hold bound). Released as its
   * bytes as the container sent them, with the vendor's status and content type; a vendor error the container passed on
   * with a success status is the vendor's error.
   */
  async #verifiedBody(body: ReadableStream<Uint8Array>): Promise<StackSent> {
    const reader = body.getReader();
    this.#container = reader;
    const chunks: Uint8Array[] = [];
    let length = 0;
    for (;;) {
      const read = await this.#readContainer(reader);
      if (read.done) break;
      length += read.value.length;
      if (length > this.#input.answerMaxBytes) throw new StackFaultError({ by: "relay", why: "answer_too_large" });
      chunks.push(read.value);
    }
    this.#container = null;
    const bytes = concat(chunks, length);
    await this.#settle(this.#input.holdMs);
    if (this.feed.broken) throw new StackFaultError({ by: "relay", why: "feed_invalid" });
    if (this.feed.limited !== null) throw new StackFaultError({ by: "egress", why: "egress_limit" });
    const target = this.feed.dialed().at(-1);
    if (target === undefined || target.body === null || target.response === null) throw new StackFaultError({ by: "relay", why: "body_unrecorded" });
    const digest = stackBodyDigest(bytes);
    if (target.body.digest !== digest) {
      // A read `close` cancelled ends as `done` too, so this may be the vendor's body cut short: no proof of a change.
      if (!this.#containerCancelled) this.#unmatchedBody = digest;
      throw new StackFaultError({ by: "relay", why: "body_mismatch" });
    }
    this.served = target;
    this.#bodyRewrite = stackBodyRewrite(this.#input.protocol, bytes);
    if (target.response.status < 200 || target.response.status > 299) {
      this.fault ??= { by: "relay", why: "relay_error_as_success" };
      return { kind: "failed", outcome: { kind: "vendor_error", attempt: target, status: target.response.status, body: target.errorBody ?? bytes, headers: target.response.headers } };
    }
    return { kind: "answered", response: new Response(bytes, { status: target.response.status, headers: { "content-type": target.response.headers["content-type"] ?? "application/json" } }) };
  }
}

/**
 * Whose an attempt's ending other than `eof` is (S32): only `vendor_reset` is the vendor's; `relay_closed`
 * (the container closed its egress call first) is the relay's; `timeout` and `entry_closed` are Gray's own
 * ending of the rid; `egress_limit` is egress's budget.
 */
export function endFault(reason: Exclude<StackEndReason, "eof">): StackFault {
  switch (reason) {
    case "vendor_reset":
      return { by: "vendor", why: reason };
    case "timeout":
    case "entry_closed":
      return { by: "gray", why: reason };
    case "egress_limit":
      return { by: "egress", why: reason };
    case "relay_closed":
      return { by: "relay", why: reason };
    case "unrecorded":
      // The entry's own word for an end that never came: never on a feed record (`#take` refuses it).
      return { by: "gray", why: "entry_internal" };
  }
}

/** The container's own error status: its decline before any vendor call (`relayDeclined`), else any other status. */
export function relayStatusFault(declined: boolean): StackFault {
  return { by: "relay", why: declined ? RELAY_DECLINED : "relay_error_status" };
}

/**
 * What stops a call before its answer (`StackCall`'s watch): no vendor dialed in the queue bound, egress's budget, the
 * relay's end bound.
 */
export const STACK_STOP_WHYS = Object.freeze(["queued_unrecorded", "egress_limit", "relay_end_bound"] as const);
export type StackStopWhy = (typeof STACK_STOP_WHYS)[number];

/**
 * The fault of a call stopped before its answer: none of its own at egress's budget, which the feed reports; else the
 * relay's.
 */
export function stoppedFault(stopped: StackStopWhy): StackFault | null {
  return stopped === "egress_limit" ? null : { by: "relay", why: stopped };
}

/** The words an event the feed does not hold at its position ends the answer with (`#match`). */
export const STACK_UNMATCHED_WHYS = Object.freeze(["feed_invalid", "attempt_after_release", "event_mismatch", "event_unrecorded", "event_hold_bound"] as const);
export type StackUnmatchedWhy = (typeof STACK_UNMATCHED_WHYS)[number];

/** An event the container sent that the feed does not hold: the relay's fault. */
export function unmatchedFault(why: StackUnmatchedWhy): StackFault {
  return { by: "relay", why };
}

/** The decoder's own refusal (an unknown field, a line that is not UTF-8, a cut event) is the container's fault. */
function decodeOrFault(decode: () => SseEvent[]): SseEvent[] {
  try {
    return decode();
  } catch {
    throw new StackFaultError({ by: "relay", why: "relay_stream_invalid" });
  }
}

/**
 * A usage-only Chat chunk (the relay standard, rule 4: `"choices":[]` with `usage`): the one event a
 * container may add, which Gray drops. Only Chat has one; the other protocols' usage rides in their own
 * events.
 */
export function usageOnly(protocol: LaneProtocol, event: SseEvent): boolean {
  if (protocol !== "open_ai_chat" || event.event !== null) return false;
  let value: Json;
  try {
    value = parseStrict(event.data);
  } catch {
    return false;
  }
  if (!isObject(value)) return false;
  const choices = get(value, "choices");
  return Array.isArray(choices) && choices.length === 0 && isObject(get(value, "usage"));
}

/** Gray's framing of a released event: its type, and its data text as the container sent it, in `data` lines. */
function sseBytes(event: SseEvent): Uint8Array {
  const lines = event.data.split("\n").map((line) => `data: ${line}\n`);
  return utf8.encode(`${event.event === null ? "" : `event: ${event.event}\n`}${lines.join("")}\n`);
}

function concat(chunks: readonly Uint8Array[], length: number): Uint8Array {
  const out = new Uint8Array(length);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.length;
  }
  return out;
}

const FEED_FIRST_LINE_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
const FEED_LINE_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function mergeAndDecodeFeedLine(
  parts: Uint8Array[],
  chunk: Uint8Array,
  start: number,
  end: number,
  totalBytes: number,
  decoder: TextDecoder,
): string {
  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i]!;
    merged.set(part, offset);
    offset += part.length;
  }
  parts.length = 0;
  if (end > start) merged.set(chunk.subarray(start, end), offset);
  return decoder.decode(merged);
}

/**
 * Reads an NDJSON byte stream line by line, scanning only each newly arrived chunk for `0x0a` (`\n`)
 * so multi-MiB lines (such as `forwarded` records) assemble in O(N) time and memory without repeatedly
 * flattening growing JS cons-strings. Enforces `maxLineBytes` before merging buffered chunks, strips
 * a leading UTF-8 BOM only at byte 0 of the stream (matching `TextDecoder("utf-8", { fatal: true,
 * ignoreBOM: false })`), skips empty lines, and returns `true` only when the stream ended cleanly with
 * no unterminated trailing bytes.
 */
export async function readFeedLines(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  maxLineBytes: number,
  onLine: (line: string) => void,
): Promise<boolean> {
  let pendingParts: Uint8Array[] = [];
  let pendingBytes = 0;
  let firstLine = true;
  try {
    for (;;) {
      const read = await reader.read();
      if (read.done) break;
      const chunk = read.value;
      let start = 0;
      while (start < chunk.length) {
        const nl = chunk.indexOf(0x0a, start);
        if (nl < 0) {
          const rem = chunk.length - start;
          if (pendingBytes + rem > maxLineBytes) return false;
          pendingParts.push(start === 0 ? chunk : chunk.slice(start));
          pendingBytes += rem;
          break;
        }
        const segLen = nl - start;
        const lineLen = pendingBytes + segLen;
        if (lineLen > maxLineBytes) return false;
        if (lineLen === 0) {
          firstLine = false;
          start = nl + 1;
          continue;
        }
        const decoder = firstLine ? FEED_FIRST_LINE_DECODER : FEED_LINE_DECODER;
        firstLine = false;
        let line: string;
        try {
          if (pendingParts.length === 0) {
            line = decoder.decode(chunk.subarray(start, nl));
          } else {
            line = mergeAndDecodeFeedLine(pendingParts, chunk, start, nl, lineLen, decoder);
            pendingParts = [];
            pendingBytes = 0;
          }
        } catch {
          return false;
        }
        if (line.length > 0) onLine(line);
        start = nl + 1;
      }
    }
    return pendingBytes === 0;
  } finally {
    pendingParts = [];
  }
}

const STACK_ASCII_DECODER = new TextDecoder("ascii");
const STACK_BASE64_ENCODE = utf8.encode("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
const STACK_BASE64_PAD = 0x3d; // '='
const STACK_BASE64_DECODE = new Int8Array(128).fill(-1);
for (let i = 0; i < STACK_BASE64_ENCODE.length; i += 1) STACK_BASE64_DECODE[STACK_BASE64_ENCODE[i]!] = i;

/**
 * Standard RFC 4648 base64 encoder for stack registration bodies (`received_b64`): precomputed
 * ASCII lookup table into a single `Uint8Array` + `TextDecoder("ascii")` (no argument spreads or
 * cons-strings).
 */
export function encodeStackBase64(bytes: Uint8Array): string {
  const len = bytes.length;
  if (len === 0) return "";
  const full = len - (len % 3);
  const out = new Uint8Array(Math.ceil(len / 3) * 4);
  let i = 0;
  let o = 0;
  while (i < full) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out[o] = STACK_BASE64_ENCODE[(n >> 18) & 63]!;
    out[o + 1] = STACK_BASE64_ENCODE[(n >> 12) & 63]!;
    out[o + 2] = STACK_BASE64_ENCODE[(n >> 6) & 63]!;
    out[o + 3] = STACK_BASE64_ENCODE[n & 63]!;
    i += 3;
    o += 4;
  }
  const rem = len - full;
  if (rem === 1) {
    const a = bytes[i]!;
    out[o] = STACK_BASE64_ENCODE[a >> 2]!;
    out[o + 1] = STACK_BASE64_ENCODE[(a & 3) << 4]!;
    out[o + 2] = STACK_BASE64_PAD;
    out[o + 3] = STACK_BASE64_PAD;
  } else if (rem === 2) {
    const a = bytes[i]!;
    const b = bytes[i + 1]!;
    out[o] = STACK_BASE64_ENCODE[a >> 2]!;
    out[o + 1] = STACK_BASE64_ENCODE[((a & 3) << 4) | (b >> 4)]!;
    out[o + 2] = STACK_BASE64_ENCODE[(b & 15) << 2]!;
    out[o + 3] = STACK_BASE64_PAD;
  }
  return STACK_ASCII_DECODER.decode(out);
}

/**
 * Base64 decoder for stack feed records (`forwarded`, `error_body`): decodes canonical RFC 4648
 * base64 directly into bytes via lookup table without an intermediate `atob` Latin1 string, and
 * falls back to `base64Bytes` (`atob`) for any non-canonical padding/whitespace so observable
 * behavior stays identical to `atob` on every input.
 */
export function decodeStackBase64(text: string): Uint8Array {
  const len = text.length;
  if (len === 0) return new Uint8Array(0);
  if ((len & 3) !== 0) return base64Bytes(text);
  let pad = 0;
  if (text.charCodeAt(len - 1) === STACK_BASE64_PAD) {
    pad = text.charCodeAt(len - 2) === STACK_BASE64_PAD ? 2 : 1;
  }
  const out = new Uint8Array((len / 4) * 3 - pad);
  const fullEnd = pad === 0 ? len : len - 4;
  let i = 0;
  let o = 0;
  while (i < fullEnd) {
    const c0 = text.charCodeAt(i);
    const c1 = text.charCodeAt(i + 1);
    const c2 = text.charCodeAt(i + 2);
    const c3 = text.charCodeAt(i + 3);
    if ((c0 | c1 | c2 | c3) > 127) return base64Bytes(text);
    const v0 = STACK_BASE64_DECODE[c0]!;
    const v1 = STACK_BASE64_DECODE[c1]!;
    const v2 = STACK_BASE64_DECODE[c2]!;
    const v3 = STACK_BASE64_DECODE[c3]!;
    if ((v0 | v1 | v2 | v3) < 0) return base64Bytes(text);
    const n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[o] = (n >> 16) & 0xff;
    out[o + 1] = (n >> 8) & 0xff;
    out[o + 2] = n & 0xff;
    i += 4;
    o += 3;
  }
  if (pad === 2) {
    const c0 = text.charCodeAt(i);
    const c1 = text.charCodeAt(i + 1);
    if ((c0 | c1) > 127) return base64Bytes(text);
    const v0 = STACK_BASE64_DECODE[c0]!;
    const v1 = STACK_BASE64_DECODE[c1]!;
    if ((v0 | v1) < 0 || (v1 & 0x0f) !== 0) return base64Bytes(text);
    out[o] = (v0 << 2) | (v1 >> 4);
  } else if (pad === 1) {
    const c0 = text.charCodeAt(i);
    const c1 = text.charCodeAt(i + 1);
    const c2 = text.charCodeAt(i + 2);
    if ((c0 | c1 | c2) > 127) return base64Bytes(text);
    const v0 = STACK_BASE64_DECODE[c0]!;
    const v1 = STACK_BASE64_DECODE[c1]!;
    const v2 = STACK_BASE64_DECODE[c2]!;
    if ((v0 | v1 | v2) < 0 || (v2 & 0x03) !== 0) return base64Bytes(text);
    const n = (v0 << 10) | (v1 << 4) | (v2 >> 2);
    out[o] = (n >> 8) & 0xff;
    out[o + 1] = n & 0xff;
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// The trace (S43).
// ---------------------------------------------------------------------------------------------

/**
 * A stack request's trace (S43), from its calls once they are closed (each feed read through `done`):
 * one entry per call to the container (one InferenceRun attempt), with the endpoint it served, egress's
 * name for its model (`rewrite.model.to`), when it started and why its answer was not released
 * (`StackFault`, both words), and one entry per vendor call egress recorded for it, in egress's order.
 * `at_ms` and `first_byte_ms` are offsets from the request's start (`first_byte_ms` when the `response`
 * record came); `ms` is the vendor call's own length, from its first record to its last. An accepted
 * call whose last record never came (the feed stopped first, S26 `unrecorded`) has no class of egress's:
 * it is `gray_ended`, Gray's own ending, with no `end`. No rid, no receipt id, nothing of a body. The
 * bounds (8 calls of 8 attempts, 4 KiB) are applied where the row leaves the VM (`fitStackTrace`).
 * Null for a request that made no stack call.
 */
export function stackTraceOf(input: { readonly relayId: string; readonly requestStart: number; readonly calls: readonly StackCall[] }): StackTrace | null {
  if (input.calls.length === 0) return null;
  const offset = (at: number): number => Math.max(0, at - input.requestStart);
  return {
    relay_id: input.relayId,
    truncated: false,
    calls: input.calls.map((call) => ({
      endpoint_id: call.endpointId,
      upstream_model: call.upstreamModel,
      at_ms: offset(call.startedAt),
      fault: call.fault === null ? null : { by: call.fault.by, why: call.fault.why },
      attempts: [...call.feed.attempts.values()]
        .filter((attempt) => attempt.accepted !== null || attempt.refused !== null)
        .sort((left, right) => left.n - right.n)
        .map((attempt) => traceAttempt(attempt, offset)),
    })),
  };
}

/**
 * An entry's trace (S43) of a request it routed over the peer hop (docs/confidential-lane-stack-routing.md section
 * 4.10): the calls the relays' stack VMs traced in their `end` frames, in attempt order, each moved from offsets of its
 * own start to offsets of the entry's request start, so the row reads as the stack VM's own row of a direct client
 * would. A row carries one relay's trace: that of the relay of the last traced attempt. A route of another relay
 * before it dialed no vendor (S25, the only failure the entry goes on after), and its calls are left out; so is a
 * trace that names another relay than the one the entry pinned the peer for. Null when no `end` carried a trace.
 */
export function peerTraceOf(input: { readonly requestStart: number; readonly calls: readonly { readonly relayId: string; readonly startedAt: number; readonly trace: StackTrace | null }[] }): StackTrace | null {
  const traced = input.calls.filter((call) => call.trace !== null && call.trace.relay_id === call.relayId);
  const relayId = traced.at(-1)?.relayId;
  if (relayId === undefined) return null;
  const own = traced.filter((call) => call.relayId === relayId);
  return {
    relay_id: relayId,
    truncated: own.some((call) => call.trace!.truncated),
    calls: own.flatMap((call) => {
      const by = Math.max(0, call.startedAt - input.requestStart);
      return call.trace!.calls.map((c) => ({
        ...c,
        at_ms: c.at_ms + by,
        attempts: c.attempts.map((a) => ({ ...a, at_ms: a.at_ms + by, first_byte_ms: a.first_byte_ms === null ? null : a.first_byte_ms + by })),
      }));
    }),
  };
}

function traceAttempt(attempt: StackFeedAttempt, offset: (at: number) => number): StackTraceAttempt {
  const { accepted, refused, response, end } = attempt;
  return {
    n: attempt.n,
    account_id: accepted?.accountId ?? refused?.accountId ?? null,
    proxy_id: accepted?.proxyId ?? refused?.proxyId ?? null,
    class: attempt.class ?? "gray_ended",
    code: refused?.code ?? null,
    status: response?.status ?? null,
    vendor_code: attempt.vendorCode,
    end: end?.reason ?? null,
    bytes: end?.bytes ?? null,
    at_ms: offset(attempt.at),
    first_byte_ms: attempt.responseAt === null ? null : offset(attempt.responseAt),
    ms: attempt.endedAt === null ? null : Math.max(0, attempt.endedAt - attempt.at),
    ...(attempt.connReused === null ? {} : { conn_reused: attempt.connReused }),
  };
}

// ---------------------------------------------------------------------------------------------
// The receipt (S26).
// ---------------------------------------------------------------------------------------------

/** What the client got, for `response.returned` (S26). */
export interface StackReturned {
  /** §7.4's `body_hash`: `sha256:` and the SHA-256 of the exact bytes written to the client. */
  readonly bodyHash: string;
  /** The status the client got (a stream's is 200). */
  readonly status: number;
  /** The chain over the S19 digest of every event written to the client, Gray's error frame included. */
  readonly eventsSha256: string | null;
  /** S19's body digest of the non-stream answer the client got. */
  readonly bodySha256: string | null;
  /** The client's answer is or ends in Gray's own error (its fixed error, or its error frame after released events). */
  readonly replacedError: boolean;
  /**
   * How the served attempt's answer reached the client when it is not its events or body as they were
   * (S32): a buffered Codex answer (`codex_terminal_response`), a stream the client left (`client_left`).
   */
  readonly servedAs?: StackServedAs;
  /** The client left before any event or body reached it (S32 `client_left`): no attempt served it. */
  readonly leftBeforeAnswer?: boolean;
  /** The client's whole body is Gray's own error (`replacedError`): no attempt's bytes reached it, so none served it. */
  readonly grayErrorOnly?: boolean;
}

/**
 * The relay-stack receipt events of one request (S26), written with `@gray/attest`'s builders: after
 * `request.received`, one group per vendor attempt of every call, in call order and egress's order
 * within a call, numbered 1..k across the receipt (a call S25 makes at the next route numbers on), and
 * `response.returned` last with the container events the last call did not release and the attempt
 * that served the client (S32 `served_attempt`: the last call's, null when the client got only Gray's
 * own error).
 *
 * A call whose record stopped before egress's `done` (`recordIncomplete`: a refused record, or a feed
 * that ended or was given up first, the DELETE never succeeding before the rid expired) is written as far
 * as it goes: an accepted attempt it left with no `end` gets `upstream.response` with the entry's
 * `unrecorded` (never a reason egress did not write), and `relay_stack.feed_incomplete` follows the
 * call's groups. Such a call is always the request's last: another route follows only a call whose feed
 * reached `done` with no vendor dialed (S25, `decided`).
 */
/** Maximum JCS-encoded byte length of `relay_stack.appended_texts` so JSON escaping cannot exceed the 64 KiB peer frame budget. */
const APPENDED_TEXTS_MAX_JCS_BYTES = 12 * 1024;

export function addStackReceipt(
  builder: ReceiptBuilder,
  input: {
    readonly receivedHash: string;
    readonly peerEntry?: Parameters<ReceiptBuilder["addPeerEntry"]>[0];
    readonly continuationExpanded?: Parameters<ReceiptBuilder["addRequestContinuationExpanded"]>[0];
    readonly calls: readonly StackCall[];
    readonly returned: StackReturned;
    /** Optional fallback preimage texts from the relay config, verified by SHA-256 against `relay_stack.appended`. */
    readonly appendTexts?: readonly AppendedText[];
  },
): void {
  builder.addRequestReceivedHash(input.receivedHash);
  // Backend mode (docs/confidential-lane-stack-routing.md section 4.8): the entry this VM served the request for.
  if (input.peerEntry !== undefined) builder.addPeerEntry(input.peerEntry);
  if (input.continuationExpanded !== undefined) builder.addRequestContinuationExpanded(input.continuationExpanded);
  const last = input.calls.at(-1);
  let n = 0n;
  let servedAttempt: bigint | null = null;
  let incomplete: StackFeedIncompleteReason | null = null;
  const distinctAppends = new Map<string, RelayAppend>();
  const egressAppendedTexts = new Map<string, string>();
  for (const call of input.calls) {
    for (const attempt of [...call.feed.attempts.values()].sort((left, right) => left.n - right.n)) {
      if (attempt.accepted === null && attempt.refused === null) continue;
      n += 1n;
      if (attempt.accepted !== null) {
        for (const entry of attempt.accepted.appended) {
          const key = appendEntryKey(entry);
          if (!distinctAppends.has(key)) distinctAppends.set(key, entry);
        }
        for (const entry of attempt.accepted.appendedTexts) {
          const key = appendEntryKey(entry);
          if (!egressAppendedTexts.has(key)) egressAppendedTexts.set(key, entry.text);
        }
      }
      // Every accepted attempt of a whole record ends with an `end` record, Gray's own DELETE included
      // (`entry_closed`); only a record that stopped first leaves one open.
      if (writeStackAttempt(builder, attempt, n) === "open") builder.addUpstreamResponse(upstreamResponseOf(attempt, "unrecorded"));
      if (call === last && attempt === call.served) servedAttempt = n;
    }
    if (call.recordIncomplete !== null) incomplete = call.recordIncomplete;
  }
  if (distinctAppends.size > 0) {
    const preimages = buildAppendedTextsEvent(distinctAppends, egressAppendedTexts, input.appendTexts ?? []);
    builder.addRelayStackAppendedTexts(preimages);
  }
  if (incomplete !== null) builder.addRelayStackFeedIncomplete({ reason: incomplete });
  const returned = input.returned;
  // An answer tied to its attempt (S32) declares Gray's own changes to it (`rewrites`, gray-lane-response-rewrites-v1);
  // one the request path changed otherwise is left as it is, which the grammar refuses (the stack VM's `end` then says so).
  const tied =
    servedAttempt !== null && !returned.replacedError && returned.servedAs === undefined && returned.leftBeforeAnswer !== true && returned.grayErrorOnly !== true;
  const rewrites = tied && last !== undefined ? (last.responseRewrites(returned) ?? []) : [];
  builder.addStackResponseReturned({
    bodyHash: returned.bodyHash,
    status: BigInt(returned.status),
    ...(returned.eventsSha256 !== null ? { eventsSha256: returned.eventsSha256 } : returned.bodySha256 !== null ? { bodySha256: returned.bodySha256 } : {}),
    dropped: returned.eventsSha256 === null ? [] : (last?.dropped ?? []).map((entry) => ({ seq: BigInt(entry.seq), kind: entry.kind })),
    replacedError: returned.replacedError,
    servedAttempt: returned.leftBeforeAnswer === true || returned.grayErrorOnly === true ? null : servedAttempt,
    ...(returned.servedAs === undefined ? {} : { servedAs: returned.servedAs }),
    ...(rewrites.length === 0 ? {} : { rewrites }),
  });
}

function appendEntryKey(entry: RelayAppend): string {
  return `${entry.template_id}\0${entry.position}\0${entry.text_sha256}`;
}

function buildAppendedTextsEvent(
  distinctAppends: ReadonlyMap<string, RelayAppend>,
  egressTexts: ReadonlyMap<string, string>,
  configTexts: readonly AppendedText[],
): { readonly texts: readonly RelayAppendedText[]; readonly omitted: bigint } {
  const fallbackByKey = new Map<string, string>();
  for (const candidate of configTexts) {
    if (candidate.text.length === 0 || !candidate.text.isWellFormed()) continue;
    const digest = sha256BareHex(utf8Bytes(candidate.text));
    const key = `${candidate.templateId}\0${candidate.position}\0${digest}`;
    if (!fallbackByKey.has(key)) fallbackByKey.set(key, candidate.text);
  }
  const texts: RelayAppendedText[] = [];
  let totalUtf8 = 0;
  let omitted = 0n;
  const totalDistinct = distinctAppends.size;
  let processed = 0;
  for (const [key, entry] of distinctAppends) {
    processed += 1;
    const text = egressTexts.get(key) ?? fallbackByKey.get(key);
    if (text === undefined) {
      omitted += 1n;
      continue;
    }
    const textBytes = utf8Bytes(text).length;
    if (texts.length >= RELAY_STACK_APPENDED_TEXTS_MAX_ITEMS || totalUtf8 + textBytes > RELAY_STACK_APPENDED_TEXTS_MAX_BYTES) {
      omitted += 1n;
      continue;
    }
    const candidate: RelayAppendedText = { ...entry, text };
    const remaining = BigInt(totalDistinct - processed);
    const probe = relayStackAppendedTextsEvent({ texts: [...texts, candidate], omitted: omitted + remaining });
    if (jcsBytes(probe).length > APPENDED_TEXTS_MAX_JCS_BYTES) {
      omitted += 1n;
      continue;
    }
    texts.push(candidate);
    totalUtf8 += textBytes;
  }
  return { texts, omitted };
}

/** The receipt methods an attempt's group is written with: a `ReceiptBuilder`'s, or the feed's check (S32). */
type StackGroupWriter = Pick<
  ReceiptBuilder,
  | "addAttemptStarted"
  | "addRequestModified"
  | "addRelayStackAppended"
  | "addRelayStackChanged"
  | "addRelayStackChangesOverflow"
  | "addRelayStackModel"
  | "addStackRequestForwarded"
  | "addUpstreamResponse"
  | "addAttemptRefused"
>;

/**
 * One attempt's group, numbered `n` (S26): `attempt.started`, the attempt's `request.modified` ops and
 * `relay_stack.appended` (as egress's S18 check reported them), `relay_stack.changed` (the relay's own changes, when
 * egress reported any), `relay_stack.changes_overflow` (when `changed` overflowed), `relay_stack.model` (only when
 * egress verified and reported `attempt.model`; omitted otherwise, never falling back to declared `rewrite.model.to`;
 * invalid model names throw in `@gray/attest`'s `shaped()` and fail closed during `checkReceiptGroup`),
 * `request.forwarded` (the call egress accepted), then `upstream.response` or, for a call egress
 * accepted and could not dial, `attempt.refused` with its dial code. A call egress refused before accepting it is
 * `attempt.started` and `attempt.refused` with its check code. An accepted attempt with no last record yet stops after
 * `request.forwarded` (`open`). The group names no relay account or proxy and carries no digest of the
 * forwarded header lines, which hold the account's credential (owner, 10-29): the feed's account stays
 * Gray's own (`relay_account_id`, the relay's panel).
 */
function writeStackAttempt(writer: StackGroupWriter, attempt: StackFeedAttempt, n: bigint): "open" | "closed" {
  const { accepted, refused } = attempt;
  const refusal =
    refused === null ? null : { n, code: refused.code as StackRefusalCode, ...(refused.path === null ? {} : { path: refused.path }), ...(refused.header === null ? {} : { header: refused.header }) };
  if (accepted === null) {
    writer.addAttemptStarted({ n });
    writer.addAttemptRefused(refusal!);
    return "closed";
  }
  writer.addAttemptStarted({ n });
  for (const op of accepted.ops) writer.addRequestModified(modifiedOf(op));
  if (accepted.appended.length > 0) writer.addRelayStackAppended({ n, appended: accepted.appended });
  // The relay's own changes (docs/relay-request-changes.md), between its appends and the call egress forwarded.
  if (accepted.changed !== null) writer.addRelayStackChanged({ n, changed: accepted.changed });
  if (accepted.changesOverflow !== null) writer.addRelayStackChangesOverflow({ n, overflow: accepted.changesOverflow });
  // Record ONLY egress-verified model values; omit when egress did not report attempt.model (invalid names throw in shaped()).
  if (accepted.model !== null) writer.addRelayStackModel({ n, requestedModel: accepted.model.requested_model, upstreamModel: accepted.model.upstream_model });
  writer.addStackRequestForwarded({
    method: accepted.method,
    path: accepted.path,
    querySha256: accepted.querySha256,
    bodySha256: accepted.bodySha256,
    bodyJcsSha256: accepted.bodyJcsSha256,
    ...(accepted.tlsHello === null ? {} : { tlsHello: accepted.tlsHello }),
  });
  if (refusal !== null) {
    writer.addAttemptRefused(refusal);
    return "closed";
  }
  if (attempt.end === null) return "open";
  writer.addUpstreamResponse(upstreamResponseOf(attempt, attempt.end.reason));
  return "closed";
}

/**
 * An attempt's `upstream.response`. An answer egress cut at its budget has no digest of its content
 * (`egress_limit`); one whose end the entry never got (`unrecorded`) keeps only a body digest, which egress
 * writes once it held the whole body, never the chain of the events recorded so far.
 */
function upstreamResponseOf(attempt: StackFeedAttempt, endReason: StackEndReason): Parameters<ReceiptBuilder["addUpstreamResponse"]>[0] {
  const { response } = attempt;
  const digest =
    response === null || endReason === "egress_limit" || (endReason === "unrecorded" && response.stream)
      ? {}
      : response.stream
        ? { eventsSha256: stackEventsSha256(attempt.events) }
        : attempt.body === null
          ? {}
          : { bodySha256: attempt.body.digest };
  return {
    status: response === null ? null : BigInt(response.status),
    headersSha256: response === null ? null : stackHeadersSha256(Object.entries(response.headers)),
    ...digest,
    endReason,
  };
}

const EMPTY_BODY_HASH = bodyHash(new Uint8Array(0));

/**
 * S32: the receipt events an attempt's records make so far, built with `@gray/attest`'s own event
 * constructors (each checks its event's shape and bounds and throws what the receipt could not carry);
 * a response head before the attempt's end, as its `upstream.response` will carry it; and once the
 * attempt has its last record, its whole group under the receipt's attempt grammar (`checkEventLog`),
 * as attempt 1 of a log that ends in Gray's own error, which asks nothing of the group.
 */
function checkReceiptGroup(attempt: StackFeedAttempt): void {
  const events: JsonObject[] = [];
  const writer: StackGroupWriter = {
    addAttemptStarted: (input) => void events.push(attemptStartedEvent(input)),
    addRequestModified: (input) => void events.push(requestModifiedEvent(input)),
    addRelayStackAppended: (input) => void events.push(relayStackAppendedEvent(input)),
    addRelayStackChanged: (input) => void events.push(relayStackChangedEvent(input)),
    addRelayStackChangesOverflow: (input) => void events.push(relayStackChangesOverflowEvent(input)),
    addRelayStackModel: (input) => void events.push(relayStackModelEvent(input)),
    addStackRequestForwarded: (input) => void events.push(stackRequestForwardedEvent(input)),
    addUpstreamResponse: (input) => void events.push(upstreamResponseEvent(input)),
    addAttemptRefused: (input) => void events.push(attemptRefusedEvent(input)),
  };
  const returned = stackResponseReturnedEvent({ bodyHash: EMPTY_BODY_HASH, status: 502n, bodySha256: "0".repeat(64), dropped: [], replacedError: true, servedAttempt: null });
  if (writeStackAttempt(writer, attempt, 1n) === "open") {
    const closing = attempt.response !== null ? upstreamResponseEvent(upstreamResponseOf(attempt, "eof")) : upstreamResponseEvent({ status: null, headersSha256: null, endReason: "eof" });
    const issues = checkEventLog([requestReceivedEvent(EMPTY_BODY_HASH), ...events, closing, returned]);
    if (issues.length > 0) throw new Error(`the receipt cannot carry attempt ${attempt.n}: ${issues[0]!.code}`);
    return;
  }
  const issues = checkEventLog([requestReceivedEvent(EMPTY_BODY_HASH), ...events, returned]);
  if (issues.length > 0) throw new Error(`the receipt cannot carry attempt ${attempt.n}: ${issues[0]!.code}`);
}

/**
 * Whether the relay's own software changed the request body in attempt `n` of a stack VM's inner receipt (S26, the hop's
 * `end.receipt`): the attempt has a `relay_stack.appended` (the relay's registered texts) or a `relay_stack.changed` that
 * changes the body (a body entry, or body bytes added or removed: docs/relay-request-changes.md). Neither the declared
 * ops (`request.modified`: the route's upstream model, its cap, the sets and removals of the published policy) nor a
 * change of headers alone counts. False when the receipt cannot tell: none (`receipt_refused`), no attempt `n`, or a
 * stack VM before `relay_stack.changed`, whose egress forwarded no change of the relay's.
 */
export function receiptChangedBody(receipt: Readonly<Record<string, unknown>> | null | undefined, n: bigint | null): boolean {
  if (receipt === null || receipt === undefined || n === null) return false;
  const log = receipt.event_log;
  if (!Array.isArray(log)) return false;
  return (log as readonly Json[]).some((event) => {
    if (!isObject(event) || receiptInteger(get(event, "n")) !== n) return false;
    const type = get(event, "type");
    if (type === EVENT_RELAY_STACK_APPENDED) return true;
    if (type !== EVENT_RELAY_STACK_CHANGED) return false;
    const body = get(event, "body");
    return (Array.isArray(body) && body.length > 0) || (receiptInteger(get(event, "added_bytes")) ?? 0n) > 0n || (receiptInteger(get(event, "removed_bytes")) ?? 0n) > 0n;
  });
}

/** A receipt's integer as `@gray/json` reads it (a bigint, or a number from a plain parse), else null. */
function receiptInteger(value: Json | undefined): bigint | null {
  if (typeof value === "bigint") return value;
  return typeof value === "number" && Number.isSafeInteger(value) ? BigInt(value) : null;
}

/** One `request.modified` op of egress's `attempt` record (S18), as the builder takes it. */
function modifiedOf(op: JsonObject): { readonly op: RequestModifiedOp; readonly path: string; readonly value?: Json; readonly declaredIn: string } {
  const value = get(op, "value");
  return { op: str(get(op, "op")) as RequestModifiedOp, path: str(get(op, "path")), ...(value === undefined ? {} : { value }), declaredIn: str(get(op, "declared_in")) };
}
