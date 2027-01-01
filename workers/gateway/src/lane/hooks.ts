import { emitStructuredLog } from "@gray/config/wide-log";
import { sha256 } from "@noble/hashes/sha2.js";
import { continuationReferences } from "@gray/continuation";
import { get, isObject, parsePlain, readSerdeBytes, toJsonString, type Json, type JsonObject } from "@gray/json";
import { ApiError, CLOUDFLARE_EDGE_BLOCK_CODE_PATTERN } from "@gray/errors";
import {
  confidentialRouting,
  ROUTING_DISPATCH_PERMIT_REASONS,
  ROUTING_DISPATCH_SHARD_PATTERN,
  ROUTING_DISPATCH_SKIP_STEPS,
  ROUTING_HEADER,
  type RequestRoutingRecord,
} from "@gray/routing";
import {
  applyDeclaredChanges,
  checkOfficialUpstream,
  isRelayPolicyReasonCode,
  textSha256Hex,
  type AppendedText,
  type AppliedRecord,
  type GrayRewriteOp,
  type LaneProtocol,
} from "@gray/lane";
import {
  EVENT_REQUEST_MODIFIED,
  EVENT_REQUEST_DIALECT,
  EVENT_REQUEST_TRANSLATED,
  bytesToLowerHex,
  requestModifiedEvent,
  type ReceiptBuilder,
} from "@gray/attest";
import { BRIDGE_METHODS, LANE_RESPONSE_MODEL, LANE_RESPONSE_MODEL_UNLISTED, passedClientHeaders } from "@gray/lane-wire";
import { openAiFamily, PROTOCOLS, withDefaultAccept, type BodyLayout, type Protocol } from "@gray/protocol";
import { REWRITE_CONTROL_KEYS, readTopLevelRewriteView } from "../parse.ts";
import { deriveLaneWorkspaceRef } from "./affinity.ts";
import { bodySha256Hex } from "./body-sha256.ts";
import { FIDES_CACHE_SALT_MEMBER, fidesForward, type FidesScopeInput } from "./fides-forward.ts";
import { isAllowedRefusalParam } from "../refusal-log.ts";
import { CLIENT_NOT_ACCEPTED, ROUTE_INELIGIBLE } from "../routes.ts";
import type { RequestRecord } from "../sinks.ts";
import type { GatewaySnapshot, RouteRecord } from "../snapshot.ts";
import type { LaneAttestedUpstreams, LaneContinuationExpanded, LaneEgress, LanePolicyOutcome, LaneReceiptDraft, LaneReceiptUpstream, LaneTiming, RewritePlan } from "./types.ts";
import { planOps, rewritePolicyOf } from "./plan.ts";
import { HEAVY_STEPS } from "./heavy-turns.ts";
import { LANE_CONNECTOR_CODES, LANE_SAFE_SKIP_REASONS } from "./lane-codes.ts";

export { LANE_CONNECTOR_CODES, LANE_SAFE_SKIP_REASONS };

/**
 * The lane's request-path rules that are not one line at a hook site: the body cap's refusal, the
 * four fixed 400s, the relay policy step with its padding, the append reserve, the header merge and
 * the response hash (design v2 §C.4–§C.11). Everything here is pure or an injected dependency, so
 * `inference.ts` keeps only `if (this.lane !== null)` branches at the sites the design names.
 */

/**
 * The one header the lane's egress sidecar reads (design v3 addendum E1/E2). Its value is a compact
 * JSON egress spec; `laneFetch` sends it to the `EGRESS` binding, and the sidecar removes it before
 * the vendor. It must never be built from a client header: `laneHeaders` copies no arbitrary client
 * header, and `send` deletes it before setting the attempt's own value.
 */
export const EGRESS_HEADER = "x-gray-egress";

/**
 * The header egress marks every answer it gives itself with on the entry's paths to a provider: the vendor routes, an
 * endpoint route's `/route/` and `/peer/` (deploy/tee/egress/README.md "Answers egress gives itself"). `0` when no byte
 * of the request can have reached the far side, `1` when one may have. Egress removes it from every answer it forwards,
 * so an answer without it is the far side's, whatever its status or body says, and one with it is never the provider's.
 */
export const EGRESS_OWN_HEADER = "x-gray-peer-sent";

/**
 * Header set by egress on attested upstream responses carrying the lowercase SHA-256 hex digest of
 * the peer TLS leaf certificate actually negotiated for the connection. Stripped before returning
 * any response to clients.
 */
export const ATTESTED_LEAF_HEADER = "x-gray-attested-leaf";

export { CACHE_SCOPE_ECHO_MISMATCH, CACHE_SCOPE_HEADER, CACHE_SCOPE_SHA256_HEADER } from "./cache-scope.ts";

/**
 * Returns `response` with egress, C8s attestation, and cache-scope internal headers removed (any
 * header whose lowercased name with `_` normalized to `-` equals `x-gray-attested-leaf`, starts
 * with `x-gray-attested-`, equals `x-gray-cache-scope`, starts with `x-gray-cache-scope-`, or
 * starts with `x-c8s-`). Preserves `x-gray-peer-sent` (`EGRESS_OWN_HEADER`) so `egressOwnAnswer`
 * classification remains intact on non-2xx responses.
 */
export function stripAttestedResponseHeaders(response: Response): Response {
  const toDelete: string[] = [];
  for (const [name] of response.headers) {
    const normalized = name.toLowerCase().replaceAll("_", "-");
    if (
      normalized === ATTESTED_LEAF_HEADER ||
      normalized.startsWith("x-gray-attested-") ||
      normalized === "x-gray-cache-scope" ||
      normalized.startsWith("x-gray-cache-scope-") ||
      normalized.startsWith("x-c8s-")
    ) {
      toDelete.push(name);
    }
  }
  if (toDelete.length === 0) return response;
  const cleanHeaders = new Headers(response.headers);
  for (const name of toDelete) {
    cleanHeaders.delete(name);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: cleanHeaders,
  });
}

/**
 * Whether `route` must be served exclusively through the attested-upstream path (never unpinned
 * `/route/`, never cross-protocol translated, never direct-dialed): true when the endpoint is
 * explicitly marked `attestedUpstream: true` OR its host is covered by a verified signed release
 * list's `attested_upstreams` trust anchor. Lane relay routes are never attested external upstreams.
 */
export function isAttestedRequiredRoute(
  route: Pick<RouteRecord, "auth" | "baseUrl" | "attestedUpstream">,
  attestedUpstreams?: Pick<LaneAttestedUpstreams, "isAttestedRoute">,
): boolean {
  if (route.auth === "lane_relay") return false;
  if (route.attestedUpstream === true) return true;
  return attestedUpstreams?.isAttestedRoute(route) === true;
}

/**
 * The connection failures egress answers 502 with before it reached the vendor or provider (D72): the direct dial (the
 * dial rule's refusal of a private address among them), any stage of a proxy (the proxy stands before the vendor), the
 * TLS handshake, an endpoint route's id with no live row (docs/design/lane-provider-routes.md 4.1), and attested
 * upstream failures before any request byte is sent (unpinned, connect, TLS, or leaf pin mismatch).
 */
const EGRESS_BEFORE_VENDOR = [
  "egress_connect_failed",
  "egress_proxy_failed",
  "egress_tls_failed",
  "route_unknown",
  "attested_unpinned",
  "attested_connect_failed",
  "attested_tls_failed",
  "attested_pin_mismatch",
  // A fides gateway that refused the provider key, limited it, or opened no tunnel: no byte reached a machine.
  "fides_key_refused",
  "fides_key_limited",
  "fides_tunnel_refused",
] as const;

/**
 * Egress failures after a request may have reached the upstream (`x-gray-peer-sent: 1`): general upstream failure,
 * attested upstream failure after send, and refused redirects on attested upstreams.
 */
const EGRESS_AFTER_VENDOR = [
  "egress_upstream_failed",
  "attested_failed_after_send",
  "attested_redirect_refused",
] as const;

/**
 * An answer egress gave itself on an attempt's call, as the attempt reads it:
 *
 * - `capacity`: its in-flight body budget could not hold the body (`503 egress_limit`), before any dial. Gray's capacity:
 *   the client gets 429 `gateway_capacity`, and no route is blamed.
 * - `before_vendor`: a connection that failed before the vendor or provider was reached (`EGRESS_BEFORE_VENDOR`).
 * - `after_vendor`: a connection that failed once it existed (`egress_upstream_failed`): the request may have reached it.
 * - `refused`: egress refused the request the entry handed it (its target, method, path, proxy header, body) or failed
 *   itself (`egress_internal`). Gray's own error, never the provider's answer; `sent` is the mark's.
 */
export type EgressOwnAnswer =
  | { readonly kind: "capacity" }
  | { readonly kind: "body_too_large" }
  | { readonly kind: "before_vendor"; readonly code: string }
  | { readonly kind: "after_vendor" }
  | { readonly kind: "refused"; readonly sent: boolean };

/** The compact JSON the sidecar receives: the port is written as an integer, not a float. */
export function egressHeader(egress: LaneEgress): string {
  return toJsonString({
    type: egress.type,
    host: egress.host,
    port: BigInt(egress.port),
    ...(egress.username === undefined ? {} : { username: egress.username }),
    ...(egress.password === undefined ? {} : { password: egress.password }),
  });
}

/**
 * The answer egress gave itself, read from its mark ({@link EGRESS_OWN_HEADER}) and its fixed code; null for an answer
 * without the mark, which is the far side's. Anything but `0` in the mark is read as a request that may have been sent.
 * The body is parsed as data only; nothing in it is ever logged or recorded.
 */
export function egressOwnAnswer(headers: Headers, body: Uint8Array): EgressOwnAnswer | null {
  const mark = headers.get(EGRESS_OWN_HEADER);
  if (mark === null) return null;
  const sent = mark.trim() !== "0";
  const code = egressCode(body);
  if (!sent && code === "egress_limit") return { kind: "capacity" };
  if (!sent && code === "egress_body_too_large") return { kind: "body_too_large" };
  if (!sent && code !== null && (EGRESS_BEFORE_VENDOR as readonly string[]).includes(code)) return { kind: "before_vendor", code };
  if (code !== null && (EGRESS_AFTER_VENDOR as readonly string[]).includes(code)) return { kind: "after_vendor" };
  return { kind: "refused", sent };
}

/** Whether egress's own answer says no byte of the request reached the vendor or provider (D72): no receipt may say it was forwarded. */
export function egressSentNothing(own: EgressOwnAnswer): boolean {
  return own.kind === "capacity" || own.kind === "body_too_large" || own.kind === "before_vendor" || (own.kind === "refused" && !own.sent);
}

/** 500 for an attempt egress refused as handed to it, or failed on itself: Gray's error, not charged. */
export function egressRefused(): ApiError {
  return new ApiError(500, "internal_error");
}

/** The fixed code in an error body of egress's, or null. */
function egressCode(body: Uint8Array): string | null {
  try {
    const value = parsePlain(new TextDecoder().decode(body)) as Json;
    if (!isObject(value)) return null;
    const code = get(value, "error");
    return typeof code === "string" ? code : null;
  } catch {
    return null;
  }
}

/** The lane's fixed error codes (design v2 §C.1, §C.5, §C.10). Each is one Gray code with one text. */
export const LANE_CODES = {
  bodyTooLarge: "request_body_limit",
  continuation: "lane_continuation_unsupported",
  toolHandles: "lane_tool_handles_unsupported",
  duplicateKey: "lane_duplicate_key",
  policyRefused: "relay_policy_refused",
} as const;

/**
 * 400 for a Responses continuation (`previous_response_id`, `conversation`) where no software but Gray's is in the
 * path (the owner's decision of 2026-11-21). Gray keeps no conversation: a continuation is delivered unchanged to the
 * software that issued the response it names, a relay's own in its VM or a provider's API, and routed there by
 * `InferenceRun.lanePin`. On the routes below nothing holds the earlier turns, so the request is refused with why.
 *
 * A sealed-credential lane relay route: Gray's lane calls the vendor itself, with `store: false`, under an account the
 * relay's scheduler picked. The request named a response Gray has no record of, and every route that could serve this
 * model here is such a route.
 */
export function laneContinuationSealed(): ApiError {
  return new ApiError(400, LANE_CODES.continuation).withMessage(
    "This model is served on zero-retention routes (`store: false`), so earlier responses are not stored server-side for `previous_response_id` or `conversation`. Send the full conversation in your request instead.",
  );
}

/** As {@link laneContinuationSealed}, for a request Gray would translate to another API: the provider's other API has no earlier response to continue. */
export function laneContinuationTranslated(): ApiError {
  return new ApiError(400, LANE_CODES.continuation).withMessage(
    "This model is served via cross-protocol translation, which does not support continuing an earlier response with `previous_response_id` or `conversation`. Send the full conversation in your request instead.",
  );
}

/**
 * 400 for `conversation` on a relay stack route. Egress keeps `/conversation` on the vendor call equal to the client's
 * (docs/relay-request-changes.md P2: nothing is kept at the vendor under a relay's account), so a relay's software could
 * neither take the member out and serve the conversation from its own memory nor leave it in. Until that rule says
 * otherwise no container is sent one; `previous_response_id` is delivered.
 */
export function laneContinuationConversation(): ApiError {
  return new ApiError(400, LANE_CODES.continuation).withMessage(
    "The routes serving this model do not support `conversation` state. Continue with `previous_response_id`, or send the full conversation in your request.",
  );
}

/** As {@link laneContinuationSealed}, for a lane with no record of which route issued a response (no `LaneDeps.continuation`): it cannot route a continuation. */
export function laneContinuationUnrecorded(): ApiError {
  return new ApiError(400, LANE_CODES.continuation).withMessage(
    "This endpoint does not store response routing state, so `previous_response_id` and `conversation` cannot be continued here. Send the full conversation in your request instead.",
  );
}

/**
 * 400 for a routing preference in a Gemini body in lane mode: the lane sends a Gemini body as received
 * (`gray-lane-rewrites-v1` declares no Gemini op), so it cannot take a `provider` member out, which the upstream would
 * refuse. The `x-gray-routing` header carries the same preference and is never forwarded. The other three APIs take
 * `provider` in the body (`remove_member /provider`).
 */
export function laneRoutingInBody(): ApiError {
  return new ApiError(400, "routing_invalid").withMessage(
    "Gemini requests cannot include `provider` in the JSON body because the body is forwarded unchanged. Send routing preferences in the `x-gray-routing` header instead.",
  );
}

/**
 * 400 for routing parameters in the body in lane mode (r17, docs/utility-routing.md "Request parameters"), on every API:
 * none of the lane's declared rewrites takes a `routing` member out (it removes `provider` only, `remove_member
 * /provider`), so the upstream would get it. The `x-gray-routing` header carries the same parameters and is never
 * forwarded.
 */
export function laneRoutingParamsInBody(): ApiError {
  return new ApiError(400, "routing_invalid").withMessage(
    `Requests to this API cannot include \`routing\` in the request body because the body is forwarded unchanged. Send routing parameters in the \`${ROUTING_HEADER}\` header instead.`,
  );
}

/** 400 for a body carrying a Gray tool-call id handle (design v2 §A, M25): the lane resolves none, so the vendor would see an opaque id. */
export function laneToolHandlesUnsupported(): ApiError {
  return new ApiError(400, LANE_CODES.toolHandles).withMessage(
    "This API endpoint does not restore legacy Gray tool-call ID handles. Start a new conversation on this endpoint, or send the original tool-call IDs.",
  );
}

/** 400 for a body with a member name twice anywhere the lane reads it (design v2 §A, M3; a documented difference from the main lane). */
export function laneDuplicateKey(): ApiError {
  return new ApiError(400, LANE_CODES.duplicateKey).withMessage(
    "The request body contains a duplicate JSON key, which is refused to prevent parser ambiguity. Send each JSON key only once.",
  );
}

/** 403 for a relay policy that blocked the request or could not run (design v2 §C.5, B7): one fixed code, no module text. */
export function lanePolicyRefused(): ApiError {
  return new ApiError(403, LANE_CODES.policyRefused).withMessage(
    "A provider's request policy blocked this request before it was sent upstream. You were not charged; try another model or adjust the request.",
  );
}

/**
 * Whether a Responses request continues an earlier one (`previous_response_id`, `conversation`,
 * or `input[].type = "item_reference"` present, or an invalid reference shape that `lanePin` must
 * reject with 400 `invalid_continuation_reference`).
 */
export function continuesEarlierResponse(protocol: Protocol, body: Json): boolean {
  if (protocol !== "open_ai_responses" || !isObject(body)) return false;
  const refs = continuationReferences(body);
  return refs === undefined || refs.length > 0;
}

/**
 * The most append-reserve tokens one relay's accepted bundle can imply (F2 D2). The largest selection
 * the bundle's own templates allow is bounded by the store's `maxItems` (3 by default) and
 * `maxTotalBytes` (8 KiB by default); this caps a misconfigured registry, and is the old
 * `LANE_APPEND_RESERVE_TOKENS` range's maximum, so no configuration can reserve more than it could.
 */
export const LANE_APPEND_RESERVE_MAX_TOKENS = 1_000_000;

/**
 * The append reserve in prompt tokens for one relay (design v2 §C.4, M5; F2 D2): the relay's largest
 * total append bytes, from its accepted bundle, converted with the gateway's byte-to-token upper
 * bound. The bound is the same one the hold's own input bound uses (`@gray/protocol` `bodyBound`: "a
 * token per byte"), so the reserve is the byte count itself, capped at
 * {@link LANE_APPEND_RESERVE_MAX_TOKENS}.
 *
 * The reserve is added to the hold's prompt units for every request the relay may serve, whether or
 * not its policy appends anything: a decision that depends on the module's runtime would be a side
 * channel, and an appended text can be as large as the relay's whole allowance. A relay with no
 * accepted bundle reserves nothing; it is passed over rather than served (F2 D7).
 */
export function appendReserveTokens(maxAppendBytes: number): number {
  if (!Number.isFinite(maxAppendBytes) || maxAppendBytes <= 0) return 0;
  return Math.min(Math.ceil(maxAppendBytes), LANE_APPEND_RESERVE_MAX_TOKENS);
}

/**
 * The relay policy step (design v2 §C.5, B7, M14; F2 D1 as amended by D32 and D128): run the module
 * for one request, map every outcome to the lane's one fixed answer, and pad the step to a duration
 * that depends only on the size of the module's input, so the module's own runtime never shows in a
 * duration Gray records.
 *
 * `run` is the policy's `run` (the wasmi host's), `fuel` the budget that run gives the module
 * (`LanePolicyRecord.fuel`), `sleep` the wall clock's wait. D128: the step's budget is
 * {@link policyStepBudgetMs} of that fuel — the time the sandbox needs to spend the whole budget plus
 * the fixed cost around a run, capped at `LANE_POLICY_STEP_MS` (or at what the boot raised that cap
 * to, F2 D130) — rather than the cap itself on every request. The fuel is a function of the input's
 * length alone (the ABI header and the body): D128 rules that size something an observer already
 * sees, so the step's duration carries nothing about what the module did. The padding is the
 * difference between the budget and what the module took, floored at zero: a fast or a failing module
 * is padded to the same duration as an allowing one.
 *
 * D32: the isolate cannot interrupt a synchronous wasm run, so there is no mid-run deadline and an
 * overrun cannot be padded back to the step. (D32 assumed workerd's clock stood still during such a
 * run; in the workerd the image ships, 1.20261006.1, it advances, in whole milliseconds — measured
 * 2026-10-22 — so the overrun below is observable after the run returns.) **Fuel is THE bound on the
 * run**, and since D128' the budget is the time the whole fuel takes at the slower of the configured
 * and the boot-calibrated rate (`calibration.ts`). The step observes the run's duration after it returns: a run at
 * or inside the budget (the module plus the preparation of its input, which happens inside `run`) is
 * padded to exactly the budget; an observed overrun is the fixed failure, `policy_unavailable`,
 * whatever the module answered, and its duration is the module's own, bounded by fuel. The cache is
 * the caller's: the design caches per `(relayId, protocol, model)` within a request (M12), and the
 * plan is per attempt, so the decision is taken once per relay and model.
 */
export interface PolicyStepInput {
  readonly timing: LaneTiming;
  /** The fuel `run` gives the module (`LanePolicyRecord.fuel`); null when it answers before the module runs. */
  readonly fuel: bigint | null;
  readonly run: () => PolicyRun;
  /** The wall clock's wait, in ms; the caller injects it so a test needs no real time. */
  readonly sleep: (ms: number) => Promise<void>;
  readonly clock: () => number;
}

/**
 * The policy step's budget in ms for a run given `fuel` (F2 D128):
 *
 *     min(ceil(fuel / LANE_POLICY_FUEL_PER_MS) + LANE_POLICY_OVERHEAD_MS, LANE_POLICY_STEP_MS)
 *
 * `LANE_POLICY_FUEL_PER_MS` is the sandbox's fuel throughput on the slowest module shape measured
 * (`burn-branch`) and `LANE_POLICY_OVERHEAD_MS` the fixed cost of building the input, instantiating
 * the module and reading its answer (`workers/packages/relay-policy/bench/policy-step.ts`; D128'
 * measurement, 2026-10-22), each replaced at boot by this machine's own calibration when that is
 * slower (`calibration.ts`), so a module that spends its whole budget finishes inside the uncapped
 * term ({@link policyStepUncappedMs}). The cap is `LANE_POLICY_STEP_MS` unless it would cut that term
 * at the largest input (`LANE_POLICY_MAX_FUEL`, 82,960,000 fuel: the 4 MiB body and the header's
 * bound): when the boot's rate and overhead make the term longer there — a rate below about 55,400
 * fuel per ms at a 3 ms overhead, 82,960,000 / (1,500 - 3) — the boot raises the cap to it (F2 D130,
 * `calibration.ts`), so a module that spends its whole budget finishes inside T at every size. At the
 * configured settings the term is 444 ms there, the cap does not bind, and no request waits longer
 * than before D128. A run with no fuel budget (`run` answers before the module runs: an input the ABI
 * refuses) gets the cap, as every run did before D128. The arithmetic is exact (bigint): a fuel count
 * is a u64.
 */
export function policyStepBudgetMs(timing: LaneTiming, fuel: bigint | null): number {
  if (fuel === null || fuel <= 0n) return timing.policyStepMs;
  const budget = policyStepUncappedMs(timing, fuel);
  const cap = BigInt(timing.policyStepMs);
  return Number(budget < cap ? budget : cap);
}

/**
 * The step's budget before the cap, in ms: `ceil(fuel / policyFuelPerMs) + policyOverheadMs`, the time
 * the sandbox needs to spend all of `fuel` plus the fixed cost around a run (F2 D128). The boot's cap
 * rule (D130, `calibration.ts`) takes it at the largest input. Exact bigint arithmetic.
 */
export function policyStepUncappedMs(speed: Pick<LaneTiming, "policyFuelPerMs" | "policyOverheadMs">, fuel: bigint): bigint {
  const perMs = BigInt(speed.policyFuelPerMs);
  return (fuel + perMs - 1n) / perMs + BigInt(speed.policyOverheadMs);
}

export type PolicyRun =
  | { readonly kind: "allow"; readonly appends: readonly AppendedText[] }
  | { readonly kind: "block"; readonly reasonCode: string }
  | { readonly kind: "unavailable" };

/**
 * What a padded policy step answers: the module's decision, the receipt's `relay_policy.*` outcome,
 * and the bytes it appended (empty for a refusal). A non-allow outcome always carries the lane's one
 * refusal code, so nothing the module did reaches the client or a record but the shared event shape.
 */
export interface PolicyStepResult {
  readonly allow: boolean;
  readonly appends: readonly AppendedText[];
  readonly outcome: LanePolicyOutcome;
}

export async function policyStep(input: PolicyStepInput, moduleSha256: string, policyVersion: bigint): Promise<PolicyStepResult> {
  const budgetMs = policyStepBudgetMs(input.timing, input.fuel);
  const started = input.clock();
  let run: PolicyRun;
  try {
    run = input.run();
  } catch {
    // The wasmi host answers a value, never a throw; a host bug is still one fixed refusal.
    run = { kind: "unavailable" };
  }
  const elapsed = Math.max(0, input.clock() - started);
  // D32: a run that finished inside the budget is padded to it; an observed overrun cannot be padded
  // (and the isolate's clock cannot interrupt a synchronous wasm run), so its duration stays the
  // module's own — fuel is the bound — while the answer becomes the fixed failure below.
  const pad = Math.max(0, budgetMs - elapsed);
  if (pad > 0) await input.sleep(pad);
  // F2 D1/D32/D128: over the budget is the fixed failure, even when the module answered allow or
  // block: an answer above the budget must not buy a decision the same request under it cannot get.
  if (elapsed > budgetMs) run = { kind: "unavailable" };
  if (run.kind === "allow") {
    return {
      allow: true,
      appends: run.appends,
      outcome: {
        type: "relay_policy.applied",
        moduleSha256,
        policyVersion,
        appended: run.appends.map((append) => ({ templateId: append.templateId, position: append.position, textSha256: textSha256Hex(append.text) })),
      },
    };
  }
  const reasonCode = run.kind === "block" ? run.reasonCode : "policy_unavailable";
  return { allow: false, appends: [], outcome: { type: "relay_policy.refused", moduleSha256, policyVersion, reasonCode } };
}

/**
 * The lane's forwarded bytes: the declared ops and the relay's appends over the received body
 * (design v2 §C.7, M2, M4). One result per `(relayId, appends)` is the caller's cache; this is the
 * computation it caches.
 *
 * A refusal is Gray's fixed 400 or 403, never the module's text: `duplicate_key` when the body has a
 * member twice (or the plan carries a collapsed one), `invalid_stream_options` when a Chat body's
 * `stream_options` is not an object (the main lane's own refusal), and `policy`/`path`/`not_found`/
 * `already_exists` from `@gray/lane`'s op checks, which a plan built from a body cannot hit and a
 * host bug is the only way to reach.
 */
export type Forwarded =
  | {
      readonly ok: true;
      readonly bytes: Uint8Array;
      readonly events: readonly Readonly<Record<string, unknown>>[];
      readonly applied: readonly AppliedRecord[];
      readonly continuationExpanded?: LaneContinuationExpanded;
      /** A `fides-cvm/v1` attempt's egress path, from `fidesForward`: the only path such an attempt is sent to. */
      readonly fidesPath?: string;
    }
  | { readonly ok: false; readonly error: ApiError };

/** A `fides-cvm/v1` attempt's target: its pin id (the egress route id) and what its cache scope is derived from. */
export interface FidesTarget {
  readonly routeId: string;
  readonly scope: FidesScopeInput;
}

/** The view's keys for a fides attempt: the control members and the salt, which `fidesForward` must see to replace. */
const FIDES_VIEW_KEYS: ReadonlySet<string> = new Set([...REWRITE_CONTROL_KEYS, FIDES_CACHE_SALT_MEMBER]);

export function forwardedBody(
  received: Uint8Array,
  protocol: Protocol,
  plan: RewritePlan,
  appends: readonly AppendedText[],
  layout?: BodyLayout | null,
  fides?: FidesTarget,
): Forwarded {
  if (protocol !== "anthropic_messages" && protocol !== "open_ai_chat" && protocol !== "open_ai_responses") {
    return { ok: false, error: new ApiError(400, "invalid_protocol_request").withMessage("This endpoint serves the Anthropic Messages, Chat Completions, and Responses APIs.") };
  }
  // The ops are decided against the body as received, never the gateway's parse of it: the parse has
  // already deleted the customer's `models` list, so a removal judged by it would never be emitted
  // (design v2 §C.7, M2: "and the received body"). Read only top-level control fields (zero conversation AST)
  // so Tier B bodies up to 32 MiB never materialize a multi-tens-of-MiB V8 object tree.
  const view = readTopLevelRewriteView(received, {
    ...(layout === undefined ? {} : { layout }),
    ...(fides === undefined ? {} : { keys: FIDES_VIEW_KEYS }),
    checkInputString: plan.codex && protocol === "open_ai_responses",
  });
  if (!view.ok) {
    return { ok: false, error: view.reason === "duplicate_key" ? laneDuplicateKey() : new ApiError(400, "invalid_json") };
  }
  const planned = planOps(plan, protocol, view.value);
  if (!planned.ok) {
    return { ok: false, error: planned.reason === "duplicate_key" ? laneDuplicateKey() : new ApiError(400, "invalid_stream_options") };
  }
  let ops = planned.ops;
  let fidesPath: string | undefined;
  if (fides !== undefined) {
    // The salt op goes in last, on the body that is sent, before it is hashed; the path is the one it names.
    const forward = fidesForward({ protocol, routeId: fides.routeId, body: view.value, ops, scope: fides.scope });
    if (!forward.ok) return { ok: false, error: fidesRefused(forward.reason) };
    ops = forward.ops;
    fidesPath = forward.path;
  }
  const applied = applyDeclaredChanges(received, protocol as LaneProtocol, { grayOps: ops, appends, policy: rewritePolicyOf(ops) });
  if (!applied.ok) {
    if (applied.code === "duplicate_key") return { ok: false, error: laneDuplicateKey() };
    if (applied.code === "position_protocol" || applied.code === "invalid_text" || applied.code === "append_shape") {
      // The relay's own bundle was accepted with these appends, so this is Gray's bug: a fixed 403.
      return { ok: false, error: lanePolicyRefused() };
    }
    return { ok: false, error: new ApiError(400, "invalid_json").withMessage("The request body could not be prepared for forwarding. Check that the body is valid JSON.") };
  }
  return {
    ok: true,
    bytes: applied.forwarded,
    events: applied.events.map((event) => event as unknown as Readonly<Record<string, unknown>>),
    applied: applied.applied,
    ...(fidesPath === undefined ? {} : { fidesPath }),
  };
}

/** `fidesForward`'s refusal as the attempt's answer: another API is the client's; the rest are Gray's, and fixed. */
export function fidesRefused(reason: string): ApiError {
  if (reason === "not_chat") {
    return new ApiError(400, "wrong_api_for_model").withMessage("Attested upstream routes require the model's native API and cannot be reached through protocol translation.");
  }
  return new ApiError(503, "attested_upstream_unavailable").withMessage("The attested upstream could not be prepared for this request. Try again.");
}

/** The `request.modified` events of an op list, as the receipt builder takes them (one per op, in order). */
export function modifiedEvents(ops: readonly GrayRewriteOp[], declaredIn: string): readonly Readonly<Record<string, unknown>>[] {
  return ops.map((op) =>
    requestModifiedEvent({
      op: op.op,
      path: op.path,
      ...(op.op === "remove_member" || op.op === "wrap_input_text" ? {} : { value: op.value }),
      declaredIn,
    }) as unknown as Readonly<Record<string, unknown>>,
  );
}

/**
 * The events a lane receipt holds, in the order `@gray/attest`'s `checkEventLog` requires (design v2
 * §C.8): `request.received` first; the attempt's `request.modified` events; its `relay_policy.*`
 * outcome; `request.forwarded`; the honest `upstream.verified` failure; and `response.returned` last.
 *
 * The `upstream.verified` event is the ACI §7.5 aggregator rule: Gray's vendor call is not a TEE, so
 * the verification failed and it was never required — `{result: "failed", required: false}`. It
 * replaces nothing (the §7.5 exemption needs `required: true`), so a receipt that forwarded nothing
 * still needs either `request.forwarded` or a policy refusal, which is why one is only built for
 * those two cases.
 *
 * A policy-refused draft forwarded nothing: it carries `request.received`, the refusal, the failed
 * verification and the error body the client got, and no `request.modified` (`checkEventLog` refuses
 * one without `request.forwarded`).
 */
export function addReceiptEvents(builder: ReceiptBuilder, input: { readonly receivedHash: string; readonly draft: LaneReceiptDraft; readonly responseHash: string }): void {
  builder.addRequestReceivedHash(input.receivedHash);
  const forwarded = input.draft.forwardedHash;
  const policy = input.draft.policy;
  if (forwarded !== null) {
    if (input.draft.continuationExpanded !== undefined) {
      builder.addRequestContinuationExpanded({
        mode: "zero_retention",
        previousResponseIdExpanded: input.draft.continuationExpanded.previousResponseIdExpanded,
        itemReferencesExpanded: input.draft.continuationExpanded.itemReferencesExpanded,
        includeEncryptedReasoningAdded: input.draft.continuationExpanded.includeEncryptedReasoningAdded,
        expandedBodySha256: input.draft.continuationExpanded.expandedBodySha256,
      });
    }
    // One `request.modified` per op the attempt applied, in application order: after
    // `request.received`, before `relay_policy.applied` and `request.forwarded` (§7.4, M2). A translated attempt's
    // `request.translated` stands among them, between the ops on the client's body and those on the translated one
    // (docs/design/lane-provider-routes.md section 10).
    for (const event of input.draft.modifiedEvents) {
      // A Bedrock attempt's `request.dialect` comes last of them, after Gray's ops on the Responses body it encodes.
      const type = event.type === EVENT_REQUEST_TRANSLATED || event.type === EVENT_REQUEST_DIALECT ? event.type : EVENT_REQUEST_MODIFIED;
      builder.addExtensionEvent(type, modifiedFields(event));
    }
    if (policy !== null) addPolicyEvent(builder, policy);
    builder.addRequestForwardedHash(forwarded);
    if (input.draft.upstream?.kind === "verified") {
      builder.addUpstreamVerified({
        modelId: input.draft.upstreamModel,
        required: input.draft.upstream.required,
        sessionId: input.draft.upstream.sessionId,
        ...(input.draft.upstream.cacheScopeSha256 === undefined ? {} : { cacheScopeSha256: input.draft.upstream.cacheScopeSha256 }),
        ...(input.draft.upstream.sentAtSec === undefined ? {} : { sentAt: BigInt(input.draft.upstream.sentAtSec) }),
      });
    } else {
      builder.addUpstreamVerificationFailed(upstreamFailure(input.draft));
    }
  } else if (policy !== null && policy.type === "relay_policy.refused") {
    addPolicyEvent(builder, policy);
    builder.addUpstreamVerificationFailed(upstreamFailure(input.draft));
  }
  builder.addResponseReturnedHash(input.responseHash);
}

/** The draft's `upstream.verified` failure: its reason and the host it names, the vendor-API reason without one. */
function upstreamFailure(draft: LaneReceiptDraft): { readonly modelId: string; readonly required: boolean; readonly reason: string; readonly upstreamName?: string } {
  const upstream = draft.upstream;
  if (upstream === undefined || upstream.kind === "verified") {
    return { modelId: draft.upstreamModel, required: false, reason: UPSTREAM_NOT_TEE };
  }
  return {
    modelId: draft.upstreamModel,
    required: upstream.kind === "failed" && upstream.required === true ? true : false,
    reason: upstream.reason,
    upstreamName: upstream.name,
  };
}

/** A `request.modified` event's fields, without its `type` (the builder writes that from the type it is given). */
function modifiedFields(event: Readonly<Record<string, unknown>>): Readonly<Record<string, Json>> {
  const fields: Record<string, Json> = {};
  for (const [key, value] of Object.entries(event)) {
    if (key !== "type" && value !== undefined) fields[key] = value as Json;
  }
  return fields;
}

/** Why every lane relay's receipt says its upstream verification failed (§C.8): the vendor's API is not a TEE. */
export const UPSTREAM_NOT_TEE = "vendor_api_not_tee";

/**
 * Why an endpoint route's receipt says its upstream verification failed (docs/design/lane-provider-routes.md section 5):
 * the provider's API, where the model runs and which reads the request, is not a TEE.
 */
export const PROVIDER_NOT_TEE = "provider_api_not_tee";

/** One `relay_policy.*` event, in the shared wire shape (`@gray/attest`'s builders, which validate it). */
function addPolicyEvent(builder: ReceiptBuilder, outcome: LanePolicyOutcome): void {
  if (outcome.type === "relay_policy.applied") {
    builder.addRelayPolicyApplied({
      moduleSha256: outcome.moduleSha256,
      policyVersion: outcome.policyVersion,
      appended: outcome.appended.map((append) => ({ template_id: append.templateId, position: append.position, text_sha256: append.textSha256 })),
    });
    return;
  }
  // `policyStep` only ever records the closed vocabulary (`blocked`, `append_limit`, and the host's
  // `policy_unavailable`); anything else would be a host bug, and the refusal is recorded as the
  // fixed failure rather than thrown away.
  const reasonCode = isRelayPolicyReasonCode(outcome.reasonCode) ? outcome.reasonCode : "policy_unavailable";
  builder.addRelayPolicyRefused({ moduleSha256: outcome.moduleSha256, policyVersion: outcome.policyVersion, reasonCode });
}

/**
 * The one coarse outcome word a relay's scheduler is told (design v2 §C.10, §D): a closed set of
 * metadata, never a status code or Gray's code, and never anything of the request's content. A
 * success is `ok`; everything else maps by what the relay can act on — its own account's health.
 *
 * The vendor's refusal of the customer's own request (`CLIENT_FAULT_STATUSES`) is the account working: it is told
 * `ok`, so neither the TEE's picker (`@gray/relay-connector` `DEFAULT_OUTCOME_COOLDOWNS_MS`, 10 s for
 * `upstream_error`) nor the relay cools a healthy account because a client sent a malformed request (AF-19). The
 * closed set has no word of its own for it, and a new one would break every relay's strict report schema. A caller
 * whose classifier read such a status as the supplier's failure (`supplierFailure`: a 400 whose body says the
 * provider's own credit or key was refused, a throttling code on a 4xx) keeps `upstream_error` for it.
 */
export function laneOutcomeWord(o: {
  readonly ok: boolean;
  readonly status: number | null;
  readonly clientLeft: boolean;
  readonly timedOut: boolean;
  readonly rateLimited: boolean;
  readonly authFailed: boolean;
  readonly quotaExhausted: boolean;
  readonly overloaded: boolean;
  readonly supplierFailure?: boolean;
}): string {
  if (o.ok) return "ok";
  if (o.clientLeft) return "client_left";
  if (o.rateLimited) return "rate_limited";
  if (o.authFailed) return "auth_failed";
  if (o.quotaExhausted) return "quota_exhausted";
  if (o.overloaded) return "overloaded";
  if (o.timedOut) return "timeout";
  if (o.status !== null && CLIENT_FAULT_STATUSES.has(o.status) && o.supplierFailure !== true) return "ok";
  return "upstream_error";
}

/**
 * The statuses a vendor answers a request it refuses as the customer's (@gray/errors `classify`: 400 and 422 a
 * refusal, 413 a final one, a 404 for what the request referenced): they say nothing of the account's health. 401,
 * 402, 403 and 429 are the account's, and are mapped above. A plain 404 the classifier reads as the route's (no
 * mapping for the model at that account) comes with `supplierFailure` and stays `upstream_error`; 405 and 415 are
 * Gray's request to the route, not the customer's, and stay `upstream_error` too.
 */
export const CLIENT_FAULT_STATUSES: ReadonlySet<number> = new Set([400, 404, 413, 422]);

/**
 * The latency band a report carries (design v2 §C.10, M14): a coarse band, never a duration, because
 * a precise one is the side channel the policy padding exists to close. The bands are
 * `@gray/relay-connector`'s own (`LATENCY_BUCKETS`), copied here so the gateway does not import the
 * connector's value code; `test/lane-hooks/lane-units.test.ts` pins the vocabulary and its bands, and
 * the connector validates every report against its own list before it is queued.
 */
export const LATENCY_BANDS = ["lt_250ms", "lt_500ms", "lt_1s", "lt_2s", "lt_5s", "lt_15s", "lt_60s", "gte_60s"] as const;

/** The band of `milliseconds`: negative and non-finite inputs are the caller's bug (`gte_60s`, the widest band). */
export function latencyBand(milliseconds: number): string {
  if (!Number.isFinite(milliseconds) || milliseconds < 0) return "gte_60s";
  if (milliseconds < 250) return "lt_250ms";
  if (milliseconds < 500) return "lt_500ms";
  if (milliseconds < 1000) return "lt_1s";
  if (milliseconds < 2000) return "lt_2s";
  if (milliseconds < 5000) return "lt_5s";
  if (milliseconds < 15_000) return "lt_15s";
  if (milliseconds < 60_000) return "lt_60s";
  return "gte_60s";
}

/** The usage counters a report carries, from the request's own (which the ledger already normalized). */
export function laneUsage(usage: Readonly<Record<string, number>> | null): { readonly input_tokens: bigint; readonly output_tokens: bigint; readonly cache_read_input_tokens: bigint; readonly cache_creation_input_tokens: bigint } {
  const of = (key: string): bigint => {
    const value = usage?.[key];
    return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : 0n;
  };
  return {
    input_tokens: of("input_tokens"),
    output_tokens: of("output_tokens"),
    cache_read_input_tokens: of("cache_read_input_tokens"),
    // The scheduler's cache-write counter is the gateway's `cache_write_input_tokens` (F2 hooks-7);
    // the 1 h counter is already part of that total, so it is not added again.
    cache_creation_input_tokens: of("cache_write_input_tokens"),
  };
}

/** How `laneSafeRecord` handles each field of `RequestRecord`. */
export type LaneRecordFieldPolicy = "keep" | "null" | "empty_array" | "confidential_routing" | "lane_error_code" | "lane_retry" | "known_model";

/**
 * Compile-time exhaustive policy for every field of `RequestRecord` (`sinks.ts`): adding a new
 * field to `RequestRecord` fails typechecking until explicitly classified here.
 *
 * Client fingerprint fields (`"null"`) and answer tool names (`"empty_array"`) never leave the
 * lane CVM; the routing record leaves as the confidential entry's projection (`"confidential_routing"`: @gray/routing
 * `confidentialRouting`, docs/utility-routing-reads.md "The confidential entry's record"), so no candidate's figures,
 * requirements, preference, workload or reference leave the CVM through it; any runtime property not present in
 * `LANE_RECORD_POLICY` is dropped fail-closed.
 */
export const LANE_RECORD_POLICY = Object.freeze({
  requestId: "keep",
  requestKey: "keep",
  startedAt: "keep",
  finishedAt: "keep",
  method: "keep",
  path: "keep",
  protocol: "keep",
  model: "keep",
  stream: "keep",
  region: "keep",
  // The replica's node word and its region (0110): what the owner let leave the CVM with the row, nothing of the client.
  entry: "keep",
  authResult: "keep",
  authScheme: "keep",
  workspaceId: "keep",
  keyId: "keep",
  userId: "keep",
  admission: "keep",
  heldMicrousd: "keep",
  boundMicrousd: "keep",
  outputCap: "keep",
  outputCapSource: "keep",
  outputCapReason: "keep",
  attempts: "keep",
  status: "keep",
  outcome: "keep",
  errorCode: "lane_error_code",
  billing: "keep",
  chargedMicrousd: "keep",
  chargedInputMicrousd: "keep",
  chargedOutputMicrousd: "keep",
  chargeSeq: "keep",
  releaseReason: "keep",
  usage: "keep",
  leftBeforeFinal: "keep",
  ttftMs: "keep",
  bodyTier: "keep",
  requestBytes: "keep",
  requestComplete: "keep",
  responseBytes: "keep",
  responseComplete: "keep",
  gated: "keep",
  ttfbMs: "keep",
  bodyReadMs: "keep",
  clientIp: "null",
  userAgent: "null",
  client: "null",
  clientVersion: "null",
  sessionId: "null",
  parentSessionId: "null",
  toolCount: "keep",
  turnStart: "null",
  toolCalls: "keep",
  toolNames: "empty_array",
  reasoningTokens: "keep",
  responseReasoning: "keep",
  // Written by the relay's software, which could put a customer's words there: only a name Gray knows leaves.
  responseModel: "known_model",
  isolateInFlight: "keep",
  heldBytes: "keep",
  trustMode: "keep",
  trustRequestViolations: "keep",
  trustResponseViolations: "keep",
  trustRejected: "keep",
  upstreamProtocol: "keep",
  nativeRoutes: "keep",
  translationDropped: "keep",
  admissionDegraded: "keep",
  connectionsPeak: "keep",
  connectionsQueuedMs: "keep",
  retainedPeakBytes: "keep",
  admissions: "keep",
  retry: "lane_retry",
  routingGroup: "keep",
  rankingBaseAgeMs: "keep",
  isolateGapMs: "keep",
  checksUnapplied: "keep",
  floorRelaxed: "keep",
  routeRefusals: "keep",
  freeReason: "keep",
  freeDisconnectClass: "keep",
  routingCandidates: "keep",
  eligibleRoutes: "keep",
  routingEvidence: "keep",
  routing: "confidential_routing",
  preference: "keep",
  relayAccountId: "keep",
  stackTrace: "keep",
  privatePoolId: "keep",
  settlementMode: "keep",
  clearingVersion: "keep",
  pricedAtMs: "keep",
} as const satisfies Record<keyof RequestRecord, LaneRecordFieldPolicy>);

/** Fields of `RequestRecord` nulled before leaving the lane, derived from `LANE_RECORD_POLICY`. */
export const LANE_RECORD_NULLED = Object.freeze(
  (Object.entries(LANE_RECORD_POLICY) as [keyof RequestRecord, LaneRecordFieldPolicy][])
    .filter(([, policy]) => policy === "null")
    .map(([name]) => name),
);

/** Fields of `RequestRecord` cleared to an empty array before leaving the lane, derived from `LANE_RECORD_POLICY`. */
export const LANE_RECORD_EMPTY_ARRAYS = Object.freeze(
  (Object.entries(LANE_RECORD_POLICY) as [keyof RequestRecord, LaneRecordFieldPolicy][])
    .filter(([, policy]) => policy === "empty_array")
    .map(([name]) => name),
);

/** M13 redaction: never emit `client_not_accepted` outside the confidential entry CVM; replace with generic `route_ineligible`. */
function redactLaneClientCode(code: unknown): unknown {
  return code === CLIENT_NOT_ACCEPTED ? ROUTE_INELIGIBLE : code;
}

function redactLaneRetry(value: unknown): unknown {
  if (value === null || typeof value !== "object") return value;
  const retry = value as { readonly stop?: unknown; readonly skipped?: readonly { readonly endpointId: string; readonly reason: string }[]; readonly [k: string]: unknown };
  const stopChanged = retry.stop === CLIENT_NOT_ACCEPTED;
  const skippedChanged = Array.isArray(retry.skipped) && retry.skipped.some((s) => s?.reason === CLIENT_NOT_ACCEPTED);
  if (!stopChanged && !skippedChanged) return value;
  return {
    ...retry,
    ...(stopChanged ? { stop: ROUTE_INELIGIBLE } : {}),
    // B4 (M13): omit client-policy skips from lane records entirely (never emit even as `route_ineligible`).
    ...(skippedChanged ? { skipped: retry.skipped!.filter((s) => s?.reason !== CLIENT_NOT_ACCEPTED) } : {}),
  };
}

/** The model names of a snapshot: the ids customers ask for and the names its routes send upstream. */
export type KnownModels = Pick<GatewaySnapshot, "models" | "routes">;

/** A name and the date many vendors add to it: `-20261120`, `-2026-11-20`. */
const DATED_MODEL = /^(.+)-20[0-9]{2}(-?)(?:0[1-9]|1[0-2])\2(?:0[1-9]|[12][0-9]|3[01])$/;

/** `name` when `snapshot` knows it, with or without a date, else `unlisted`: no text of the answer's own leaves the lane. */
export function laneKnownModel(name: unknown, snapshot: KnownModels | null): string {
  if (typeof name !== "string" || snapshot === null || !LANE_RESPONSE_MODEL.test(name)) return LANE_RESPONSE_MODEL_UNLISTED;
  const known = (id: string): boolean => Object.hasOwn(snapshot.models, id) || snapshot.routes.some((route) => route.upstreamModel === id || route.model === id);
  const base = DATED_MODEL.exec(name)?.[1];
  return known(name) || (base !== undefined && known(base)) ? name : LANE_RESPONSE_MODEL_UNLISTED;
}

/**
 * `value` sanitized by `LANE_RECORD_POLICY`: `"null"` fields become `null`, `"empty_array"` fields
 * become `[]` when array-valued (`null` otherwise), `"confidential_routing"` becomes the confidential
 * entry's projection, `"lane_error_code"` and `"lane_retry"` redact `client_not_accepted` to generic
 * `route_ineligible` (M13), `"known_model"` is a name `snapshot` knows or `unlisted`, `"keep"` fields are preserved, and any
 * key not listed in `LANE_RECORD_POLICY` is dropped fail-closed.
 */
export function laneSafeRecord<T extends object>(value: T, snapshot: KnownModels | null = null): T {
  const out: Record<string, unknown> = {};
  for (const [name, fieldValue] of Object.entries(value as Record<string, unknown>)) {
    if (!Object.hasOwn(LANE_RECORD_POLICY, name)) continue;
    const policy = LANE_RECORD_POLICY[name as keyof RequestRecord];
    if (policy === "null") out[name] = null;
    else if (policy === "empty_array") out[name] = Array.isArray(fieldValue) ? [] : null;
    else if (policy === "confidential_routing") out[name] = fieldValue === null || fieldValue === undefined ? fieldValue : confidentialRouting(fieldValue as RequestRoutingRecord);
    else if (policy === "lane_error_code") out[name] = redactLaneClientCode(fieldValue);
    else if (policy === "lane_retry") out[name] = redactLaneRetry(fieldValue);
    else if (policy === "known_model") out[name] = fieldValue === null || fieldValue === undefined ? fieldValue : laneKnownModel(fieldValue, snapshot);
    else out[name] = fieldValue;
  }
  return out as T;
}

/**
 * Structured content-free log fields a lane log line may emit (`laneSafeLog`): event names,
 * identifiers, closed codes, and counters. Any field outside this allowlist is dropped fail-closed.
 */
export const LANE_LOG_ALLOWED = Object.freeze([
  "level",
  "event",
  "request_id",
  "stage",
  "endpoint",
  "endpoint_id",
  "upstream_id",
  "limit",
  "used",
  "max",
  "percent",
  "mrtd",
  "rtmr1",
  "rtmr2",
  "source",
  "relay",
  "code",
  "error",
  "reason",
  "step",
  "permit_reason",
  "borrowing",
  "endpoint_shard",
  "retry_after_s",
  "retry_after_ms",
  "retry_after_present",
  "limit_bytes",
  "bytes_received",
  "silence_ms",
  "pre_ms",
  "acquire_ms",
  "pick_ms",
  "threshold_ms",
  // A large body's wait for its place at the entry (large-body-line.ts): how long, and how it ended.
  "waited_ms",
  "wait_end",
  // A step that kept the isolate busy, or waited long for its turn (inference/heavy-step.ts): which, and how long it took.
  "heavy_step",
  "busy_ms",
  // A slow call to the bridge (bridge-budgets.ts `warnSlowBridgeCall`): which, and where its time went.
  "bridge_op",
  "took_ms",
  "own_ms",
  "bridge_ms",
  "bridge_work_ms",
  "charged_microusd",
  "clamped_microusd",
  // An answer above its narrowed hold whose raise did not come (`settle_raise_failed`): what was not collected.
  "uncollected_microusd",
  // How a prompt's input was bounded: percentages and a size class (`billed_prefix_shadow`), and the two counts of an
  // input that passed its bound (`billed_prefix_overrun`).
  "prefix_found",
  "prefix_hold_percent",
  "billed_of_bound_percent",
  "body_tokens_log2",
  "prefix_tokens",
  "billed_input_tokens",
  "input_microusd",
  "output_microusd",
  "cache_write_unsplit",
  "status",
  "attempt",
  "failed",
  "stores",
  "regions",
  "candidates",
  "skipped",
  // An input clip Gray could not measure (`video_input_unmeasured`): its kind, its sniffed container and the request
  // field it came in, each checked against a closed set or a field-name pattern below, so no request content leaves.
  "media_kind",
  "container",
  "clip",
  // Client 400 refusal details (`request_refusal_detail`): protocol, parameter name, missing capability labels, and
  // combination flag, each strictly validated against closed sets or a field-name regex below so no content leaves.
  "protocol",
  "refusal_param",
  "missing_capabilities",
  "combination",
  // A c8s attested upstream's refused log (`attested_upstream_refresh_failed`): the verifier's own words about the
  // upstream's log (sequence numbers, hashes, cluster ids; never a request's), only on that event, checked below, and
  // how often the same refusal came and how long the registry now waits.
  "verifier_detail",
  "times",
  "pause_ms",
  // A fides session's kept piece found gone (`fides_evidence_piece_lapsed`): how many days old the session is, so a
  // piece lapsing in its last day reads apart from lost storage.
  "age_days",
  // A direct upstream blocked at Cloudflare's edge (`upstream_edge_blocked`): strict numeric/fixed Cloudflare block
  // tag (`10xx`, `"challenge"`, `"html"`) and SHA-256 anonymized workspace ref (never raw workspace id or body text).
  "cf_code",
  "workspace_ref",
] as const);

/**
 * Free-text and sensitive log keys explicitly banned from lane logs (`laneSafeLog`), in addition to
 * the fail-closed `LANE_LOG_ALLOWED` allowlist.
 */
export const LANE_LOG_DROPPED = Object.freeze([
  "why",
  "message",
  "detail",
  "reason_text",
  "body",
  "prompt",
  "content",
  "headers",
  "stack",
  "raw",
  "error_body",
  "text",
  "user_agent",
  "client_ip",
  // Account shards carry `<workspace_id>/<region>/<index>` (`admission_degraded`); never allow generic `shard`.
  "shard",
] as const);

const LANE_LOG_ALLOWED_SET: ReadonlySet<string> = new Set(LANE_LOG_ALLOWED);
/** `verifier_detail`: printable ASCII, at most 200 characters, the log writer's own bound (attested-upstream.ts `ATTESTED_REFRESH_DETAIL_MAX`). */
const LANE_LOG_VERIFIER_DETAIL_PATTERN = /^[\x20-\x7e]{1,200}$/;
/** The containers @gray/media sniffs a reference clip as (`sniffVideo`, `sniffAudio`). */
const LANE_LOG_CONTAINERS: ReadonlySet<string> = new Set(["mp4", "mov", "webm", "mp3", "wav", "m4a", "ogg", "flac"]);
/** A reference clip's request field: a field name, and an array index for an array field (`reference_videos[1]`). */
const LANE_LOG_CLIP_PATTERN = /^[A-Za-z0-9_.-]{1,40}(\[[0-9]{1,3}\])?$/;
/** The limits of an attested upstream's log and journal (`attested_upstream_limit_near`). */
const LANE_LOG_LIMITS: ReadonlySet<string> = new Set(["log_pages", "log_entries", "measured_policies"]);
/** One TDX register of a published machine image: 48 bytes in hex. */
const LANE_LOG_MEASUREMENT_PATTERN = /^[0-9a-f]{96}$/;
/** Anonymized workspace reference (`workspaceRefOf`): `wsr_` + 16 lower-hex SHA-256 prefix (never a raw workspace id or >=32-hex secret). */
const LANE_LOG_WORKSPACE_REF_PATTERN = /^wsr_[0-9a-f]{16}$/;
const LANE_LOG_OPAQUE_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
const LANE_LOG_KEY_SOURCES: ReadonlySet<string> = new Set(["app", "boot"]);
const LANE_LOG_PROTOCOLS: ReadonlySet<string> = new Set(PROTOCOLS);
/** Exact closed set of capability labels emitted by `resolution.ts` and `@gray/media` in 400 `unsupported_capability`. */
export const LANE_LOG_MISSING_CAPABILITIES = Object.freeze([
  "streaming",
  "non-streamed answers",
  "tool calling",
  "structured output (JSON schema)",
  "reasoning",
  "image or file input",
  "base64 embeddings",
  "a chosen number of dimensions",
  "timed segments (`verbose_json`, `srt` or `vtt`)",
] as const);
const LANE_LOG_MISSING_CAPABILITIES_SET: ReadonlySet<string> = new Set(LANE_LOG_MISSING_CAPABILITIES);
const LANE_LOG_MISSING_CAPABILITIES_MAX = 10;
/** The fields that hold a whole number of zero or more, and nothing else. */
const LANE_LOG_COUNTS: ReadonlySet<string> = new Set(["used", "max", "percent", "waited_ms", "busy_ms", "took_ms", "own_ms", "bridge_ms", "bridge_work_ms"]);
const LANE_LOG_DROPPED_SET: ReadonlySet<string> = new Set(LANE_LOG_DROPPED);
const LANE_LOG_DISPATCH_STEPS: ReadonlySet<string> = new Set(ROUTING_DISPATCH_SKIP_STEPS);
const LANE_LOG_DISPATCH_PERMIT_REASONS: ReadonlySet<string> = new Set(ROUTING_DISPATCH_PERMIT_REASONS);

function redactLaneSkipped(value: unknown): Record<string, number> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return {};
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (!Object.hasOwn(value, k) || !LANE_SAFE_SKIP_REASONS.has(k)) continue;
    if (typeof v !== "number" || !Number.isFinite(v) || v < 0) continue;
    Object.defineProperty(out, k, { value: Math.trunc(v), enumerable: true, configurable: true, writable: true });
  }
  return out;
}

/** `event` filtered to allowlisted content-free fields (`LANE_LOG_ALLOWED` minus `LANE_LOG_DROPPED`), with strict value validation and M13 `client_not_accepted` redaction. */
export function laneSafeLog<T extends object>(event: T): T {
  const out: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(event as Record<string, unknown>)) {
    if (LANE_LOG_DROPPED_SET.has(name) || !LANE_LOG_ALLOWED_SET.has(name)) continue;
    if (name === "skipped") {
      out[name] = redactLaneSkipped(value);
      continue;
    }
    if (name === "step") {
      if (typeof value !== "string" || !LANE_LOG_DISPATCH_STEPS.has(value)) continue;
    } else if (name === "upstream_id") {
      if (typeof value !== "string" || !LANE_LOG_OPAQUE_ID_PATTERN.test(value)) continue;
    } else if (name === "limit") {
      if (typeof value !== "string" || !LANE_LOG_LIMITS.has(value)) continue;
    } else if (name === "wait_end") {
      if (value !== "placed" && value !== "timed_out" && value !== "client_left") continue;
    } else if (name === "heavy_step") {
      if (typeof value !== "string" || !HEAVY_STEPS.has(value)) continue;
    } else if (name === "bridge_op") {
      if (typeof value !== "string" || !Object.hasOwn(BRIDGE_METHODS, value)) continue;
    } else if (LANE_LOG_COUNTS.has(name)) {
      if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) continue;
    } else if (name === "mrtd" || name === "rtmr1" || name === "rtmr2") {
      if (typeof value !== "string" || !LANE_LOG_MEASUREMENT_PATTERN.test(value)) continue;
    } else if (name === "source") {
      if (typeof value !== "string" || !LANE_LOG_KEY_SOURCES.has(value)) continue;
    } else if (name === "permit_reason") {
      if (typeof value !== "string" || !LANE_LOG_DISPATCH_PERMIT_REASONS.has(value)) continue;
    } else if (name === "borrowing") {
      if (typeof value !== "boolean") continue;
    } else if (name === "endpoint_shard") {
      if (typeof value !== "string" || !ROUTING_DISPATCH_SHARD_PATTERN.test(value)) continue;
    } else if (name === "verifier_detail") {
      if (typeof value !== "string" || !LANE_LOG_VERIFIER_DETAIL_PATTERN.test(value) || (event as { event?: unknown }).event !== "attested_upstream_refresh_failed") continue;
    } else if (name === "media_kind") {
      if (value !== "video" && value !== "audio") continue;
    } else if (name === "container") {
      if (typeof value !== "string" || !LANE_LOG_CONTAINERS.has(value)) continue;
    } else if (name === "clip") {
      if (typeof value !== "string" || !LANE_LOG_CLIP_PATTERN.test(value)) continue;
    } else if (name === "protocol") {
      if (typeof value !== "string" || !LANE_LOG_PROTOCOLS.has(value)) continue;
    } else if (name === "refusal_param") {
      if (!isAllowedRefusalParam(value)) continue;
    } else if (name === "missing_capabilities") {
      if (!Array.isArray(value) || value.length === 0 || value.length > LANE_LOG_MISSING_CAPABILITIES_MAX) continue;
      const kept = value.filter((item): item is string => typeof item === "string" && LANE_LOG_MISSING_CAPABILITIES_SET.has(item));
      if (kept.length === 0) continue;
      out[name] = kept;
      continue;
    } else if (name === "combination") {
      if (typeof value !== "boolean") continue;
    } else if (name === "retry_after_s") {
      if (value !== null && (typeof value !== "number" || !Number.isFinite(value) || value < 0)) continue;
    } else if (name === "cf_code") {
      if (typeof value !== "string" || !CLOUDFLARE_EDGE_BLOCK_CODE_PATTERN.test(value)) continue;
    } else if (name === "workspace_ref") {
      if (typeof value !== "string" || !LANE_LOG_WORKSPACE_REF_PATTERN.test(value)) continue;
    }
    out[name] = name === "code" || name === "reason" || name === "error" ? redactLaneClientCode(value) : value;
  }
  return out as T;
}

const laneLogUtf8 = new TextEncoder();

/**
 * Anonymized workspace reference for private non-lane operational logs (`wsr_` + 16 lower-hex prefix of
 * `sha256("workspace:<id>")`). Used only when `lane === null` (non-lane Cloudflare gateway logs are private);
 * confidential-lane entries use {@link deriveLaneWorkspaceRef} (keyed with `K_boot` and rotated daily by UTC date).
 */
export function workspaceRefOf(workspaceId: string): string {
  return `wsr_${bytesToLowerHex(sha256(laneLogUtf8.encode(`workspace:${workspaceId}`))).slice(0, 16)}`;
}

/** UTC calendar date (`YYYY-MM-DD`) used to rotate confidential-lane `workspace_ref` values daily. */
export function utcDateOf(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 10);
}

/** Inputs to {@link upstreamEdgeBlockedLog} and {@link emitUpstreamEdgeBlockedLog}. */
export interface UpstreamEdgeBlockedLogInput {
  readonly requestId: string;
  readonly endpointId: string;
  readonly cfCode: string;
  readonly workspaceId: string | null;
  readonly attempt: number;
  /**
   * Present when running on a confidential lane entry (`run.lane !== null`): derives `workspace_ref` via
   * keyed `deriveLaneWorkspaceRef(affinityKey, workspaceId, utcDateOf(nowMs))` ONLY when `affinityKeySource === "app"`
   * (shared app KMS key across entries) so public entry container logs (`public_logs: true`) never carry an
   * offline-computable customer identifier and two entries never emit inconsistent per-boot random refs. If
   * `affinityKey` is unavailable, invalid, or on its per-boot random fallback (`"boot"`), `workspace_ref` is
   * omitted fail-closed rather than falling back to unkeyed SHA-256. Omitted or null on non-lane gateway runs
   * (private logs), which use unkeyed {@link workspaceRefOf}.
   */
  readonly lane?: {
    readonly affinityKey?: Uint8Array | null;
    readonly affinityKeySource?: "app" | "boot";
    readonly nowMs: number;
  } | null;
}

/**
 * Builds the `laneSafeLog`-filtered structured warn payload emitted when an upstream attempt hits a Cloudflare
 * edge/WAF/BIC 403 block (`outcome.edgeBlocked`). Emits only `endpoint_id`, strict fixed/numeric `cf_code`,
 * anonymized `workspace_ref` (keyed + daily-rotated on confidential entry when app-keyed; omitted on random-key
 * fallback or unavailable key), `status`, `attempt`, and `request_id` — zero response body text and zero raw workspace id.
 */
export function upstreamEdgeBlockedLog(input: UpstreamEdgeBlockedLogInput): Record<string, unknown> {
  let workspaceRef: string | undefined;
  if (input.workspaceId !== null) {
    if (input.lane !== undefined && input.lane !== null) {
      const key = input.lane.affinityKey;
      if (input.lane.affinityKeySource === "app" && key instanceof Uint8Array && key.length === 32) {
        workspaceRef = deriveLaneWorkspaceRef(key, input.workspaceId, utcDateOf(input.lane.nowMs));
      }
    } else {
      workspaceRef = workspaceRefOf(input.workspaceId);
    }
  }
  return laneSafeLog({
    level: "warn",
    event: "upstream_edge_blocked",
    request_id: input.requestId,
    endpoint_id: input.endpointId,
    cf_code: input.cfCode,
    ...(workspaceRef === undefined ? {} : { workspace_ref: workspaceRef }),
    status: 403,
    attempt: input.attempt,
  });
}

/** Emits one `laneSafeLog`-filtered `upstream_edge_blocked` warning line via the shared structured logger. */
export function emitUpstreamEdgeBlockedLog(input: UpstreamEdgeBlockedLogInput): void {
  emitStructuredLog(laneSafeLog(upstreamEdgeBlockedLog(input)), { stream: "warn" });
}

/**
 * One attempt's receipt draft (design v2 §C.8, M6): the events the attempt would record, the policy
 * outcome its relay gave, the hash of the bytes it forwarded and the account it ran on. A failed
 * attempt's draft is dropped with it; the committed attempt's is adopted, and the receipt is signed
 * only once the response body closes.
 *
 * `request.modified` events come from the ops the attempt applied and sit after `request.received`,
 * before `relay_policy.applied` and `request.forwarded` (`@gray/attest` `checkEventLog`). A forwarded
 * body is the only thing a `request.modified` event may describe, so a draft without one (a policy
 * refusal, an attempt that failed before it sent) carries no events.
 */
export function receiptDraft(input: {
  readonly continuationExpanded?: LaneContinuationExpanded | null;
  readonly modifiedEvents: readonly Readonly<Record<string, unknown>>[];
  readonly policy: LanePolicyOutcome | null;
  readonly forwardedHash: string | null;
  readonly accountId: string | null;
  readonly upstreamModel: string;
  /** Upstream verification outcome (`LaneReceiptDraft.upstream`). */
  readonly upstream?: LaneReceiptUpstream | null;
}): LaneReceiptDraft {
  return {
    ...(input.forwardedHash !== null && input.continuationExpanded !== undefined && input.continuationExpanded !== null
      ? { continuationExpanded: input.continuationExpanded }
      : {}),
    modifiedEvents: input.forwardedHash === null ? [] : input.modifiedEvents,
    policy: input.policy,
    forwardedHash: input.forwardedHash,
    accountId: input.accountId,
    upstreamModel: input.upstreamModel,
    ...(input.upstream === undefined || input.upstream === null ? {} : { upstream: input.upstream }),
  };
}

/**
 * Where a lane attempt at `route` goes, for its receipt's `upstream.verified` (docs/design/lane-provider-routes.md
 * section 5): a lane relay's route names its official vendor host, the vendor's API not being a TEE
 * (`vendor_api_not_tee`); an endpoint route the provider's API host, which is not one either (`provider_api_not_tee`).
 * Null for a URL that names no host the lane would send to.
 */
export function laneUpstreamOf(route: { readonly auth: string; readonly url: string }): { readonly name: string; readonly reason: string } | null {
  if (route.auth === "lane_relay") {
    const official = checkOfficialUpstream(route.url);
    return official.ok ? { name: official.host, reason: UPSTREAM_NOT_TEE } : null;
  }
  let host: string;
  try {
    host = new URL(route.url).hostname;
  } catch {
    return null;
  }
  return host === "" ? null : { name: host, reason: PROVIDER_NOT_TEE };
}

/**
 * The lane's auth headers for one attempt (design v2 §C.6, M1): the client's allowlisted SDK and
 * protocol headers (@gray/lane-wire `passedClientHeaders`, bounded to 16 KiB) merged with the
 * account's headers from the credential store (never `route.auth`).
 *
 * - Client SDK headers pass first under the shared allowlist;
 * - Account headers overwrite every credential and non-originator header (`authorization`,
 *   `x-api-key`, `chatgpt-account-id`, etc.), while `originator` keeps a non-empty client value
 *   (matching Stack `stack_vendor_headers.go`);
 * - Beta headers (`anthropic-beta` on Anthropic, `openai-beta` on OpenAI family) are the
 *   comma-joined union of the bounded client value and the account's value, so an OAuth account's
 *   `oauth-2025-04-20` always survives even if the client's beta was budget-trimmed;
 * - Anthropic always carries a non-empty `anthropic-version` (bounded client value, else account's,
 *   else `2023-06-01`);
 * - `content-type: application/json` is forced, `x-gray-egress` is stripped, and absent/blank
 *   `accept` defaults to `@gray/protocol` `DEFAULT_ACCEPT`.
 */
export function laneHeaders(protocol: Protocol, client: Headers, account: Readonly<Record<string, string>>): Headers {
  const betaName = protocol === "anthropic_messages" ? "anthropic-beta" : openAiFamily(protocol) ? "openai-beta" : null;
  const passed = passedClientHeaders(protocol, client);
  const headers = new Headers();
  for (const [name, value] of Object.entries(passed)) headers.set(name, value);
  let accountBeta: string | null = null;
  let accountVersion: string | null = null;
  for (const [rawName, value] of Object.entries(account)) {
    const name = rawName.toLowerCase();
    if (name === betaName) {
      accountBeta = unionHeader(accountBeta, value);
      continue;
    }
    if (protocol === "anthropic_messages" && name === "anthropic-version") {
      accountVersion = value;
      continue;
    }
    if (name === "originator") {
      if ((passed.originator ?? "").trim() === "") headers.set(name, value);
      continue;
    }
    headers.set(name, value);
  }
  if (betaName !== null) {
    const union = unionHeader(passed[betaName] ?? null, accountBeta);
    if (union === null) headers.delete(betaName);
    else headers.set(betaName, union);
  }
  if (protocol === "anthropic_messages") {
    const clientVersion = passed["anthropic-version"]?.trim() ?? "";
    const fallbackVersion = accountVersion?.trim() ?? "";
    headers.set("anthropic-version", clientVersion !== "" ? passed["anthropic-version"]! : fallbackVersion !== "" ? accountVersion! : "2023-06-01");
  }
  headers.set("content-type", "application/json");
  headers.delete(EGRESS_HEADER);
  return withDefaultAccept(headers);
}

/** Two comma-separated header values as one union, each side's values in its own order, both empty: null. */
function unionHeader(left: string | null, right: string | null): string | null {
  const values: string[] = [];
  for (const side of [left, right]) {
    if (side === null) continue;
    for (const part of side.split(",")) {
      const value = part.trim();
      if (value.length > 0 && !values.includes(value)) values.push(value);
    }
  }
  return values.length === 0 ? null : values.join(",");
}

/**
 * Whether `url` may be sent to (design v2 §B, m8): `checkOfficialUpstream`'s answer, as a boolean. The
 * route's `url` is used as the control plane built it, never rebuilt, so this runs before every send.
 */
export function officialUpstream(url: string): boolean {
  return checkOfficialUpstream(url).ok;
}

/**
 * An incremental SHA-256 the response hash uses (design v2 §C.9, M7): finalisable on abort, so a body
 * the client left is still hashed up to the bytes it got. `@noble/hashes`'s `sha256.create()` is
 * synchronous and already a dependency of the workspace; `@gray/attest`'s hashing stream refuses a
 * partial digest, which is exactly the case a cut body is.
 */
export interface ResponseHash {
  update(bytes: Uint8Array): void;
  /** `sha256:` plus lowercase hex of every byte handed to `update` so far; callable at any time. */
  bodyHash(): string;
  readonly byteLength: number;
}

/** A body hash over the bytes handed to it, finalisable at any point. */
export function responseHash(): ResponseHash {
  return createResponseHash();
}

/** The incremental digest behind {@link responseHash}: `@noble/hashes`'s synchronous SHA-256. */
function createResponseHash(): ResponseHash {
  const hasher = sha256.create();
  let byteLength = 0;
  return {
    update(bytes: Uint8Array): void {
      hasher.update(bytes);
      byteLength += bytes.length;
    },
    // A digest of what was written so far, at any point: a stream cut by its client is still a body
    // the receipt can name (design v2 §C.9, M7: the bytes handed to the response stream up to the
    // failure), and `sha256.digest()` on a clone keeps the running state usable.
    bodyHash(): string {
      return `sha256:${bytesToLowerHex(hasher.clone().digest())}`;
    },
    get byteLength(): number {
      return byteLength;
    },
  };
}

/** `sha256:` plus lowercase hex of `bytes` (the receipt's `body_hash` field). */
export function bodyHashOf(bytes: Uint8Array): string {
  return `sha256:${bodySha256Hex(bytes)}`;
}

/**
 * A body the lane forwards, as `UpstreamBody` takes it (upstream.ts): its exact length and a fresh
 * stream handing views of at most `UPSTREAM_BODY_CHUNK_BYTES` each, the chunk every held and stored
 * body is sent in. The bytes are one object held by the request's per-`(relayId, appends)` cache, so
 * the second attempt at the same relay re-sends exactly the bytes the first one did.
 */
export function forwardedStream(bytes: Uint8Array, chunkBytes: number): { readonly length: number; readonly stream: () => ReadableStream<Uint8Array> } {
  return {
    length: bytes.length,
    stream: () => {
      let at = 0;
      return new ReadableStream<Uint8Array>(
        {
          pull(controller) {
            if (at >= bytes.length) {
              controller.close();
              return;
            }
            controller.enqueue(bytes.subarray(at, Math.min(bytes.length, at + chunkBytes)));
            at += chunkBytes;
          },
        },
        { highWaterMark: 0 },
      );
    },
  };
}


