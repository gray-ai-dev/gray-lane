/**
 * Zero-retention continuations on the confidential lane (`InferenceRun`, inference.ts): the sealed state a Responses
 * request continues from, its expansion into the body a relay is sent, the fallbacks of an encrypted-content refusal, and
 * the continuation a lane answer pins and binds.
 */
import { emitStructuredLog } from "@gray/config/wide-log";
import { CONTINUATION_ERRORS, CONTINUATION_STATE_TTL_MS, MAX_REPLY_ITEM_REFERENCES, StreamBinding, continuationReferences, hashedReference, storesContinuation, type BindReference, type PinResult, type SealedContinuationHit } from "@gray/continuation";
import { ApiError } from "@gray/errors";
import type { BilledInput } from "@gray/holds";
import { type Json, type JsonObject, asStr, get, isObject, toJsonString } from "@gray/json";
import { type CanonicalRequest, PromptUnits, type Protocol, billedTokens, estimateCanonicalRequestInputTokens, parseRequest, responsesOutputTextBytes, tokensFromUtf8Bytes } from "@gray/protocol";
import { billedInputOf } from "../billed.ts";
import { NOT_SENT } from "../confidential.ts";
import { continuationBody, type ParsedRequest } from "../parse.ts";
import type { ChunkTap } from "../relay.ts";
import type { KeyRecord, RouteRecord } from "../snapshot.ts";
import { continuesEarlierResponse, laneContinuationConversation, laneContinuationSealed, laneContinuationUnrecorded, laneSafeLog } from "../lane/hooks.ts";
import { CONFIDENTIAL_SEALED_PAYLOAD_VERSION, ExpandedBodyTooLargeError, ResponsesStateTap, SEALED_PAYLOAD_VERSION, expandZeroRetentionContinuation, isInvalidEncryptedContentError, isUnsupportedIncludeEncryptedReasoningError, newContinuationAffinityId, normalizeResponsesInput, openContinuationStateDetailed, routeEnforcesStoreFalse, sealContinuationState, shouldAddEncryptedReasoningInclude, type CapturedResponsesReply, type ExpandZeroRetentionResult, type OpenContinuationResult, type SealedItemState, type SealedResponseState } from "../lane/responses-continuation.ts";
import { holdJsonParsed, laneJsonParsedBounds, type JsonBodyRefusal, JSON_VALUE_PARSED_BYTES, laneRawBodyCap, LARGE_BODY_RETRY_AFTER_SECONDS, STACK_BODY_MAX_BYTES } from "../lane/body-limits.ts";
import { warnJsonBodyRejected } from "../lane/bridge-budgets.ts";
import { jsonTextValues, JsonValueCount, REQUEST_TREES } from "../lane/json-values.ts";
import { pauseMs } from "../lane/bridge-budgets.ts";
import type { Attempt, Answering } from "./types.ts";
import { type StackRoutesRun, entryPeers, laneEndpointRoute, stackRoute } from "./stack-routes.ts";
import { type HoldRun, continuationStoreTiming } from "./hold.ts";

const encoder = new TextEncoder();

/**
 * Dedicated total budget for background (`waitUntil`) `continuation.bind` calls on the lane entry.
 * 7-day unsampled staging `continuation.bind` p99 is 1,245 ms (max 1,428 ms, 5 canceled under the old 1,250 ms
 * attempt cap). With per-attempt cap 4,500 ms (4,000 ms bridge timeout + 500 ms bridge answer margin), 9,100 ms holds
 * two full attempts plus the 100 ms retry pause without touching the shared post budget.
 */
export const LANE_BIND_WAIT_UNTIL_MIN_BUDGET_MS = 9_100;
/** Brief pause before retrying a transient `continuation.bind` failure when budget remains. */
export const LANE_BIND_RETRY_DELAY_MS = 100;
/** Minimum remaining budget required to make a retry call worthwhile. */
const LANE_BIND_RETRY_MIN_CALL_MS = 150;

function retryableBindReason(reason: string | undefined): boolean {
  if (reason === undefined) return true;
  if (reason === "bridge_timeout" || reason === "bridge_transport" || reason === "bridge_partial_failure" || reason === "http_429") return true;
  return /^http_5\d\d$/.test(reason);
}

async function bindContinuationWithRetry(
  run: ZdrRun,
  input: {
    readonly workspace: string;
    readonly endpoint: string;
    readonly model: string;
    readonly reply: Json;
    readonly references: readonly BindReference[];
    readonly stateTtlMs?: number;
    readonly parentTokens?: number;
    readonly hasMedia?: boolean;
    readonly contextFloor?: number;
  },
  options?: { readonly background?: boolean },
): Promise<void> {
  const continuation = run.lane?.continuation;
  if (continuation === undefined) return;
  const { cfg, clock } = run.deps;
  const perAttemptCap = cfg.continuationCallTimeoutMs + cfg.laneBridgeAnswerMarginMs;
  const background = options?.background === true;
  // Background `waitUntil` binds get their own budget independent of shared post-phase spend; foreground buffered
  // binds still take at least one full per-attempt cap so cold settle cannot starve continuation binding to ~190 ms.
  const twoAttempts = 2 * perAttemptCap + LANE_BIND_RETRY_DELAY_MS;
  const totalBudgetMs = background
    ? Math.max(twoAttempts, LANE_BIND_WAIT_UNTIL_MIN_BUDGET_MS)
    : Math.max(run.budget.postWait(twoAttempts), perAttemptCap);
  const startedAt = clock();
  const deadline = startedAt + totalBudgetMs;

  let attempts = 1;
  let lastTimeoutMs = Math.min(perAttemptCap, Math.max(1, totalBudgetMs));
  let result = await continuation.bind({ ...input, timeoutMs: lastTimeoutMs });

  if (result.failed > 0 && retryableBindReason(result.reason)) {
    const remaining = deadline - clock();
    if (remaining >= LANE_BIND_RETRY_DELAY_MS + LANE_BIND_RETRY_MIN_CALL_MS) {
      await pauseMs(run.deps.waitTimers ?? run.deps.timers, LANE_BIND_RETRY_DELAY_MS);
      const retryTimeoutMs = Math.min(perAttemptCap, deadline - clock());
      if (retryTimeoutMs >= LANE_BIND_RETRY_MIN_CALL_MS) {
        attempts = 2;
        lastTimeoutMs = retryTimeoutMs;
        result = await continuation.bind({ ...input, timeoutMs: retryTimeoutMs });
      }
    }
  }

  if ((result.conflicts ?? 0) > 0) {
    run.lane?.state.continuationCounters?.recordBindConflict(result.conflicts);
    emitStructuredLog(
      laneSafeLog({
        level: "warn",
        event: "lane_continuation_bind_conflict",
        request_id: run.requestId,
        endpoint: input.endpoint,
        failed: result.conflicts,
        reason: "bind_conflict",
      }),
      { stream: "warn" },
    );
  }
  if (result.failed > 0) {
    emitStructuredLog({
        level: "warn",
        event: "lane_continuation_unbound",
        request_id: run.requestId,
        endpoint: input.endpoint,
        failed: result.failed,
        ...(result.conflicts === undefined ? {} : { conflicts: result.conflicts }),
        attempts,
        reason: result.reason ?? "unknown",
        timeout_ms: lastTimeoutMs,
        elapsed_ms: Math.max(0, clock() - startedAt),
      }, { stream: "warn" });
  }
}

/** What zdr.ts needs of the run beyond its state: the steps of other sections it calls. */
export interface ZdrRun extends HoldRun, StackRoutesRun {}

/** Whether the confidential entry can seal and expand translated OpenAI Responses continuations inside the TEE. */
export function laneTranslatedContinuationEnabled(run: Pick<ZdrRun, "lane" | "protocol">): boolean {
  return run.lane?.continuation !== undefined && run.protocol === "open_ai_responses";
}

/** Whether a Responses body names a `conversation` reference (cannot be expanded statelessly inside the TEE). */
export function hasConversationReference(body: Json): boolean {
  return isObject(body) && get(body, "conversation") !== undefined && get(body, "conversation") !== null;
}

/**
 * Shallow-clones an expanded Responses object with the model currently being served (`model`) and the same
 * stripped top-level routing members (`models`, `provider`) as `parsed.value`, without deep-cloning `input`.
 */
export function expandedValueForModel(
  run: Pick<ZdrRun, "routing">,
  expandedValue: JsonObject,
  model: string,
  stripModels: boolean,
): JsonObject {
  const copy: JsonObject = { ...expandedValue, model };
  if (stripModels && Object.hasOwn(copy, "models")) delete copy.models;
  if (run.routing.stripProvider && Object.hasOwn(copy, "provider")) delete copy.provider;
  return copy;
}

/**
 * Canonical client-side source body for cross-protocol translation on the confidential entry:
 * - When Turn 2+ expanded a sealed Responses continuation, starts from `laneTranslatedExpansion.expandedValue`
 *   with `model` and stripped `models`/`provider` aligned to `laneTranslatedFor`'s `before` ops.
 * - When the entry can seal translated Responses continuations (`lane.continuation !== undefined`) and the client
 *   explicitly sent `store: true`, flips `store` to `false` (paired with the declared `set_member /store false`
 *   op in `laneTranslatedFor`) so `@gray/protocol` translates cleanly while the entry TEE seals Turn 1/2 state.
 * - Zero allocation when neither expanded nor explicit `store: true`.
 */
export function translationSourceForLane(
  run: Pick<ZdrRun, "lane" | "protocol" | "routing" | "zdr">,
  client: Protocol,
  parsedValue: Json,
  model: string,
  stripModels: boolean,
): Json {
  const expansion = run.zdr.laneTranslatedExpansion;
  let base: Json =
    expansion !== null && expansion.changed
      ? expandedValueForModel(run, expansion.expandedValue, model, stripModels)
      : parsedValue;
  if (client === "open_ai_responses" && laneTranslatedContinuationEnabled(run) && isObject(base) && get(base, "store") === true) {
    base = { ...base, store: false };
  }
  return base;
}

/**
 * 400 when an ordinary request tries to continue a stored response or item that was sealed under
 * `confidential: true` (refused before any credit hold or upstream call).
 */
export function laneConfidentialContinuationRequired(kind: "response" | "item"): ApiError {
  const subject = kind === "item" ? "This referenced item" : "This response";
  return new ApiError(400, "lane_continuation_unsupported").withMessage(
    `${subject} was created with confidential serving and can only be continued with confidential serving enabled (for example, the \`:confidential\` suffix or \`provider: { confidential: true }\`). ${NOT_SENT}`,
  );
}

/**
 * 400 when a sealed continuation blob carries an unreadable confidential mark or unsupported payload
 * version: refused fail-closed, never downgraded to ordinary.
 */
export function laneConfidentialMarkUnreadable(): ApiError {
  return new ApiError(400, "lane_continuation_unsupported").withMessage(
    `The referenced continuation state carries an unreadable confidential mark and was refused. Send the full conversation instead. ${NOT_SENT}`,
  );
}

/**
 * Why an opened turn must not go on in this request; null when it may. Asked wherever a sealed turn is opened, so no
 * text of a confidential turn reaches a request that did not ask for confidential serving. A turn nobody opens gives
 * none out: its reference alone goes no further than the endpoint it is pinned to, which speaks no Responses.
 */
function sealedTurnRefusal(run: Pick<ZdrRun, "routing">, kind: "response" | "item", read: OpenContinuationResult): ApiError | null {
  if (!read.ok) return read.reason === "invalid_confidential_mark" ? laneConfidentialMarkUnreadable() : null;
  return read.state.confidential === true && !run.routing.preference.confidential ? laneConfidentialContinuationRequired(kind) : null;
}

/**
 * Result of attempting to decrypt all sealed `response` and `item` continuation references in `body` inside the
 * entry TEE before endpoint pinning restricts candidates to a single protocol or provider.
 */
export type TryDecryptSealedResult =
  | { readonly kind: "all_resolved" }
  | { readonly kind: "too_large"; readonly error: ApiError }
  | { readonly kind: "refused"; readonly error: ApiError }
  | { readonly kind: "incomplete"; readonly missingResponse: boolean; readonly missingItem: boolean };

/**
 * Room for the history a continuation opens, in the pool of held JSON's parsed size (lane/body-limits.ts): `admit` counts
 * a state's JSON before it is parsed, `admitText` what the strings of the parsed state hold before they are. Both are
 * false when it has none, and `refusal` says why. What an earlier opening of this request counted is given back first.
 */
function historyRoom(run: ZdrRun, workspaceId: string): { readonly refusal: () => ApiError | null; readonly admit: (json: Uint8Array) => boolean; readonly admitText: (state: Json) => boolean } {
  const share = run.answerShare;
  const onReject = (reason: JsonBodyRefusal): void => warnJsonBodyRejected(LARGE_BODY_RETRY_AFTER_SECONDS, run.requestId, reason);
  const bounds = laneJsonParsedBounds(run.lane?.timing.jsonParsedHeldMaxBytes);
  let refusal = holdJsonParsed(share, Math.max(0, share.jsonParsedBytes - run.zdr.laneSealedParsedBytes), workspaceId, bounds);
  run.zdr.laneSealedParsedBytes = 0;
  const add = (values: number): boolean => {
    const bytes = values * JSON_VALUE_PARSED_BYTES;
    refusal = holdJsonParsed(share, share.jsonParsedBytes + bytes, workspaceId, bounds, onReject);
    if (refusal === null) run.zdr.laneSealedParsedBytes += bytes;
    return refusal === null;
  };
  return {
    refusal: () => refusal,
    admit: (json) => add(REQUEST_TREES * new JsonValueCount().push(json)),
    admitText: (state) => add(jsonTextValues(state)),
  };
}

/**
 * Attempts to decrypt every `response` and `item` continuation reference in `body` from `sealedHits`.
 * Clears both decrypted maps cleanly when any reference is missing/expired or when decrypted plaintext exceeds
 * `maxExpandedBytes`, so callers never observe partial decrypted state.
 */
export async function tryDecryptSealedContinuation(
  run: ZdrRun,
  workspaceId: string,
  body: Json,
  sealedHits: readonly SealedContinuationHit[] | undefined,
  maxExpandedBytes: number,
): Promise<TryDecryptSealedResult> {
  const lane = run.lane;
  if (lane === null) return { kind: "incomplete", missingResponse: false, missingItem: false };
  run.zdr.laneSealedResponses.clear();
  run.zdr.laneSealedItems.clear();
  const refs = continuationReferences(body);
  if (refs === undefined || refs.length === 0) return { kind: "incomplete", missingResponse: false, missingItem: false };
  const hits = new Map<string, SealedContinuationHit>();
  for (const hit of sealedHits ?? []) hits.set(`${hit.kind}\u0000${hit.reference}`, hit);

  let resolvedCount = 0;
  let missingResponse = false;
  let missingItem = false;
  let hasConversation = false;
  const now = run.deps.clock();
  let decryptedBytes = 0;
  const room = historyRoom(run, workspaceId);

  for (const ref of refs) {
    if (ref.kind === "conversation") {
      hasConversation = true;
      continue;
    }
    const hashed = await hashedReference(workspaceId, ref);
    const hit = hits.get(`${ref.kind}\u0000${hashed.reference}`);
    if (hit === undefined) {
      lane.state.continuationCounters?.recordMissingRow();
      if (ref.kind === "response") missingResponse = true;
      if (ref.kind === "item") missingItem = true;
      continue;
    }
    const read = await openContinuationStateDetailed(
      lane.state.continuationKey,
      { workspaceId, kind: ref.kind, referenceHash: hashed.reference },
      hit.sealed,
      room.admit,
    );
    const opened = read.ok ? read.state : null;
    if (room.refusal() !== null || (opened !== null && !room.admitText(opened as unknown as Json))) {
      run.zdr.laneSealedResponses.clear();
      run.zdr.laneSealedItems.clear();
      return { kind: "too_large", error: room.refusal()! };
    }
    const refused = sealedTurnRefusal(run, ref.kind, read);
    if (refused !== null) {
      run.zdr.laneSealedResponses.clear();
      run.zdr.laneSealedItems.clear();
      return { kind: "refused", error: refused };
    }
    if (opened === null) {
      lane.state.continuationCounters?.recordDecryptFailure();
      emitStructuredLog(
        laneSafeLog({ level: "warn", event: "lane_continuation_decrypt_failed", request_id: run.requestId, reason: ref.kind }),
        { stream: "warn" },
      );
      if (ref.kind === "response") missingResponse = true;
      if (ref.kind === "item") missingItem = true;
      continue;
    }
    const effectiveExpiresAtMs =
      opened.expiresAtMs !== undefined && hit.stateExpiresAt !== undefined
        ? Math.min(opened.expiresAtMs, hit.stateExpiresAt)
        : (opened.expiresAtMs ?? hit.stateExpiresAt);
    if (effectiveExpiresAtMs !== undefined && now >= effectiveExpiresAtMs) {
      lane.state.continuationCounters?.recordExpiredRow();
      if (ref.kind === "response") missingResponse = true;
      if (ref.kind === "item") missingItem = true;
      continue;
    }
    const bounded = effectiveExpiresAtMs === undefined ? opened : { ...opened, expiresAtMs: effectiveExpiresAtMs };
    if (bounded.kind === "response") {
      decryptedBytes +=
        encoder.encode(toJsonString(bounded.items)).byteLength +
        (bounded.instructions === undefined ? 0 : encoder.encode(bounded.instructions).byteLength);
      if (decryptedBytes > maxExpandedBytes) {
        run.zdr.laneSealedResponses.clear();
        run.zdr.laneSealedItems.clear();
        return { kind: "too_large", error: CONTINUATION_ERRORS.stateTooLarge() };
      }
      run.zdr.laneSealedResponses.set(ref.reference, bounded);
      run.zdr.laneZdrAffinityId ??= bounded.affinityId;
      resolvedCount += 1;
    } else if (bounded.kind === "item") {
      decryptedBytes += encoder.encode(toJsonString(bounded.item)).byteLength;
      if (decryptedBytes > maxExpandedBytes) {
        run.zdr.laneSealedResponses.clear();
        run.zdr.laneSealedItems.clear();
        return { kind: "too_large", error: CONTINUATION_ERRORS.stateTooLarge() };
      }
      run.zdr.laneSealedItems.set(ref.reference, bounded);
      run.zdr.laneZdrAffinityId ??= bounded.affinityId;
      resolvedCount += 1;
    }
  }

  if (hasConversation || missingResponse || missingItem || resolvedCount === 0) {
    run.zdr.laneSealedResponses.clear();
    run.zdr.laneSealedItems.clear();
    return { kind: "incomplete", missingResponse, missingItem };
  }
  return { kind: "all_resolved" };
}

/**
 * Expands decrypted sealed continuation state once for cross-protocol translation (`addEncryptedReasoningInclude: false`)
 * without adding OpenAI-specific `include` directives that other APIs reject. Returns `null` when no decrypted state
 * is present (zero overhead on Turn 1 and non-continuation requests).
 */
export function laneTranslatedExpansionFor(
  run: ZdrRun,
  parsedBody: Json,
  maxExpandedBytes: number,
): ExpandZeroRetentionResult | null {
  if (
    run.lane === null ||
    run.protocol !== "open_ai_responses" ||
    run.laneRelays.laneReceived === null ||
    (run.zdr.laneSealedResponses.size === 0 && run.zdr.laneSealedItems.size === 0)
  ) {
    return null;
  }
  const expanded = expandZeroRetentionContinuation({
    receivedBytes: run.laneRelays.laneReceived,
    parsedBody,
    sealedResponses: run.zdr.laneSealedResponses,
    sealedItems: run.zdr.laneSealedItems,
    addEncryptedReasoningInclude: false,
    stripReplayedEncryptedReasoning: false,
    maxExpandedBytes,
  });
  if (run.lane.continuation !== undefined) {
    run.zdr.laneZdrAffinityId ??= expanded.inheritedAffinityId ?? newContinuationAffinityId();
  }
  return expanded;
}

/**
 * Whether `route` is a confidential entry zero-retention OpenAI Responses route that enforces
 * `store: false` upstream (P2 zero upstream retention).
 */
export function laneZeroRetentionRoute(run: ZdrRun, route: RouteRecord): boolean {
  if (run.lane === null || route.protocol !== "open_ai_responses") return false;
  return routeEnforcesStoreFalse(route);
}

/**
 * Decrypts sealed continuation state returned by `lane.continuation.pin` inside the entry TEE.
 *
 * On zero-retention routes, `item_reference` entries require decrypted item state (an unresolved
 * `item_reference` cannot be forwarded to a `store: false` upstream and fails with 404
 * `continuation_not_found`). For `previous_response_id` on a Relay Stack route without sealed
 * state (for example past the 2-hour sealed-state TTL), preserves passthrough to the pinned VM.
 */
export async function laneDecryptSealedContinuation(
  run: ZdrRun,
  workspaceId: string,
  body: Json,
  sealedHits: readonly SealedContinuationHit[] | undefined,
  records: readonly RouteRecord[],
  options?: { readonly recordCounters?: boolean },
): Promise<{ readonly ok: true } | { readonly ok: false; readonly error: ApiError }> {
  const lane = run.lane;
  if (lane === null) return { ok: true };
  const recordCounters = options?.recordCounters !== false;
  run.zdr.laneSealedResponses.clear();
  run.zdr.laneSealedItems.clear();
  const refs = continuationReferences(body);
  if (refs === undefined || refs.length === 0) return { ok: true };
  const hits = new Map<string, SealedContinuationHit>();
  for (const hit of sealedHits ?? []) hits.set(`${hit.kind}\u0000${hit.reference}`, hit);

  let hasResponseRef = false;
  let hasItemRef = false;
  let missingResponseSealed = false;
  let missingItemSealed = false;
  const now = run.deps.clock();
  const maxExpandedBytes =
    records.length > 0 ? Math.max(...records.map((r) => laneZdrBodyLimit(run, r))) : STACK_BODY_MAX_BYTES;
  let decryptedBytes = 0;
  const room = historyRoom(run, workspaceId);

  for (const ref of refs) {
    if (ref.kind === "conversation") continue;
    if (ref.kind === "response") hasResponseRef = true;
    if (ref.kind === "item") hasItemRef = true;
    const hashed = await hashedReference(workspaceId, ref);
    const hit = hits.get(`${ref.kind}\u0000${hashed.reference}`);
    if (hit === undefined) {
      if (recordCounters) lane.state.continuationCounters?.recordMissingRow();
      if (ref.kind === "response") missingResponseSealed = true;
      if (ref.kind === "item") missingItemSealed = true;
      continue;
    }
    const read = await openContinuationStateDetailed(
      lane.state.continuationKey,
      { workspaceId, kind: ref.kind, referenceHash: hashed.reference },
      hit.sealed,
      room.admit,
    );
    const opened = read.ok ? read.state : null;
    if (room.refusal() !== null || (opened !== null && !room.admitText(opened as unknown as Json))) {
      run.zdr.laneSealedResponses.clear();
      run.zdr.laneSealedItems.clear();
      return { ok: false, error: room.refusal()! };
    }
    const refused = sealedTurnRefusal(run, ref.kind, read);
    if (refused !== null) {
      run.zdr.laneSealedResponses.clear();
      run.zdr.laneSealedItems.clear();
      return { ok: false, error: refused };
    }
    if (opened === null) {
      if (recordCounters) {
        lane.state.continuationCounters?.recordDecryptFailure();
        emitStructuredLog(
          laneSafeLog({ level: "warn", event: "lane_continuation_decrypt_failed", request_id: run.requestId, reason: ref.kind }),
          { stream: "warn" },
        );
      }
      if (ref.kind === "response") missingResponseSealed = true;
      if (ref.kind === "item") missingItemSealed = true;
      continue;
    }
    // For legacy Z23 v1 payloads lacking embedded `expiresAtMs`, inherit the parent store row's
    // `stateExpiresAt` so pre-rollout chains cannot slide past their original 2-hour deadline on Z24.
    // For v2 payloads, cap by the tighter of the TEE-sealed deadline and the store row's deadline.
    const effectiveExpiresAtMs =
      opened.expiresAtMs !== undefined && hit.stateExpiresAt !== undefined
        ? Math.min(opened.expiresAtMs, hit.stateExpiresAt)
        : (opened.expiresAtMs ?? hit.stateExpiresAt);
    if (effectiveExpiresAtMs !== undefined && now >= effectiveExpiresAtMs) {
      if (recordCounters) lane.state.continuationCounters?.recordExpiredRow();
      if (ref.kind === "response") missingResponseSealed = true;
      if (ref.kind === "item") missingItemSealed = true;
      continue;
    }
    const bounded = effectiveExpiresAtMs === undefined ? opened : { ...opened, expiresAtMs: effectiveExpiresAtMs };
    if (bounded.kind === "response") {
      decryptedBytes +=
        encoder.encode(toJsonString(bounded.items)).byteLength +
        (bounded.instructions === undefined ? 0 : encoder.encode(bounded.instructions).byteLength);
      if (decryptedBytes > maxExpandedBytes) {
        run.zdr.laneSealedResponses.clear();
        run.zdr.laneSealedItems.clear();
        return { ok: false, error: CONTINUATION_ERRORS.stateTooLarge() };
      }
      run.zdr.laneSealedResponses.set(ref.reference, bounded);
      run.zdr.laneZdrAffinityId ??= bounded.affinityId;
    } else if (bounded.kind === "item") {
      decryptedBytes += encoder.encode(toJsonString(bounded.item)).byteLength;
      if (decryptedBytes > maxExpandedBytes) {
        run.zdr.laneSealedResponses.clear();
        run.zdr.laneSealedItems.clear();
        return { ok: false, error: CONTINUATION_ERRORS.stateTooLarge() };
      }
      run.zdr.laneSealedItems.set(ref.reference, bounded);
      run.zdr.laneZdrAffinityId ??= bounded.affinityId;
    }
  }

  if (missingItemSealed || missingResponseSealed) {
    run.zdr.laneSealedResponses.clear();
    run.zdr.laneSealedItems.clear();
  }
  if (hasItemRef && missingItemSealed) {
    return {
      ok: false,
      error: CONTINUATION_ERRORS.notFound().withMessage(
        "The referenced continuation item state is unavailable or expired on this zero-retention route. Send the full conversation or set `store: false`.",
      ),
    };
  }
  if (hasResponseRef && missingResponseSealed && (run.routing.preference.confidential || !records.some((r) => stackRoute(run, r)))) {
    return {
      ok: false,
      error: CONTINUATION_ERRORS.notFound().withMessage(
        "The referenced continuation response state is unavailable or expired on this zero-retention route. Send the full conversation or set `store: false`.",
      ),
    };
  }
  return { ok: true };
}

export function laneZdrBodyLimit(run: ZdrRun, route: RouteRecord): number {
  if (stackRoute(run, route)) {
    const relayId = route.lane?.relayId ?? null;
    const usable = relayId === null ? [] : (entryPeers(run)?.registry.usable(relayId) ?? []);
    if (usable.length === 0) return STACK_BODY_MAX_BYTES;
    return Math.max(...usable.map((p) => p.maxBodyBytes));
  }
  return laneVmBodyLimit(run, run.protocol);
}

/** The most a lane route other than a stack route is sent of one request in `protocol`: the API's limit within the lane's raw body cap. */
export function laneVmBodyLimit(run: ZdrRun, protocol: Protocol): number {
  return laneRawBodyCap(protocol, run.lane!.timing.bodyMaxBytes);
}

/**
 * Computes zero-retention continuation expansion for `route`, or `null` when the request is not a
 * zero-retention Responses request (including when the client explicitly opted out with `store: false`).
 * Throws `ExpandedBodyTooLargeError` if the expanded payload exceeds `maxExpandedBytes`.
 */
export function laneZdrExpansionFor(run: ZdrRun, route: RouteRecord, parsedBody: Json, maxExpandedBytes?: number): ExpandZeroRetentionResult | null {
  const hasSealed = run.zdr.laneSealedResponses.size > 0 || run.zdr.laneSealedItems.size > 0;
  if (
    run.lane === null ||
    run.protocol !== "open_ai_responses" ||
    run.facts.translation !== null ||
    run.laneRelays.laneReceived === null ||
    (!hasSealed && (!laneZeroRetentionRoute(run, route) || !storesContinuation(run.protocol, parsedBody)))
  ) {
    return null;
  }
  // Tier B bodies (> BODY_PARSE_MAX_BYTES) with no sealed continuations to expand skip full AST parsing
  // in `expandZeroRetentionContinuation`: they already exceed `MAX_SEALED_PLAINTEXT_BYTES` (512 KiB) so
  // nothing would be expanded or sealed.
  if (
    run.laneRelays.laneReceived.length > run.deps.cfg.bodyParseMaxBytes &&
    run.zdr.laneSealedResponses.size === 0 &&
    run.zdr.laneSealedItems.size === 0
  ) {
    if (run.lane.continuation !== undefined) {
      run.zdr.laneZdrAffinityId ??= newContinuationAffinityId();
    }
    return null;
  }
  const addInclude = !run.zdr.zdrSuppressInclude && shouldAddEncryptedReasoningInclude(parsedBody, route);
  let expanded: ExpandZeroRetentionResult;
  try {
    expanded = expandZeroRetentionContinuation({
      receivedBytes: run.laneRelays.laneReceived,
      parsedBody,
      sealedResponses: run.zdr.laneSealedResponses,
      sealedItems: run.zdr.laneSealedItems,
      addEncryptedReasoningInclude: addInclude,
      stripReplayedEncryptedReasoning: run.zdr.zdrStripEncryptedReasoning,
      maxExpandedBytes: maxExpandedBytes ?? laneZdrBodyLimit(run, route),
    });
  } catch (error) {
    if (error instanceof ExpandedBodyTooLargeError) throw error;
    return null;
  }
  if (run.lane.continuation !== undefined) {
    run.zdr.laneZdrAffinityId ??= expanded.inheritedAffinityId ?? newContinuationAffinityId();
  }
  return expanded;
}

/**
 * Takes `PromptUnits.measure` and `billedInputOf` directly on the zero-retention expanded body
 * when every candidate route is a ZDR OpenAI Responses route (`store: false`) and the sealed
 * continuation state expands cleanly into a self-contained body (no remaining `previous_response_id`,
 * `conversation`, `prompt`, or unresolved `item_reference`). Returns `null` on any guard miss or
 * expansion/parse failure so admission falls through safely to Part (b) / existing ceiling.
 */
export function laneZdrSizingFor(
  run: ZdrRun,
  parsed: ParsedRequest,
  canonical: CanonicalRequest,
  records: readonly RouteRecord[],
): { readonly units: PromptUnits; readonly billed: BilledInput; readonly estimatedInputTokens: bigint } | null {
  if (
    run.lane === null ||
    run.protocol !== "open_ai_responses" ||
    !parsed.whole ||
    run.facts.translation !== null ||
    run.laneRelays.laneReceived === null ||
    !storesContinuation(run.protocol, parsed.value) ||
    records.length === 0 ||
    !records.every((r) => laneZeroRetentionRoute(run, r)) ||
    (run.zdr.laneSealedResponses.size === 0 && run.zdr.laneSealedItems.size === 0)
  ) {
    return null;
  }
  const addInclude = !run.zdr.zdrSuppressInclude && records.some((r) => shouldAddEncryptedReasoningInclude(parsed.value, r));
  const maxExpandedBytes = Math.max(...records.map((r) => laneZdrBodyLimit(run, r)));
  try {
    const expanded = expandZeroRetentionContinuation({
      receivedBytes: run.laneRelays.laneReceived,
      parsedBody: parsed.value,
      sealedResponses: run.zdr.laneSealedResponses,
      sealedItems: run.zdr.laneSealedItems,
      addEncryptedReasoningInclude: addInclude,
      stripReplayedEncryptedReasoning: run.zdr.zdrStripEncryptedReasoning,
      maxExpandedBytes,
    });
    if (!expanded.previousResponseIdExpanded && expanded.itemReferencesExpanded === 0) return null;
    const expandedForSizing: JsonObject = { ...expanded.expandedValue, model: canonical.model };
    const units = PromptUnits.measure("open_ai_responses", expandedForSizing, canonical.model);
    const expandedCanonical = parseRequest("open_ai_responses", canonical.model, expandedForSizing);
    const billed = billedInputOf(expandedCanonical, expandedForSizing);
    return { units, billed, estimatedInputTokens: estimateCanonicalRequestInputTokens(expandedCanonical) };
  } catch {
    return null;
  }
}

/** Activates at most one zero-retention fallback mode when upstream rejects an entry-added transform with 400. */
export function activateZdrFallback(run: ZdrRun, attempt: Attempt, status: number, body: Uint8Array): boolean {
  const expansion = attempt.zdrExpansion;
  if (expansion === undefined || run.zdr.zdrFallbackUsed || run.answer.headersSent) return false;
  if (expansion.includeEncryptedReasoningAdded && isUnsupportedIncludeEncryptedReasoningError(status, body)) {
    run.zdr.zdrFallbackUsed = true;
    run.zdr.zdrSuppressInclude = true;
    return true;
  }
  if (expansion.replayedEncryptedReasoning && isInvalidEncryptedContentError(status, body)) {
    run.zdr.zdrFallbackUsed = true;
    run.zdr.zdrStripEncryptedReasoning = true;
    return true;
  }
  return false;
}

/**
 * An entry's endpoint route or a relay stack's route: the software that answers is the provider's API or the relay's
 * own, which may hold a conversation. A sealed-credential lane relay route is not one: Gray's lane calls the vendor
 * itself with `store: false`, so nothing holds the earlier turns.
 */
export function laneHoldsConversation(run: ZdrRun, route: RouteRecord): boolean {
  return stackRoute(run, route) || laneEndpointRoute(run, route);
}

/**
 * The endpoint a lane request's `previous_response_id`, `conversation`, or `item_reference` is bound to.
 * The answers match the API Worker's (`pinContinuation`): 404 `continuation_not_found`, 409
 * `continuation_endpoint_conflict`, 503 `continuation_lookup_unavailable`, 400 `invalid_continuation_reference`.
 */
export async function lanePin(
  run: ZdrRun,
  key: KeyRecord,
  parsed: ParsedRequest,
  records: readonly RouteRecord[],
  hasTranslatedTargets = false,
): Promise<PinResult> {
  const pinBody = continuationBody(run.protocol, parsed);
  if (!continuesEarlierResponse(run.protocol, pinBody)) return { ok: true, pinned: null };
  const record = run.lane?.continuation;
  if (record === undefined) return { ok: false, error: laneContinuationUnrecorded(), unanswered: [] };
  const { cfg } = run.deps;
  const outerTimeoutMs = run.budget.preWait(cfg.continuationCallTimeoutMs + cfg.laneBridgeAnswerMarginMs);
  const bridgeTimeoutMs = Math.max(1, Math.min(cfg.continuationCallTimeoutMs, outerTimeoutMs - cfg.laneBridgeAnswerMarginMs));
  const pin = await record.pin({
    workspace: key.workspaceId,
    protocol: run.protocol,
    body: pinBody,
    timeoutMs: outerTimeoutMs,
    bridgeTimeoutMs,
    signal: run.request.signal,
  });
  if (pin.ok) {
    const conversation = get(pinBody, "conversation");
    const named = conversation !== undefined && conversation !== null;
    return named && records.some((r) => r.endpointId === pin.pinned && (stackRoute(run, r) || laneZeroRetentionRoute(run, r))) ? { ok: false, error: laneContinuationConversation(), unanswered: [] } : pin;
  }
  if (pin.error.code !== "continuation_not_found") return pin;
  run.lane?.state.continuationCounters?.recordMissingRow();
  // No native route: when translated entry continuations are available for this model (and `conversation` is not
  // named), return 404 continuation_not_found directly; otherwise fall through to the translation/unrouted branch.
  if (records.length === 0) {
    if (hasTranslatedTargets && laneTranslatedContinuationEnabled(run) && !hasConversationReference(pinBody)) {
      return pin;
    }
    return { ok: true, pinned: null };
  }
  return records.some((r) => laneHoldsConversation(run, r)) || (hasTranslatedTargets && laneTranslatedContinuationEnabled(run) && !hasConversationReference(pinBody))
    ? pin
    : { ok: false, error: laneContinuationSealed(), unanswered: [] };
}

/** Whether a lane reply's references are recorded: a Responses reply to a request that stores, on a native route that supports pinning/ZDR or a translated entry route (sealed in TEE). */
export function laneBinds(run: ZdrRun, a: Answering, attempt: Attempt): boolean {
  if (run.lane?.continuation === undefined || run.protocol !== "open_ai_responses" || !a.stores) return false;
  if (run.facts.translation !== null) return true;
  return a.protocol === "open_ai_responses" && (laneHoldsConversation(run, attempt.route.record) || laneZeroRetentionRoute(run, attempt.route.record));
}

/**
 * Records continuation references for a lane Responses reply (`LaneContinuation.bind`), within what
 * the post phase has left. Best effort.
 *
 * - Plain Endpoint routes: hash-only endpoint pinning for `response`, `conversation`, and `item`
 *   (`output[].id`), with no sealed state.
 * - Zero-retention routes: seals `SealedResponseState` (`response`) and `SealedItemState` (`item`,
 *   up to 64) under the per-app TEE key with `CONTINUATION_STATE_TTL_MS` (2h), never binding
 *   `conversation`, and falls back to hash-only references if a payload exceeds 512 KiB.
 */
export async function laneBindState(
  run: ZdrRun,
  a: Answering,
  attempt: Attempt,
  captured: CapturedResponsesReply,
  options?: { readonly background?: boolean; readonly bounds?: { readonly parentTokens?: number; readonly hasMedia?: boolean; readonly contextFloor?: number } },
): Promise<void> {
  const lane = run.lane;
  const continuation = lane?.continuation;
  if (lane === null || continuation === undefined) return;
  const workspace = run.caller.key!.workspaceId;
  const route = attempt.route.record;
  const confidential = run.routing.preference.confidential;
  const zeroRetention = confidential || laneZeroRetentionRoute(run, route) || (run.protocol === "open_ai_responses" && run.facts.translation !== null);
  const references: BindReference[] = [];
  const bounds =
    captured.id !== null && options?.bounds !== undefined
      ? {
          ...(options.bounds.parentTokens === undefined ? {} : { parentTokens: options.bounds.parentTokens }),
          ...(options.bounds.hasMedia === undefined ? {} : { hasMedia: options.bounds.hasMedia }),
          ...(options.bounds.contextFloor === undefined ? {} : { contextFloor: options.bounds.contextFloor }),
        }
      : {};

  if (!zeroRetention) {
    if (captured.id !== null) references.push({ kind: "response", reference: captured.id });
    if (!stackRoute(run, route) && captured.conversation !== null) references.push({ kind: "conversation", reference: captured.conversation });
    for (const itemId of captured.outputIds.slice(0, MAX_REPLY_ITEM_REFERENCES)) {
      references.push({ kind: "item", reference: itemId });
    }
    if (references.length === 0) return;
    await bindContinuationWithRetry(
      run,
      { workspace, endpoint: route.endpointId, model: a.model, reply: { id: captured.id }, references, ...bounds },
      options,
    );
    return;
  }

  const affinityId = run.zdr.laneZdrAffinityId ?? run.client.sessionId ?? newContinuationAffinityId();
  const bindState = attempt.zdrBindState;
  const requestBody = run.zdr.laneZdrRequestBody;
  const effectiveInputs =
    bindState?.effectiveInputItems ??
    attempt.zdrExpansion?.effectiveInputItems ??
    (requestBody === null ? [] : normalizeResponsesInput(requestBody));
  const effectiveInstructions =
    bindState !== undefined
      ? bindState.effectiveInstructions
      : (attempt.zdrExpansion?.effectiveInstructions ??
        (requestBody !== null && isObject(requestBody) && typeof get(requestBody, "instructions") === "string"
          ? (get(requestBody, "instructions") as string)
          : undefined));
  const key = lane.state.continuationKey;
  const now = run.deps.clock();
  // Hard fixed 2-hour cap from chain creation: follow-up turns inherit the earliest prior deadline
  // and never slide the retention window forward.
  const inheritedExpiresAtMs = bindState?.inheritedExpiresAtMs ?? attempt.zdrExpansion?.inheritedExpiresAtMs ?? null;
  const hardExpiresAtMs = inheritedExpiresAtMs === null ? now + CONTINUATION_STATE_TTL_MS : Math.min(inheritedExpiresAtMs, now + CONTINUATION_STATE_TTL_MS);
  const remainingStateTtlMs = Math.min(CONTINUATION_STATE_TTL_MS, Math.floor(hardExpiresAtMs - now));
  const canSeal = !captured.overflow && remainingStateTtlMs > 0;

  // Under confidential serving a turn that cannot be sealed is not stored at all: no bare reference to it is written,
  // and the next turn is told to send the whole conversation.
  const version = confidential ? { v: CONFIDENTIAL_SEALED_PAYLOAD_VERSION, confidential: true as const } : { v: SEALED_PAYLOAD_VERSION };
  let responseBound = false;
  if (captured.id !== null) {
    let sealed: string | null = null;
    if (canSeal && bindState?.overflow !== true) {
      const refHash = (await hashedReference(workspace, { kind: "response", reference: captured.id })).reference;
      const payload: SealedResponseState = {
        ...version,
        kind: "response",
        items: [...effectiveInputs, ...captured.output],
        ...(effectiveInstructions === undefined ? {} : { instructions: effectiveInstructions }),
        affinityId,
        expiresAtMs: hardExpiresAtMs,
      };
      sealed = await sealContinuationState(key, { workspaceId: workspace, kind: "response", referenceHash: refHash }, payload);
    }
    if (sealed !== null || !confidential) {
      references.push(sealed === null ? { kind: "response", reference: captured.id } : { kind: "response", reference: captured.id, sealed });
      responseBound = true;
    }
  }

  if (canSeal && captured.output.length > 0) {
    const seen = new Set<string>();
    for (const item of captured.output) {
      if (seen.size >= MAX_REPLY_ITEM_REFERENCES) break;
      const itemId = get(item, "id");
      if (typeof itemId !== "string" || itemId.length === 0 || seen.has(itemId)) continue;
      seen.add(itemId);
      const refHash = (await hashedReference(workspace, { kind: "item", reference: itemId })).reference;
      const payload: SealedItemState = { ...version, kind: "item", item, affinityId, expiresAtMs: hardExpiresAtMs };
      const sealed = await sealContinuationState(key, { workspaceId: workspace, kind: "item", referenceHash: refHash }, payload);
      if (sealed !== null || !confidential) references.push(sealed === null ? { kind: "item", reference: itemId } : { kind: "item", reference: itemId, sealed });
    }
  } else if (!confidential) {
    for (const itemId of captured.outputIds.slice(0, MAX_REPLY_ITEM_REFERENCES)) {
      references.push({ kind: "item", reference: itemId });
    }
  }

  if (references.length === 0) return;
  await bindContinuationWithRetry(
    run,
    {
      workspace,
      endpoint: route.endpointId,
      model: a.model,
      reply: { id: responseBound ? captured.id : null },
      references,
      ...(canSeal ? { stateTtlMs: remainingStateTtlMs } : {}),
      ...(responseBound ? bounds : {}),
    },
    options,
  );
}

/**
 * Whether an OpenAI Responses `output[]` list contains (or may contain) non-text media.
 * Returns `false` only when `output` is present, did not overflow, and every item is a proven
 * text-only `message` (`output_text` / `refusal` / `text` parts only), `reasoning`, or `function_call`.
 */
export function responsesOutputHasMedia(output: readonly Json[] | undefined, overflow: boolean): boolean {
  if (overflow || output === undefined) return true;
  for (const item of output) {
    if (!isObject(item)) return true;
    const typ = asStr(get(item, "type"));
    if (typ === "reasoning" || typ === "function_call") continue;
    if (typ === "message") {
      const content = get(item, "content");
      if (!Array.isArray(content)) return true;
      for (const part of content) {
        if (!isObject(part)) return true;
        const partType = asStr(get(part, "type"));
        if (partType !== "output_text" && partType !== "refusal" && partType !== "text") return true;
      }
      continue;
    }
    return true;
  }
  return false;
}

function usageHasMedia(settledUsage: Record<string, number> | null, rawUsage: Json | null): boolean {
  if (settledUsage !== null) {
    if (
      (settledUsage.image_input_tokens ?? 0) > 0 ||
      (settledUsage.audio_input_tokens ?? 0) > 0 ||
      (settledUsage.image_output_tokens ?? 0) > 0 ||
      (settledUsage.audio_output_tokens ?? 0) > 0
    ) {
      return true;
    }
  }
  if (rawUsage !== null && isObject(rawUsage)) {
    for (const detailsKey of ["input_tokens_details", "output_tokens_details"] as const) {
      const details = get(rawUsage, detailsKey);
      if (!isObject(details)) continue;
      for (const counterKey of ["image_tokens", "audio_tokens"] as const) {
        const val = get(details, counterKey);
        if (typeof val === "bigint" ? val > 0n : typeof val === "number" && val > 0) return true;
      }
    }
  }
  return false;
}

/**
 * Computes optional `parentTokens` (`input_tokens + output_tokens` via `@gray/protocol` `billedTokens`,
 * inclusive of cached input and reasoning output tokens) and `hasMedia` (`false` only when the parent
 * input chain, usage details, and reply output are all proven text-only) for a settled Responses reply.
 * Both are omitted when usage is missing, incomplete, invalid, or exceeds `Number.MAX_SAFE_INTEGER`.
 *
 * `contextFloor` (A-28) does not depend on usage: the request's carried input (`Answering.carriedInputTokens`) plus
 * `floor(bytes / 7)` of the reply's output text (`responsesOutputTextBytes`), each a lower bound by the same rule, so
 * their sum is one. Omitted when 0 or past `Number.MAX_SAFE_INTEGER`.
 */
export function settledContinuationBounds(input: {
  readonly protocol?: Protocol;
  readonly settledUsage: Record<string, number> | null;
  readonly rawUsage: Json | null;
  readonly inputHasMedia: boolean;
  readonly carriedInputTokens: bigint;
  readonly output: readonly Json[] | undefined;
  readonly overflow: boolean;
  readonly outputObserved?: boolean;
}): { readonly parentTokens?: number; readonly hasMedia?: boolean; readonly contextFloor?: number } {
  const floor = input.carriedInputTokens + tokensFromUtf8Bytes(responsesOutputTextBytes(input.output));
  const contextFloor = floor > 0n && floor <= BigInt(Number.MAX_SAFE_INTEGER) ? { contextFloor: Number(floor) } : {};
  if (input.settledUsage === null || input.rawUsage === null) return contextFloor;
  const billed = billedTokens(input.protocol ?? "open_ai_responses", input.rawUsage);
  if (billed.kind !== "billed") return contextFloor;
  const total = billed.tokens.input + billed.tokens.output;
  if (total <= 0n || total > BigInt(Number.MAX_SAFE_INTEGER)) return contextFloor;
  const hasMedia =
    input.inputHasMedia ||
    usageHasMedia(input.settledUsage, input.rawUsage) ||
    responsesOutputHasMedia(input.output, input.overflow || input.outputObserved === false);
  return { parentTokens: Number(total), hasMedia, ...contextFloor };
}

/** The continuation binding of the reply (an untranslated Responses reply to a request that stores), or null. */
export function binding(run: ZdrRun, a: Answering, attempt: Attempt): { readonly tap: ChunkTap | null; readonly stateTap: ResponsesStateTap | null; readonly streamBinding: StreamBinding | null } {
  if (run.lane !== null) {
    if (!laneBinds(run, a, attempt)) return { tap: null, stateTap: null, streamBinding: null };
    const stateTap = new ResponsesStateTap();
    return {
      stateTap,
      streamBinding: null,
      tap: {
        observe: async (chunk: Uint8Array) => {
          stateTap.pushSseChunk(chunk);
        },
      },
    };
  }
  const streamBinding = StreamBinding.forReply({
    locate: run.io.continuation,
    workspace: run.caller.key!.workspaceId,
    region: run.deps.region,
    timing: continuationStoreTiming(run, "post"),
    endpoint: attempt.route.record.endpointId,
    model: a.model,
    protocol: a.protocol,
    stores: a.stores,
    translated: run.facts.translation !== null,
  });
  if (streamBinding === null) return { tap: null, stateTap: null, streamBinding: null };
  const stateTap = new ResponsesStateTap();
  return {
    stateTap,
    streamBinding,
    tap: {
      observe: async (chunk: Uint8Array) => {
        stateTap.pushSseChunk(chunk);
        await streamBinding.observe(chunk);
      },
    },
  };
}
