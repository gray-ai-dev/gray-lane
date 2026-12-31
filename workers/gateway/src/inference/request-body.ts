/**
 * The request's body once it is read (`InferenceRun`, inference.ts): its release once an upstream answered, a spooled
 * body read back, the prompt units of the body the upstream executes, and the deadline the body's end sets.
 */
import { storesContinuation } from "@gray/continuation";
import { ApiError } from "@gray/errors";
import { get, isObject, toJsonString, type Json } from "@gray/json";
import { type CanonicalRequest, type Protocol, PromptUnits, estimateCanonicalRequestInputTokens, estimatedTokensFromUtf8Bytes, utf8Length } from "@gray/protocol";
import { type Body, spoolReadBack } from "../body.ts";
import { bodyHashOf } from "../lane/hooks.ts";
import {
  MAX_SEALED_PLAINTEXT_BYTES,
  normalizeResponsesInput,
  routeEnforcesStoreFalse,
} from "../lane/responses-continuation.ts";
import type { ContentBucket } from "../outbound.ts";
import type { ParsedRequest } from "../parse.ts";
import { spoolPlaintext } from "../spool.ts";
import type { RunCore } from "./state.ts";
import type { Attempt } from "./types.ts";

/** What request-body.ts needs of the run: its state alone. */
export interface RequestBodyRun extends RunCore {}

/**
 * The held request body is no longer needed once an upstream answered (no attempt follows): the
 * gateway lets go of it rather than keep it for the length of the answer (docs/cloudflare-native.md
 * section 3). The content writer copies out what it has not sealed yet, if its budget has room, or
 * ends the request part there (content.md 3.1 step 3); either way it keeps no reference to the body.
 */
export function releaseRequestBody(run: RequestBodyRun, committedAttempt?: Attempt): void {
  run.facts.content?.releaseRequest();
  // A translated request's upstream body and contract messages are the prompt too; the answer side keeps only what
  // translating the answer needs (`Translation.releaseRequest`). Release any other cached mixed-pool bodies too.
  run.facts.translation?.releaseRequest();
  run.facts.mixedPool?.releaseAll(run.facts.translation);
  run.facts.requestBody = null;
  if (run.laneRelays.laneReceived !== null) {
    run.laneRelays.laneReceivedHash ??= bodyHashOf(run.laneRelays.laneReceived);
    run.laneRelays.laneReceived = null;
  }
  run.laneRelays.laneForwarded.clear();
  run.stackPeer.peerHops.clear();
  for (const call of run.stackPeer.peerCalls) call.releaseBody();
  const attempt = committedAttempt ?? run.admitting.current ?? undefined;
  // Keep only the winning peer call's receipt metadata (if any); drop failed attempts' entries.
  const winningPeer = attempt?.peer;
  if (winningPeer === undefined) {
    run.stackPeer.lanePeerExpansions.clear();
  } else {
    const winningExpansion = run.stackPeer.lanePeerExpansions.get(winningPeer);
    run.stackPeer.lanePeerExpansions.clear();
    if (winningExpansion !== undefined && winningExpansion !== null) {
      run.stackPeer.lanePeerExpansions.set(winningPeer, winningExpansion);
    }
  }
  // Decrypted prior-turn continuation state is only read before commit (`laneZdrExpansionFor` / `laneZdrSizingFor`).
  run.zdr.laneSealedResponses.clear();
  run.zdr.laneSealedItems.clear();
  // Release `laneZdrRequestBody`, `laneTranslatedExpansion`, and `attempt.zdrExpansion` (`expandedBytes` /
  // `expandedValue`) at TTFT: non-ZDR, non-Responses, and `store: false` routes drop them unconditionally;
  // ZDR native Responses and entry translated Responses routes retain only the <=512 KiB effective input/instructions
  // needed by `laneBindState` (or mark overflow if >512 KiB).
  const requestBody = run.zdr.laneZdrRequestBody;
  run.zdr.laneZdrRequestBody = null;
  run.zdr.laneTranslatedExpansion = null;
  run.zdr.laneTranslatedCanonical = null;
  if (attempt !== undefined) {
    const expansion = attempt.zdrExpansion;
    attempt.zdrExpansion = undefined;
    const needsZdrSealing =
      run.lane !== null &&
      run.lane.continuation !== undefined &&
      run.protocol === "open_ai_responses" &&
      ((run.facts.translation === null &&
        attempt.route.record.protocol === "open_ai_responses" &&
        routeEnforcesStoreFalse(attempt.route.record)) ||
        run.facts.translation !== null) &&
      (requestBody === null || storesContinuation(run.protocol, requestBody));
    if (needsZdrSealing && attempt.zdrBindState === undefined) {
      const effectiveInputItems =
        expansion?.effectiveInputItems ?? (requestBody === null ? [] : normalizeResponsesInput(requestBody));
      const effectiveInstructions =
        expansion?.effectiveInstructions ??
        (requestBody !== null && isObject(requestBody) && typeof get(requestBody, "instructions") === "string"
          ? (get(requestBody, "instructions") as string)
          : undefined);
      const inheritedExpiresAtMs = expansion?.inheritedExpiresAtMs ?? null;
      let overflow = false;
      try {
        const inputBytes =
          utf8Length(toJsonString(effectiveInputItems)) +
          (effectiveInstructions === undefined ? 0 : utf8Length(toJsonString(effectiveInstructions)));
        overflow = inputBytes > MAX_SEALED_PLAINTEXT_BYTES;
      } catch {
        overflow = true;
      }
      attempt.zdrBindState = overflow
        ? { effectiveInputItems: [], effectiveInstructions: undefined, inheritedExpiresAtMs, overflow: true }
        : { effectiveInputItems, effectiveInstructions, inheritedExpiresAtMs, overflow: false };
    }
  }
  run.retained.set("request_body", 0);
  run.answerShare.releaseJsonBody();
  run.answerShare.releaseLargeBody();
}

/**
 * A tier C body's plaintext from its start, decrypted as it is read (spool.ts), through `bucket`: the
 * request's (its reads wait for a connection in `Outbound.run`), or the unwrapped binding for a read made
 * under a connection the attempt already holds (`attemptBody`: `Outbound.hold`), which must not wait in
 * the queue a second time behind the calls the hold was taken to get past.
 */
export function spoolOpener(run: RequestBodyRun, body: Body & { readonly tier: "C" }, bucket: Pick<ContentBucket, "get"> = run.io.content): () => Promise<ReadableStream<Uint8Array> | null> {
  const spool = { key: body.key, length: body.length, identity: body.identity };
  return () => spoolPlaintext(bucket, spool);
}

/**
 * The prompt's units of the body the upstream executes (`PromptUnits::of_model`); null when that body does not bound its
 * input. `hashed`: for a plan of its billed prefix (billed-prefix.ts `readsPrefixes`), of the client's own body only.
 */
export function upstreamPromptUnits(run: RequestBodyRun, parsed: ParsedRequest, canonical: CanonicalRequest, hashed = false): PromptUnits | null {
  const t = run.facts.translation;
  if (t !== null) return promptUnits(t.upstream, t.body, canonical.model);
  if (run.admitting.continuationSizing?.kind === "zdr_expanded") return run.admitting.continuationSizing.units;
  return parsed.whole ? promptUnits(run.protocol, parsed.value, canonical.model, hashed) : null;
}

/**
 * Conservative input token upper bound before `extra`, `reserve`, and `promptOverhead`:
 * - ZDR expanded continuation: `expandedUnits.bodyBound()` directly on the expanded body.
 * - General `previous_response_id` continuation with known parent usage: `parentTokens + ownInputTokens`.
 * - Any other request: `units?.bodyBound()` (`undefined` when unbounded).
 */
export function inputTokenBound(run: RequestBodyRun, units: PromptUnits | null): bigint | undefined {
  if (run.facts.translation === null) {
    const sizing = run.admitting.continuationSizing;
    if (sizing !== null) {
      return sizing.kind === "zdr_expanded" ? sizing.units.bodyBound() : sizing.parentTokens + sizing.ownInputTokens;
    }
  }
  return units?.bodyBound();
}

const U64_MAX = 0xffff_ffff_ffff_ffffn;

function satAddU64(a: bigint, b: bigint): bigint {
  const sum = a + b;
  return sum > U64_MAX ? U64_MAX : sum;
}

/**
 * Expected input token count for routing quote selection (determining whether a tiered route is
 * expected to cross its `long_context` threshold). Uses `floor(semanticUtf8Bytes / 4) + imageTokens`
 * (`estimateCanonicalRequestInputTokens`) plus known continuation/Tier B/C text and tool-id
 * expansion bytes, deliberately omitting credit-hold overhead (`promptOverhead`, `laneExtra`,
 * `serverToolAllowance`, and `compacts` 2x).
 */
export function estimatedInputTokens(
  run: RequestBodyRun,
  parsed: Pick<ParsedRequest, "whole" | "conversationTextBytes">,
  canonical: CanonicalRequest,
): bigint {
  const extraEst = estimatedTokensFromUtf8Bytes(BigInt(run.facts.toolIds?.resolution.extraBytes ?? 0));
  const t = run.facts.translation;
  if (t !== null) {
    return satAddU64(estimateCanonicalRequestInputTokens(t.contract), extraEst);
  }
  const sizing = run.admitting.continuationSizing;
  if (sizing !== null) {
    const base =
      sizing.kind === "zdr_expanded"
        ? sizing.estimatedInputTokens
        : satAddU64(sizing.parentTokens, estimateCanonicalRequestInputTokens(canonical));
    return satAddU64(base, extraEst);
  }
  const visible = estimateCanonicalRequestInputTokens(canonical);
  const bodyEst = parsed.whole
    ? satAddU64(visible, run.admitting.continuationFloor)
    : satAddU64(satAddU64(visible, estimatedTokensFromUtf8Bytes(parsed.conversationTextBytes ?? 0n)), run.admitting.continuationFloor);
  return satAddU64(bodyEst, extraEst);
}

/** Expected input token count for a candidate translated request before `run.facts.translation` is committed. */
export function estimatedTranslatedInputTokens(run: RequestBodyRun, contract: CanonicalRequest): bigint {
  const extraEst = estimatedTokensFromUtf8Bytes(BigInt(run.facts.toolIds?.resolution.extraBytes ?? 0));
  return satAddU64(estimateCanonicalRequestInputTokens(contract), extraEst);
}

/** The request's deadline: the end of its body plus the stream or the buffered total (`Plan::deadline`). */
export function requestDeadline(run: RequestBodyRun, bodyRead: number): number {
  const { cfg } = run.deps;
  return bodyRead + (run.facts.stream ? cfg.streamTotalSeconds * 1000 : cfg.nonStreamTotalMs);
}

/** A tier C body read back from its spool before the first upstream byte (body.ts `spoolReadBack`). */
export function spoolRead<T>(run: RequestBodyRun, read: () => Promise<T>): Promise<T | ApiError> {
  return spoolReadBack(read, { budget: run.budget, deadline: run.facts.bodyDeadline, clock: run.deps.clock, ...(run.deps.waitTimers === undefined ? {} : { timers: run.deps.waitTimers }) });
}

/** The prompt's units of a whole body, measured, or `hashed` too (`PromptUnits::of_model`); null when its body does not bound its input. */
export function promptUnits(protocol: Protocol, value: Json, model: string, hashed = false): PromptUnits | null {
  try {
    return hashed ? PromptUnits.ofModel(protocol, value, model) : PromptUnits.measure(protocol, value, model);
  } catch {
    return null;
  }
}
