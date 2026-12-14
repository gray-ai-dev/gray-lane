/** The request path's own errors (`InferenceRun`, inference.ts): what a request is refused or failed with when the cause is Gray's. */
import { ApiError } from "@gray/errors";
import type { ToolIdFailureCode } from "@gray/tool-ids";
import type { TranslationFailureCode } from "@gray/translation";
import type { AnswerReadCode } from "../answer.ts";
import type { LANE_RELAY_FAILED, UPSTREAM_ANSWER_REFUSED } from "../lane/stack.ts";
import type { BodyEndCode, LimitSource, SettleCode, UncommittedCode } from "../relay.ts";
import type { LaneFailureCode } from "../lane/dispatch-reasons.ts";
import { LANE_CONNECTOR_CODES } from "../lane/hooks.ts";

/**
 * The closed, content-free cause of a lane pick or credential-store refusal (D111(d)): one of the
 * connector's own error codes (`LANE_CONNECTOR_CODES`, D116(e)) when the thrown value carries one,
 * else `unknown`. Never a message, URL, account id or any other string a thrower chose, so the
 * skipped-route reason the wide event keeps cannot carry content.
 */
export function laneFailureCode(error: unknown): LaneFailureCode {
  if (typeof error === "object" && error !== null) {
    const code = (error as { readonly code?: unknown }).code;
    if (typeof code === "string" && (LANE_CONNECTOR_CODES as readonly string[]).includes(code)) return code as LaneFailureCode;
  }
  return "unknown";
}

/**
 * 400 for a stack relay's request whose whole output cannot be held when Gray cannot write a cap into its
 * body (S23): the client states its own.
 */
export function stackCapRequired(): ApiError {
  return new ApiError(400, "request_exceeds_cost_ceiling").withMessage(
    "This relay's route has no output limit of its own, and this request's could cost more than can be held for it. Send `max_tokens` (`max_output_tokens` on the Responses API) within what you can spend on one request.",
  );
}

/**
 * 400 for a Gemini request at the lane's entry whose whole output cannot be held unless Gray writes a cap into its body,
 * which it does not there (`gray-lane-rewrites-v1` has no Gemini op): the client states its own.
 */
export function geminiCapRequired(): ApiError {
  return new ApiError(400, "request_exceeds_cost_ceiling").withMessage(
    "This request's output could cost more than can be held for it, and the confidential lane forwards a Gemini body as it was sent. Send `generationConfig.maxOutputTokens` within what you can spend on one request.",
  );
}

/**
 * Every code an answer's failure before its commit, or its failed settle, ends with: what the client is told when no
 * attempt gets past it (the error-categories ratchet reads every one, rule 10).
 */
export type AnswerFailureCode =
  | AnswerReadCode
  | BodyEndCode
  | UncommittedCode
  | SettleCode
  | ToolIdFailureCode
  | TranslationFailureCode
  | typeof LANE_RELAY_FAILED
  | typeof UPSTREAM_ANSWER_REFUSED
  | "invalid_upstream_protocol"
  | "upstream_answer_exceeds_limit";

/**
 * The client's error for an answer one of Gray's own limits ended (relay.ts `LimitSource`): 502 with its code, free.
 * The memory's, as it was (`limit_source: gateway_memory`); the request's output limit's with the bound it passed.
 */
export function ownLimitError(code: AnswerFailureCode, source: LimitSource, limitBytes: number): ApiError {
  const error = new ApiError(502, code satisfies AnswerFailureCode);
  return source === "request_output_limit" ? error.withMeta("limit_bytes", BigInt(limitBytes)).withMeta("limit_source", source) : error.withMeta("limit_source", source);
}

