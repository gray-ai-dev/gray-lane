import type { ApiError } from "@gray/errors";
import type { Protocol } from "@gray/protocol";
import type { AdmissionStage } from "./sinks.ts";

/** Fixed sentinel logged whenever a refused parameter path contains any segment outside `KNOWN_REFUSAL_PARAM_SEGMENTS`. */
export const REFUSAL_PARAM_UNKNOWN = "unknown_field";

const REFUSAL_PARAM_MAX_LENGTH = 80;
const REFUSAL_PARAM_MAX_SEGMENTS = 6;
const REFUSAL_PARAM_SEGMENT_PATTERN = /^([A-Za-z_][A-Za-z0-9_-]*)(?:\[([0-9]{1,3})\])?$/;

/**
 * Closed canonical allowlist of known API parameter path segments emitted by Gray's request/translation/media
 * validators (`@gray/protocol` translate decode/encode, `resolution.ts`, `routes.ts`, `apis/intake.ts`,
 * `@gray/media`). Shared by `refusalDetailOf` (Workers + lane logs) and `laneSafeLog` so arbitrary customer
 * JSON keys can never leak into structured logs.
 */
export const KNOWN_REFUSAL_PARAM_SEGMENTS: ReadonlySet<string> = new Set([
  "allowed_domains",
  "allowed_tools",
  "arguments",
  "aspect_ratio",
  "audio",
  "background",
  "betas",
  "body",
  "budget_tokens",
  "cache_control",
  "cachedContent",
  "cached_content",
  "call_id",
  "candidateCount",
  "client_metadata",
  "container",
  "content",
  "contents",
  "context_management",
  "conversation",
  "custom_tool_call",
  "custom_tool_call_output",
  "data",
  "defer_loading",
  "definition",
  "description",
  "dimensions",
  "document",
  "duration",
  "duration_seconds",
  "effort",
  "encoding_format",
  "encrypted_content",
  "end_reference",
  "external_web_access",
  "file",
  "fileData",
  "file_data",
  "filters",
  "first_frame",
  "format",
  "frames",
  "frequencyPenalty",
  "frequency_penalty",
  "function",
  "functionCall",
  "functionCallingConfig",
  "functionResponse",
  "function_call",
  "function_call_output",
  "functions",
  "generate_audio",
  "generationConfig",
  "generation_config",
  "id",
  "image",
  "image_url",
  "include",
  "inlineData",
  "inline_data",
  "input",
  "input_audio",
  "input_file",
  "input_image",
  "input_reference",
  "input_references",
  "input_schema",
  "input_text",
  "input_video",
  "instructions",
  "item_reference",
  "json_schema",
  "labels",
  "last_frame",
  "logit_bias",
  "logprobs",
  "maxOutputTokens",
  "max_completion_tokens",
  "max_output_tokens",
  "max_tokens",
  "mcp_servers",
  "mediaResolution",
  "media_type",
  "messages",
  "metadata",
  "modalities",
  "mode",
  "model",
  "n",
  "name",
  "namespace",
  "output",
  "output_config",
  "output_format",
  "output_text",
  "parallel_tool_calls",
  "parameters",
  "parametersJsonSchema",
  "parts",
  "prediction",
  "presencePenalty",
  "presence_penalty",
  "previous_response_id",
  "prompt",
  "prompt_cache_key",
  "prompt_cache_retention",
  "protocol",
  "quality",
  "reasoning",
  "reasoning_effort",
  "redacted_thinking",
  "reference_audio",
  "reference_images",
  "reference_videos",
  "refusal",
  "resolution",
  "response",
  "responseJsonSchema",
  "responseLogprobs",
  "responseMimeType",
  "responseModalities",
  "responseSchema",
  "response_format",
  "role",
  "safetySettings",
  "safety_identifier",
  "safety_settings",
  "schema",
  "search_context_size",
  "seconds",
  "seed",
  "service_tier",
  "size",
  "source",
  "speechConfig",
  "speed",
  "stop",
  "stopSequences",
  "stop_sequences",
  "store",
  "stream",
  "stream_options",
  "strict",
  "syntax",
  "system",
  "systemInstruction",
  "system_instruction",
  "task_budget",
  "temperature",
  "text",
  "thinking",
  "thinkingConfig",
  "thinking_config",
  "tier",
  "timestamp_granularities",
  "title",
  "toolConfig",
  "tool_call",
  "tool_calls",
  "tool_choice",
  "tool_result",
  "tool_use",
  "tools",
  "topK",
  "topP",
  "top_k",
  "top_logprobs",
  "top_p",
  "truncation",
  "type",
  "unknown_field",
  "user",
  "user_location",
  "verbosity",
  "video",
  "voice",
  "web_search",
  "web_search_options",
  "with_audio",
]);

/**
 * Returns `true` only when `raw` is a dotted parameter path (<= 80 chars, <= 6 segments) where every segment
 * is an identifier (with optional `[0-9]{1,3}` index) present in `KNOWN_REFUSAL_PARAM_SEGMENTS`, or is the
 * `"unknown_field"` sentinel.
 */
export function isAllowedRefusalParam(raw: unknown): raw is string {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > REFUSAL_PARAM_MAX_LENGTH) return false;
  if (raw === REFUSAL_PARAM_UNKNOWN) return true;
  const segments = raw.split(".");
  if (segments.length > REFUSAL_PARAM_MAX_SEGMENTS) return false;
  for (const segment of segments) {
    const match = REFUSAL_PARAM_SEGMENT_PATTERN.exec(segment);
    if (match === null) return false;
    if (!KNOWN_REFUSAL_PARAM_SEGMENTS.has(match[1]!)) return false;
  }
  return true;
}

/**
 * Sanitizes a refused parameter path against `KNOWN_REFUSAL_PARAM_SEGMENTS`. Known API paths (such as
 * `tools[0].defer_loading` or `messages.system`) pass through verbatim; any unknown customer JSON key,
 * malformed path, or overlong string collapses to `"unknown_field"`.
 */
export function sanitizeRefusalParam(raw: string): string {
  return isAllowedRefusalParam(raw) ? raw : REFUSAL_PARAM_UNKNOWN;
}

/**
 * Structured detail extracted from a client-side 400 refusal (`unsupported_capability`,
 * `unsupported_parameter`, `unsupported_input_reference`, or `translation_*`) for operational
 * logging once the refusal actually commits as the final request outcome.
 */
export interface RefusalDetail {
  readonly param?: string;
  readonly missingCapabilities?: readonly string[];
  readonly combination?: boolean;
}

/**
 * Extracts structured refusal detail from `error`, or returns `null` when `error` is not one of the
 * tracked 400 refusal codes or carries neither a non-empty `param` nor non-empty `metadata.capabilities`.
 * Parameter paths are always closed-list sanitized via `sanitizeRefusalParam` before leaving this function.
 */
export function refusalDetailOf(error: ApiError): RefusalDetail | null {
  if (error.status !== 400) return null;
  if (
    error.code !== "unsupported_capability" &&
    error.code !== "unsupported_parameter" &&
    error.code !== "unsupported_input_reference" &&
    !error.code.startsWith("translation_")
  ) {
    return null;
  }
  const param = typeof error.param === "string" && error.param.length > 0 ? sanitizeRefusalParam(error.param) : undefined;
  const rawCaps = error.metadata.capabilities;
  const missingCapabilities = Array.isArray(rawCaps)
    ? rawCaps.filter((item): item is string => typeof item === "string" && item.length > 0)
    : [];
  if (param === undefined && missingCapabilities.length === 0) return null;
  const combination = typeof error.metadata.combination === "boolean" ? error.metadata.combination : undefined;
  return {
    ...(param === undefined ? {} : { param }),
    ...(missingCapabilities.length === 0 ? {} : { missingCapabilities }),
    ...(combination === undefined ? {} : { combination }),
  };
}

/** Builds the `request_refusal_detail` warn log payload before optional `laneSafeLog` filtering. */
export function refusalDetailLogLine(input: {
  readonly requestId: string;
  readonly protocol: Protocol;
  readonly model: string | null;
  readonly status: number;
  readonly code: string | null;
  readonly stage: AdmissionStage | "admitted";
  readonly detail: RefusalDetail;
}): Record<string, unknown> {
  return {
    level: "warn",
    event: "request_refusal_detail",
    request_id: input.requestId,
    protocol: input.protocol,
    ...(input.model === null ? {} : { model: input.model }),
    status: input.status,
    ...(input.code === null ? {} : { code: input.code }),
    stage: input.stage,
    ...(input.detail.param === undefined ? {} : { refusal_param: input.detail.param }),
    ...(input.detail.missingCapabilities === undefined ? {} : { missing_capabilities: input.detail.missingCapabilities }),
    ...(input.detail.combination === undefined ? {} : { combination: input.detail.combination }),
  };
}
