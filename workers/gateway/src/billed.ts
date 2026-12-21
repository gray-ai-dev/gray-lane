import type { BilledInput } from "@gray/holds";
import { type Json, type JsonObject, asStr, get, isArray, isObject, pointer } from "@gray/json";
import { type CanonicalRequest, type Protocol, anthropicBlockBreakpoint, anthropicCacheControls } from "@gray/protocol";

export interface BilledInputOptions {
  /**
   * Proven modality of a pinned `previous_response_id` parent chain (`false` = proven text-only).
   * When `false` and the request has no `conversation`, `prompt`, or `item_reference`,
   * `previous_response_id` alone does not force `media = true`.
   */
  readonly previousResponseHasMedia?: boolean;
}

/**
 * What a request, as sent upstream, can be billed at (crates/gray-gateway/src/routing.rs
 * `BilledInput::of`): whether its input may be billed at a cache-write rate, at the 1-hour rate, at
 * an image or audio rate, and whether an upstream may bill a write it was not asked for. The
 * reservation prices the request's own input at the dearest of these (@gray/holds
 * `reserveRequestInput`).
 *
 * - A cache write is billed only where the request states one: a cache key, a `cache_control`
 *   breakpoint where the upstream reads one (Anthropic's places, or an OpenAI-compatible relay's), or
 *   OpenAI's implicit write, which every Chat request gets unless it is explicit-only
 *   (`prompt_cache_options.mode` `explicit`) and places no breakpoint.
 * - A 1-hour write only for an Anthropic breakpoint whose `ttl` is not absent or `5m`.
 * - Content is text only when every block is proven to be; Anthropic reports no modality split, so
 *   its media never raises the rate.
 */
export function billedInputOf(request: CanonicalRequest, body: Json, options?: BilledInputOptions): BilledInput {
  const protocol = request.protocol;
  const anthropic = protocol === "anthropic_messages" ? anthropicCacheControls(body) : [];
  const openAi = protocol === "open_ai_chat" || protocol === "open_ai_responses";
  const implicitWrite = openAi && !(explicitOnly(body) && !explicitBreakpoint(body) && !relayBreakpoint(body));
  const cacheWrite =
    protocol !== "gemini" &&
    (request.cache_hints?.write === true || anthropic.length > 0 || implicitWrite || (protocol !== "anthropic_messages" && relayBreakpoint(body)));
  const cacheWrite1h = anthropic.some((marker) => {
    const ttl = get(marker, "ttl");
    return ttl !== undefined && ttl !== null && asStr(ttl) !== "5m";
  });
  const stated = (key: string) => {
    const value = get(body, key);
    return value !== undefined && value !== null;
  };
  const hasItemReference =
    protocol === "open_ai_responses" &&
    items(body, "input").some((entry) => isObject(entry) && asStr(get(entry, "type")) === "item_reference");
  const unknownContinuationMedia =
    stated("conversation") ||
    hasItemReference ||
    (stated("previous_response_id") && !(protocol === "open_ai_responses" && options?.previousResponseHasMedia === false));
  const media = protocol !== "anthropic_messages" && (unknownContinuationMedia || ownBodyHasMedia(request, body));
  return { cacheWrite, cacheWrite1h, media, unaskedWrite: protocol === "anthropic_messages" };
}

/**
 * Returns a shallow copy of an OpenAI Responses request body with `previous_response_id` removed
 * ONLY when `previous_response_id` is stated and the body has NO `conversation`, `prompt`, or
 * `item_reference` entry; otherwise returns `null`. Never mutates `body`.
 */
export function bodyWithoutPreviousResponseId(protocol: Protocol, body: Json): JsonObject | null {
  if (protocol !== "open_ai_responses" || !isObject(body)) return null;
  const stated = (key: string) => {
    const value = get(body, key);
    return value !== undefined && value !== null;
  };
  if (!stated("previous_response_id") || stated("conversation") || stated("prompt")) return null;
  if (items(body, "input").some((entry) => isObject(entry) && asStr(get(entry, "type")) === "item_reference")) return null;
  const copy: JsonObject = {};
  for (const [k, v] of Object.entries(body)) {
    if (k !== "previous_response_id") copy[k] = v;
  }
  return copy;
}

/**
 * Whether a parsed request carries any non-text media block regardless of client protocol (including Anthropic image
 * or document blocks, which `ownBodyHasMedia` skips for native Anthropic billing because Anthropic has no modality
 * split). Used for zero-allocation pre-pricing of cross-protocol translation targets before a translated body is built.
 */
export function canonicalHasMedia(request: CanonicalRequest, body: Json): boolean {
  const protocol = request.protocol;
  const stated = (key: string) => {
    const value = get(body, key);
    return value !== undefined && value !== null;
  };
  const referenced =
    (protocol === "open_ai_chat" && items(body, "messages").some((m) => notNull(get(m, "audio")))) || (protocol === "open_ai_responses" && stated("prompt"));
  const geminiFunctionParts =
    protocol === "gemini" &&
    items(body, "contents").some((content) =>
      items(content, "parts").some((part) => {
        const response = get(part, "functionResponse");
        return response !== undefined && notNull(get(response, "parts"));
      }),
    );
  return (
    referenced ||
    geminiFunctionParts ||
    request.messages.some((m) =>
      m.content.some((block) => {
        switch (block.type) {
          case "text":
          case "reasoning":
          case "tool_use":
            return false;
          case "tool_result":
            return protocol !== "gemini" && !textOutput(block.content);
          default:
            return true;
        }
      }),
    )
  );
}

/**
 * Exact `BilledInput` for a cross-protocol translation target (`target !== request.protocol`) without constructing
 * or cloning the translated JSON body: `@gray/protocol` `encodeRequest` emits no `cache_control`, `ttl: "1h"`, or
 * `prompt_cache_options.mode: "explicit"`, so OpenAI Chat/Responses always get implicit `cacheWrite`, Anthropic gets
 * `unaskedWrite` (no modality split), and non-Anthropic targets inherit `canonicalHasMedia`.
 */
export function billedInputForTarget(target: Protocol, request: CanonicalRequest, body: Json): BilledInput {
  return {
    cacheWrite: target === "open_ai_chat" || target === "open_ai_responses",
    cacheWrite1h: false,
    media: target !== "anthropic_messages" && canonicalHasMedia(request, body),
    unaskedWrite: target === "anthropic_messages",
  };
}

/**
 * Whether this request's own body carries media (or references external content such as a stored
 * `prompt` or `item_reference`), ignoring top-level `previous_response_id` / `conversation`.
 * Returns `false` only when every block in the request is proven text-only (or Anthropic, whose
 * usage reports no modality split).
 */
export function ownBodyHasMedia(request: CanonicalRequest, body: Json): boolean {
  if (request.protocol === "anthropic_messages") return false;
  return canonicalHasMedia(request, body);
}

function notNull(v: Json | undefined): boolean {
  return v !== undefined && v !== null;
}

function items(v: Json | undefined, field: string): readonly Json[] {
  const list = get(v, field);
  return isArray(list) ? list : [];
}

/** Tool output in the shapes the text protocols give it: a string, or a list of text parts. */
function textOutput(content: Json): boolean {
  if (content === null || typeof content === "string") return true;
  if (!isArray(content)) return false;
  return content.every((item) => {
    if (typeof item === "string") return true;
    const typ = asStr(get(item, "type"));
    return typ === "text" || typ === "input_text" || typ === "output_text";
  });
}

/**
 * An OpenAI-compatible relay takes a breakpoint where Anthropic does, in its own shapes: on the
 * request, on a message or Responses input item, on the content parts it holds (and the blocks they
 * nest), and on a tool or its `function`; never inside a tool's `parameters`, a response schema or a
 * tool call's arguments.
 */
function relayBreakpoint(body: Json): boolean {
  const statedOn = (v: Json | undefined) => notNull(get(v, "cache_control"));
  return (
    statedOn(body) ||
    [...items(body, "messages"), ...items(body, "input")].some(
      (item) =>
        statedOn(item) ||
        ["content", "output"].some((held) => {
          const value = get(item, held);
          return value !== undefined && anthropicBlockBreakpoint(value);
        }),
    ) ||
    items(body, "tools").some((tool) => statedOn(tool) || statedOn(get(tool, "function")))
  );
}

/** OpenAI's own breakpoint marks a content part of a message or of a Responses input item. */
function explicitBreakpoint(body: Json): boolean {
  return ["messages", "input"].some((field) =>
    items(body, field).some((item) => {
      const content = get(item, "content");
      return isArray(content) && content.some((part) => notNull(get(part, "prompt_cache_breakpoint")));
    }),
  );
}

function explicitOnly(body: Json): boolean {
  return asStr(pointer(body, "/prompt_cache_options/mode")) === "explicit";
}
