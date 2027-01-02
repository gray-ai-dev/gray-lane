/**
 * Cross-protocol translation among OpenAI Chat, OpenAI Responses, Anthropic Messages and Gemini
 * `generateContent` (crates/gray-protocol/src/translate/mod.rs; the contract is
 * docs/design/cross-protocol-translation.md).
 *
 * A client request in protocol A is decoded into a small IR, refusing every feature that has no
 * faithful rendering, and encoded as a protocol B request. The B response (or stream) is decoded
 * back into the IR and rendered in A. Nothing here inspects trust or bills: the gateway treats the
 * B request and B response exactly like a native B call, and only then translates.
 *
 * Every function throws a `Refusal` where Rust returns `Err(Refusal)`.
 */
import { type Json, type JsonObject, isArray, isObject } from "@gray/json";
import { type Protocol, isGeneration } from "../types.ts";
import {
  type DecodeOptions,
  decodeRequest,
  hasGeminiModelFunctionResponse,
  hasResponsesV4Features,
  hasTranslationV5Features,
  hasTranslationV6Features,
  hasTranslationV7Features,
  hasTranslationV8Features,
  hasTranslationV9Features,
} from "./decode.ts";
import { type EncodeOptions, encodeRequest } from "./encode.ts";
import { type NamespacedToolName, flattenNamespacedTool } from "./ir.ts";
import { Refusal, TRANSLATION_CODES } from "./refusal.ts";
export { TRANSLATED_BODY_MAX_BYTES } from "./limits.ts";
import { type ResponseContext, decodeResponse, mintedReasoningId, renderResponse } from "./response.ts";
import { Carrier, splitId } from "./carrier.ts";

export { carrierOrigin } from "./carrier.ts";

export { applyOutputCap, usesAnthropicAdaptiveThinking } from "./encode.ts";
export { flattenNamespacedTool, type NamespacedToolName };
export { hasGeminiModelFunctionResponse, hasResponsesV4Features, hasTranslationV5Features, hasTranslationV6Features, hasTranslationV7Features, hasTranslationV8Features, hasTranslationV9Features };
export { Refusal, TRANSLATION_CODES, type TranslationCode } from "./refusal.ts";
export type { ResponseContext } from "./response.ts";
export { StreamTranslator, TRANSLATOR_CALL_BYTES, TRANSLATOR_OP_BYTES, errorFrame } from "./stream.ts";

/**
 * `tool_call_id_inner`: the id a client-visible tool call id is made from, without the data this
 * layer carries on it (a Gemini thought signature, a reasoning carrier): the id itself when it carries
 * none. The gateway stores what an id carries apart from the id, under a handle (@gray/tool-ids).
 */
export function toolCallIdInner(id: string): string {
  return splitId(id).id;
}

/**
 * `scrub_native`: takes out of a native request `body` of `protocol` what only a translation can read: the
 * continuation data a translated turn left in the client's conversation (`Carrier`), which the protocol's own
 * upstream would refuse or misread. A Responses client that a model's translated route served (the implied Responses
 * fallback, docs/design/cross-protocol-translation.md) sends that turn's reasoning back as an input `reasoning` item
 * this layer made: one whose `encrypted_content` is a carrier (`gr1.<origin>.`), or, for reasoning that came with
 * nothing to carry (a Gemini thought, which Gemini signs only on a call), one with no `encrypted_content` and the id
 * this layer minted for it (`mintedReasoningId`), which no provider stored. Neither is anything a provider issued;
 * when a later turn goes to a native Responses route, each such item is dropped, in place. Returns what was dropped,
 * as a translation reports it (`reasoning_signature`), empty when nothing was. Other protocols, and a Responses body
 * without such an item, are left as they are: a provider's own reasoning item, encrypted or a reference to one it
 * stored, is kept.
 */
export function scrubNative(protocol: Protocol, body: Json): string[] {
  if (protocol !== "open_ai_responses" || !isObject(body)) return [];
  const input = body.input;
  if (!isArray(input)) return [];
  const madeHere = (item: Json): boolean => {
    if (!isObject(item) || item.type !== "reasoning") return false;
    const encrypted = item.encrypted_content;
    if (typeof encrypted === "string") return Carrier.decode(encrypted) !== undefined;
    // serde's `as_str` reads a value that is no string as none: such an item is judged by its id.
    return typeof item.id === "string" && mintedReasoningId(item.id);
  };
  const kept = input.filter((item) => !madeHere(item));
  if (kept.length === input.length) return [];
  input.splice(0, input.length, ...kept);
  return ["reasoning_signature"];
}

/**
 * What a client-visible opaque field (`thinking.signature`, `redacted_thinking.data`, `encrypted_content`) holds of this
 * layer's (`Carrier`): `null` when it is none of it, a provider's own value; `empty` for a carrier with nothing in it, which
 * marks reasoning whose upstream issued no signature (every Chat upstream's); `state` for one that carries what its
 * upstream issued, which only a translation to that protocol can give back.
 */
export function carriedState(text: string): "empty" | "state" | null {
  const carrier = Carrier.decode(text);
  return carrier === undefined ? null : carrier.isEmpty() ? "empty" : "state";
}

/** An upstream request body and the advisory client fields it does not carry. */
export interface TranslatedRequest {
  /** Send it as `toJsonString(body)`, the bytes Rust's serde_json writes. */
  readonly body: JsonObject;
  /** Sorted, deduplicated names (the design doc's advisory list). */
  readonly dropped: readonly string[];
  /**
   * The client's output cap as the decoder read it, which `body` carries in the target's field.
   * The native parse of the client body may not see it (Gemini accepts snake_case field names),
   * so admission must take the cap from here.
   */
  readonly outputCap: bigint | undefined;
  /** A Chat client asked for the final usage chunk; see `ResponseContext.streamUsage`. */
  readonly streamUsage: boolean;
  /** Flattened upstream tool name -> client Responses `{ namespace, name }` map, when any `namespace` tools were declared. */
  readonly toolNamespaces?: ReadonlyMap<string, NamespacedToolName>;
  /** OpenAI Responses freeform `custom` tool names lowered to `{ input: string }` function tools, when any were declared. */
  readonly customTools?: ReadonlySet<string>;
}

function runTranslateRequest(
  from: Protocol,
  to: Protocol,
  body: Json,
  pathModel: string | undefined,
  stream: boolean,
  options?: DecodeOptions & EncodeOptions,
): TranslatedRequest {
  if (from === to || !isGeneration(from) || !isGeneration(to)) throw new Refusal(TRANSLATION_CODES.FEATURE, "protocol");
  const request = decodeRequest(from, body, pathModel, options);
  // A frozen translation (v2 to v7) refuses every body this answers true for while decoding, so what follows from it
  // is `gray-lane-translation-v8`'s alone, and every other request keeps v7's output.
  const v8 = hasTranslationV8Features(from, body);
  if (v8) refuseWithoutUserTurn(request);
  request.stream = stream;
  const encoded = encodeRequest(to, request, { ...options, reportSystemFolded: v8 });
  return {
    body: encoded,
    dropped: [...request.dropped].sort(),
    outputCap: request.maxTokens,
    streamUsage: request.streamUsage,
    ...(request.toolNamespaces.size === 0 ? {} : { toolNamespaces: request.toolNamespaces }),
    ...(request.customTools.size === 0 ? {} : { customTools: request.customTools }),
  };
}

/**
 * `gray-lane-translation-v8`: a request whose decoded conversation has no user turn is refused. v8 is the first to read
 * Anthropic `role: "system"` messages, which join the system prompt, so a body of only those (or of only assistant
 * turns) would reach the upstream with nothing for the model to answer.
 */
function refuseWithoutUserTurn(request: { readonly turns: readonly { readonly role: string }[] }): void {
  if (!request.turns.some((t) => t.role === "user")) throw new Refusal(TRANSLATION_CODES.INVALID, "messages");
}

/**
 * Decodes `body` as a protocol `from` request and encodes it for `to`. `pathModel` is the model
 * named by a Gemini URL. `stream` is the client's stream mode as the gateway resolved it (a Gemini
 * client states it in the URL, the others in the body); it decides the upstream stream mode.
 */
export function translateRequest(from: Protocol, to: Protocol, body: Json, pathModel: string | undefined, stream: boolean): TranslatedRequest {
  return runTranslateRequest(from, to, body, pathModel, stream);
}

/**
 * What `gray-lane-translation-v5` added, off: a frozen translation passes these so that the live defaults never reach
 * it (a Responses live `web_search`, a Messages `context_management`, a Gemini `functionResponse.parts`, a tool result
 * with images sent to Chat or Gemini).
 */
const WITHOUT_V5: DecodeOptions & EncodeOptions = Object.freeze({
  acceptLiveWebSearch: false,
  acceptMessagesContextManagement: false,
  acceptGeminiFunctionResponseParts: false,
  spillToolResultImages: false,
  geminiFunctionResponseParts: false,
});

/**
 * What `gray-lane-translation-v6` added, off: a frozen translation passes these so that live defaults never reach it
 * (standalone Anthropic `output_config.effort` without `thinking`, and `effort: "none"` on verified GPT-5.4+/5.5/5.6/6.x
 * models).
 */
const WITHOUT_V6: DecodeOptions & EncodeOptions = Object.freeze({
  acceptStandaloneAnthropicEffort: false,
  acceptGpt6ReasoningNone: false,
});

/**
 * What `gray-lane-translation-v7` added, off: a frozen translation passes these so that live defaults never reach it
 * (Responses freeform `custom` tools, Anthropic adaptive thinking on Claude 4.7+/5.x/Fable/Mythos models, legacy
 * Anthropic placeholder `max_tokens` preservation, Chat leading-system / consecutive-user merging, and folding
 * mid-turn system/developer messages into user turns).
 */
const WITHOUT_V7: DecodeOptions & EncodeOptions = Object.freeze({
  acceptResponsesCustomTools: false,
  anthropicAdaptiveThinking: false,
  anthropicLegacyThinkingPlaceholderCap: false,
  mergeChatSystemAndUser: false,
  foldMidTurnSystemToUser: false,
});

/**
 * What `gray-lane-translation-v8` added, off: a frozen translation passes these so that live defaults never reach it
 * (Anthropic Messages `thinking.display`, tool `defer_loading` / `eager_input_streaming`, `messages[].role === "system"`,
 * `tool_use.caller`, and `tool_result` `tool_reference` blocks).
 */
const WITHOUT_V8: DecodeOptions = Object.freeze({
  acceptAnthropicThinkingDisplay: false,
  acceptAnthropicToolHints: false,
  acceptAnthropicSystemMessages: false,
  acceptAnthropicToolUseCaller: false,
  acceptAnthropicToolReference: false,
});

/**
 * What `gray-lane-translation-v9` added, off: a frozen translation passes this so that the live default never reaches it
 * (Anthropic Messages `thinking.display: "updates"` and top-level `safeguards`).
 */
const WITHOUT_V9: DecodeOptions = Object.freeze({
  acceptAnthropicThinkingDisplayUpdates: false,
  acceptAnthropicSafeguards: false,
});

/**
 * `gray-lane-translation-v2`'s `translateRequest`, frozen before Responses top-level
 * `client_metadata` was accepted in `gray-lane-translation-v3`.
 */
export function translateRequestV2(from: Protocol, to: Protocol, body: Json, pathModel: string | undefined, stream: boolean): TranslatedRequest {
  return runTranslateRequest(from, to, body, pathModel, stream, {
    acceptClientMetadata: false,
    acceptGeminiModelFunctionResponse: false,
    acceptResponsesCodexTools: false,
    ...WITHOUT_V5,
    ...WITHOUT_V6,
    ...WITHOUT_V7,
    ...WITHOUT_V8,
    ...WITHOUT_V9,
  });
}

/**
 * `gray-lane-translation-v3`'s `translateRequest`, frozen before `gray-lane-translation-v4`
 * additions (Gemini `role: "model"` `functionResponse`, Responses `namespace` and offline
 * `web_search`).
 */
export function translateRequestV3(from: Protocol, to: Protocol, body: Json, pathModel: string | undefined, stream: boolean): TranslatedRequest {
  return runTranslateRequest(from, to, body, pathModel, stream, {
    acceptClientMetadata: true,
    acceptGeminiModelFunctionResponse: false,
    acceptResponsesCodexTools: false,
    ...WITHOUT_V5,
    ...WITHOUT_V6,
    ...WITHOUT_V7,
    ...WITHOUT_V8,
    ...WITHOUT_V9,
  });
}

/**
 * `gray-lane-translation-v4`'s `translateRequest`, frozen before `gray-lane-translation-v5` additions (a Responses
 * `web_search` that may search the web, a Messages `context_management`, a Gemini `functionResponse.parts`, and tool
 * result images sent to Chat or Gemini).
 */
export function translateRequestV4(from: Protocol, to: Protocol, body: Json, pathModel: string | undefined, stream: boolean): TranslatedRequest {
  return runTranslateRequest(from, to, body, pathModel, stream, {
    acceptClientMetadata: true,
    acceptGeminiModelFunctionResponse: true,
    acceptResponsesCodexTools: true,
    ...WITHOUT_V5,
    ...WITHOUT_V6,
    ...WITHOUT_V7,
    ...WITHOUT_V8,
    ...WITHOUT_V9,
  });
}

/**
 * `gray-lane-translation-v5`'s `translateRequest`, frozen before `gray-lane-translation-v6` additions (standalone
 * Anthropic `output_config.effort` without `thinking`, and `effort: "none"` on verified GPT-5.4+/5.5/5.6/6.x models).
 */
export function translateRequestV5(from: Protocol, to: Protocol, body: Json, pathModel: string | undefined, stream: boolean): TranslatedRequest {
  return runTranslateRequest(from, to, body, pathModel, stream, {
    acceptClientMetadata: true,
    acceptGeminiModelFunctionResponse: true,
    acceptResponsesCodexTools: true,
    ...WITHOUT_V6,
    ...WITHOUT_V7,
    ...WITHOUT_V8,
    ...WITHOUT_V9,
  });
}

/**
 * `gray-lane-translation-v6`'s `translateRequest`, frozen before `gray-lane-translation-v7` additions (Responses
 * freeform `custom` tools, Anthropic adaptive thinking, legacy Anthropic placeholder cap, Chat system/user merging,
 * and mid-turn system folding).
 */
export function translateRequestV6(from: Protocol, to: Protocol, body: Json, pathModel: string | undefined, stream: boolean): TranslatedRequest {
  return runTranslateRequest(from, to, body, pathModel, stream, {
    acceptClientMetadata: true,
    acceptGeminiModelFunctionResponse: true,
    acceptResponsesCodexTools: true,
    ...WITHOUT_V7,
    ...WITHOUT_V8,
    ...WITHOUT_V9,
  });
}

/**
 * `gray-lane-translation-v7`'s `translateRequest`, frozen before `gray-lane-translation-v8` additions (Anthropic
 * Messages `thinking.display`, tool `defer_loading` / `eager_input_streaming`, `messages[].role === "system"`,
 * `tool_use.caller`, and `tool_result` `tool_reference` blocks).
 */
export function translateRequestV7(from: Protocol, to: Protocol, body: Json, pathModel: string | undefined, stream: boolean): TranslatedRequest {
  return runTranslateRequest(from, to, body, pathModel, stream, {
    acceptClientMetadata: true,
    acceptGeminiModelFunctionResponse: true,
    acceptResponsesCodexTools: true,
    ...WITHOUT_V8,
    ...WITHOUT_V9,
  });
}

/**
 * `gray-lane-translation-v8`'s `translateRequest`, frozen before `gray-lane-translation-v9` added Anthropic
 * Messages `thinking.display: "updates"` and top-level `safeguards`.
 */
export function translateRequestV8(from: Protocol, to: Protocol, body: Json, pathModel: string | undefined, stream: boolean): TranslatedRequest {
  return runTranslateRequest(from, to, body, pathModel, stream, {
    acceptClientMetadata: true,
    acceptGeminiModelFunctionResponse: true,
    acceptResponsesCodexTools: true,
    ...WITHOUT_V9,
  });
}

/** Checks that a client request can be decoded at all, independently of any target: refusals that hold for every target surface before routing. */
export function checkRequest(from: Protocol, body: Json, pathModel: string | undefined): void {
  if (!isGeneration(from)) throw new Refusal(TRANSLATION_CODES.FEATURE, "protocol");
  const request = decodeRequest(from, body, pathModel);
  if (hasTranslationV8Features(from, body)) refuseWithoutUserTurn(request);
}

/**
 * Whether a request `checkRequest` accepts holds an image by link, in a message, a tool's result or an instruction. The
 * decoded form carries every image the decoders accept, and they refuse files and audio, so no other link is fetched.
 */
export function holdsRemoteImage(from: Protocol, body: Json, pathModel: string | undefined): boolean {
  return decodeRequest(from, body, pathModel).turns.some((turn) =>
    turn.parts.some((part) => (part.kind === "image" && part.image.kind === "url") || (part.kind === "result" && part.result.content.some((c) => c.kind === "image" && c.image.kind === "url"))),
  );
}

/** Translates a complete upstream response body into the client protocol. */
export function translateResponse(upstream: Protocol, client: Protocol, body: Json, ctx: ResponseContext): JsonObject {
  return renderResponse(client, upstream, decodeResponse(upstream, body, ctx), ctx);
}
