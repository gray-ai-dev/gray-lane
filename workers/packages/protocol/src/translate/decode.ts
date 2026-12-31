/**
 * Strict client request decoders (crates/gray-protocol/src/translate/decode.rs). Every top-level
 * field is either mapped into the IR, dropped as an advisory hint (recorded), or refused. Unknown
 * fields are refused: silently ignoring one could change what the model does.
 *
 * Fields are visited in serde_json's order (UTF-8 byte order of the keys, its Map being a
 * BTreeMap), so when a body has two refusable fields the same one is reported as in Rust.
 */
import { type Json, type JsonObject, asU64, get, isArray, isObject, setMember, sortedKeys, toJsonString } from "@gray/json";
import { rustTrim } from "../text.ts";
import type { Protocol } from "../types.ts";
import { Carrier, splitId } from "./carrier.ts";
import {
  type Format,
  type Image,
  type JsonNumber,
  type Part,
  type Reasoning,
  type Request,
  type ResultPart,
  type Thought,
  type Tool,
  type Turn,
  emptyRequest,
  flattenNamespacedTool,
  normalizedEffort,
  reasoningBudget,
} from "./ir.ts";
import { Refusal, TRANSLATION_CODES as code } from "./refusal.ts";
import { DEFAULT_MAX_TOKENS, MIN_THINKING_BUDGET, supportsOpenAiReasoningNoneV6Only, usesAnthropicAdaptiveThinking } from "./encode.ts";

function invalid(param: string): Refusal {
  return new Refusal(code.INVALID, param);
}

function feature(param: string): Refusal {
  return new Refusal(code.FEATURE, param);
}

/** `present`: a JSON null counts as absent. */
function present(v: Json | undefined): Json | undefined {
  return v === null ? undefined : v;
}

function obj(v: Json | undefined, param: string): JsonObject {
  if (!isObject(v)) throw invalid(param);
  return v;
}

function arr(v: Json | undefined, param: string): Json[] {
  if (!isArray(v)) throw invalid(param);
  return v;
}

function text(v: Json | undefined, param: string): string {
  if (typeof v !== "string") throw invalid(param);
  return v;
}

function number(v: Json | undefined, param: string): JsonNumber | undefined {
  const p = present(v);
  if (p === undefined) return undefined;
  if (typeof p === "bigint" || typeof p === "number") return p;
  throw invalid(param);
}

function uint(v: Json | undefined, param: string): bigint | undefined {
  const p = present(v);
  if (p === undefined) return undefined;
  const n = asU64(p);
  if (n === undefined) throw invalid(param);
  return n;
}

function boolean(v: Json | undefined, param: string): boolean | undefined {
  const p = present(v);
  if (p === undefined) return undefined;
  if (typeof p !== "boolean") throw invalid(param);
  return p;
}

function stopList(v: Json | undefined, param: string): string[] {
  const p = present(v);
  if (p === undefined) return [];
  if (typeof p === "string") return [p];
  if (isArray(p)) return p.map((s) => text(s, param));
  throw invalid(param);
}

function effortValue(v: string, param: string): Reasoning {
  if (v === "none") return { kind: "disabled" };
  const e = normalizedEffort(v);
  if (e === undefined) throw new Refusal(code.VALUE, param);
  return { kind: "effort", effort: e };
}

/** The members of an object in serde_json's order. */
function members(o: JsonObject): Array<[string, Json]> {
  return sortedKeys(o).map((k) => [k, o[k] as Json]);
}

function has(o: JsonObject, key: string): boolean {
  return Object.hasOwn(o, key);
}

/**
 * A data URL or an https URL; anything else (plain http, file ids, other schemes) is refused, so
 * no provider fetches an image in cleartext.
 */
function imageUrl(url: string, param: string): Image {
  if (url.startsWith("data:")) {
    const rest = url.slice(5);
    const comma = rest.indexOf(",");
    if (comma < 0) throw invalid(param);
    const meta = rest.slice(0, comma);
    const data = rest.slice(comma + 1);
    if (!meta.endsWith(";base64")) throw new Refusal(code.IMAGE_URL, param);
    const mediaType = meta.slice(0, meta.length - ";base64".length);
    if (!mediaType.startsWith("image/")) throw new Refusal(code.IMAGE_URL, param);
    return { kind: "data", mediaType, data };
  }
  if (url.startsWith("https://")) return { kind: "url", url };
  throw new Refusal(code.IMAGE_URL, param);
}

function detail(v: Json | undefined, req: Request): void {
  const d = present(v);
  if (d !== undefined && d !== "auto") req.dropped.add("image_detail");
}

export interface DecodeOptions {
  /**
   * Accept top-level `client_metadata` on Responses requests (`gray-lane-translation-v3` and later).
   * `false` keeps `gray-lane-translation-v2` frozen so it continues to refuse `client_metadata`.
   */
  readonly acceptClientMetadata?: boolean;
  /**
   * Accept Gemini `contents[]` turns whose `role` is `"model"` when every part is a
   * `functionResponse` (`gray-lane-translation-v4`, live). `false` keeps `gray-lane-translation-v2`
   * and `gray-lane-translation-v3` frozen so they continue to refuse `functionResponse` under `"model"`.
   */
  readonly acceptGeminiModelFunctionResponse?: boolean;
  /**
   * Accept OpenAI Responses `namespace` tool groups, `defer_loading: false`, `function_call` /
   * `tool_choice` `namespace` fields, and offline `web_search` (`external_web_access: false`,
   * dropped as `web_search`) (`gray-lane-translation-v4` and later). `false` keeps `v2` and `v3` frozen.
   */
  readonly acceptResponsesCodexTools?: boolean;
  /**
   * Accept an OpenAI Responses `web_search` tool whose `external_web_access` is `true` or not stated, dropped as
   * `web_search` like the offline one (`gray-lane-translation-v5`, live). The model on the other API cannot search, so
   * the tool is taken out and named. `false` keeps `v2` to `v4` frozen, refusing it as a built-in tool.
   */
  readonly acceptLiveWebSearch?: boolean;
  /**
   * Accept an Anthropic Messages top-level `context_management` that is not null, dropped as `context_management`
   * (`gray-lane-translation-v5`, live): no other API edits the context on the server. `false` keeps `v2` to `v4`
   * frozen, refusing it as an unsupported field.
   */
  readonly acceptMessagesContextManagement?: boolean;
  /**
   * Accept `parts` on a Gemini `functionResponse` (`gray-lane-translation-v5`, live): inline images
   * (`inlineData` with an `image/*` type) become images of the tool result, after its text. `false` keeps `v2` to `v4`
   * frozen, refusing any `parts` member.
   */
  readonly acceptGeminiFunctionResponseParts?: boolean;
  /**
   * Honor Anthropic Messages `output_config.effort` when `thinking` is omitted (`gray-lane-translation-v6`, live),
   * while preserving explicit `thinking: { type: "disabled" }` / `thinking: { type: "enabled" }` precedence.
   * `false` keeps `v2` to `v5` frozen, dropping `effort` whenever `thinking.type !== "adaptive"`.
   */
  readonly acceptStandaloneAnthropicEffort?: boolean;
  /**
   * Accept OpenAI Responses freeform `custom` tools (`tools[].type === "custom"`,
   * `tool_choice: { type: "custom", name }`, and `input[]` `custom_tool_call` / `custom_tool_call_output`),
   * lowering them to `{ input: string }` function tools (`gray-lane-translation-v7`, live).
   * `false` keeps `v2` to `v6` frozen, refusing them as built-in tools.
   */
  readonly acceptResponsesCustomTools?: boolean;
  /**
   * Accept Anthropic Messages `thinking.display` (`"summarized"` / `"omitted"` / null), dropping non-null values as
   * `thinking_display` (`gray-lane-translation-v8`, live). `false` keeps `v2` to `v7` frozen.
   */
  readonly acceptAnthropicThinkingDisplay?: boolean;
  /**
   * Accept Anthropic Messages `thinking.display: "updates"` (interactive Claude Code 2.1.x), dropping it as
   * `thinking_display` (`gray-lane-translation-v9`, live). `false` keeps `v2` to `v8` frozen (`v8` refuses `"updates"`
   * with `translation_unsupported_value`; `v2` to `v7` refuse `thinking.display` with `translation_unsupported_feature`).
   */
  readonly acceptAnthropicThinkingDisplayUpdates?: boolean;
  /**
   * Accept Anthropic Messages top-level `safeguards` whose every entry is `{ type: "dangerous_tool_use",
   * classifier_context: {...} }` (Claude Code's auto mode asking Anthropic's API to review tool calls), dropping it whole
   * as `safeguards` (`gray-lane-translation-v9`, live). Another entry type or member stays refused. `false` keeps `v2` to
   * `v8` frozen, refusing `safeguards` with `translation_unsupported_feature`.
   */
  readonly acceptAnthropicSafeguards?: boolean;
  /**
   * Accept Anthropic Messages function-tool hints `defer_loading` and `eager_input_streaming` (`boolean | null`),
   * withholding unloaded `defer_loading: true` tools not referenced in history (`tool_reference` / `tool_use` / named
   * `tool_choice`) and dropping `defer_loading` / `eager_input_streaming` (`gray-lane-translation-v8`, live).
   * `false` keeps `v2` to `v7` frozen.
   */
  readonly acceptAnthropicToolHints?: boolean;
  /**
   * Accept Anthropic Messages `messages[].role === "system"` (leading or mid-conversation, string or text-block array)
   * (`gray-lane-translation-v8`, live). `false` keeps `v2` to `v7` frozen.
   */
  readonly acceptAnthropicSystemMessages?: boolean;
  /**
   * Accept Anthropic Messages `tool_use.caller` (`null` or `{ type: "direct" }`) echoed from earlier Anthropic turns
   * (`gray-lane-translation-v8`, live). `false` keeps `v2` to `v7` frozen.
   */
  readonly acceptAnthropicToolUseCaller?: boolean;
  /**
   * Accept Anthropic Messages `tool_reference` blocks inside `tool_result.content[]`, lowering them to text and
   * dropping `tool_reference` (`gray-lane-translation-v8`, live). `false` keeps `v2` to `v7` frozen.
   */
  readonly acceptAnthropicToolReference?: boolean;
}

const RESPONSES_WEB_SEARCH_KEYS: readonly string[] = [
  "type",
  "external_web_access",
  "filters",
  "search_context_size",
  "user_location",
];

function isOfflineResponsesWebSearch(t: JsonObject): boolean {
  return get(t, "type") === "web_search" && get(t, "external_web_access") === false;
}

/** A Responses `web_search` tool that may search the web: `external_web_access` is `true`, null or absent. */
function isLiveResponsesWebSearch(t: JsonObject): boolean {
  if (get(t, "type") !== "web_search") return false;
  const access = present(get(t, "external_web_access"));
  return access === undefined || access === true;
}

/**
 * Whether an OpenAI Responses client request body uses `gray-lane-translation-v4` features
 * (`namespace` tool groups, offline `web_search` with `external_web_access: false`, function
 * `defer_loading: false`, or `namespace` on `tool_choice` / `input[].function_call`).
 */
export function hasResponsesV4Features(body: Json): boolean {
  if (!isObject(body)) return false;
  const tools = get(body, "tools");
  if (isArray(tools)) {
    for (const item of tools) {
      if (!isObject(item)) continue;
      const typ = get(item, "type");
      if (typ === "namespace") return true;
      if (isOfflineResponsesWebSearch(item)) return true;
      if (typ === "function" && get(item, "defer_loading") === false) return true;
    }
  }
  const choice = get(body, "tool_choice");
  if (isObject(choice) && get(choice, "type") === "function" && present(get(choice, "namespace")) !== undefined) {
    return true;
  }
  const input = get(body, "input");
  if (isArray(input)) {
    for (const item of input) {
      if (isObject(item) && get(item, "type") === "function_call" && present(get(item, "namespace")) !== undefined) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Whether a Gemini `contents[]` item's `parts` array is non-empty and holds exclusively
 * `functionResponse` (or snake_case `function_response`) parts with no other part fields.
 */
function isGeminiFunctionResponseOnlyParts(rawParts: readonly Json[]): boolean {
  if (rawParts.length === 0) return false;
  for (const partValue of rawParts) {
    if (!isObject(partValue)) return false;
    let sawFunctionResponse = false;
    for (const [k] of members(partValue)) {
      if (camel(k) === "functionResponse") sawFunctionResponse = true;
      else return false;
    }
    if (!sawFunctionResponse) return false;
  }
  return true;
}

/**
 * Whether a Gemini client request body carries at least one `role: "model"` content whose parts are
 * exclusively `functionResponse` (requiring `gray-lane-translation-v4`).
 */
export function hasGeminiModelFunctionResponse(body: Json): boolean {
  if (!isObject(body)) return false;
  const contents = get(body, "contents");
  if (!isArray(contents)) return false;
  for (const entry of contents) {
    if (!isObject(entry)) continue;
    if (get(entry, "role") !== "model") continue;
    const parts = get(entry, "parts");
    if (isArray(parts) && isGeminiFunctionResponseOnlyParts(parts)) return true;
  }
  return false;
}

/**
 * The `functionResponse` of a Gemini part (either spelling) as the decoder reads it, or undefined: a part that also
 * carries `text` or a `functionCall` is read as that, and its `functionResponse` is not looked at.
 */
function geminiFunctionResponseOf(part: Json): Json | undefined {
  if (!isObject(part)) return undefined;
  const names = Object.keys(part).map(camel);
  if (names.includes("text") || names.includes("functionCall")) return undefined;
  return get(part, "functionResponse") ?? get(part, "function_response");
}

/**
 * Whether a request needs `gray-lane-translation-v5`, the lowest translation that writes it: v2 to v4 refuse every
 * request this answers true for (and v5 writes the same bytes as v4 for every other one). True when
 * - `from` is OpenAI Responses and a `tools` entry is a `web_search` that may search the web (`external_web_access`
 *   `true`, null or absent);
 * - `from` is Anthropic Messages and top-level `context_management` is present and not null (null was always read as
 *   absent);
 * - `from` is Gemini and a `functionResponse` the decoder reads has a `parts` member, of any value (v2 to v4 refuse the
 *   member itself);
 * - `to` is OpenAI Chat or Gemini and a tool result carries an image: a Responses `function_call_output` whose
 *   `output` lists an `input_image`, or an Anthropic `tool_result` whose `content` lists an `image` (a Chat tool message
 *   carries text only, and a Gemini one images only through `parts`, above). v2 to v4 refuse those on the way out;
 *   to Messages and Responses they always went, so those stay on the version that already writes them.
 * Reads the body as the decoder does; a body the decoder refuses is never signed, whatever this answers.
 */
export function hasTranslationV5Features(from: Protocol, to: Protocol, body: Json): boolean {
  if (!isObject(body)) return false;
  switch (from) {
    case "open_ai_responses": {
      const tools = get(body, "tools");
      if (isArray(tools) && tools.some((t) => isObject(t) && isLiveResponsesWebSearch(t))) return true;
      if (to !== "open_ai_chat" && to !== "gemini") return false;
      const input = get(body, "input");
      return (
        isArray(input) &&
        input.some((item) => {
          if (!isObject(item) || get(item, "type") !== "function_call_output") return false;
          const output = get(item, "output");
          return isArray(output) && output.some((c) => isObject(c) && get(c, "type") === "input_image");
        })
      );
    }
    case "anthropic_messages": {
      if (present(get(body, "context_management")) !== undefined) return true;
      if (to !== "open_ai_chat" && to !== "gemini") return false;
      const messages = get(body, "messages");
      return (
        isArray(messages) &&
        messages.some((m) => {
          const content = isObject(m) ? get(m, "content") : undefined;
          return (
            isArray(content) &&
            content.some((b) => {
              if (!isObject(b) || get(b, "type") !== "tool_result") return false;
              const c = get(b, "content");
              return isArray(c) && c.some((x) => isObject(x) && get(x, "type") === "image");
            })
          );
        })
      );
    }
    case "gemini": {
      const contents = get(body, "contents");
      return (
        isArray(contents) &&
        contents.some((entry) => {
          const parts = isObject(entry) ? get(entry, "parts") : undefined;
          return (
            isArray(parts) &&
            parts.some((part) => {
              const response = geminiFunctionResponseOf(part);
              return isObject(response) && has(response, "parts");
            })
          );
        })
      );
    }
    default:
      return false;
  }
}

function requestsDisabledReasoning(from: Protocol, body: JsonObject): boolean {
  switch (from) {
    case "open_ai_chat":
      return get(body, "reasoning_effort") === "none";
    case "open_ai_responses": {
      const r = present(get(body, "reasoning"));
      return isObject(r) && get(r, "effort") === "none";
    }
    case "anthropic_messages": {
      const t = present(get(body, "thinking"));
      if (!isObject(t)) return false;
      const typ = get(t, "type");
      if (typ === "disabled") return true;
      if (typ === "adaptive") {
        const oc = present(get(body, "output_config"));
        return isObject(oc) && get(oc, "effort") === "none";
      }
      return false;
    }
    case "gemini": {
      const gen = present(get(body, "generationConfig") ?? get(body, "generation_config"));
      if (!isObject(gen)) return false;
      const tc = present(get(gen, "thinkingConfig") ?? get(gen, "thinking_config"));
      if (!isObject(tc)) return false;
      const level = present(get(tc, "thinkingLevel") ?? get(tc, "thinking_level"));
      if (typeof level === "string") return level.toLowerCase() === "none";
      const budget = present(get(tc, "thinkingBudget") ?? get(tc, "thinking_budget"));
      return budget === 0 || budget === 0n;
    }
    default:
      return false;
  }
}

/**
 * Whether a request needs `gray-lane-translation-v6`, the lowest translation that writes it: v2 to v5 either drop or
 * write different bytes for every request this answers true for, and v6 writes the same bytes as v5 for every other one.
 * True when:
 * - `from` is Anthropic Messages, `thinking` is omitted (or null), and `output_config.effort` is present and non-null
 *   (v2..v5 dropped `effort`; v6 decodes it into `req.reasoning`);
 * - `to` is OpenAI Chat or Responses, the model is a verified non-mandatory GPT-5.4+/5.5/5.6/6.x model that accepts
 *   `effort: "none"` (`supportsOpenAiReasoningNoneV6Only`), and the request asks for disabled reasoning (v2..v5 dropped
 *   `reasoning`; v6 emits `"none"`).
 */
export function hasTranslationV6Features(from: Protocol, to: Protocol, body: Json, pathModel?: string): boolean {
  if (!isObject(body)) return false;
  if (from === "anthropic_messages" && present(get(body, "thinking")) === undefined) {
    const oc = present(get(body, "output_config"));
    if (isObject(oc) && present(get(oc, "effort")) !== undefined) return true;
  }
  if (to === "open_ai_chat" || to === "open_ai_responses") {
    const rawModel = present(get(body, "model"));
    const model = typeof rawModel === "string" ? rawModel : pathModel;
    if (model !== undefined && supportsOpenAiReasoningNoneV6Only(model) && requestsDisabledReasoning(from, body)) {
      return true;
    }
  }
  return false;
}

function hasResponsesCustomToolFeatures(body: JsonObject): boolean {
  const tools = get(body, "tools");
  if (isArray(tools) && tools.some((t) => isObject(t) && get(t, "type") === "custom")) return true;
  const choice = get(body, "tool_choice");
  if (isObject(choice) && get(choice, "type") === "custom") return true;
  const input = get(body, "input");
  if (
    isArray(input) &&
    input.some((item) => {
      if (!isObject(item)) return false;
      const typ = get(item, "type");
      return typ === "custom_tool_call" || typ === "custom_tool_call_output";
    })
  ) {
    return true;
  }
  return false;
}

function decodedReasoningForV7(from: Protocol, body: JsonObject): Reasoning | undefined {
  switch (from) {
    case "open_ai_chat": {
      const r = present(get(body, "reasoning_effort"));
      if (typeof r !== "string") return undefined;
      if (r === "none") return { kind: "disabled" };
      const e = normalizedEffort(r);
      return e === undefined ? undefined : { kind: "effort", effort: e };
    }
    case "open_ai_responses": {
      const r = present(get(body, "reasoning"));
      if (!isObject(r)) return undefined;
      const e = present(get(r, "effort"));
      if (typeof e !== "string") return undefined;
      if (e === "none") return { kind: "disabled" };
      const norm = normalizedEffort(e);
      return norm === undefined ? undefined : { kind: "effort", effort: norm };
    }
    case "gemini": {
      const gen = present(get(body, "generationConfig") ?? get(body, "generation_config"));
      if (!isObject(gen)) return undefined;
      const tc = present(get(gen, "thinkingConfig") ?? get(gen, "thinking_config"));
      if (!isObject(tc)) return undefined;
      // Sorted key order in `geminiGeneration` processes `thinkingBudget` before `thinkingLevel`, so `thinkingLevel` wins.
      const level = present(get(tc, "thinkingLevel") ?? get(tc, "thinking_level"));
      if (typeof level === "string") {
        const lower = level.toLowerCase();
        if (lower === "none") return { kind: "disabled" };
        const norm = normalizedEffort(lower);
        return norm === undefined ? undefined : { kind: "effort", effort: norm };
      }
      const budget = present(get(tc, "thinkingBudget") ?? get(tc, "thinking_budget"));
      const n = typeof budget === "bigint" ? budget : typeof budget === "number" && Number.isInteger(budget) ? BigInt(budget) : undefined;
      if (n === undefined) return undefined;
      if (n === 0n) return { kind: "disabled" };
      if (n === -1n) return { kind: "effort", effort: "medium" };
      return n > 0n ? { kind: "budget", budget: n } : undefined;
    }
    default:
      return undefined;
  }
}

function clientOmittedOutputCap(from: Protocol, body: JsonObject): boolean {
  switch (from) {
    case "open_ai_chat":
      return present(get(body, "max_tokens")) === undefined && present(get(body, "max_completion_tokens")) === undefined;
    case "open_ai_responses":
      return present(get(body, "max_output_tokens")) === undefined;
    case "gemini": {
      const gen = present(get(body, "generationConfig") ?? get(body, "generation_config"));
      if (!isObject(gen)) return true;
      return present(get(gen, "maxOutputTokens") ?? get(gen, "max_output_tokens")) === undefined;
    }
    default:
      return false;
  }
}

function hasMidTurnSystem(from: Protocol, body: JsonObject): boolean {
  if (from === "open_ai_responses") {
    const input = present(get(body, "input"));
    if (!isArray(input)) return false;
    let leading = true;
    for (const value of input) {
      if (!isObject(value)) continue;
      const typ = typeof get(value, "type") === "string" ? (get(value, "type") as string) : "message";
      if (typ === "message") {
        const r = get(value, "role");
        if (r === "system" || r === "developer") {
          if (!leading) return true;
          continue;
        }
      }
      leading = false;
    }
    return false;
  }
  if (from === "open_ai_chat") {
    const messages = present(get(body, "messages"));
    if (!isArray(messages)) return false;
    let leading = true;
    for (const value of messages) {
      if (!isObject(value)) continue;
      const r = get(value, "role");
      if (r === "system" || r === "developer") {
        if (!leading) return true;
        continue;
      }
      leading = false;
    }
    return false;
  }
  return false;
}

function needsChatSystemOrUserMerge(from: Protocol, body: JsonObject): boolean {
  switch (from) {
    case "open_ai_responses": {
      let leadingSystemCount = present(get(body, "instructions")) !== undefined ? 1 : 0;
      const input = present(get(body, "input"));
      if (!isArray(input)) return leadingSystemCount > 1;
      let leading = true;
      let prevChatRole: "user" | "assistant" | "tool" | undefined;
      for (const value of input) {
        if (!isObject(value)) continue;
        const typ = typeof get(value, "type") === "string" ? (get(value, "type") as string) : "message";
        if (typ === "message") {
          const r = get(value, "role");
          if (r === "system" || r === "developer") {
            if (!leading) return true;
            const c = present(get(value, "content"));
            leadingSystemCount += typeof c === "string" ? 1 : isArray(c) ? c.length : 0;
            if (leadingSystemCount > 1) return true;
            continue;
          }
          leading = false;
          if (r === "user") {
            const c = present(get(value, "content"));
            const nonEmpty = typeof c === "string" || (isArray(c) && c.length > 0);
            if (nonEmpty) {
              if (prevChatRole === "user") return true;
              prevChatRole = "user";
            }
          } else if (r === "assistant") {
            prevChatRole = "assistant";
          }
        } else if (typ === "function_call" || typ === "custom_tool_call" || typ === "reasoning") {
          leading = false;
          prevChatRole = "assistant";
        } else if (typ === "function_call_output" || typ === "custom_tool_call_output") {
          leading = false;
          prevChatRole = "tool";
          const output = get(value, "output");
          if (isArray(output) && output.some((c) => isObject(c) && get(c, "type") === "input_image")) {
            prevChatRole = "user";
          }
        } else {
          leading = false;
        }
      }
      return leadingSystemCount > 1;
    }
    case "anthropic_messages": {
      const sys = present(get(body, "system"));
      if (isArray(sys) && sys.length > 1) return true;
      const messages = present(get(body, "messages"));
      if (!isArray(messages)) return false;
      let prevChatRole: "user" | "assistant" | "tool" | undefined;
      for (const m of messages) {
        if (!isObject(m)) continue;
        const r = get(m, "role");
        if (r === "assistant") {
          prevChatRole = "assistant";
        } else if (r === "user") {
          const content = get(m, "content");
          if (typeof content === "string") {
            if (prevChatRole === "user") return true;
            prevChatRole = "user";
          } else if (isArray(content)) {
            let hasResult = false;
            let hasSpilledImage = false;
            let hasDirectPart = false;
            for (const b of content) {
              if (!isObject(b)) continue;
              const bt = get(b, "type");
              if (bt === "tool_result") {
                hasResult = true;
                const c = get(b, "content");
                if (isArray(c) && c.some((x) => isObject(x) && get(x, "type") === "image")) hasSpilledImage = true;
              } else if (bt === "text" || bt === "image") {
                hasDirectPart = true;
              }
            }
            if (hasResult) prevChatRole = "tool";
            if (hasSpilledImage) {
              if (prevChatRole === "user") return true;
              prevChatRole = "user";
            }
            if (hasDirectPart) {
              if (prevChatRole === "user") return true;
              prevChatRole = "user";
            }
          }
        }
      }
      return false;
    }
    case "gemini": {
      const sys = present(get(body, "systemInstruction") ?? get(body, "system_instruction"));
      if (isObject(sys)) {
        const parts = present(get(sys, "parts"));
        if (isArray(parts) && parts.length > 1) return true;
      }
      const contents = present(get(body, "contents"));
      if (!isArray(contents)) return false;
      let prevChatRole: "user" | "assistant" | "tool" | undefined;
      for (const entry of contents) {
        if (!isObject(entry)) continue;
        const r = typeof get(entry, "role") === "string" ? (get(entry, "role") as string) : "user";
        const rawParts = get(entry, "parts");
        const isAssistant = r === "model" && !(isArray(rawParts) && isGeminiFunctionResponseOnlyParts(rawParts));
        if (isAssistant) {
          prevChatRole = "assistant";
        } else if (isArray(rawParts)) {
          let hasResult = false;
          let hasSpilledImage = false;
          let hasDirectPart = false;
          for (const part of rawParts) {
            if (!isObject(part)) continue;
            const fr = geminiFunctionResponseOf(part);
            if (fr !== undefined) {
              hasResult = true;
              if (isObject(fr)) {
                const frParts = present(get(fr, "parts"));
                if (isArray(frParts) && frParts.length > 0) hasSpilledImage = true;
              }
            } else if (has(part, "text") || has(part, "inlineData") || has(part, "inline_data")) {
              hasDirectPart = true;
            }
          }
          if (hasResult) prevChatRole = "tool";
          if (hasSpilledImage) {
            if (prevChatRole === "user") return true;
            prevChatRole = "user";
          }
          if (hasDirectPart) {
            if (prevChatRole === "user") return true;
            prevChatRole = "user";
          }
        }
      }
      return false;
    }
    default:
      return false;
  }
}

/**
 * Whether a request needs `gray-lane-translation-v7`, the lowest translation that writes it: v2 to v6 either refuse
 * or write different bytes for every request this answers true for, and v7 writes the same bytes as v6 for every
 * other one. True when:
 * 1. `from === "open_ai_responses"` with a `custom` tool in `tools[]`, `tool_choice: { type: "custom", ... }`, or
 *    `custom_tool_call` / `custom_tool_call_output` in `input[]`;
 * 2. `to === "anthropic_messages"`, the model uses adaptive thinking (`usesAnthropicAdaptiveThinking`), and
 *    non-disabled reasoning is requested;
 * 3. `to === "anthropic_messages"`, the model uses legacy `budget_tokens`, the client omitted an output cap,
 *    `outputCap` (if written) is above `DEFAULT_MAX_TOKENS` (4096), and the decoded reasoning budget is `>= 4096`;
 * 4. `to === "open_ai_chat"` with more than one leading system segment, any mid-turn system/developer turn, or
 *    consecutive user messages (including a spilled tool-result image beside user content);
 * 5. `(to === "anthropic_messages" || to === "gemini")` with any mid-turn system/developer turn.
 */
export function hasTranslationV7Features(
  from: Protocol,
  to: Protocol,
  body: Json,
  pathModel?: string,
  outputCap?: bigint,
): boolean {
  if (!isObject(body)) return false;
  if (from === "open_ai_responses" && hasResponsesCustomToolFeatures(body)) return true;
  if (to === "anthropic_messages") {
    const rawModel = present(get(body, "model"));
    const effectiveModel = typeof rawModel === "string" ? rawModel : pathModel;
    const reasoning = decodedReasoningForV7(from, body);
    if (reasoning !== undefined && reasoning.kind !== "disabled") {
      if (effectiveModel !== undefined && usesAnthropicAdaptiveThinking(effectiveModel)) return true;
      if (
        clientOmittedOutputCap(from, body) &&
        (outputCap === undefined || outputCap > DEFAULT_MAX_TOKENS) &&
        (reasoningBudget(reasoning) ?? MIN_THINKING_BUDGET) >= DEFAULT_MAX_TOKENS
      ) {
        return true;
      }
    }
    if (hasMidTurnSystem(from, body)) return true;
  } else if (to === "open_ai_chat") {
    if (needsChatSystemOrUserMerge(from, body)) return true;
  } else if (to === "gemini") {
    if (hasMidTurnSystem(from, body)) return true;
  }
  return false;
}

/**
 * Whether a request needs `gray-lane-translation-v8`, the lowest translation that writes it: v2 to v7 refuse every
 * request this answers true for, and v8 writes the same bytes as v7 for every other one. True when `from` is
 * `anthropic_messages` and the body uses any Claude Code 2.1.x Messages extension:
 * 1. `thinking.display` (any value, including null: v2..v7 refuse any key on `thinking` beyond `type`/`budget_tokens`);
 * 2. `tools[].defer_loading` or `tools[].eager_input_streaming` on a function/custom tool (v2..v7 refuse both keys);
 * 3. `messages[].role === "system"` (leading or mid-conversation: v2..v7 refuse `role: "system"`);
 * 4. `messages[].content[].caller` on an assistant `tool_use` block (v2..v7 refuse `caller`);
 * 5. `tool_reference` blocks inside a user `tool_result.content[]` array (v2..v7 refuse `tool_reference`).
 */
export function hasTranslationV8Features(from: Protocol, body: Json): boolean {
  if (from !== "anthropic_messages" || !isObject(body)) return false;
  const thinking = present(get(body, "thinking"));
  if (isObject(thinking) && has(thinking, "display")) return true;
  const tools = present(get(body, "tools"));
  if (isArray(tools)) {
    for (const item of tools) {
      if (!isObject(item)) continue;
      const typ = get(item, "type");
      if ((typeof typ === "string" && typ !== "custom") || (typ !== undefined && !has(item, "input_schema"))) continue;
      if (has(item, "defer_loading") || has(item, "eager_input_streaming")) return true;
    }
  }
  const messages = present(get(body, "messages"));
  if (isArray(messages)) {
    for (const m of messages) {
      if (!isObject(m)) continue;
      const role = get(m, "role");
      if (role === "system") return true;
      const content = get(m, "content");
      if (!isArray(content)) continue;
      for (const block of content) {
        if (!isObject(block)) continue;
        const bType = get(block, "type");
        if (role === "assistant" && bType === "tool_use" && has(block, "caller")) return true;
        if (role === "user" && bType === "tool_result") {
          const rc = get(block, "content");
          if (isArray(rc) && rc.some((sub) => isObject(sub) && get(sub, "type") === "tool_reference")) return true;
        }
      }
    }
  }
  return false;
}

/**
 * Whether a request needs `gray-lane-translation-v9`, the lowest translation that writes it: v2 to v8 refuse every
 * request this answers true for, and v9 writes the same bytes as v8 for every other one. True when `from` is
 * `anthropic_messages` and top-level `thinking.display` is `"updates"` (v8 refuses `"updates"` with
 * `translation_unsupported_value`; v2..v7 refuse any `thinking.display` key with `translation_unsupported_feature`), or
 * a top-level `safeguards` is present (v2..v8 refuse it with `translation_unsupported_feature`).
 */
export function hasTranslationV9Features(from: Protocol, body: Json): boolean {
  if (from !== "anthropic_messages" || !isObject(body)) return false;
  if (present(get(body, "safeguards")) !== undefined) return true;
  const thinking = present(get(body, "thinking"));
  return isObject(thinking) && get(thinking, "display") === "updates";
}

/** `request`: decodes a client request of `protocol` into the IR, or throws a Refusal. */
export function decodeRequest(protocol: Protocol, body: Json, pathModel: string | undefined, options?: DecodeOptions): Request {
  const o = obj(body, "body");
  let model: string;
  const m = present(get(o, "model"));
  if (m !== undefined) {
    model = text(m, "model");
  } else {
    if (pathModel === undefined) throw invalid("model");
    model = pathModel;
  }
  if (rustTrim(model) === "") throw invalid("model");
  const req = emptyRequest(model);
  switch (protocol) {
    case "open_ai_chat":
      chat(o, req);
      break;
    case "open_ai_responses":
      responses(
        o,
        req,
        options?.acceptClientMetadata ?? true,
        options?.acceptResponsesCodexTools ?? true,
        options?.acceptLiveWebSearch ?? true,
        options?.acceptResponsesCustomTools ?? true,
      );
      break;
    case "anthropic_messages":
      anthropic(o, req, options?.acceptMessagesContextManagement ?? true, options?.acceptStandaloneAnthropicEffort ?? true, {
        thinkingDisplay: options?.acceptAnthropicThinkingDisplay ?? true,
        thinkingDisplayUpdates: options?.acceptAnthropicThinkingDisplayUpdates ?? true,
        safeguards: options?.acceptAnthropicSafeguards ?? true,
        toolHints: options?.acceptAnthropicToolHints ?? true,
        systemMessages: options?.acceptAnthropicSystemMessages ?? true,
        toolUseCaller: options?.acceptAnthropicToolUseCaller ?? true,
        toolReference: options?.acceptAnthropicToolReference ?? true,
      });
      break;
    case "gemini":
      gemini(o, req, options?.acceptGeminiModelFunctionResponse ?? true, options?.acceptGeminiFunctionResponseParts ?? true);
      break;
    default:
      throw feature("protocol");
  }
  resolveNames(req.turns);
  return req;
}

/** Gemini answers a call by name: give each result the name of its call. */
function resolveNames(turns: Turn[]): void {
  const names = new Map<string, string>();
  for (const turn of turns) {
    for (const part of turn.parts) {
      if (part.kind === "call") names.set(part.call.id, part.call.name);
      else if (part.kind === "result" && part.result.name === undefined) part.result.name = names.get(part.result.id);
    }
  }
}

function functionTool(f: JsonObject, param: string): Tool {
  for (const key of sortedKeys(f)) {
    if (present(get(f, key)) === undefined) continue;
    if (!["name", "description", "parameters", "strict"].includes(key)) throw feature(`${param}.${key}`);
  }
  const name = text(get(f, "name"), `${param}.name`);
  if (name.length === 0) throw invalid(`${param}.name`);
  const d = present(get(f, "description"));
  const description = d === undefined ? undefined : text(d, `${param}.description`);
  const parameters = present(get(f, "parameters")) ?? { type: "object" };
  const strict = boolean(get(f, "strict"), `${param}.strict`);
  return { name, description, parameters, strict };
}

function jsonSchemaFormat(f: JsonObject, param: string, allowedKeys: readonly string[]): Format {
  for (const key of sortedKeys(f)) {
    if (present(get(f, key)) === undefined) continue;
    if (!allowedKeys.includes(key)) throw feature(`${param}.${key}`);
  }
  const schema = present(get(f, "schema"));
  if (schema === undefined) throw invalid(`${param}.schema`);
  const n = present(get(f, "name"));
  const name = n === undefined ? "output" : text(n, `${param}.name`);
  const strict = boolean(get(f, "strict"), `${param}.strict`);
  const d = present(get(f, "description"));
  return { kind: "json_schema", name, schema, strict, description: typeof d === "string" ? d : undefined };
}

// ------------------------------------------------------------------------------------- Chat ----

function chat(o: JsonObject, req: Request): void {
  for (const [k, value] of members(o)) {
    const v = present(value);
    switch (k) {
      case "model":
      case "messages":
      case "user":
      case "safety_identifier":
      case "metadata":
        break;
      case "stream":
        req.stream = boolean(v, k) ?? false;
        break;
      case "stream_options":
        if (v !== undefined) {
          const options = obj(v, k);
          if (Object.keys(options).some((key) => key !== "include_usage")) req.dropped.add("stream_options");
          req.streamUsage = boolean(get(options, "include_usage"), "stream_options.include_usage") ?? false;
        }
        break;
      case "max_tokens":
      case "max_completion_tokens": {
        const n = uint(v, k);
        if (n !== undefined) {
          if (req.maxTokens !== undefined) throw invalid(k);
          req.maxTokens = n;
        }
        break;
      }
      case "temperature":
        req.temperature = number(v, k);
        break;
      case "top_p":
        req.topP = number(v, k);
        break;
      case "seed":
        req.seed = number(v, k);
        break;
      case "presence_penalty":
        req.presencePenalty = number(v, k);
        break;
      case "frequency_penalty":
        req.frequencyPenalty = number(v, k);
        break;
      case "stop":
        req.stop = stopList(v, k);
        break;
      case "n": {
        const n = uint(v, k);
        if (n !== undefined && n !== 1n) throw new Refusal(code.CANDIDATES, k);
        break;
      }
      case "logprobs":
        if (boolean(v, k) === true) throw new Refusal(code.LOGPROBS, k);
        break;
      case "top_logprobs":
        if (v !== undefined) throw new Refusal(code.LOGPROBS, k);
        break;
      case "tools":
        if (v !== undefined) {
          arr(v, k).forEach((item, i) => {
            const param = `tools[${i}]`;
            const t = obj(item, param);
            const typ = get(t, "type");
            if (typeof typ !== "string") throw invalid(`${param}.type`);
            if (typ !== "function") throw new Refusal(code.BUILTIN_TOOL, param);
            if (Object.keys(t).some((key) => key !== "type" && key !== "function")) throw feature(param);
            const fn = get(t, "function");
            if (fn === undefined) throw invalid(`${param}.function`);
            req.tools.push(functionTool(obj(fn, param), `${param}.function`));
          });
        }
        break;
      case "tool_choice":
        if (v === undefined) {
          req.toolChoice = undefined;
        } else if (typeof v === "string") {
          if (v === "auto") req.toolChoice = { kind: "auto" };
          else if (v === "none") req.toolChoice = { kind: "none" };
          else if (v === "required") req.toolChoice = { kind: "required" };
          else throw new Refusal(code.VALUE, k);
        } else if (isObject(v)) {
          const typ = get(v, "type");
          if (typ === "function") {
            for (const key of sortedKeys(v)) {
              if (present(get(v, key)) === undefined) continue;
              if (key !== "type" && key !== "function") throw feature(`${k}.${key}`);
            }
            const fn = obj(get(v, "function"), k);
            for (const key of sortedKeys(fn)) {
              if (present(get(fn, key)) === undefined) continue;
              if (key !== "name") throw feature(`${k}.function.${key}`);
            }
            req.toolChoice = { kind: "named", name: text(get(fn, "name"), k) };
          } else if (typ === "custom") {
            throw new Refusal(code.BUILTIN_TOOL, k);
          } else {
            throw feature(k);
          }
        } else {
          throw invalid(k);
        }
        break;
      case "parallel_tool_calls":
        req.parallelToolCalls = boolean(v, k);
        break;
      case "response_format":
        if (v === undefined) {
          req.format = undefined;
        } else {
          const f = obj(v, k);
          const typ = get(f, "type");
          if (typ === "text" || typ === "json_object") {
            for (const key of sortedKeys(f)) {
              if (present(get(f, key)) === undefined) continue;
              if (key !== "type") throw feature(`${k}.${key}`);
            }
            req.format = { kind: typ };
          } else if (typ === "json_schema") {
            for (const key of sortedKeys(f)) {
              if (present(get(f, key)) === undefined) continue;
              if (key !== "type" && key !== "json_schema") throw feature(`${k}.${key}`);
            }
            const schema = get(f, "json_schema");
            if (schema === undefined) throw invalid("response_format.json_schema");
            req.format = jsonSchemaFormat(obj(schema, "response_format.json_schema"), "response_format.json_schema", ["name", "schema", "strict", "description"]);
          } else throw new Refusal(code.VALUE, k);
        }
        break;
      case "reasoning_effort":
        req.reasoning = v === undefined ? undefined : effortValue(text(v, k), k);
        break;
      case "prompt_cache_key":
        req.promptCacheKey = v;
        break;
      case "prompt_cache_retention":
        req.promptCacheRetention = v;
        break;
      case "service_tier":
      case "verbosity":
        if (v !== undefined) req.dropped.add(k === "verbosity" ? "verbosity" : "service_tier");
        break;
      case "store":
        if (boolean(v, k) === true) throw new Refusal(code.CONTINUATION, k);
        break;
      case "modalities":
        if (v !== undefined && arr(v, k).some((mode) => mode !== "text")) throw new Refusal(code.AUDIO, k);
        break;
      case "audio":
        if (v !== undefined) throw new Refusal(code.AUDIO, k);
        break;
      case "web_search_options":
        if (v !== undefined) throw new Refusal(code.BUILTIN_TOOL, k);
        break;
      default:
        if (v !== undefined) throw feature(k);
    }
  }
  const messagesValue = get(o, "messages");
  if (messagesValue === undefined) throw invalid("messages");
  const messages = arr(messagesValue, "messages");
  let leading = true;
  messages.forEach((value, i) => {
    const p = `messages[${i}]`;
    const m = obj(value, p);
    const role = text(get(m, "role"), `${p}.role`);
    if (present(get(m, "name")) !== undefined) req.dropped.add("message_name");
    if (role === "system" || role === "developer") {
      const texts = chatTexts(get(m, "content"), `${p}.content`);
      if (leading) req.system.push(...texts);
      else req.turns.push({ role: "system", parts: texts.map((t): Part => ({ kind: "text", text: t })) });
      return;
    }
    leading = false;
    switch (role) {
      case "user": {
        const parts: Part[] = [];
        const content = present(get(m, "content"));
        if (typeof content === "string") {
          parts.push({ kind: "text", text: content });
        } else if (isArray(content)) {
          content.forEach((item, j) => {
            const pp = `${p}.content[${j}]`;
            const part = obj(item, pp);
            const typ = get(part, "type");
            if (typ === "text") {
              parts.push({ kind: "text", text: text(get(part, "text"), pp) });
            } else if (typ === "image_url") {
              const image = get(part, "image_url");
              if (image === undefined) throw invalid(pp);
              const url = typeof image === "string" ? image : text(get(image, "url"), pp);
              detail(get(image, "detail"), req);
              parts.push({ kind: "image", image: imageUrl(url, pp) });
            } else if (typ === "input_audio") {
              throw new Refusal(code.AUDIO, pp);
            } else if (typ === "file") {
              throw new Refusal(code.FILE, pp);
            } else {
              throw feature(pp);
            }
          });
        } else {
          throw invalid(`${p}.content`);
        }
        req.turns.push({ role: "user", parts });
        break;
      }
      case "assistant": {
        for (const key of ["audio", "function_call"]) {
          if (present(get(m, key)) !== undefined) {
            throw key === "audio" ? new Refusal(code.AUDIO, `${p}.audio`) : feature(`${p}.function_call`);
          }
        }
        let parts: Part[] = [];
        for (const key of ["reasoning_content", "reasoning"]) {
          const r = present(get(m, key));
          if (r !== undefined) parts.push({ kind: "reasoning", thought: { text: text(r, `${p}.${key}`), carrier: undefined } });
        }
        if (present(get(m, "reasoning_details")) !== undefined) req.dropped.add("reasoning_details");
        const content = present(get(m, "content"));
        if (content === undefined) {
          // nothing
        } else if (typeof content === "string") {
          if (content !== "") parts.push({ kind: "text", text: content });
        } else if (isArray(content)) {
          content.forEach((item, j) => {
            const pp = `${p}.content[${j}]`;
            const part = obj(item, pp);
            const typ = get(part, "type");
            if (typ === "text") parts.push({ kind: "text", text: text(get(part, "text"), pp) });
            else if (typ === "refusal") parts.push({ kind: "text", text: text(get(part, "refusal"), pp) });
            else throw feature(pp);
          });
        } else {
          throw invalid(`${p}.content`);
        }
        const refusal = present(get(m, "refusal"));
        if (refusal !== undefined) parts.push({ kind: "text", text: text(refusal, `${p}.refusal`) });
        const calls = present(get(m, "tool_calls"));
        if (calls !== undefined) {
          arr(calls, `${p}.tool_calls`).forEach((item, j) => {
            const pp = `${p}.tool_calls[${j}]`;
            const call = obj(item, pp);
            const typ = get(call, "type");
            if (typeof typ === "string" && typ !== "function") throw new Refusal(code.BUILTIN_TOOL, pp);
            const f = get(call, "function");
            if (f === undefined) throw invalid(pp);
            const split = splitId(text(get(call, "id"), `${pp}.id`));
            if (split.carrier !== undefined) {
              // The turn's reasoning rode on its first call id.
              parts = parts.filter((part) => part.kind !== "reasoning");
              carrierThoughts(split.carrier).forEach((thought, k) => parts.splice(k, 0, { kind: "reasoning", thought }));
            }
            const name = text(get(f, "name"), `${pp}.function.name`);
            const args = text(get(f, "arguments"), `${pp}.function.arguments`);
            parts.push({ kind: "call", call: { id: split.id, name, arguments: args, signature: split.signature } });
          });
        }
        req.turns.push({ role: "assistant", parts });
        break;
      }
      case "tool": {
        const id = splitId(text(get(m, "tool_call_id"), `${p}.tool_call_id`)).id;
        const content = chatTexts(get(m, "content"), `${p}.content`).map((t): ResultPart => ({ kind: "text", text: t }));
        req.turns.push({ role: "user", parts: [{ kind: "result", result: { id, name: undefined, content, isError: false } }] });
        break;
      }
      case "function":
        throw feature(`${p}.role`);
      default:
        throw invalid(`${p}.role`);
    }
  });
}

/** The reasoning blocks of a Chat client's carrier: one, or a `{"b": [...]}` list of payloads. */
function carrierThoughts(carrier: Carrier): Thought[] {
  const list = Object.hasOwn(carrier.payload, "b") ? carrier.payload.b : undefined;
  const carriers = isArray(list) ? list.filter(isObject).map((p) => new Carrier(carrier.origin, p)) : [carrier];
  return carriers.map((c) => ({ text: c.getStr("t"), carrier: c }));
}

/** Text-only content: a string or an array of text parts. */
function chatTexts(v: Json | undefined, param: string): string[] {
  const p = present(v);
  if (p === undefined) return [];
  if (typeof p === "string") return [p];
  if (isArray(p)) {
    return p.map((part, i) => {
      const pp = `${param}[${i}]`;
      const typ = get(part, "type");
      if (typ === "text" || typ === "input_text") return text(get(part, "text"), pp);
      throw feature(pp);
    });
  }
  throw invalid(param);
}

// -------------------------------------------------------------------------------- Responses ----

const RESPONSES_BUILTIN_ITEMS: readonly string[] = [
  "web_search_call",
  "file_search_call",
  "computer_call",
  "computer_call_output",
  "code_interpreter_call",
  "image_generation_call",
  "local_shell_call",
  "local_shell_call_output",
  "shell_call",
  "shell_call_output",
  "apply_patch_call",
  "apply_patch_call_output",
  "mcp_list_tools",
  "mcp_approval_request",
  "mcp_approval_response",
  "mcp_call",
  "custom_tool_call",
  "custom_tool_call_output",
];

function responsesFunctionTool(t: JsonObject, param: string, acceptDeferLoadingFalse: boolean): Tool {
  const f: JsonObject = {};
  for (const key of Object.keys(t)) {
    if (key === "type") continue;
    // `defer_loading: false` is a no-op default; `defer_loading: true` stays refused as unsupported feature.
    if (acceptDeferLoadingFalse && key === "defer_loading" && t[key] === false) continue;
    setMember(f, key, t[key] as Json);
  }
  return functionTool(f, param);
}

const RESPONSES_CUSTOM_TOOL_KEYS: readonly string[] = ["type", "name", "description", "format", "defer_loading"];

const RESPONSES_CUSTOM_TOOL_PARAMETERS: JsonObject = {
  type: "object",
  properties: {
    input: { type: "string", description: "Raw tool input text." },
  },
  required: ["input"],
  additionalProperties: false,
};

function responsesCustomTool(t: JsonObject, param: string, req: Request): Tool {
  for (const key of sortedKeys(t)) {
    if (present(get(t, key)) === undefined) continue;
    if (!RESPONSES_CUSTOM_TOOL_KEYS.includes(key)) throw feature(`${param}.${key}`);
  }
  const defer = present(get(t, "defer_loading"));
  if (defer !== undefined && defer !== false) throw feature(`${param}.defer_loading`);
  const name = text(get(t, "name"), `${param}.name`);
  if (name.length === 0) throw invalid(`${param}.name`);
  const rawDesc = present(get(t, "description"));
  const baseDesc = rawDesc === undefined ? undefined : text(rawDesc, `${param}.description`);
  let grammarNote: string | undefined;
  const rawFormat = present(get(t, "format"));
  if (rawFormat !== undefined) {
    const fmt = obj(rawFormat, `${param}.format`);
    const fmtType = get(fmt, "type");
    if (fmtType === "text") {
      for (const key of sortedKeys(fmt)) {
        if (present(get(fmt, key)) === undefined) continue;
        if (key !== "type") throw feature(`${param}.format.${key}`);
      }
    } else if (fmtType === "grammar") {
      for (const key of sortedKeys(fmt)) {
        if (present(get(fmt, key)) === undefined) continue;
        if (!["type", "syntax", "definition"].includes(key)) throw feature(`${param}.format.${key}`);
      }
      const syntax = text(get(fmt, "syntax"), `${param}.format.syntax`);
      if (syntax !== "lark" && syntax !== "regex") throw new Refusal(code.VALUE, `${param}.format.syntax`);
      const definition = text(get(fmt, "definition"), `${param}.format.definition`);
      if (definition.length === 0) throw invalid(`${param}.format.definition`);
      req.dropped.add("custom_tool_format");
      grammarNote = `Input must conform to this ${syntax} grammar:\n${definition}`;
    } else if (typeof fmtType !== "string") {
      throw invalid(`${param}.format.type`);
    } else {
      throw new Refusal(code.VALUE, `${param}.format.type`);
    }
  }
  const descParts: string[] = [];
  if (baseDesc !== undefined && baseDesc !== "") descParts.push(baseDesc);
  descParts.push("Pass the raw tool input as the `input` string argument.");
  if (grammarNote !== undefined) descParts.push(grammarNote);
  return {
    name,
    description: descParts.join("\n"),
    parameters: RESPONSES_CUSTOM_TOOL_PARAMETERS,
    strict: undefined,
  };
}

function responses(
  o: JsonObject,
  req: Request,
  acceptClientMetadata: boolean,
  acceptCodexTools: boolean,
  acceptLiveWebSearch: boolean,
  acceptCustomTools: boolean,
): void {
  for (const [k, value] of members(o)) {
    const v = present(value);
    switch (k) {
      case "model":
      case "input":
      case "instructions":
      case "metadata":
      case "user":
      case "safety_identifier":
        break;
      case "client_metadata":
        if (v !== undefined && !acceptClientMetadata) throw feature(k);
        break;
      case "stream":
        req.stream = boolean(v, k) ?? false;
        break;
      case "stream_options":
        if (v !== undefined && (!isObject(v) || Object.keys(v).length > 0)) req.dropped.add("stream_options");
        break;
      case "max_output_tokens":
        req.maxTokens = uint(v, k);
        break;
      case "temperature":
        req.temperature = number(v, k);
        break;
      case "top_p":
        req.topP = number(v, k);
        break;
      case "parallel_tool_calls":
        req.parallelToolCalls = boolean(v, k);
        break;
      case "tools":
        if (v !== undefined) {
          const seenToolNames = new Set<string>();
          arr(v, k).forEach((item, i) => {
            const param = `tools[${i}]`;
            const t = obj(item, param);
            const typ = get(t, "type");
            if (typ === "function") {
              const fn = responsesFunctionTool(t, param, acceptCodexTools);
              if (req.toolNamespaces.has(fn.name) || req.customTools.has(fn.name)) throw new Refusal(code.VALUE, `${param}.name`);
              seenToolNames.add(fn.name);
              req.tools.push(fn);
            } else if (acceptCustomTools && typ === "custom") {
              const customTool = responsesCustomTool(t, param, req);
              if (seenToolNames.has(customTool.name)) throw new Refusal(code.VALUE, `${param}.name`);
              seenToolNames.add(customTool.name);
              req.customTools.add(customTool.name);
              req.tools.push(customTool);
            } else if (acceptCodexTools && typ === "namespace") {
              for (const key of sortedKeys(t)) {
                if (present(get(t, key)) === undefined) continue;
                if (!["type", "name", "description", "tools"].includes(key)) throw feature(`${param}.${key}`);
              }
              const nsName = text(get(t, "name"), `${param}.name`);
              if (nsName.length === 0) throw invalid(`${param}.name`);
              const nsDesc = present(get(t, "description"));
              if (nsDesc !== undefined) text(nsDesc, `${param}.description`);
              const nsTools = arr(get(t, "tools"), `${param}.tools`);
              nsTools.forEach((nsItem, j) => {
                const subParam = `${param}.tools[${j}]`;
                const sub = obj(nsItem, subParam);
                if (get(sub, "type") !== "function") throw new Refusal(code.BUILTIN_TOOL, subParam);
                const fn = responsesFunctionTool(sub, subParam, true);
                const flatName = flattenNamespacedTool(nsName, fn.name);
                if (seenToolNames.has(flatName)) throw new Refusal(code.VALUE, `${subParam}.name`);
                seenToolNames.add(flatName);
                req.toolNamespaces.set(flatName, { namespace: nsName, name: fn.name });
                req.tools.push({ ...fn, name: flatName });
              });
            } else if ((acceptCodexTools && isOfflineResponsesWebSearch(t)) || (acceptLiveWebSearch && isLiveResponsesWebSearch(t))) {
              for (const key of sortedKeys(t)) {
                if (present(get(t, key)) === undefined) continue;
                if (!RESPONSES_WEB_SEARCH_KEYS.includes(key)) throw feature(`${param}.${key}`);
              }
              if (!isOfflineResponsesWebSearch(t)) req.droppedLiveWebSearch = true;
              req.dropped.add("web_search");
            } else {
              throw new Refusal(code.BUILTIN_TOOL, param);
            }
          });
        }
        break;
      case "tool_choice":
        if (v === undefined) {
          req.toolChoice = undefined;
        } else if (typeof v === "string") {
          if (v === "auto") req.toolChoice = { kind: "auto" };
          else if (v === "none") req.toolChoice = { kind: "none" };
          else if (v === "required") req.toolChoice = { kind: "required" };
          else throw new Refusal(code.VALUE, k);
        } else if (isObject(v)) {
          const typ = get(v, "type");
          if (typ === "function") {
            for (const key of sortedKeys(v)) {
              if (present(get(v, key)) === undefined) continue;
              if (key !== "type" && key !== "name" && !(acceptCodexTools && key === "namespace")) throw feature(`${k}.${key}`);
            }
            const rawName = text(get(v, "name"), k);
            const rawNs = acceptCodexTools ? present(get(v, "namespace")) : undefined;
            let name = rawName;
            if (rawNs !== undefined) {
              const ns = text(rawNs, `${k}.namespace`);
              if (ns.length === 0) throw invalid(`${k}.namespace`);
              name = flattenNamespacedTool(ns, rawName);
            }
            req.toolChoice = { kind: "named", name };
          } else if (acceptCustomTools && typ === "custom") {
            for (const key of sortedKeys(v)) {
              if (present(get(v, key)) === undefined) continue;
              if (key !== "type" && key !== "name") throw feature(`${k}.${key}`);
            }
            const name = text(get(v, "name"), `${k}.name`);
            if (name.length === 0) throw invalid(`${k}.name`);
            req.toolChoice = { kind: "named", name };
          } else if (typ === "allowed_tools") {
            throw feature(k);
          } else {
            throw new Refusal(code.BUILTIN_TOOL, k);
          }
        } else {
          throw invalid(k);
        }
        break;
      case "text":
        if (v !== undefined) {
          for (const [tk, tv] of members(obj(v, k))) {
            if (tk === "format") {
              const f = present(tv);
              if (f === undefined) {
                req.format = undefined;
              } else {
                const fo = obj(f, "text.format");
                const typ = get(fo, "type");
                if (typ === "text" || typ === "json_object") {
                  for (const key of sortedKeys(fo)) {
                    if (present(get(fo, key)) === undefined) continue;
                    if (key !== "type") throw feature(`text.format.${key}`);
                  }
                  req.format = { kind: typ };
                } else if (typ === "json_schema") {
                  req.format = jsonSchemaFormat(fo, "text.format", ["type", "name", "schema", "strict", "description"]);
                } else throw new Refusal(code.VALUE, "text.format");
              }
            } else if (tk === "verbosity") {
              if (tv !== null) req.dropped.add("verbosity");
            } else {
              throw feature(`text.${tk}`);
            }
          }
        }
        break;
      case "reasoning":
        if (v !== undefined) {
          for (const [rk, rv] of members(obj(v, k))) {
            if (rk === "effort") {
              const e = present(rv);
              req.reasoning = e === undefined ? undefined : effortValue(text(e, "reasoning.effort"), "reasoning.effort");
            } else if (rk === "summary" || rk === "generate_summary") {
              if (present(rv) !== undefined) req.dropped.add("reasoning_summary");
            } else {
              throw feature(`reasoning.${rk}`);
            }
          }
        }
        break;
      case "include":
        if (v !== undefined) {
          for (const item of arr(v, k)) {
            if (item === "reasoning.encrypted_content") continue;
            if (item === "message.output_text.logprobs") throw new Refusal(code.LOGPROBS, k);
            throw feature(k);
          }
        }
        break;
      case "store":
        if (boolean(v, k) === true) throw new Refusal(code.CONTINUATION, k);
        break;
      case "previous_response_id":
      case "conversation":
        if (v !== undefined) throw new Refusal(code.CONTINUATION, k);
        break;
      case "prompt_cache_key":
        req.promptCacheKey = v;
        break;
      case "prompt_cache_retention":
        req.promptCacheRetention = v;
        break;
      case "service_tier":
        if (v !== undefined) req.dropped.add("service_tier");
        break;
      case "truncation":
        if (typeof v === "string") {
          if (v === "auto") req.dropped.add("truncation");
          else if (v !== "disabled") throw new Refusal(code.VALUE, k);
        }
        break;
      case "top_logprobs":
        if (v !== undefined && asU64(v) !== 0n) throw new Refusal(code.LOGPROBS, k);
        break;
      case "background":
        if (boolean(v, k) === true) throw feature(k);
        break;
      default:
        if (v !== undefined) throw feature(k);
    }
  }
  const instructions = present(get(o, "instructions"));
  if (instructions !== undefined) req.system.push(text(instructions, "instructions"));
  let leading = true;
  const input = present(get(o, "input"));
  if (typeof input === "string") {
    req.turns.push({ role: "user", parts: [{ kind: "text", text: input }] });
  } else if (isArray(input)) {
    input.forEach((value, i) => {
      const p = `input[${i}]`;
      const item = obj(value, p);
      const typeValue = get(item, "type");
      const typ = typeof typeValue === "string" ? typeValue : "message";
      let role: Turn["role"];
      let part: Part;
      switch (typ) {
        case "message": {
          const r = text(get(item, "role"), `${p}.role`);
          if (r === "system" || r === "developer") {
            const texts = responsesContent(get(item, "content"), p, req).map((c) => {
              if (c.kind !== "text") throw feature(`${p}.content`);
              return c.text;
            });
            if (leading) req.system.push(...texts);
            else req.turns.push({ role: "system", parts: texts.map((t): Part => ({ kind: "text", text: t })) });
            return;
          }
          let messageRole: "user" | "assistant";
          if (r === "user") messageRole = "user";
          else if (r === "assistant") messageRole = "assistant";
          else throw invalid(`${p}.role`);
          leading = false;
          const parts = responsesContent(get(item, "content"), p, req);
          if (messageRole === "assistant" && parts.some((c) => c.kind === "image")) throw invalid(`${p}.content`);
          req.turns.push({ role: messageRole, parts });
          return;
        }
        case "function_call": {
          const split = splitId(text(get(item, "call_id"), `${p}.call_id`));
          const rawName = text(get(item, "name"), `${p}.name`);
          const rawNs = acceptCodexTools ? present(get(item, "namespace")) : undefined;
          let name = rawName;
          if (rawNs !== undefined) {
            const ns = text(rawNs, `${p}.namespace`);
            if (ns.length === 0) throw invalid(`${p}.namespace`);
            name = flattenNamespacedTool(ns, rawName);
          }
          const args = text(get(item, "arguments"), `${p}.arguments`);
          role = "assistant";
          part = { kind: "call", call: { id: split.id, name, arguments: args, signature: split.signature } };
          break;
        }
        case "function_call_output": {
          const id = splitId(text(get(item, "call_id"), `${p}.call_id`)).id;
          const output = present(get(item, "output"));
          let content: ResultPart[];
          if (typeof output === "string") {
            content = [{ kind: "text", text: output }];
          } else if (isArray(output)) {
            content = responsesContent(output, `${p}.output`, req).map((c): ResultPart => {
              if (c.kind === "text") return { kind: "text", text: c.text };
              if (c.kind === "image") return { kind: "image", image: c.image };
              throw feature(`${p}.output`);
            });
          } else {
            throw invalid(`${p}.output`);
          }
          role = "user";
          part = { kind: "result", result: { id, name: undefined, content, isError: false } };
          break;
        }
        case "custom_tool_call": {
          if (!acceptCustomTools) throw new Refusal(code.BUILTIN_TOOL, p);
          const split = splitId(text(get(item, "call_id"), `${p}.call_id`));
          const name = text(get(item, "name"), `${p}.name`);
          if (name.length === 0) throw invalid(`${p}.name`);
          const rawInput = text(get(item, "input"), `${p}.input`);
          role = "assistant";
          part = { kind: "call", call: { id: split.id, name, arguments: toJsonString({ input: rawInput }), signature: split.signature } };
          break;
        }
        case "custom_tool_call_output": {
          if (!acceptCustomTools) throw new Refusal(code.BUILTIN_TOOL, p);
          const id = splitId(text(get(item, "call_id"), `${p}.call_id`)).id;
          const output = present(get(item, "output"));
          let content: ResultPart[];
          if (typeof output === "string") {
            content = [{ kind: "text", text: output }];
          } else if (isArray(output)) {
            content = responsesContent(output, `${p}.output`, req).map((c): ResultPart => {
              if (c.kind === "text") return { kind: "text", text: c.text };
              if (c.kind === "image") return { kind: "image", image: c.image };
              throw feature(`${p}.output`);
            });
          } else {
            throw invalid(`${p}.output`);
          }
          role = "user";
          part = { kind: "result", result: { id, name: undefined, content, isError: false } };
          break;
        }
        case "reasoning": {
          const s = present(get(item, "summary"));
          let summary = s === undefined ? "" : arr(s, `${p}.summary`).map((x) => text(get(x, "text"), `${p}.summary`)).join("\n\n");
          if (summary === "") {
            const c = present(get(item, "content"));
            if (c !== undefined) {
              summary = arr(c, `${p}.content`)
                .filter((x) => !isObject(x) || get(x, "type") === undefined || get(x, "type") === "reasoning_text")
                .map((x) => text(get(x, "text"), `${p}.content`))
                .join("\n\n");
            }
          }
          const encrypted = get(item, "encrypted_content");
          role = "assistant";
          part = {
            kind: "reasoning",
            thought: { text: summary === "" ? undefined : summary, carrier: typeof encrypted === "string" ? Carrier.decode(encrypted) : undefined },
          };
          break;
        }
        case "item_reference":
          throw new Refusal(code.CONTINUATION, p);
        default:
          if (RESPONSES_BUILTIN_ITEMS.includes(typ) || typ.startsWith("mcp_")) throw new Refusal(code.BUILTIN_TOOL, p);
          throw feature(`${p}.type`);
      }
      leading = false;
      req.turns.push({ role, parts: [part] });
    });
  } else {
    throw invalid("input");
  }
  // Responses lists one assistant step as several items.
  const merged: Turn[] = [];
  for (const turn of req.turns) {
    const last = merged[merged.length - 1];
    if (last !== undefined && last.role === "assistant" && turn.role === "assistant") last.parts.push(...turn.parts);
    else merged.push(turn);
  }
  req.turns = merged;
}

function responsesContent(v: Json | undefined, p: string, req: Request): Part[] {
  const c = present(v);
  if (typeof c === "string") return [{ kind: "text", text: c }];
  if (!isArray(c)) throw invalid(`${p}.content`);
  return c.map((item, j): Part => {
    const pp = `${p}.content[${j}]`;
    const part = obj(item, pp);
    const typ = get(part, "type");
    switch (typ) {
      case "input_text":
      case "output_text":
      case "text":
        return { kind: "text", text: text(get(part, "text"), pp) };
      case "refusal":
        return { kind: "text", text: text(get(part, "refusal"), pp) };
      case "input_image": {
        detail(get(part, "detail"), req);
        const url = present(get(part, "image_url"));
        if (url === undefined) throw new Refusal(code.IMAGE_URL, pp);
        return { kind: "image", image: imageUrl(text(url, pp), pp) };
      }
      case "input_file":
        throw new Refusal(code.FILE, pp);
      case "input_audio":
        throw new Refusal(code.AUDIO, pp);
      default:
        throw feature(pp);
    }
  });
}

// -------------------------------------------------------------------------------- Anthropic ----

const ANTHROPIC_BUILTIN_BLOCKS: readonly string[] = [
  "server_tool_use",
  "web_search_tool_result",
  "web_fetch_tool_result",
  "code_execution_tool_result",
  "bash_code_execution_tool_result",
  "text_editor_code_execution_tool_result",
  "tool_search_tool_result",
  "mcp_tool_use",
  "mcp_tool_result",
  "container_upload",
];

interface AnthropicV8Options {
  readonly thinkingDisplay: boolean;
  readonly thinkingDisplayUpdates: boolean;
  readonly safeguards: boolean;
  readonly toolHints: boolean;
  readonly systemMessages: boolean;
  readonly toolUseCaller: boolean;
  readonly toolReference: boolean;
}

function anthropic(
  o: JsonObject,
  req: Request,
  acceptContextManagement: boolean,
  acceptStandaloneEffort: boolean,
  v8: AnthropicV8Options,
): void {
  let adaptive = false;
  let effortHint: string | undefined;
  const deferredTools: boolean[] = [];
  const loadedToolNames = new Set<string>();
  for (const [k, value] of members(o)) {
    const v = present(value);
    switch (k) {
      case "model":
      case "messages":
      case "system":
      case "metadata":
        break;
      case "stream":
        req.stream = boolean(v, k) ?? false;
        break;
      case "max_tokens":
        req.maxTokens = uint(v, k);
        break;
      case "temperature":
        req.temperature = number(v, k);
        break;
      case "top_p":
        req.topP = number(v, k);
        break;
      case "top_k":
        req.topK = number(v, k);
        break;
      case "stop_sequences":
        req.stop = stopList(v, k);
        break;
      case "tools":
        if (v !== undefined) {
          arr(v, k).forEach((item, i) => {
            const param = `tools[${i}]`;
            const t = obj(item, param);
            const typ = get(t, "type");
            if ((typeof typ === "string" && typ !== "custom") || (typ !== undefined && !has(t, "input_schema"))) {
              throw new Refusal(code.BUILTIN_TOOL, param);
            }
            const f: JsonObject = {};
            let isDeferred = false;
            for (const [tk, tv] of members(t)) {
              switch (tk) {
                case "type":
                  break;
                case "cache_control":
                  req.dropped.add("cache_control");
                  break;
                case "input_schema":
                  setMember(f, "parameters", tv);
                  break;
                case "name":
                case "description":
                case "strict":
                  setMember(f, tk, tv);
                  break;
                case "defer_loading":
                  if (!v8.toolHints) throw feature(`${param}.${tk}`);
                  if (boolean(tv, `${param}.${tk}`) === true) isDeferred = true;
                  break;
                case "eager_input_streaming":
                  if (!v8.toolHints) throw feature(`${param}.${tk}`);
                  if (boolean(tv, `${param}.${tk}`) === true) req.dropped.add(tk);
                  break;
                default:
                  throw feature(`${param}.${tk}`);
              }
            }
            if (!has(f, "parameters")) throw invalid(`${param}.input_schema`);
            req.tools.push(functionTool(f, param));
            deferredTools.push(isDeferred);
          });
        }
        break;
      case "tool_choice":
        if (v !== undefined) {
          const c = obj(v, k);
          const typ = get(c, "type");
          for (const key of sortedKeys(c)) {
            if (present(get(c, key)) === undefined) continue;
            if (key !== "type" && key !== "disable_parallel_tool_use" && !(typ === "tool" && key === "name")) {
              throw feature(`${k}.${key}`);
            }
          }
          if (typ === "auto") req.toolChoice = { kind: "auto" };
          else if (typ === "any") req.toolChoice = { kind: "required" };
          else if (typ === "none") req.toolChoice = { kind: "none" };
          else if (typ === "tool") req.toolChoice = { kind: "named", name: text(get(c, "name"), k) };
          else throw new Refusal(code.VALUE, k);
          if (boolean(get(c, "disable_parallel_tool_use"), k) === true) req.parallelToolCalls = false;
        }
        break;
      case "thinking":
        if (v !== undefined) {
          const t = obj(v, k);
          const typ = get(t, "type");
          if (typ === "enabled") {
            const budget = uint(get(t, "budget_tokens"), "thinking.budget_tokens");
            if (budget === undefined) throw invalid("thinking.budget_tokens");
            req.reasoning = { kind: "budget", budget };
          } else if (typ === "disabled") {
            req.reasoning = { kind: "disabled" };
          } else if (typ === "adaptive") {
            adaptive = true;
            req.reasoning = undefined;
          } else {
            throw new Refusal(code.VALUE, k);
          }
          if (v8.thinkingDisplay) {
            for (const key of sortedKeys(t)) {
              if (key === "type" || key === "budget_tokens") continue;
              if (key === "display") {
                const disp = present(get(t, "display"));
                if (disp !== undefined) {
                  const d = text(disp, "thinking.display");
                  const allowed = d === "summarized" || d === "omitted" || (v8.thinkingDisplayUpdates && d === "updates");
                  if (!allowed) throw new Refusal(code.VALUE, "thinking.display");
                  req.dropped.add("thinking_display");
                }
                continue;
              }
              throw feature(k);
            }
          } else if (Object.keys(t).some((key) => key !== "type" && key !== "budget_tokens")) {
            throw feature(k);
          }
        }
        break;
      case "output_config":
      case "output_format":
        if (v !== undefined) {
          const c = obj(v, k);
          let format: Json | undefined;
          let effort: Json | undefined;
          if (k === "output_format") {
            format = v;
          } else {
            for (const ck of sortedKeys(c)) {
              if (present(get(c, ck)) === undefined) continue;
              if (ck !== "format" && ck !== "effort") throw feature(`${k}.${ck}`);
            }
            format = present(get(c, "format"));
            effort = present(get(c, "effort"));
          }
          if (format !== undefined) {
            const f = obj(format, k);
            if (get(f, "type") === "json_schema") req.format = jsonSchemaFormat(f, k === "output_config" ? "output_config.format" : k, ["type", "name", "schema", "strict", "description"]);
            else throw new Refusal(code.VALUE, k);
          }
          if (effort !== undefined) effortHint = text(effort, "output_config.effort");
        }
        break;
      case "cache_control":
        if (v !== undefined) req.dropped.add("cache_control");
        break;
      case "service_tier":
        if (v !== undefined) req.dropped.add("service_tier");
        break;
      case "container":
      case "mcp_servers":
        if (v !== undefined) throw new Refusal(code.BUILTIN_TOOL, k);
        break;
      case "context_management":
        // Server-side context editing (clearing old tool results, compaction): no other API does it, so the
        // conversation goes as the client sent it and the field is named. Its shape is not read.
        if (v !== undefined) {
          if (!acceptContextManagement) throw feature(k);
          req.dropped.add("context_management");
        }
        break;
      case "safeguards":
        // Claude Code's auto mode asks Anthropic's API to review its tool calls. No other API runs that review, and a
        // client that gets no review back asks the person before a call it cannot clear, so the member is named and
        // none of it goes upstream, including the paths and settings in `classifier_context`. Only that known shape
        // is dropped: another entry type or member is refused, since its meaning is not known here.
        if (v !== undefined) {
          if (!v8.safeguards) throw feature(k);
          arr(v, k).forEach((entry, i) => {
            const e = obj(entry, `${k}[${i}]`);
            for (const key of sortedKeys(e)) {
              if (key !== "type" && key !== "classifier_context") throw feature(`${k}[${i}].${key}`);
            }
            if (text(get(e, "type"), `${k}[${i}].type`) !== "dangerous_tool_use") throw new Refusal(code.VALUE, `${k}[${i}].type`);
            obj(get(e, "classifier_context"), `${k}[${i}].classifier_context`);
          });
          req.dropped.add("safeguards");
        }
        break;
      default:
        if (v !== undefined) throw feature(k);
    }
  }
  if (adaptive) {
    req.reasoning = effortHint !== undefined ? effortValue(effortHint, "output_config.effort") : { kind: "effort", effort: "high" };
  } else if (effortHint !== undefined) {
    if (acceptStandaloneEffort && req.reasoning === undefined) {
      req.reasoning = effortValue(effortHint, "output_config.effort");
    } else {
      req.dropped.add("effort");
    }
  }
  const system = present(get(o, "system"));
  if (system === undefined) {
    // nothing
  } else if (typeof system === "string") {
    req.system.push(system);
  } else if (isArray(system)) {
    system.forEach((value, i) => {
      const p = `system[${i}]`;
      const b = obj(value, p);
      if (get(b, "type") !== "text") throw feature(p);
      anthropicBlockExtras(b, p, req, ["type", "text"]);
      req.system.push(text(get(b, "text"), p));
    });
  } else {
    throw invalid("system");
  }
  const messagesValue = get(o, "messages");
  if (messagesValue === undefined) throw invalid("messages");
  let leading = true;
  arr(messagesValue, "messages").forEach((value, i) => {
    const p = `messages[${i}]`;
    const m = obj(value, p);
    const r = text(get(m, "role"), `${p}.role`);
    if (r === "system" && v8.systemMessages) {
      const content = get(m, "content");
      let texts: string[];
      if (typeof content === "string") {
        texts = [content];
      } else if (isArray(content)) {
        texts = content.map((block, j) => {
          const pp = `${p}.content[${j}]`;
          const b = obj(block, pp);
          if (get(b, "type") !== "text") throw feature(pp);
          anthropicBlockExtras(b, pp, req, ["type", "text"]);
          return text(get(b, "text"), pp);
        });
      } else {
        throw invalid(`${p}.content`);
      }
      if (leading) req.system.push(...texts);
      else req.turns.push({ role: "system", parts: texts.map((t): Part => ({ kind: "text", text: t })) });
      return;
    }
    leading = false;
    let role: "user" | "assistant";
    if (r === "user") role = "user";
    else if (r === "assistant") role = "assistant";
    else throw invalid(`${p}.role`);
    const parts: Part[] = [];
    const content = get(m, "content");
    if (typeof content === "string") {
      parts.push({ kind: "text", text: content });
    } else if (isArray(content)) {
      content.forEach((block, j) => {
        const pp = `${p}.content[${j}]`;
        parts.push(anthropicBlock(obj(block, pp), role, pp, req, v8, loadedToolNames));
      });
    } else {
      throw invalid(`${p}.content`);
    }
    req.turns.push({ role, parts });
  });
  if (v8.toolHints && deferredTools.some(Boolean)) {
    if (req.toolChoice?.kind === "named") loadedToolNames.add(req.toolChoice.name);
    const kept: Tool[] = [];
    let withheldAny = false;
    req.tools.forEach((tool, idx) => {
      if (deferredTools[idx] && !loadedToolNames.has(tool.name)) {
        withheldAny = true;
        return;
      }
      kept.push(tool);
    });
    req.tools = kept;
    if (withheldAny) req.withheldDeferredTools = true;
    req.dropped.add("defer_loading");
  }
}

function anthropicBlockExtras(b: JsonObject, p: string, req: Request, known: readonly string[]): void {
  for (const key of sortedKeys(b)) {
    if (key === "cache_control") req.dropped.add("cache_control");
    else if (key === "citations") {
      if (present(get(b, "citations")) !== undefined) req.dropped.add("citations");
    } else if (!known.includes(key)) throw feature(`${p}.${key}`);
  }
}

function anthropicImage(b: JsonObject, p: string): Image {
  const source = get(b, "source");
  if (source === undefined) throw invalid(p);
  const typ = get(source, "type");
  if (typ === "base64") {
    const mediaType = text(get(source, "media_type"), p);
    return { kind: "data", mediaType, data: text(get(source, "data"), p) };
  }
  if (typ === "url") return imageUrl(text(get(source, "url"), p), p);
  if (typ === "file") throw new Refusal(code.IMAGE_URL, p);
  throw invalid(p);
}

function anthropicBlock(
  b: JsonObject,
  role: "user" | "assistant",
  p: string,
  req: Request,
  v8: AnthropicV8Options,
  loadedToolNames: Set<string>,
): Part {
  const typ = text(get(b, "type"), `${p}.type`);
  const only = (r: "user" | "assistant") => {
    if (role !== r) throw invalid(p);
  };
  switch (typ) {
    case "text":
      anthropicBlockExtras(b, p, req, ["type", "text"]);
      return { kind: "text", text: text(get(b, "text"), p) };
    case "image":
      only("user");
      anthropicBlockExtras(b, p, req, ["type", "source"]);
      return { kind: "image", image: anthropicImage(b, p) };
    case "document":
      throw new Refusal(code.FILE, p);
    case "tool_use": {
      only("assistant");
      anthropicBlockExtras(b, p, req, v8.toolUseCaller ? ["type", "id", "name", "input", "caller"] : ["type", "id", "name", "input"]);
      if (v8.toolUseCaller) {
        const rawCaller = present(get(b, "caller"));
        if (rawCaller !== undefined) {
          const co = obj(rawCaller, `${p}.caller`);
          const ctype = text(get(co, "type"), `${p}.caller.type`);
          if (ctype === "direct") {
            for (const ck of sortedKeys(co)) {
              if (present(get(co, ck)) !== undefined && ck !== "type") throw feature(`${p}.caller.${ck}`);
            }
          } else if (ctype.startsWith("code_execution")) {
            throw new Refusal(code.BUILTIN_TOOL, `${p}.caller`);
          } else {
            throw feature(`${p}.caller`);
          }
        }
      }
      const split = splitId(text(get(b, "id"), p));
      const input = get(b, "input");
      if (!isObject(input)) throw invalid(p);
      const name = text(get(b, "name"), p);
      loadedToolNames.add(name);
      return { kind: "call", call: { id: split.id, name, arguments: toJsonString(input), signature: split.signature } };
    }
    case "tool_result": {
      only("user");
      anthropicBlockExtras(b, p, req, ["type", "tool_use_id", "content", "is_error"]);
      const c = present(get(b, "content"));
      let content: ResultPart[];
      if (c === undefined) {
        content = [];
      } else if (typeof c === "string") {
        content = [{ kind: "text", text: c }];
      } else if (isArray(c)) {
        content = c.map((item, j): ResultPart => {
          const pp = `${p}.content[${j}]`;
          const block = obj(item, pp);
          const t = get(block, "type");
          if (t === "text") {
            anthropicBlockExtras(block, pp, req, ["type", "text"]);
            return { kind: "text", text: text(get(block, "text"), pp) };
          }
          if (t === "image") {
            anthropicBlockExtras(block, pp, req, ["type", "source"]);
            return { kind: "image", image: anthropicImage(block, pp) };
          }
          if (t === "tool_reference" && v8.toolReference) {
            anthropicBlockExtras(block, pp, req, ["type", "tool_name"]);
            const toolName = text(get(block, "tool_name"), `${pp}.tool_name`);
            if (toolName.length === 0) throw invalid(`${pp}.tool_name`);
            loadedToolNames.add(toolName);
            req.dropped.add("tool_reference");
            return { kind: "text", text: `Tool loaded: ${toolName}` };
          }
          if (t === "document") throw new Refusal(code.FILE, pp);
          throw feature(pp);
        });
      } else {
        throw invalid(p);
      }
      const id = splitId(text(get(b, "tool_use_id"), p)).id;
      const isError = boolean(get(b, "is_error"), p) ?? false;
      return { kind: "result", result: { id, name: undefined, content, isError } };
    }
    case "thinking": {
      only("assistant");
      anthropicBlockExtras(b, p, req, ["type", "thinking", "signature"]);
      const thinking = text(get(b, "thinking"), p);
      const signature = get(b, "signature");
      return { kind: "reasoning", thought: { text: thinking, carrier: typeof signature === "string" ? Carrier.decode(signature) : undefined } };
    }
    case "redacted_thinking": {
      only("assistant");
      const data = get(b, "data");
      return { kind: "reasoning", thought: { text: undefined, carrier: typeof data === "string" ? Carrier.decode(data) : undefined } };
    }
    default:
      if (ANTHROPIC_BUILTIN_BLOCKS.includes(typ)) throw new Refusal(code.BUILTIN_TOOL, p);
      throw feature(p);
  }
}

// ----------------------------------------------------------------------------------- Gemini ----

/** `system_instruction` → `systemInstruction`: Gemini's JSON accepts both. */
export function camel(key: string): string {
  let out = "";
  let upper = false;
  for (const c of key) {
    if (c === "_" && out !== "") {
      upper = true;
    } else if (upper) {
      out += c.toUpperCase();
      upper = false;
    } else {
      out += c;
    }
  }
  return out;
}

/** The object's fields under their camelCase names; two names for one field are invalid. */
function fields(o: JsonObject, p: string): JsonObject {
  const out: JsonObject = {};
  for (const [k, v] of members(o)) {
    const name = camel(k);
    if (has(out, name)) throw invalid(`${p}.${k}`);
    setMember(out, name, v);
  }
  return out;
}

/** Gemini's OpenAPI schema subset to JSON Schema: lowercase types, `nullable` as a `null` type, and no `propertyOrdering`. */
export function jsonSchema(schema: Json): Json {
  if (!isObject(schema)) return schema;
  const out: JsonObject = {};
  const nullable = get(schema, "nullable") === true;
  let hasType = false;
  for (const [k, v] of members(schema)) {
    switch (k) {
      case "nullable":
      case "propertyOrdering":
        break;
      case "type": {
        hasType = true;
        if (typeof v === "string") {
          const t = v.toLowerCase();
          setMember(out, k, nullable && t !== "null" ? [t, "null"] : t);
        } else if (isArray(v)) {
          const types = v.map((entry) => (typeof entry === "string" ? entry.toLowerCase() : entry));
          if (nullable && !types.includes("null")) types.push("null");
          setMember(out, k, types);
        } else {
          setMember(out, k, v);
        }
        break;
      }
      case "enum": {
        if (nullable && isArray(v) && !v.includes(null)) {
          setMember(out, k, [...v, null]);
        } else {
          setMember(out, k, v);
        }
        break;
      }
      case "properties":
      case "$defs":
      case "definitions":
        if (isObject(v)) {
          const props: JsonObject = {};
          for (const [name, s] of members(v)) setMember(props, name, jsonSchema(s));
          setMember(out, k, props);
        } else {
          setMember(out, k, v);
        }
        break;
      case "items":
      case "additionalProperties":
      case "not":
        setMember(out, k, jsonSchema(v));
        break;
      case "anyOf":
      case "oneOf":
      case "allOf":
      case "prefixItems":
        setMember(out, k, isArray(v) ? v.map(jsonSchema) : v);
        break;
      default:
        setMember(out, k, v);
    }
  }
  if (nullable && !hasType) {
    const allowsNull = (b: Json): boolean => {
      if (!isObject(b)) return false;
      const t = get(b, "type");
      if (t === "null" || (isArray(t) && t.includes("null"))) return true;
      if (get(b, "const") === null) return true;
      const en = get(b, "enum");
      if (isArray(en) && en.includes(null)) return true;
      const anyOf = get(b, "anyOf");
      if (isArray(anyOf) && anyOf.some(allowsNull)) return true;
      const oneOf = get(b, "oneOf");
      if (isArray(oneOf) && oneOf.some(allowsNull)) return true;
      return false;
    };
    if (isArray(out.anyOf) && !out.anyOf.some(allowsNull)) {
      out.anyOf = [...out.anyOf, { type: "null" }];
    } else if (isArray(out.oneOf) && !out.oneOf.some(allowsNull)) {
      out.oneOf = [...out.oneOf, { type: "null" }];
    }
  }
  return out;
}

const I64_MIN = -9223372036854775808n;
const I64_MAX = 9223372036854775807n;

function gemini(body: JsonObject, req: Request, acceptModelFunctionResponse: boolean, acceptResponseParts: boolean): void {
  const o = fields(body, "body");
  for (const [k, value] of members(o)) {
    const v = present(value);
    switch (k) {
      case "model":
      case "contents":
      case "systemInstruction":
      case "labels":
        break;
      case "tools":
        if (v !== undefined) {
          arr(v, k).forEach((item, i) => {
            const param = `tools[${i}]`;
            const t = fields(obj(item, param), param);
            for (const [tk, tv] of members(t)) {
              if (tk !== "functionDeclarations") throw new Refusal(code.BUILTIN_TOOL, `${param}.${tk}`);
              arr(tv, param).forEach((fv, j) => {
                const fp = `${param}.functionDeclarations[${j}]`;
                const f = fields(obj(fv, fp), fp);
                const declared: JsonObject = {};
                for (const [fk, value2] of members(f)) {
                  switch (fk) {
                    case "name":
                    case "description":
                      setMember(declared, fk, value2);
                      break;
                    case "parameters":
                      setMember(declared, fk, jsonSchema(value2));
                      break;
                    case "parametersJsonSchema":
                      setMember(declared, "parameters", value2);
                      break;
                    case "response":
                    case "responseJsonSchema":
                      req.dropped.add("tool_response_schema");
                      break;
                    default:
                      throw feature(`${fp}.${fk}`);
                  }
                }
                if (has(f, "parameters") && has(f, "parametersJsonSchema")) throw invalid(fp);
                req.tools.push(functionTool(declared, fp));
              });
            }
          });
        }
        break;
      case "toolConfig":
        if (v !== undefined) {
          const c = fields(obj(v, k), k);
          for (const [ck, cv] of members(c)) {
            if (ck !== "functionCallingConfig") throw feature(`toolConfig.${ck}`);
            const f = fields(obj(cv, "toolConfig.functionCallingConfig"), k);
            const n = present(get(f, "allowedFunctionNames"));
            const names = n === undefined ? [] : arr(n, "allowedFunctionNames").map((x) => text(x, "allowedFunctionNames"));
            for (const fk of sortedKeys(f)) {
              if (fk !== "mode" && fk !== "allowedFunctionNames") throw feature(`toolConfig.functionCallingConfig.${fk}`);
            }
            const modeValue = get(f, "mode");
            const mode = typeof modeValue === "string" ? modeValue : "AUTO";
            if ((mode === "AUTO" || mode === "MODE_UNSPECIFIED" || mode === "VALIDATED") && names.length === 0) req.toolChoice = { kind: "auto" };
            else if (mode === "ANY" && names.length === 0) req.toolChoice = { kind: "required" };
            else if (mode === "ANY" && names.length === 1) req.toolChoice = { kind: "named", name: names[0] as string };
            else if (mode === "NONE" && names.length === 0) req.toolChoice = { kind: "none" };
            else throw feature("toolConfig.functionCallingConfig");
          }
        }
        break;
      case "generationConfig":
        if (v !== undefined) geminiGeneration(fields(obj(v, k), k), req);
        break;
      case "safetySettings":
        if (v !== undefined) req.dropped.add("safety_settings");
        break;
      case "cachedContent":
        if (v !== undefined) throw new Refusal(code.CONTINUATION, k);
        break;
      default:
        if (v !== undefined) throw feature(k);
    }
  }
  const systemInstruction = present(get(o, "systemInstruction"));
  if (systemInstruction !== undefined) {
    const s = fields(obj(systemInstruction, "systemInstruction"), "systemInstruction");
    const parts = present(get(s, "parts"));
    if (parts !== undefined) {
      arr(parts, "systemInstruction.parts").forEach((value, i) => {
        const p = `systemInstruction.parts[${i}]`;
        const part = fields(obj(value, p), p);
        if (Object.keys(part).some((key) => key !== "text")) throw feature(p);
        req.system.push(text(get(part, "text"), p));
      });
    }
  }
  const contentsValue = get(o, "contents");
  if (contentsValue === undefined) throw invalid("contents");
  // Calls not yet answered, oldest first: results without an id answer the first open call of the same name.
  const open: Array<[string, string]> = [];
  const answered = new Map<string, string>();
  arr(contentsValue, "contents").forEach((value, i) => {
    const p = `contents[${i}]`;
    const content = fields(obj(value, p), p);
    const roleValue = get(content, "role");
    const r = typeof roleValue === "string" ? roleValue : "user";
    let role: "user" | "assistant";
    if (r === "user" || r === "function") role = "user";
    else if (r === "model") role = "assistant";
    else throw invalid(`${p}.role`);
    const parts: Part[] = [];
    let generated = 0;
    const partsValue = get(content, "parts");
    if (partsValue === undefined) throw invalid(p);
    const rawParts = arr(partsValue, p);
    if (role === "assistant" && acceptModelFunctionResponse && isGeminiFunctionResponseOnlyParts(rawParts)) {
      role = "user";
    }
    rawParts.forEach((partValue, j) => {
      const pp = `${p}.parts[${j}]`;
      const part = fields(obj(partValue, pp), pp);
      const sig = get(part, "thoughtSignature");
      const signature = typeof sig === "string" ? sig : undefined;
      for (const key of sortedKeys(part)) {
        if (!["text", "thought", "thoughtSignature", "functionCall", "functionResponse", "inlineData", "fileData"].includes(key)) {
          throw key === "executableCode" || key === "codeExecutionResult" ? new Refusal(code.BUILTIN_TOOL, pp) : feature(`${pp}.${key}`);
        }
      }
      if (has(part, "text")) {
        const t = text(get(part, "text"), pp);
        if (get(part, "thought") === true) {
          if (role !== "assistant") throw invalid(pp);
          parts.push({
            kind: "reasoning",
            thought: { text: t === "" ? undefined : t, carrier: signature === undefined ? undefined : Carrier.decodeBytes(signature) },
          });
        } else {
          parts.push({ kind: "text", text: t });
        }
      } else if (has(part, "functionCall")) {
        if (role !== "assistant") throw invalid(pp);
        const f = fields(obj(get(part, "functionCall"), pp), pp);
        const name = text(get(f, "name"), `${pp}.functionCall.name`);
        const idValue = present(get(f, "id"));
        let id: string;
        if (idValue !== undefined && idValue !== "") {
          id = splitId(text(idValue, pp)).id;
        } else {
          generated += 1;
          id = `gm_${i}_${generated - 1}`;
        }
        const args = present(get(f, "args")) ?? {};
        if (!isObject(args)) throw invalid(`${pp}.functionCall.args`);
        open.push([id, name]);
        parts.push({ kind: "call", call: { id, name, arguments: toJsonString(args), signature: undefined } });
      } else if (has(part, "functionResponse")) {
        if (role !== "user") throw invalid(pp);
        const f = fields(obj(get(part, "functionResponse"), pp), pp);
        for (const key of sortedKeys(f)) {
          if (!["id", "name", "response"].includes(key) && !(acceptResponseParts && key === "parts")) throw feature(`${pp}.functionResponse.${key}`);
        }
        const name = text(get(f, "name"), `${pp}.functionResponse.name`);
        const idValue = present(get(f, "id"));
        let id: string;
        if (idValue !== undefined && idValue !== "") {
          id = splitId(text(idValue, pp)).id;
          const position = open.findIndex(([openId]) => openId === id);
          const known = position >= 0 ? (open.splice(position, 1)[0] as [string, string])[1] : answered.get(id);
          if (known !== name) throw invalid(`${pp}.functionResponse`);
        } else {
          const position = open.findIndex(([, openName]) => openName === name);
          if (position < 0) throw invalid(`${pp}.functionResponse`);
          id = (open.splice(position, 1)[0] as [string, string])[0];
        }
        answered.set(id, name);
        const response = present(get(f, "response"));
        if (response === undefined) throw invalid(`${pp}.functionResponse.response`);
        const only = (key: string): string | undefined => {
          if (!isObject(response) || Object.keys(response).length !== 1) return undefined;
          const value2 = get(response, key);
          return typeof value2 === "string" ? value2 : undefined;
        };
        let textContent: string;
        let isError = false;
        const output = only("output");
        const error = only("error");
        if (typeof response === "string") {
          textContent = response;
        } else if (output !== undefined) {
          textContent = output;
        } else if (error !== undefined) {
          textContent = error;
          isError = true;
        } else {
          textContent = toJsonString(response);
        }
        const images = acceptResponseParts ? geminiResponseImages(present(get(f, "parts")), `${pp}.functionResponse.parts`) : [];
        parts.push({ kind: "result", result: { id, name, content: [{ kind: "text", text: textContent }, ...images], isError } });
      } else if (has(part, "inlineData")) {
        const d = fields(obj(get(part, "inlineData"), pp), pp);
        const media = text(get(d, "mimeType"), pp);
        if (media.startsWith("image/")) {
          parts.push({ kind: "image", image: { kind: "data", mediaType: media, data: text(get(d, "data"), pp) } });
        } else if (media.startsWith("audio/")) {
          throw new Refusal(code.AUDIO, pp);
        } else {
          throw new Refusal(code.FILE, pp);
        }
      } else if (has(part, "fileData")) {
        throw new Refusal(code.FILE, pp);
      } else if (signature !== undefined) {
        // A bare signature part: the reasoning carrier of the turn.
        parts.push({ kind: "reasoning", thought: { text: undefined, carrier: Carrier.decodeBytes(signature) } });
      } else {
        throw feature(pp);
      }
    });
    req.turns.push({ role, parts });
  });
}

/**
 * A Gemini `functionResponse.parts` list (`gray-lane-translation-v5`): each entry an inline image (`inlineData`, an
 * `image/*` type, its `data`; a `displayName` is read and not used). A file by reference, audio or another type, and
 * any other member (as `willContinue` or `scheduling` on the response) are refused. Null or absent: none.
 */
function geminiResponseImages(value: Json | undefined, p: string): ResultPart[] {
  if (value === undefined) return [];
  return arr(value, p).map((item, j): ResultPart => {
    const pp = `${p}[${j}]`;
    const part = fields(obj(item, pp), pp);
    for (const key of sortedKeys(part)) {
      if (key === "fileData") throw new Refusal(code.FILE, pp);
      if (key !== "inlineData") throw feature(`${pp}.${key}`);
    }
    const d = fields(obj(get(part, "inlineData"), `${pp}.inlineData`), `${pp}.inlineData`);
    for (const key of sortedKeys(d)) {
      if (!["mimeType", "data", "displayName"].includes(key)) throw feature(`${pp}.inlineData.${key}`);
    }
    const name = present(get(d, "displayName"));
    if (name !== undefined) text(name, `${pp}.inlineData.displayName`);
    const media = text(get(d, "mimeType"), `${pp}.inlineData.mimeType`);
    if (media.startsWith("audio/")) throw new Refusal(code.AUDIO, pp);
    if (!media.startsWith("image/")) throw new Refusal(code.FILE, pp);
    return { kind: "image", image: { kind: "data", mediaType: media, data: text(get(d, "data"), `${pp}.inlineData.data`) } };
  });
}

function geminiGeneration(g: JsonObject, req: Request): void {
  let mime: string | undefined;
  let schema: Json | undefined;
  for (const [k, value] of members(g)) {
    const v = present(value);
    const p = `generationConfig.${k}`;
    switch (k) {
      case "temperature":
        req.temperature = number(v, p);
        break;
      case "topP":
        req.topP = number(v, p);
        break;
      case "topK":
        req.topK = number(v, p);
        break;
      case "seed":
        req.seed = number(v, p);
        break;
      case "presencePenalty":
        req.presencePenalty = number(v, p);
        break;
      case "frequencyPenalty":
        req.frequencyPenalty = number(v, p);
        break;
      case "maxOutputTokens":
        req.maxTokens = uint(v, p);
        break;
      case "stopSequences":
        req.stop = stopList(v, p);
        break;
      case "candidateCount": {
        const n = uint(v, p);
        if (n !== undefined && n !== 1n) throw new Refusal(code.CANDIDATES, p);
        break;
      }
      case "responseLogprobs":
        if (boolean(v, p) === true) throw new Refusal(code.LOGPROBS, p);
        break;
      case "logprobs":
        if (v !== undefined) throw new Refusal(code.LOGPROBS, p);
        break;
      case "speechConfig":
        if (v !== undefined) throw new Refusal(code.AUDIO, p);
        break;
      case "responseModalities":
        if (v !== undefined) {
          for (const mode of arr(v, p)) {
            if (mode === "TEXT") continue;
            if (mode === "AUDIO") throw new Refusal(code.AUDIO, p);
            throw feature(p);
          }
        }
        break;
      case "responseMimeType":
        mime = v === undefined ? undefined : text(v, p);
        break;
      case "responseSchema":
        if (v !== undefined) schema = jsonSchema(v);
        break;
      case "responseJsonSchema":
        if (v !== undefined) schema = v;
        break;
      case "thinkingConfig":
        if (v !== undefined) {
          const t = fields(obj(v, p), p);
          for (const [tk, tv] of members(t)) {
            if (tk === "thinkingBudget") {
              const n = typeof tv === "bigint" && tv >= I64_MIN && tv <= I64_MAX ? tv : undefined;
              if (n === 0n) req.reasoning = { kind: "disabled" };
              else if (n === -1n) req.reasoning = { kind: "effort", effort: "medium" };
              else if (n !== undefined && n > 0n) req.reasoning = { kind: "budget", budget: n };
              else throw new Refusal(code.VALUE, `${p}.${tk}`);
            } else if (tk === "thinkingLevel") {
              req.reasoning = effortValue(text(tv, p).toLowerCase(), `${p}.${tk}`);
            } else if (tk === "includeThoughts") {
              if (present(tv) !== undefined) req.dropped.add("include_thoughts");
            } else {
              throw feature(`${p}.${tk}`);
            }
          }
        }
        break;
      case "mediaResolution":
        if (v !== undefined) req.dropped.add("media_resolution");
        break;
      default:
        if (v !== undefined) throw feature(p);
    }
  }
  if (has(g, "responseSchema") && has(g, "responseJsonSchema")) throw invalid("generationConfig.responseSchema");
  if ((mime === undefined || mime === "text/plain") && schema === undefined) req.format = undefined;
  else if (mime === "application/json" && schema === undefined) req.format = { kind: "json_object" };
  else if (mime === "application/json" && schema !== undefined) {
    req.format = { kind: "json_schema", name: "output", schema, strict: undefined, description: undefined };
  } else throw new Refusal(code.VALUE, "generationConfig.responseMimeType");
}

