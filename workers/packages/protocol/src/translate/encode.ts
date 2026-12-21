/**
 * Upstream request encoders (crates/gray-protocol/src/translate/encode.rs). Each one renders the
 * whole IR or refuses: a feature the target cannot carry is either an advisory drop (recorded in
 * `Request.dropped`) or a refusal, never a silent loss.
 *
 * Integers in the bodies are `bigint`, so `toJsonString` writes them as serde_json does.
 */
import { type Json, type JsonObject, asU64, get, isArray, isObject, parseStrict, pointer, setMember } from "@gray/json";
import { rustTrim } from "../text.ts";
import type { Protocol } from "../types.ts";
import {
  type Call,
  type Image,
  type JsonNumber,
  type Part,
  type Reasoning,
  type Request,
  type ToolResult,
  type Thought,
  type Turn,
  imageUrl,
  reasoningBudget,
  reasoningEffort,
  resultHasImage,
  resultText,
  saturatingAdd,
} from "./ir.ts";
import { Refusal, TRANSLATION_CODES as code } from "./refusal.ts";

/** Default output cap when the client gave none and the target requires one (encode.rs `DEFAULT_MAX_TOKENS`). */
export const DEFAULT_MAX_TOKENS = 4096n;
/** Anthropic's smallest thinking budget (encode.rs `MIN_THINKING_BUDGET`). */
export const MIN_THINKING_BUDGET = 1024n;
/** Maximum u32 value, used to bound pre-admission placeholders so `upstreamContract` never overflows. */
const U32_MAX = 4294967295;
const U32_MAX_BIGINT = 4294967295n;
/** Gemini's skip value for a function call that has no thought signature. */
export const SKIP_SIGNATURE = "skip_thought_signature_validator";

function feature(param: string): Refusal {
  return new Refusal(code.FEATURE, param);
}

export interface EncodeOptions {
  /**
   * To OpenAI Chat, a tool result carrying images (`gray-lane-translation-v5`, live): its `tool` message keeps the
   * result's text, and after the turn's `tool` messages one `user` message carries those images, in order, and
   * nothing else. Chat's `tool` message takes text only. `false` keeps `v2` to `v4` frozen, refusing such a result.
   */
  readonly spillToolResultImages?: boolean;
  /**
   * To Gemini, a tool result carrying inline images (`gray-lane-translation-v5`, live): its `functionResponse`
   * carries them as `parts` (`inlineData`); an image by URL is refused. `false` keeps `v2` to `v4` frozen, refusing
   * such a result.
   */
  readonly geminiFunctionResponseParts?: boolean;
  /**
   * To OpenAI Chat or Responses, emit `reasoning_effort: "none"` / `reasoning: { effort: "none" }` when reasoning is
   * disabled on verified non-mandatory GPT-5.4+/5.5/5.6/6.x models (`gray-lane-translation-v6`, live). `false` keeps
   * `v2` to `v5` frozen (where only `gpt-5.1`, `gpt-5.2` and `gpt-5.4` emitted `"none"`).
   */
  readonly acceptGpt6ReasoningNone?: boolean;
  /**
   * To Anthropic Messages, emit `thinking: { type: "adaptive" }` + `output_config.effort` on Claude models that use
   * adaptive thinking (`usesAnthropicAdaptiveThinking`) instead of `budget_tokens` (`gray-lane-translation-v7`, live).
   * `false` keeps `v2` to `v6` frozen.
   */
  readonly anthropicAdaptiveThinking?: boolean;
  /**
   * To Anthropic Messages on legacy (`budget_tokens`) models when the client omitted an output cap and the decoded
   * reasoning budget is `>= DEFAULT_MAX_TOKENS` (4096), set the pre-admission placeholder `max_tokens` to
   * `budget + DEFAULT_MAX_TOKENS` so `fitThinking` preserves the budget until admission writes the model cap
   * (`gray-lane-translation-v7`, live). `false` keeps `v2` to `v6` frozen.
   */
  readonly anthropicLegacyThinkingPlaceholderCap?: boolean;
  /**
   * To OpenAI Chat, merge leading `req.system` segments into one leading `system` message and merge consecutive `user`
   * messages while keeping `tool` messages strictly adjacent to `assistant` `tool_calls` (`gray-lane-translation-v7`,
   * live). `false` keeps `v2` to `v6` frozen.
   */
  readonly mergeChatSystemAndUser?: boolean;
  /**
   * Fold mid-turn `system`/`developer` turns into `user` turns instead of emitting mid-conversation `system` messages
   * (Chat) or refusing `messages.system` (Anthropic, Gemini) (`gray-lane-translation-v7`, live). `false` keeps `v2`
   * to `v6` frozen.
   */
  readonly foldMidTurnSystemToUser?: boolean;
  /**
   * Disclose `"system_folded"` in `dropped` whenever a mid-conversation `system` turn is folded into a `user` turn
   * (Chat, Anthropic and Gemini targets). `translateRequest` sets it for the requests `gray-lane-translation-v8`
   * translates (`hasTranslationV8Features`); every other request keeps v7's undeclared fold.
   */
  readonly reportSystemFolded?: boolean;
}

/** `request`: renders the IR as a request body of `to`, or throws a Refusal. */
export function encodeRequest(to: Protocol, req: Request, options?: EncodeOptions): JsonObject {
  switch (to) {
    case "open_ai_chat":
      return chat(
        req,
        options?.spillToolResultImages ?? true,
        options?.acceptGpt6ReasoningNone ?? true,
        options?.mergeChatSystemAndUser ?? true,
        options?.foldMidTurnSystemToUser ?? true,
        options?.reportSystemFolded ?? false,
      );
    case "open_ai_responses":
      return responses(req, options?.acceptGpt6ReasoningNone ?? true);
    case "anthropic_messages":
      return anthropic(
        req,
        options?.anthropicAdaptiveThinking ?? true,
        options?.anthropicLegacyThinkingPlaceholderCap ?? true,
        options?.foldMidTurnSystemToUser ?? true,
        options?.reportSystemFolded ?? false,
      );
    case "gemini":
      return gemini(
        req,
        options?.geminiFunctionResponseParts ?? true,
        options?.foldMidTurnSystemToUser ?? true,
        options?.reportSystemFolded ?? false,
      );
    default:
      throw feature("protocol");
  }
}

function origin(thought: Thought): Protocol | undefined {
  return thought.carrier?.origin;
}

function put(o: JsonObject, key: string, v: Json | undefined): void {
  if (v !== undefined) setMember(o, key, v);
}

function argumentsObject(call: Call): JsonObject {
  if (rustTrim(call.arguments) === "") return {};
  let value: Json;
  try {
    value = parseStrict(call.arguments);
  } catch {
    throw new Refusal(code.INVALID, `tool_calls.${call.id}.arguments`);
  }
  if (!isObject(value)) throw new Refusal(code.INVALID, `tool_calls.${call.id}.arguments`);
  return value;
}

function dropUnsigned(req: Request, keep: Protocol): void {
  const lost = req.turns.some((t) => t.parts.some((p) => p.kind === "reasoning" && origin(p.thought) !== keep));
  if (lost) req.dropped.add("reasoning_signature");
}

function droppedSampling(req: Request, names: readonly string[]): void {
  for (const name of names) {
    let present = false;
    switch (name) {
      case "seed":
        present = req.seed !== undefined;
        break;
      case "presence_penalty":
        present = req.presencePenalty !== undefined;
        break;
      case "frequency_penalty":
        present = req.frequencyPenalty !== undefined;
        break;
      case "top_k":
        present = req.topK !== undefined;
        break;
      case "prompt_cache_key":
        present = req.promptCacheKey !== undefined;
        break;
      case "prompt_cache_retention":
        present = req.promptCacheRetention !== undefined;
        break;
    }
    if (present) req.dropped.add(name);
  }
}

function resultErrors(req: Request): void {
  if (req.turns.some((t) => t.parts.some((p) => p.kind === "result" && p.result.isError))) req.dropped.add("tool_result_is_error");
}

function texts(parts: readonly Part[]): string {
  return parts
    .filter((p): p is { kind: "text"; text: string } => p.kind === "text")
    .map((p) => p.text)
    .join("\n\n");
}

/** End index (exclusive) of the maximal contiguous non-assistant run starting at `start`. */
function nonAssistantRunEnd(turns: readonly Turn[], start: number): number {
  let end = start;
  while (end < turns.length && turns[end]!.role !== "assistant") end += 1;
  return end;
}

/** Whether a contiguous non-assistant run contains both a mid-turn `system` turn and at least one tool `result`. */
function runHasSystemAndResult(turns: readonly Turn[], start: number, end: number): boolean {
  let hasSystem = false;
  let hasResult = false;
  for (let i = start; i < end; i++) {
    const turn = turns[i]!;
    if (turn.role === "system") hasSystem = true;
    else if (turn.parts.some((p) => p.kind === "result")) hasResult = true;
    if (hasSystem && hasResult) return true;
  }
  return false;
}

// ------------------------------------------------------------------------------------- Chat ----

/**
 * Appends a Chat `user` message, merging with a preceding `user` message when `merge` is enabled
 * (`gray-lane-translation-v7`). Two plain-text messages join with `"\n\n"`; whenever either side is a multipart
 * array (e.g. images or spilled tool-result images), parts are concatenated in order so non-text content is never
 * string-joined.
 */
function pushChatUser(messages: Json[], content: Json, merge: boolean): void {
  if (merge) {
    const last = messages[messages.length - 1];
    if (last !== undefined && isObject(last) && get(last, "role") === "user") {
      const prev = get(last, "content");
      if (typeof prev === "string" && typeof content === "string") {
        last.content = `${prev}\n\n${content}`;
        return;
      }
      const prevParts: Json[] = isArray(prev) ? prev : typeof prev === "string" ? [{ type: "text", text: prev }] : [];
      const nextParts: Json[] = isArray(content) ? content : typeof content === "string" ? [{ type: "text", text: content }] : [];
      last.content = [...prevParts, ...nextParts];
      return;
    }
  }
  messages.push({ role: "user", content });
}

function chat(
  req: Request,
  spillResultImages: boolean,
  acceptGpt6ReasoningNone: boolean,
  mergeSystemAndUser: boolean,
  foldMidTurnSystem: boolean,
  reportSystemFolded: boolean,
): JsonObject {
  dropUnsigned(req, "open_ai_chat");
  droppedSampling(req, ["top_k"]);
  resultErrors(req);
  const messages: Json[] = [];
  if (mergeSystemAndUser) {
    if (req.system.length > 0) messages.push({ role: "system", content: req.system.join("\n\n") });
  } else {
    for (const s of req.system) messages.push({ role: "system", content: s });
  }
  for (let i = 0; i < req.turns.length; i++) {
    const turn = req.turns[i]!;
    if (foldMidTurnSystem && turn.role !== "assistant") {
      const end = nonAssistantRunEnd(req.turns, i);
      if (runHasSystemAndResult(req.turns, i, end)) {
        // Emit every tool result from the contiguous non-assistant run first so `role: "tool"` stays strictly
        // adjacent to the preceding `assistant` `tool_calls`, followed by spilled images and folded system / user
        // parts in their original relative order.
        const spilled: JsonObject[] = [];
        for (let k = i; k < end; k++) {
          const t = req.turns[k]!;
          if (t.role !== "user") continue;
          for (const part of t.parts) {
            if (part.kind === "result") {
              if (resultHasImage(part.result)) {
                if (!spillResultImages) throw feature("messages.tool_result.image");
                for (const c of part.result.content) {
                  if (c.kind === "image") spilled.push({ type: "image_url", image_url: { url: imageUrl(c.image) } });
                }
              }
              messages.push({ role: "tool", tool_call_id: part.result.id, content: resultText(part.result, "\n") });
            } else if (part.kind === "call" || part.kind === "reasoning") {
              throw new Refusal(code.INVALID, "messages");
            }
          }
        }
        if (spilled.length > 0) pushChatUser(messages, spilled, mergeSystemAndUser);
        for (let k = i; k < end; k++) {
          const t = req.turns[k]!;
          if (t.role === "system") {
            if (reportSystemFolded) req.dropped.add("system_folded");
            const text = texts(t.parts);
            if (text !== "") pushChatUser(messages, text, mergeSystemAndUser);
            continue;
          }
          const parts: JsonObject[] = [];
          for (const part of t.parts) {
            if (part.kind === "text") parts.push({ type: "text", text: part.text });
            else if (part.kind === "image") parts.push({ type: "image_url", image_url: { url: imageUrl(part.image) } });
          }
          if (parts.length === 0) continue;
          const only = parts.length === 1 ? (parts[0] as JsonObject) : undefined;
          const content: Json = only !== undefined && get(only, "type") === "text" ? (get(only, "text") ?? null) : parts;
          pushChatUser(messages, content, mergeSystemAndUser);
        }
        i = end - 1;
        continue;
      }
    }
    switch (turn.role) {
      case "system": {
        const text = texts(turn.parts);
        if (foldMidTurnSystem) {
          if (reportSystemFolded) req.dropped.add("system_folded");
          if (text !== "") pushChatUser(messages, text, mergeSystemAndUser);
        } else {
          messages.push({ role: "system", content: text });
        }
        break;
      }
      case "user": {
        const parts: JsonObject[] = [];
        const spilled: JsonObject[] = [];
        for (const part of turn.parts) {
          switch (part.kind) {
            case "result":
              if (resultHasImage(part.result)) {
                if (!spillResultImages) throw feature("messages.tool_result.image");
                for (const c of part.result.content) {
                  if (c.kind === "image") spilled.push({ type: "image_url", image_url: { url: imageUrl(c.image) } });
                }
              }
              messages.push({ role: "tool", tool_call_id: part.result.id, content: resultText(part.result, "\n") });
              break;
            case "text":
              parts.push({ type: "text", text: part.text });
              break;
            case "image":
              parts.push({ type: "image_url", image_url: { url: imageUrl(part.image) } });
              break;
            case "call":
            case "reasoning":
              throw new Refusal(code.INVALID, "messages");
          }
        }
        if (spilled.length > 0) pushChatUser(messages, spilled, mergeSystemAndUser);
        if (parts.length === 0) break;
        const only = parts.length === 1 ? (parts[0] as JsonObject) : undefined;
        const content: Json = only !== undefined && get(only, "type") === "text" ? (get(only, "text") ?? null) : parts;
        pushChatUser(messages, content, mergeSystemAndUser);
        break;
      }
      case "assistant": {
        const m: JsonObject = { role: "assistant" };
        const text = turn.parts
          .filter((p): p is { kind: "text"; text: string } => p.kind === "text")
          .map((p) => p.text)
          .join("");
        const reasoning: string[] = [];
        const calls: Json[] = [];
        for (const p of turn.parts) {
          if (p.kind === "reasoning" && origin(p.thought) === "open_ai_chat" && p.thought.text !== undefined) reasoning.push(p.thought.text);
          if (p.kind === "call") {
            calls.push({ id: p.call.id, type: "function", function: { name: p.call.name, arguments: p.call.arguments } });
          }
        }
        if (turn.parts.some((p) => p.kind === "image" || p.kind === "result")) throw new Refusal(code.INVALID, "messages");
        m.content = text === "" && calls.length > 0 ? null : text;
        if (reasoning.length > 0) m.reasoning_content = reasoning.join("");
        if (calls.length > 0) m.tool_calls = calls;
        messages.push(m);
        break;
      }
    }
  }
  validateToolNames(req, OPENAI_TOOL_NAME);
  const o: JsonObject = { model: req.model, messages };
  if (req.tools.length > 0) {
    o.tools = req.tools.map((t) => {
      const f: JsonObject = { name: t.name };
      put(f, "description", t.description);
      f.parameters = t.parameters;
      put(f, "strict", t.strict);
      return { type: "function", function: f };
    });
  }
  if (req.toolChoice !== undefined) {
    const c = req.toolChoice;
    if (req.tools.length === 0 && (c.kind === "required" || c.kind === "named")) throw new Refusal(code.INVALID, "tool_choice");
    // A web_search the translation took out (v5) leaves no tool to choose among: `auto` then says nothing, and some
    // Chat upstreams refuse a `tool_choice` without `tools`. Only then; every other request keeps v4's bytes.
    const moot = c.kind === "auto" && req.tools.length === 0 && (req.droppedLiveWebSearch || req.withheldDeferredTools);
    if (!moot) o.tool_choice = c.kind === "named" ? { type: "function", function: { name: c.name } } : c.kind;
  }
  if (req.tools.length > 0) put(o, "parallel_tool_calls", req.parallelToolCalls);
  const format = req.format;
  if (format !== undefined) {
    if (format.kind === "text") o.response_format = { type: "text" };
    else if (format.kind === "json_object") o.response_format = { type: "json_object" };
    else {
      const s: JsonObject = { name: format.name, schema: format.schema };
      put(s, "strict", format.strict);
      put(s, "description", format.description);
      o.response_format = { type: "json_schema", json_schema: s };
    }
  }
  if (req.reasoning !== undefined) {
    if (req.reasoning.kind === "disabled") {
      if (supportsOpenAiReasoningNone(req.model, acceptGpt6ReasoningNone)) o.reasoning_effort = "none";
      else req.dropped.add("reasoning");
    } else {
      o.reasoning_effort = reasoningEffort(req.reasoning) ?? null;
    }
  }
  putNumber(o, "temperature", req.temperature);
  putNumber(o, "top_p", req.topP);
  putNumber(o, "seed", req.seed);
  putNumber(o, "presence_penalty", req.presencePenalty);
  putNumber(o, "frequency_penalty", req.frequencyPenalty);
  if (req.stop.length > 0) {
    if (req.stop.length > 4) throw new Refusal(code.VALUE, "stop");
    o.stop = [...req.stop];
  }
  put(o, "max_completion_tokens", req.maxTokens);
  if (req.stream) {
    o.stream = true;
    o.stream_options = { include_usage: true };
  }
  put(o, "prompt_cache_key", req.promptCacheKey);
  put(o, "prompt_cache_retention", req.promptCacheRetention);
  return o;
}

const OPENAI_TOOL_NAME = /^[a-zA-Z0-9_-]{1,64}$/;
const ANTHROPIC_TOOL_NAME = /^[a-zA-Z0-9_-]{1,128}$/;
const GEMINI_TOOL_NAME = /^[a-zA-Z_][a-zA-Z0-9_.\-:]{0,63}$/;

function validateToolNames(req: Request, pattern: RegExp): void {
  for (const t of req.tools) {
    if (!pattern.test(t.name)) throw new Refusal(code.VALUE, "tools.name");
  }
  if (req.toolChoice?.kind === "named" && !pattern.test(req.toolChoice.name)) {
    throw new Refusal(code.VALUE, "tool_choice");
  }
  for (const turn of req.turns) {
    for (const part of turn.parts) {
      if (part.kind === "call" && !pattern.test(part.call.name)) {
        throw new Refusal(code.VALUE, "tools.name");
      }
      if (part.kind === "result" && part.result.name !== undefined && !pattern.test(part.result.name)) {
        throw new Refusal(code.VALUE, "tools.name");
      }
    }
  }
}

/** OpenAI models verified to accept `reasoning_effort: "none"` / `reasoning.effort: "none"` in v2..v5 (CI-21). */
const OPENAI_REASONING_NONE_V5 = /^(?:openai\/)?gpt-5\.(?:1|2|4)(?:-\d{4}-\d{2}-\d{2})?$/i;

/**
 * Additional non-mandatory OpenAI GPT-5.4+/5.5/5.6/6.x models verified to accept `effort: "none"` (`gray-lane-translation-v6`).
 * Mandatory-reasoning variants (such as `gpt-6-astra`, `gpt-6.1-sol`, `gpt-6.2-sol`, `gpt-6.2-astra`, `gpt-6.3-astra`,
 * `gpt-5.4-pro`, `gpt-5.5-pro`) reject `"none"` and are excluded.
 */
const OPENAI_REASONING_NONE_V6_ONLY =
  /^(?:openai\/)?(?:gpt-5\.4-(?:mini|nano)|gpt-5\.5|gpt-5\.6-(?:luna|terra|sol|cyber)(?:-pro)?|gpt-6-(?:luna|sol)(?:-pro)?|gpt-6\.1-terra)(?:-\d{4}-\d{2}-\d{2})?$/i;

/** Whether `model` gains `effort: "none"` support in `gray-lane-translation-v6` (and did not have it in v2..v5). */
export function supportsOpenAiReasoningNoneV6Only(model: string): boolean {
  return OPENAI_REASONING_NONE_V6_ONLY.test(model);
}

/** OpenAI models verified to accept `reasoning_effort: "none"` / `reasoning.effort: "none"`. */
function supportsOpenAiReasoningNone(model: string, acceptV6: boolean): boolean {
  return OPENAI_REASONING_NONE_V5.test(model) || (acceptV6 && OPENAI_REASONING_NONE_V6_ONLY.test(model));
}

function putNumber(o: JsonObject, key: string, v: JsonNumber | undefined): void {
  if (v !== undefined) setMember(o, key, v);
}

// -------------------------------------------------------------------------------- Responses ----

function responsesParts(parts: readonly Part[]): JsonObject[] {
  const out: JsonObject[] = [];
  for (const p of parts) {
    if (p.kind === "text") out.push({ type: "input_text", text: p.text });
    else if (p.kind === "image") out.push({ type: "input_image", image_url: imageUrl(p.image), detail: "auto" });
  }
  return out;
}

function responses(req: Request, acceptGpt6ReasoningNone: boolean): JsonObject {
  dropUnsigned(req, "open_ai_responses");
  droppedSampling(req, ["seed", "presence_penalty", "frequency_penalty", "top_k"]);
  resultErrors(req);
  if (req.stop.length > 0) throw feature("stop");
  const input: Json[] = [];
  const o: JsonObject = { model: req.model };
  if (req.system.length === 1) {
    o.instructions = req.system[0] as string;
  } else if (req.system.length > 1) {
    input.push({ type: "message", role: "system", content: req.system.map((s) => ({ type: "input_text", text: s })) });
  }
  for (const turn of req.turns) {
    switch (turn.role) {
      case "system":
        input.push({ type: "message", role: "system", content: responsesParts(turn.parts) });
        break;
      case "user": {
        for (const part of turn.parts) {
          if (part.kind !== "result") continue;
          const r = part.result;
          const output: Json = resultHasImage(r)
            ? r.content.map((c): Json =>
                c.kind === "text" ? { type: "input_text", text: c.text } : { type: "input_image", image_url: imageUrl(c.image), detail: "auto" },
              )
            : resultText(r, "\n");
          input.push({ type: "function_call_output", call_id: r.id, output });
        }
        const parts = responsesParts(turn.parts);
        if (parts.length > 0) input.push({ type: "message", role: "user", content: parts });
        break;
      }
      case "assistant":
        for (const part of turn.parts) {
          switch (part.kind) {
            case "text":
              if (part.text !== "") input.push({ type: "message", role: "assistant", content: part.text });
              break;
            case "call":
              input.push({ type: "function_call", call_id: part.call.id, name: part.call.name, arguments: part.call.arguments });
              break;
            case "reasoning": {
              const c = part.thought.carrier;
              if (c === undefined || c.origin !== "open_ai_responses") break;
              const t = part.thought.text;
              const summary: Json[] = t !== undefined && t !== "" ? [{ type: "summary_text", text: t }] : [];
              const item: JsonObject = { type: "reasoning", summary };
              const e = c.getStr("e");
              if (e !== undefined) item.encrypted_content = e;
              input.push(item);
              break;
            }
            case "image":
            case "result":
              throw new Refusal(code.INVALID, "input");
          }
        }
        break;
    }
  }
  validateToolNames(req, OPENAI_TOOL_NAME);
  o.input = input;
  if (req.tools.length > 0) {
    o.tools = req.tools.map((t) => {
      const f: JsonObject = { type: "function", name: t.name };
      put(f, "description", t.description);
      f.parameters = t.parameters;
      // Responses defaults `strict` to true, which rejects many ordinary schemas; the other
      // protocols default to false.
      f.strict = t.strict ?? false;
      return f;
    });
  }
  if (req.toolChoice !== undefined) {
    const c = req.toolChoice;
    if (req.tools.length === 0 && (c.kind === "required" || c.kind === "named")) throw new Refusal(code.INVALID, "tool_choice");
    const moot = c.kind === "auto" && req.tools.length === 0 && req.withheldDeferredTools;
    if (!moot) o.tool_choice = c.kind === "named" ? { type: "function", name: c.name } : c.kind;
  }
  if (req.tools.length > 0) put(o, "parallel_tool_calls", req.parallelToolCalls);
  const format = req.format;
  if (format !== undefined) {
    let f: JsonObject;
    if (format.kind === "text") f = { type: "text" };
    else if (format.kind === "json_object") f = { type: "json_object" };
    else {
      f = { type: "json_schema", name: format.name, schema: format.schema, strict: format.strict ?? false };
      put(f, "description", format.description);
    }
    o.text = { format: f };
  }
  if (req.reasoning !== undefined) {
    if (req.reasoning.kind === "disabled") {
      if (supportsOpenAiReasoningNone(req.model, acceptGpt6ReasoningNone)) o.reasoning = { effort: "none" };
      else req.dropped.add("reasoning");
    } else {
      o.reasoning = { effort: reasoningEffort(req.reasoning) ?? null, summary: "auto" };
      o.include = ["reasoning.encrypted_content"];
    }
  }
  putNumber(o, "temperature", req.temperature);
  putNumber(o, "top_p", req.topP);
  put(o, "max_output_tokens", req.maxTokens);
  o.store = false;
  if (req.stream) o.stream = true;
  put(o, "prompt_cache_key", req.promptCacheKey);
  put(o, "prompt_cache_retention", req.promptCacheRetention);
  return o;
}

// -------------------------------------------------------------------------------- Anthropic ----

function anthropicImage(i: Image): JsonObject {
  return i.kind === "data"
    ? { type: "image", source: { type: "base64", media_type: i.mediaType, data: i.data } }
    : { type: "image", source: { type: "url", url: i.url } };
}

/** The native thinking block an Anthropic carrier stands for. */
function anthropicThinking(th: Thought): JsonObject | undefined {
  const c = th.carrier;
  if (c === undefined || c.origin !== "anthropic_messages") return undefined;
  const data = c.getStr("r");
  if (data !== undefined) return { type: "redacted_thinking", data };
  const signature = c.getStr("s");
  if (signature === undefined) return undefined;
  const text = c.getStr("t") ?? th.text ?? "";
  return { type: "thinking", thinking: text, signature };
}

/** Merges consecutive messages of one role (each protocol alternates). */
function mergeRoles(messages: Array<[string, Json[]]>): Array<[string, Json[]]> {
  const out: Array<[string, Json[]]> = [];
  for (const [role, parts] of messages) {
    if (parts.length === 0) continue;
    const last = out[out.length - 1];
    if (last !== undefined && last[0] === role) last[1].push(...parts);
    else out.push([role, parts]);
  }
  return out;
}

function asF64(n: JsonNumber): number {
  return typeof n === "bigint" ? Number(n) : n;
}

/**
 * Pattern for family-first versioned Claude model ids (canonical slugs like `anthropic/claude-opus-5.5`, bare vendor
 * ids like `claude-opus-5-5-20260901`, Bedrock ids like `us.anthropic.claude-opus-5-5-v1:0`, and `:batch` / `@tag`).
 */
const CLAUDE_FAMILY_VERSION_MODEL = /(?:^|[./])claude-(?<family>[a-z]+)-(?<major>[0-9]+)(?:[.-](?<minor>[0-9]{1,2}))?(?:$|[-:@])/i;

/**
 * Pattern for version-first Claude model ids / canonical slugs (e.g. `anthropic/claude-4.7-opus-20260416`,
 * `anthropic/claude-4.8-opus-20260528`, `anthropic/claude-5-fable-20260609`).
 */
const CLAUDE_VERSION_FAMILY_MODEL = /(?:^|[./])claude-(?<major>[0-9]+)(?:[.-](?<minor>[0-9]{1,2}))?-(?<family>[a-z]+)(?:$|[-:@])/i;

/** Pattern for unversioned `claude-<family>-latest` aliases (e.g. `~anthropic/claude-opus-latest`). */
const CLAUDE_LATEST_ALIAS = /(?:^|[./])claude-(?:fable|mythos|opus|sonnet|haiku)-latest(?:$|[:@])/i;

/**
 * Whether an Anthropic Messages target `model` uses adaptive thinking (`thinking: { type: "adaptive" }` +
 * `output_config.effort`) rather than legacy `thinking: { type: "enabled", budget_tokens }`
 * (`gray-lane-translation-v7`).
 *
 * Kept purely name-based (no live catalog lookup) because `gray-lane-verify` replays `translateRequest` offline
 * from the receipt and client request bytes alone.
 *
 * Matches `claude-fable-*` / `claude-mythos-*` (any version), any Claude `major >= 5` (`opus-5`, `sonnet-5`,
 * `opus-5.5`, `sonnet-5.5`, `haiku-5.5`, `6.x+`), `claude-opus-4.7` / `4.8` (`opus` with `major === 4 && minor >= 7`),
 * both family-first (`claude-opus-4.7`) and version-first (`claude-4.7-opus-20260416`, `claude-5-fable-20260609`)
 * spellings, plus unversioned `claude-{fable,mythos,opus,sonnet,haiku}-latest` aliases. Older models (`4.6` and below)
 * keep `budget_tokens`.
 */
export function usesAnthropicAdaptiveThinking(model: string): boolean {
  if (CLAUDE_LATEST_ALIAS.test(model)) return true;
  const match = CLAUDE_FAMILY_VERSION_MODEL.exec(model) ?? CLAUDE_VERSION_FAMILY_MODEL.exec(model);
  if (match?.groups === undefined) return false;
  const family = match.groups.family!.toLowerCase();
  if (family === "fable" || family === "mythos") return true;
  const major = Number(match.groups.major);
  const minor = match.groups.minor === undefined ? 0 : Number(match.groups.minor);
  if (major >= 5) return true;
  return family === "opus" && major === 4 && minor >= 7;
}

function anthropicAdaptiveEffort(reasoning: Reasoning): string {
  const effort = reasoningEffort(reasoning) ?? "high";
  return effort === "minimal" ? "low" : effort;
}

function anthropic(
  req: Request,
  adaptiveThinking: boolean,
  legacyPlaceholderCap: boolean,
  foldMidTurnSystem: boolean,
  reportSystemFolded: boolean,
): JsonObject {
  dropUnsigned(req, "anthropic_messages");
  droppedSampling(req, ["seed", "presence_penalty", "frequency_penalty", "prompt_cache_key", "prompt_cache_retention"]);
  const messages: Array<[string, Json[]]> = [];
  for (let i = 0; i < req.turns.length; i++) {
    const turn = req.turns[i]!;
    if (foldMidTurnSystem && turn.role !== "assistant") {
      const end = nonAssistantRunEnd(req.turns, i);
      if (runHasSystemAndResult(req.turns, i, end)) {
        // Place every `tool_result` block in the merged `user` message before folded mid-turn `system` text and
        // user text/image blocks (Anthropic requires `tool_result` blocks first after `assistant` `tool_use`).
        const blocks: Json[] = [];
        for (let k = i; k < end; k++) {
          const t = req.turns[k]!;
          if (t.role !== "user") continue;
          for (const part of t.parts) {
            if (part.kind !== "result") continue;
            const r = part.result;
            const b: JsonObject = { type: "tool_result", tool_use_id: r.id };
            b.content = resultHasImage(r)
              ? r.content.map((c): Json => (c.kind === "text" ? { type: "text", text: c.text } : anthropicImage(c.image)))
              : resultText(r, "\n");
            if (r.isError) b.is_error = true;
            blocks.push(b);
          }
        }
        for (let k = i; k < end; k++) {
          const t = req.turns[k]!;
          if (t.role === "system" && reportSystemFolded) req.dropped.add("system_folded");
          for (const part of t.parts) {
            if (part.kind === "text" && part.text !== "") blocks.push({ type: "text", text: part.text });
            else if (t.role === "user" && part.kind === "image") blocks.push(anthropicImage(part.image));
          }
        }
        messages.push(["user", blocks]);
        i = end - 1;
        continue;
      }
    }
    const blocks: Json[] = [];
    switch (turn.role) {
      case "system":
        if (!foldMidTurnSystem) throw feature("messages.system");
        if (reportSystemFolded) req.dropped.add("system_folded");
        for (const part of turn.parts) {
          if (part.kind === "text" && part.text !== "") blocks.push({ type: "text", text: part.text });
        }
        break;
      case "user":
        for (const part of turn.parts) {
          if (part.kind !== "result") continue;
          const r = part.result;
          const b: JsonObject = { type: "tool_result", tool_use_id: r.id };
          b.content = resultHasImage(r)
            ? r.content.map((c): Json => (c.kind === "text" ? { type: "text", text: c.text } : anthropicImage(c.image)))
            : resultText(r, "\n");
          if (r.isError) b.is_error = true;
          blocks.push(b);
        }
        for (const part of turn.parts) {
          if (part.kind === "text" && part.text !== "") blocks.push({ type: "text", text: part.text });
          else if (part.kind === "image") blocks.push(anthropicImage(part.image));
        }
        break;
      case "assistant":
        for (const part of turn.parts) {
          switch (part.kind) {
            case "text":
              if (part.text !== "") blocks.push({ type: "text", text: part.text });
              break;
            case "reasoning": {
              const block = anthropicThinking(part.thought);
              if (block !== undefined) blocks.push(block);
              break;
            }
            case "call":
              blocks.push({ type: "tool_use", id: part.call.id, name: part.call.name, input: argumentsObject(part.call) });
              break;
            case "image":
            case "result":
              throw new Refusal(code.INVALID, "messages");
          }
        }
        break;
    }
    messages.push([turn.role === "assistant" ? "assistant" : "user", blocks]);
  }
  const o: JsonObject = { model: req.model };
  if (req.system.length > 0) o.system = req.system.map((s) => ({ type: "text", text: s }));
  const merged = mergeRoles(messages);
  if (merged.length === 0 || merged[0]![0] !== "user") throw new Refusal(code.INVALID, "messages");
  o.messages = merged.map(([role, content]) => ({ role, content }));
  let maxTokens = req.maxTokens ?? DEFAULT_MAX_TOKENS;
  validateToolNames(req, ANTHROPIC_TOOL_NAME);
  if (req.tools.length > 0) {
    if (req.tools.some((t) => t.strict === true)) req.dropped.add("tool_strict");
    o.tools = req.tools.map((t) => {
      const f: JsonObject = { name: t.name };
      put(f, "description", t.description);
      f.input_schema = t.parameters;
      return f;
    });
    const c = req.toolChoice;
    const choice: JsonObject =
      c === undefined || c.kind === "auto"
        ? { type: "auto" }
        : c.kind === "required"
          ? { type: "any" }
          : c.kind === "none"
            ? { type: "none" }
            : { type: "tool", name: c.name };
    if (req.parallelToolCalls === false && choice.type !== "none") choice.disable_parallel_tool_use = true;
    if (req.toolChoice !== undefined || req.parallelToolCalls === false) o.tool_choice = choice;
  } else if (req.toolChoice?.kind === "required" || req.toolChoice?.kind === "named") {
    throw new Refusal(code.INVALID, "tool_choice");
  }
  const useAdaptive = adaptiveThinking && usesAnthropicAdaptiveThinking(req.model);
  let adaptiveEffort: string | undefined;
  if (req.reasoning !== undefined) {
    if (req.reasoning.kind === "disabled") {
      o.thinking = { type: "disabled" };
    } else if (useAdaptive) {
      o.thinking = { type: "adaptive" };
      adaptiveEffort = anthropicAdaptiveEffort(req.reasoning);
    } else {
      const budget = reasoningBudget(req.reasoning) ?? MIN_THINKING_BUDGET;
      if (legacyPlaceholderCap && req.maxTokens === undefined && budget >= DEFAULT_MAX_TOKENS) {
        const bumped = saturatingAdd(budget, DEFAULT_MAX_TOKENS);
        maxTokens = bumped > U32_MAX_BIGINT ? U32_MAX_BIGINT : bumped;
      }
      o.thinking = { type: "enabled", budget_tokens: budget };
    }
  }
  o.max_tokens = maxTokens;
  for (const d of fitThinking(o, maxTokens)) req.dropped.add(d);
  // Decided here, not after the gateway's output cap: that cap only lowers the budget or removes
  // thinking, never enables it, and a refusal here lets the gateway try the rule's next upstream
  // protocol.
  const thinkingType = pointer(o, "/thinking/type");
  if (thinkingType === "enabled" || thinkingType === "adaptive") thinkingConflicts(req);
  const format = req.format;
  if (format?.kind === "json_object") throw feature("response_format");
  const outputConfig: JsonObject = {};
  if (format?.kind === "json_schema") outputConfig.format = { type: "json_schema", schema: format.schema };
  if (adaptiveEffort !== undefined) outputConfig.effort = adaptiveEffort;
  if (Object.keys(outputConfig).length > 0) o.output_config = outputConfig;
  if (req.temperature !== undefined && asF64(req.temperature) > 1) throw new Refusal(code.VALUE, "temperature");
  // Anthropic's current models reject a request that sets both temperature and top_p, which the
  // other protocols allow. A value of 1 asks for no change, so that one is left out and reported:
  // the upstream then applies its own default, which is not 1 on every model. Two real settings
  // cannot both be kept, and dropping one would change the client's sampling.
  const unset = (n: JsonNumber) => asF64(n) === 1;
  let temperature = req.temperature;
  let topP = req.topP;
  if (temperature !== undefined && topP !== undefined) {
    if (unset(topP)) {
      req.dropped.add("top_p");
      topP = undefined;
    } else if (unset(temperature)) {
      req.dropped.add("temperature");
      temperature = undefined;
    } else {
      throw new Refusal(code.VALUE, "top_p");
    }
  }
  putNumber(o, "temperature", temperature);
  putNumber(o, "top_p", topP);
  putNumber(o, "top_k", req.topK);
  if (req.stop.length > 0) o.stop_sequences = [...req.stop];
  if (req.stream) o.stream = true;
  return o;
}

/**
 * Refuses what Anthropic rejects while extended thinking is enabled: forced tool use, a
 * temperature other than 1, any `top_k`, and `top_p` below 0.95.
 */
function thinkingConflicts(req: Request): void {
  if (req.toolChoice?.kind === "required" || req.toolChoice?.kind === "named") throw feature("tool_choice");
  if (req.temperature !== undefined && asF64(req.temperature) !== 1) throw new Refusal(code.VALUE, "temperature");
  if (req.topK !== undefined) throw new Refusal(code.VALUE, "top_k");
  if (req.topP !== undefined && asF64(req.topP) < 0.95) throw new Refusal(code.VALUE, "top_p");
}

/** Keeps an Anthropic thinking budget below `max_tokens`, removing thinking when the cap cannot hold the minimum budget. */
function fitThinking(body: JsonObject, maxTokens: bigint): string[] {
  const budget = asU64(pointer(body, "/thinking/budget_tokens"));
  if (budget === undefined) return [];
  if (maxTokens <= MIN_THINKING_BUDGET) {
    delete body.thinking;
    return ["reasoning"];
  }
  const thinking = body.thinking as JsonObject;
  if (budget >= maxTokens) thinking.budget_tokens = maxTokens - 1n;
  else if (budget < MIN_THINKING_BUDGET) thinking.budget_tokens = MIN_THINKING_BUDGET;
  return [];
}

// ----------------------------------------------------------------------------------- Gemini ----

function geminiFunctionResponsePart(r: ToolResult, resultParts: boolean): JsonObject {
  if (resultHasImage(r) && !resultParts) throw feature("tool_result.image");
  if (r.name === undefined) throw new Refusal(code.INVALID, "tool_result.name");
  const text = resultText(r, "\n");
  let response: Json;
  if (r.isError) {
    response = { error: text };
  } else {
    let parsed: Json | undefined;
    try {
      parsed = parseStrict(text);
    } catch {
      parsed = undefined;
    }
    response = isObject(parsed) ? parsed : { output: text };
  }
  const functionResponse: JsonObject = { name: r.name, response };
  if (resultHasImage(r)) {
    functionResponse.parts = r.content.flatMap((c): Json[] => {
      if (c.kind !== "image") return [];
      if (c.image.kind === "url") throw new Refusal(code.IMAGE_URL, "tool_result.image");
      return [{ inlineData: { mimeType: c.image.mediaType, data: c.image.data } }];
    });
  }
  return { functionResponse };
}

function gemini(req: Request, resultParts: boolean, foldMidTurnSystem: boolean, reportSystemFolded: boolean): JsonObject {
  dropUnsigned(req, "gemini");
  droppedSampling(req, ["prompt_cache_key", "prompt_cache_retention"]);
  if (req.parallelToolCalls === false && req.tools.length > 0) throw feature("parallel_tool_calls");
  const contents: Array<[string, Json[]]> = [];
  for (let i = 0; i < req.turns.length; i++) {
    const turn = req.turns[i]!;
    if (foldMidTurnSystem && turn.role !== "assistant") {
      const end = nonAssistantRunEnd(req.turns, i);
      if (runHasSystemAndResult(req.turns, i, end)) {
        // Place every `functionResponse` part in the merged `user` turn before folded mid-turn `system` text and
        // user text/image parts so tool responses stay adjacent to the preceding model `functionCall`.
        const parts: Json[] = [];
        for (let k = i; k < end; k++) {
          const t = req.turns[k]!;
          if (t.role !== "user") continue;
          for (const part of t.parts) {
            if (part.kind !== "result") continue;
            parts.push(geminiFunctionResponsePart(part.result, resultParts));
          }
        }
        for (let k = i; k < end; k++) {
          const t = req.turns[k]!;
          if (t.role === "system" && reportSystemFolded) req.dropped.add("system_folded");
          for (const part of t.parts) {
            if (part.kind === "text" && (t.role === "user" || part.text !== "")) parts.push({ text: part.text });
            else if (t.role === "user" && part.kind === "image") {
              if (part.image.kind === "url") throw new Refusal(code.IMAGE_URL, "image_url");
              parts.push({ inlineData: { mimeType: part.image.mediaType, data: part.image.data } });
            }
          }
        }
        contents.push(["user", parts]);
        i = end - 1;
        continue;
      }
    }
    const parts: Json[] = [];
    switch (turn.role) {
      case "system":
        if (!foldMidTurnSystem) throw feature("messages.system");
        if (reportSystemFolded) req.dropped.add("system_folded");
        for (const part of turn.parts) {
          if (part.kind === "text" && part.text !== "") parts.push({ text: part.text });
        }
        break;
      case "user":
        for (const part of turn.parts) {
          if (part.kind !== "result") continue;
          parts.push(geminiFunctionResponsePart(part.result, resultParts));
        }
        for (const part of turn.parts) {
          if (part.kind === "text") parts.push({ text: part.text });
          else if (part.kind === "image") {
            if (part.image.kind === "url") throw new Refusal(code.IMAGE_URL, "image_url");
            parts.push({ inlineData: { mimeType: part.image.mediaType, data: part.image.data } });
          }
        }
        break;
      case "assistant": {
        const signed = turn.parts.some((p) => p.kind === "call" && p.call.signature !== undefined);
        for (const part of turn.parts) {
          switch (part.kind) {
            case "text":
              if (part.text !== "") parts.push({ text: part.text });
              break;
            case "reasoning":
              break;
            case "call": {
              const p: JsonObject = { functionCall: { name: part.call.name, args: argumentsObject(part.call) } };
              if (part.call.signature !== undefined) p.thoughtSignature = part.call.signature;
              else if (!signed) p.thoughtSignature = SKIP_SIGNATURE;
              parts.push(p);
              break;
            }
            case "image":
            case "result":
              throw new Refusal(code.INVALID, "contents");
          }
        }
        break;
      }
    }
    contents.push([turn.role === "assistant" ? "model" : "user", parts]);
  }
  const o: JsonObject = {};
  if (req.system.length > 0) o.systemInstruction = { parts: req.system.map((s) => ({ text: s })) };
  o.contents = mergeRoles(contents).map(([role, parts]) => ({ role, parts }));
  validateToolNames(req, GEMINI_TOOL_NAME);
  if (req.tools.length > 0) {
    if (req.tools.some((t) => t.strict === true)) req.dropped.add("tool_strict");
    const declarations = req.tools.map((t) => {
      const f: JsonObject = { name: t.name };
      put(f, "description", t.description);
      f.parametersJsonSchema = t.parameters;
      return f;
    });
    o.tools = [{ functionDeclarations: declarations }];
  }
  const choice = req.toolChoice;
  if (choice !== undefined) {
    if (req.tools.length === 0 && choice.kind !== "none" && choice.kind !== "auto") throw new Refusal(code.INVALID, "tool_choice");
    if (req.tools.length > 0) {
      const config: JsonObject =
        choice.kind === "auto"
          ? { mode: "AUTO" }
          : choice.kind === "required"
            ? { mode: "ANY" }
            : choice.kind === "none"
              ? { mode: "NONE" }
              : { mode: "ANY", allowedFunctionNames: [choice.name] };
      o.toolConfig = { functionCallingConfig: config };
    }
  }
  const g: JsonObject = {};
  putNumber(g, "temperature", req.temperature);
  putNumber(g, "topP", req.topP);
  putNumber(g, "topK", req.topK);
  putNumber(g, "seed", req.seed);
  putNumber(g, "presencePenalty", req.presencePenalty);
  putNumber(g, "frequencyPenalty", req.frequencyPenalty);
  put(g, "maxOutputTokens", req.maxTokens);
  if (req.stop.length > 0) {
    if (req.stop.length > 5) throw new Refusal(code.VALUE, "stop");
    g.stopSequences = [...req.stop];
  }
  const format = req.format;
  if (format?.kind === "json_object") {
    g.responseMimeType = "application/json";
  } else if (format?.kind === "json_schema") {
    g.responseMimeType = "application/json";
    g.responseJsonSchema = format.schema;
  }
  if (req.reasoning !== undefined) {
    if (req.reasoning.kind === "disabled") g.thinkingConfig = { thinkingBudget: 0n };
    else g.thinkingConfig = { thinkingBudget: reasoningBudget(req.reasoning) ?? null, includeThoughts: true };
  }
  if (Object.keys(g).length > 0) o.generationConfig = g;
  return o;
}

// ------------------------------------------------------------------------------- Output cap ----

/**
 * `apply_output_cap`: sets the output cap of an upstream body with the protocol's own field, and
 * keeps an Anthropic thinking budget below it. Changes `body` in place; returns advisory drops.
 */
export function applyOutputCap(protocol: Protocol, body: Json, cap: number): string[] {
  if (!Number.isInteger(cap) || cap < 0 || cap > U32_MAX) throw new RangeError("the output cap is a u32");
  const value = BigInt(cap);
  if (!isObject(body)) return [];
  switch (protocol) {
    case "open_ai_chat":
      if (Object.hasOwn(body, "max_tokens") && !Object.hasOwn(body, "max_completion_tokens")) body.max_tokens = value;
      else body.max_completion_tokens = value;
      return [];
    case "open_ai_responses":
      body.max_output_tokens = value;
      return [];
    case "anthropic_messages":
      body.max_tokens = value;
      return fitThinking(body, value);
    case "gemini": {
      if (!Object.hasOwn(body, "generationConfig")) body.generationConfig = {};
      const g = body.generationConfig;
      if (isObject(g)) g.maxOutputTokens = value;
      return [];
    }
    default:
      return [];
  }
}
