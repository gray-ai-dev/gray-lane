/**
 * The confidential entry's Amazon Bedrock dialect (`bedrock_converse`): an endpoint route on `open_ai_responses` whose
 * base URL is a Bedrock runtime host is sent its request as a Converse body, and its answer comes back as a Responses
 * answer (the gateway's lane/bedrock adapter). This is a dialect of one route, not a translation between the text APIs:
 * the route is the model's native Responses route, and the "native first" rule of docs/design/cross-protocol-translation.md
 * does not apply to it (the Bedrock design adjustments, section 2 item 5, ruled 2026-12-15).
 *
 * The bytes the entry forwards are `E(F)`, where `F` is the Responses body Gray would forward to any other Responses
 * route (the client's bytes with Gray's declared ops, or the continuation's expansion), and `E` is the frozen encoder the
 * receipt names (`request.dialect`, `declared_in`). The receipt's forwarded hash is the hash of `E(F)`, so a verifier
 * replays `F` as on every Responses receipt and then `E` with this file's code. An encoder id never changes its output:
 * a change to the mapping is a new id, added beside the old one, and the verifier keeps every id it ever accepted.
 *
 * `gray-bedrock-converse-v1`:
 *
 * - Reads `F` as strict UTF-8 JSON (@gray/json `parsePlain`, JSON.parse's reading with the keys as written; the lane refused duplicate keys before), and writes the
 *   Converse body with a fixed member order through JSON.stringify, so the bytes are a function of `F` alone.
 * - Writes only `messages`, `system`, `inferenceConfig` and `toolConfig` (`CONVERSE_REQUEST_MEMBERS`). It never writes
 *   `serviceTier`, `performanceConfig`, `projectIdentifier`, `requestMetadata`, `guardrailConfig`, `promptVariables`,
 *   `additionalModelResponseFieldPaths` or `additionalModelRequestFields` (`CONVERSE_FORBIDDEN_MEMBERS`): tiers change the
 *   price, a project can carry its own retention setting, request metadata and guardrails reach the supplier's AWS logs,
 *   and model fields are unverified per model (the design review, F9, F16, F19).
 * - Images only as inline bytes (`data:` URLs); it never writes `s3Location`. Files are refused.
 * - Only function tools. Any other tool type (a hosted search, a code runner) is refused: a tool AWS runs would take
 *   the prompt out of AWS (F16).
 * - Refuses, rather than drops, every field that changes what the model does or what the client gets and that Converse
 *   cannot carry (`reasoning`, `include`, `text.format` other than text, `parallel_tool_calls: false`, ...). A refusal
 *   names the field as a JSON pointer and never echoes the client's text.
 * - Drops the advisory fields that change nothing the model produces (`DROPPED_FIELDS`), and the reasoning items of
 *   earlier turns, which a Converse body has no faithful place for; the receipt lists what it dropped by name.
 *
 * `gray-bedrock-converse-v2` (extends v1; v1 stays frozen and byte-identical):
 *
 * - Accepts `reasoning` with allowlisted `effort` (`BEDROCK_REASONING_EFFORTS`) and `summary`
 *   (`BEDROCK_REASONING_SUMMARIES`) and maps them to `additionalModelRequestFields.reasoning` (the Responses-backed
 *   Converse schema documented on AWS Bedrock's OpenAI GPT-5.4 and GPT-6 model cards). Any other key inside `reasoning`,
 *   any value outside the allowlists, or any client-supplied `additionalModelRequestFields` is still refused, and the
 *   encoder asserts that `additionalModelRequestFields` never holds any key other than `reasoning`.
 * - Accepts `include` containing only `"reasoning.encrypted_content"` and drops it with receipt disclosure `"include"`
 *   (Bedrock Converse returns `reasoningContent` natively and has no encrypted-content round-trip). Any other `include`
 *   item is still refused.
 *
 * `gray-bedrock-converse-v3` (extends v2; v1 and v2 stay frozen and byte-identical):
 *
 * - Maps `text.format` with `type: "json_schema"` to Bedrock Converse top-level `outputConfig` per the AWS Bedrock
 *   Runtime API Reference (`OutputConfig`, `OutputFormat`, `OutputFormatStructure`, `JsonSchemaDefinition`, read
 *   2026-12-19):
 *   `{ textFormat: { type: "json_schema", structure: { jsonSchema: { schema, name, description? } } } }`,
 *   with `schema` serialized deterministically via `JSON.stringify(schema)`. When encoded into `outputConfig`,
 *   `"text"` is not listed in `dropped`.
 * - Accepts `text.format.strict` as `true`, `false`, `null`, or omitted, forwarding all four as Bedrock's
 *   schema-enforced `outputConfig.textFormat`. When `strict === true`, nothing is added to `dropped`; when
 *   `strict !== true` (`false`, `null`, or omitted), `"text_format_strict"` is disclosed in `dropped` so the receipt
 *   records that Bedrock enforces the schema strictly. Any other non-boolean `text.format.strict` (strings, numbers,
 *   objects, arrays) is refused at `/text/format/strict`.
 * - Accepts `text.verbosity` when it is `null` (treated as absent: omitted from Converse with no `dropped` entry) or
 *   one of the documented OpenAI Responses strings (`"low"`, `"medium"`, `"high"`, `BEDROCK_TEXT_VERBOSITIES`: omitted
 *   from Converse and disclosed as `"text_verbosity"` in `dropped`, replacing `"text"` whenever `text.verbosity` is
 *   present). Any other `text.verbosity` value (e.g. `"verbose"`, `""`, numbers, booleans, objects, arrays), any
 *   unknown `text.*` or `text.format.*` key, and `text.format.type: "json_object"` or any type other than `"text"` /
 *   `"json_schema"` are refused.
 * - Preserves v2 `reasoning` and `include` handling and forbids all client-supplied `CONVERSE_FORBIDDEN_MEMBERS` and
 *   client-supplied `outputConfig`. Completely model-invariant.
 */
import { refusal, type Refusal } from "./refusal.ts";
import { parsePlain } from "@gray/json";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { decodeUtf8, encodeUtf8 } from "./utf8.ts";

/** The frozen encoders a `request.dialect` may name (`declared_in`); @gray/attest `DIALECT_POLICIES` holds the same ids. */
export const GRAY_BEDROCK_CONVERSE_V1 = "gray-bedrock-converse-v1";
export const GRAY_BEDROCK_CONVERSE_V2 = "gray-bedrock-converse-v2";
export const GRAY_BEDROCK_CONVERSE_V3 = "gray-bedrock-converse-v3";

/** The dialect a `request.dialect` names: the one `upstreamDialect(baseUrl)` derives for a Bedrock runtime host. */
export const BEDROCK_CONVERSE_DIALECT = "bedrock_converse";

/** The Converse request members `gray-bedrock-converse-v1` may write, in the order it writes them. */
export const CONVERSE_REQUEST_MEMBERS = Object.freeze(["messages", "system", "inferenceConfig", "toolConfig"] as const);

/** The Converse request members `gray-bedrock-converse-v2` may write, in the order it writes them. */
export const CONVERSE_V2_REQUEST_MEMBERS = Object.freeze([...CONVERSE_REQUEST_MEMBERS, "additionalModelRequestFields"] as const);

/** The Converse request members `gray-bedrock-converse-v3` may write, in the order it writes them. */
export const CONVERSE_V3_REQUEST_MEMBERS = Object.freeze([
  "messages",
  "system",
  "inferenceConfig",
  "toolConfig",
  "outputConfig",
  "additionalModelRequestFields",
] as const);

/** The Converse request members no v1 encoder writes and no client body may ever supply directly. */
export const CONVERSE_FORBIDDEN_MEMBERS = Object.freeze([
  "serviceTier",
  "performanceConfig",
  "projectIdentifier",
  "requestMetadata",
  "guardrailConfig",
  "promptVariables",
  "additionalModelResponseFieldPaths",
  "additionalModelRequestFields",
] as const);

/** Closed allowlist of `reasoning.effort` values `gray-bedrock-converse-v2` forwards to Bedrock Converse. */
export const BEDROCK_REASONING_EFFORTS = Object.freeze(["none", "minimal", "low", "medium", "high", "xhigh", "max"] as const);
export type BedrockReasoningEffort = (typeof BEDROCK_REASONING_EFFORTS)[number];

/** Closed allowlist of `reasoning.summary` values `gray-bedrock-converse-v2` forwards to Bedrock Converse. */
export const BEDROCK_REASONING_SUMMARIES = Object.freeze(["auto", "concise", "detailed"] as const);
export type BedrockReasoningSummary = (typeof BEDROCK_REASONING_SUMMARIES)[number];

/** Closed allowlist of `text.verbosity` values `gray-bedrock-converse-v3` accepts and drops with `"text_verbosity"` disclosure. */
export const BEDROCK_TEXT_VERBOSITIES = Object.freeze(["low", "medium", "high"] as const);
export type BedrockTextVerbosity = (typeof BEDROCK_TEXT_VERBOSITIES)[number];

const BEDROCK_REASONING_EFFORT_SET: ReadonlySet<string> = new Set(BEDROCK_REASONING_EFFORTS);
const BEDROCK_REASONING_SUMMARY_SET: ReadonlySet<string> = new Set(BEDROCK_REASONING_SUMMARIES);
const BEDROCK_TEXT_VERBOSITY_SET: ReadonlySet<string> = new Set(BEDROCK_TEXT_VERBOSITIES);
const BEDROCK_V2_DROPPABLE_INCLUDE = "reasoning.encrypted_content";

/** Why a Responses body has no `gray-bedrock-converse-v1` encoding. */
export type ConverseRefusalCode = "invalid_utf8" | "invalid_json" | "unsupported_field" | "unsupported_value";

/** One Converse body: its bytes, whether the request streams (`converse-stream`), and the client fields it left out, sorted. */
export interface ConverseEncoding {
  readonly ok: true;
  readonly bytes: Uint8Array;
  readonly stream: boolean;
  readonly dropped: readonly string[];
}

/** A refusal that names the field (`param`, a JSON pointer into the Responses body) Converse cannot carry. */
export interface ConverseRefusal extends Refusal<ConverseRefusalCode> {
  readonly param: string;
}

/**
 * The top-level Responses fields v1 leaves out because they change nothing the model produces, with the values it
 * accepts. A value outside the accepted set is a refusal: `store: true` asks the upstream to keep the answer,
 * `parallel_tool_calls: false` asks it to call one tool at a time, which Converse cannot promise, and so on.
 */
const DROPPED_FIELDS: Readonly<Record<string, (value: unknown) => boolean>> = {
  // The route's upstream model goes in the URL path (`/model/<id>/converse`), never in the body.
  model: (v) => typeof v === "string",
  stream: (v) => typeof v === "boolean",
  store: (v) => v === false || v === null,
  background: (v) => v === false || v === null,
  // Caching is off until the joint test measures Bedrock's cache counters (F19): a cache key has nothing to key.
  prompt_cache_key: (v) => typeof v === "string" || v === null,
  safety_identifier: (v) => typeof v === "string" || v === null,
  user: (v) => typeof v === "string" || v === null,
  // Responses echoes `metadata` back; it is never sent to the model.
  metadata: (v) => v === null || (typeof v === "object" && !Array.isArray(v)),
  parallel_tool_calls: (v) => v === true || v === null,
  service_tier: (v) => v === "auto" || v === "default" || v === null,
  truncation: (v) => v === "disabled" || v === null,
  stream_options: (v) => v === null || (typeof v === "object" && !Array.isArray(v)),
  include: (v) => v === null || (Array.isArray(v) && v.length === 0),
};

/** The top-level fields v1 maps into the Converse body. Every other field is a refusal. */
const MAPPED_FIELDS = new Set(["input", "instructions", "max_output_tokens", "temperature", "top_p", "tools", "tool_choice", "text"]);

const IMAGE_FORMATS: Readonly<Record<string, string>> = { "image/png": "png", "image/jpeg": "jpeg", "image/gif": "gif", "image/webp": "webp" };
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

type Obj = Record<string, unknown>;
type Block = Obj;
interface Message {
  role: "user" | "assistant";
  content: Block[];
}

class Refused {
  readonly code: ConverseRefusalCode;
  readonly param: string;
  readonly detail: string;

  constructor(code: ConverseRefusalCode, param: string, detail: string) {
    this.code = code;
    this.param = param;
    this.detail = detail;
  }
}

function isObj(value: unknown): value is Obj {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function unsupported(param: string, detail: string): Refused {
  return new Refused("unsupported_field", param, detail);
}

function badValue(param: string, detail: string): Refused {
  return new Refused("unsupported_value", param, detail);
}

function text(value: unknown, param: string): string {
  if (typeof value !== "string") throw badValue(param, "a text part's text is a string");
  return value;
}

/** An inline image (`data:<type>;base64,<bytes>`) as a Converse image block. Any other image source is refused. */
function image(part: Obj, param: string): Block {
  for (const key of Object.keys(part)) {
    if (key !== "type" && key !== "image_url" && key !== "detail") throw unsupported(`${param}/${key}`, "an image part carries only image_url and detail");
  }
  const url = part.image_url;
  if (typeof url !== "string") throw unsupported(`${param}/image_url`, "an image is sent to Amazon Bedrock only as inline bytes (a data: URL)");
  const match = /^data:([a-z/]+);base64,(.*)$/s.exec(url);
  const format = match === null ? undefined : IMAGE_FORMATS[match[1]!];
  if (match === null || format === undefined) throw unsupported(`${param}/image_url`, "an image is sent to Amazon Bedrock only as inline png, jpeg, gif or webp bytes (a data: URL)");
  const bytes = match[2]!;
  if (bytes.length === 0 || bytes.length % 4 !== 0 || !BASE64.test(bytes)) throw badValue(`${param}/image_url`, "an inline image is base64");
  return { image: { format, source: { bytes } } };
}

/** A message's content parts as Converse blocks. `assistant`: the parts an earlier answer had. */
function parts(content: unknown, assistant: boolean, param: string): Block[] {
  if (typeof content === "string") return [{ text: content }];
  if (!Array.isArray(content)) throw badValue(param, "a message's content is a string or a list of parts");
  return content.map((part, i) => {
    const at = `${param}/${i}`;
    if (!isObj(part)) throw badValue(at, "a content part is an object");
    const type = part.type;
    if (!assistant && type === "input_text") return { text: text(part.text, `${at}/text`) };
    if (!assistant && type === "input_image") return image(part, at);
    if (assistant && type === "output_text") return { text: text(part.text, `${at}/text`) };
    if (assistant && type === "refusal") return { text: text(part.refusal, `${at}/refusal`) };
    throw unsupported(`${at}/type`, "Amazon Bedrock routes take text and inline image parts only");
  });
}

/** Every member of `item` is one of `allowed`; ids and statuses of earlier items are bookkeeping, never sent. */
function only(item: Obj, allowed: readonly string[], param: string): void {
  for (const key of Object.keys(item)) {
    if (!allowed.includes(key)) throw unsupported(`${param}/${key}`, "Amazon Bedrock routes do not take this member of an input item");
  }
}

function toolResultContent(output: unknown, param: string): Block[] {
  if (typeof output === "string") return [{ text: output }];
  if (!Array.isArray(output)) throw badValue(param, "a function call's output is a string or a list of parts");
  return output.map((part, i) => {
    const at = `${param}/${i}`;
    if (!isObj(part)) throw badValue(at, "an output part is an object");
    if (part.type === "input_text") return { text: text(part.text, `${at}/text`) };
    if (part.type === "input_image") return image(part, at);
    throw unsupported(`${at}/type`, "a function call's output is text or inline images");
  });
}

interface Conversation {
  readonly system: Block[];
  readonly messages: Message[];
  readonly droppedReasoning: boolean;
}

/** The Responses `input` as Converse messages, consecutive turns of one role merged, and the leading system turns. */
function conversation(input: unknown): Conversation {
  const system: Block[] = [];
  const messages: Message[] = [];
  let droppedReasoning = false;
  const push = (role: "user" | "assistant", blocks: Block[]) => {
    const last = messages.at(-1);
    if (last !== undefined && last.role === role) last.content.push(...blocks);
    else messages.push({ role, content: blocks });
  };
  if (typeof input === "string") {
    push("user", [{ text: input }]);
    return { system, messages, droppedReasoning };
  }
  if (!Array.isArray(input)) throw badValue("/input", "input is a string or a list of items");
  input.forEach((item, i) => {
    const at = `/input/${i}`;
    if (!isObj(item)) throw badValue(at, "an input item is an object");
    const type = item.type ?? "message";
    if (type === "message") {
      only(item, ["type", "role", "content", "id", "status"], at);
      const role = item.role;
      if (role === "system" || role === "developer") {
        // Converse has one system prompt, before the conversation: a system turn after it has no place.
        if (messages.length > 0) throw unsupported(`${at}/role`, "a system or developer message after the conversation began has no place in a Converse request");
        for (const block of parts(item.content, false, `${at}/content`)) {
          if (!("text" in block)) throw unsupported(`${at}/content`, "a system message is text");
          system.push(block);
        }
        return;
      }
      if (role !== "user" && role !== "assistant") throw badValue(`${at}/role`, "a message's role is user, assistant, system or developer");
      push(role, parts(item.content, role === "assistant", `${at}/content`));
      return;
    }
    if (type === "function_call") {
      only(item, ["type", "call_id", "name", "arguments", "id", "status"], at);
      if (typeof item.call_id !== "string" || item.call_id === "") throw badValue(`${at}/call_id`, "a function call has a call_id");
      if (typeof item.name !== "string" || item.name === "") throw badValue(`${at}/name`, "a function call has a name");
      if (typeof item.arguments !== "string") throw badValue(`${at}/arguments`, "a function call's arguments are a JSON text");
      let args: unknown;
      try {
        args = parsePlain(item.arguments === "" ? "{}" : item.arguments);
      } catch {
        throw badValue(`${at}/arguments`, "a function call's arguments are one JSON object");
      }
      if (!isObj(args)) throw badValue(`${at}/arguments`, "a function call's arguments are one JSON object");
      push("assistant", [{ toolUse: { toolUseId: item.call_id, name: item.name, input: args } }]);
      return;
    }
    if (type === "function_call_output") {
      only(item, ["type", "call_id", "output", "id", "status"], at);
      if (typeof item.call_id !== "string" || item.call_id === "") throw badValue(`${at}/call_id`, "a function call's output names its call_id");
      push("user", [{ toolResult: { toolUseId: item.call_id, content: toolResultContent(item.output, `${at}/output`) } }]);
      return;
    }
    if (type === "reasoning") {
      // An earlier answer's reasoning: a Converse request carries it only with a signature Bedrock issued, which a
      // Responses client does not hold. Left out and listed as dropped, as the translations drop foreign reasoning.
      droppedReasoning = true;
      return;
    }
    throw unsupported(`${at}/type`, "Amazon Bedrock routes take messages, function calls and their outputs");
  });
  return { system, messages, droppedReasoning };
}

function number(value: unknown, param: string, min: number, max: number): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < min || value > max) throw badValue(param, `the value is a number from ${min} to ${max}`);
  return value;
}

function inferenceConfig(body: Obj): Obj | undefined {
  const config: Obj = {};
  if (body.max_output_tokens !== undefined && body.max_output_tokens !== null) {
    const cap = body.max_output_tokens;
    if (typeof cap !== "number" || !Number.isSafeInteger(cap) || cap < 1) throw badValue("/max_output_tokens", "max_output_tokens is a positive integer");
    config.maxTokens = cap;
  }
  if (body.temperature !== undefined && body.temperature !== null) config.temperature = number(body.temperature, "/temperature", 0, 2);
  if (body.top_p !== undefined && body.top_p !== null) config.topP = number(body.top_p, "/top_p", 0, 1);
  return Object.keys(config).length === 0 ? undefined : config;
}

function toolSpec(tool: unknown, param: string): Block {
  if (!isObj(tool)) throw badValue(param, "a tool is an object");
  // Only the client's own functions: a tool the upstream runs (search, code, files) would take the prompt out of AWS.
  if (tool.type !== "function") throw unsupported(`${param}/type`, "Amazon Bedrock routes take function tools only");
  only(tool, ["type", "name", "description", "parameters", "strict"], param);
  if (typeof tool.name !== "string" || tool.name === "") throw badValue(`${param}/name`, "a function tool has a name");
  // `strict` asks OpenAI to hold the arguments to the schema; Converse has no such switch, and the trust gate checks the
  // arguments it gets either way. Accepted as the hint it is.
  if (tool.strict !== undefined && tool.strict !== null && typeof tool.strict !== "boolean") throw badValue(`${param}/strict`, "strict is a boolean");
  const spec: Obj = { name: tool.name };
  if (tool.description !== undefined && tool.description !== null) {
    if (typeof tool.description !== "string") throw badValue(`${param}/description`, "a tool's description is a string");
    spec.description = tool.description;
  }
  const schema = tool.parameters ?? { type: "object", properties: {} };
  if (!isObj(schema)) throw badValue(`${param}/parameters`, "a tool's parameters are a JSON schema object");
  spec.inputSchema = { json: schema };
  return { toolSpec: spec };
}

function toolConfig(body: Obj, usesTools: boolean): Obj | undefined {
  const tools = body.tools;
  const choice = body.tool_choice;
  const list = tools === undefined || tools === null ? [] : tools;
  if (!Array.isArray(list)) throw badValue("/tools", "tools is a list");
  if (list.length === 0) {
    if (choice !== undefined && choice !== null && choice !== "auto" && choice !== "none") throw badValue("/tool_choice", "a tool choice needs tools");
    // Converse requires the tool definitions on a request whose messages hold tool calls; the client sent none.
    if (usesTools) throw unsupported("/tools", "a conversation with function calls needs its tools on an Amazon Bedrock route");
    return undefined;
  }
  const config: Obj = { tools: list.map((tool, i) => toolSpec(tool, `/tools/${i}`)) };
  if (choice === undefined || choice === null || choice === "auto") config.toolChoice = { auto: {} };
  else if (choice === "required") config.toolChoice = { any: {} };
  else if (isObj(choice) && choice.type === "function" && typeof choice.name === "string" && Object.keys(choice).every((k) => k === "type" || k === "name")) {
    config.toolChoice = { tool: { name: choice.name } };
  } else {
    // `none` with tools listed: Converse cannot list tools and forbid their use.
    throw unsupported("/tool_choice", "Amazon Bedrock routes take tool_choice auto, required or one function");
  }
  return config;
}

function checkText(value: unknown): void {
  if (value === undefined || value === null) return;
  if (!isObj(value)) throw badValue("/text", "text is an object");
  for (const key of Object.keys(value)) {
    if (key !== "format") throw unsupported(`/text/${key}`, "Amazon Bedrock routes take text.format only");
  }
  const format = value.format;
  if (format === undefined || format === null) return;
  if (!isObj(format) || format.type !== "text" || Object.keys(format).length !== 1) throw unsupported("/text/format", "Amazon Bedrock routes answer in plain text only");
}

const TEXT_FORMAT_JSON_SCHEMA_KEYS: ReadonlySet<string> = new Set(["type", "name", "schema", "strict", "description"]);

/**
 * `gray-bedrock-converse-v3` `text` mapping: accepts plain text (`type: "text"`, returning `undefined` so `"text"` is
 * listed as dropped as in v1/v2) or `type: "json_schema"`, producing Bedrock Converse `outputConfig.textFormat` in
 * fixed member order (`textFormat` -> `type`, `structure` -> `jsonSchema` -> `schema`, `name`, optional `description`).
 * Refuses `text.verbosity`, unknown keys under `text` or `text.format`, `type: "json_object"`, and `strict: false`.
 */
function outputConfigV3(value: unknown): {
  readonly outputConfig?: Obj;
  readonly droppedVerbosity: boolean;
  readonly droppedStrict: boolean;
  readonly hasNullVerbosity: boolean;
} {
  if (value === undefined || value === null) return { droppedVerbosity: false, droppedStrict: false, hasNullVerbosity: false };
  if (!isObj(value)) throw badValue("/text", "text is an object");
  for (const key of Object.keys(value)) {
    if (key !== "format" && key !== "verbosity") {
      throw unsupported(`/text/${key}`, "Amazon Bedrock routes take text.format and text.verbosity only");
    }
  }
  let droppedVerbosity = false;
  let hasNullVerbosity = false;
  if (Object.hasOwn(value, "verbosity")) {
    if (value.verbosity === null) {
      hasNullVerbosity = true;
    } else if (typeof value.verbosity !== "string") {
      throw badValue("/text/verbosity", "text.verbosity is one of low, medium, or high");
    } else if (!BEDROCK_TEXT_VERBOSITY_SET.has(value.verbosity)) {
      throw unsupported("/text/verbosity", "Amazon Bedrock routes take text.verbosity low, medium, or high only");
    } else {
      droppedVerbosity = true;
    }
  }
  const format = value.format;
  if (format === undefined || format === null) return { droppedVerbosity, droppedStrict: false, hasNullVerbosity };
  if (!isObj(format)) throw badValue("/text/format", "text.format is an object");
  if (typeof format.type !== "string") throw badValue("/text/format/type", "text.format.type is a string");
  if (format.type === "text") {
    for (const key of Object.keys(format)) {
      if (key !== "type") throw unsupported(`/text/format/${key}`, "Amazon Bedrock routes take text.format.type only for plain text");
    }
    return { droppedVerbosity, droppedStrict: false, hasNullVerbosity };
  }
  if (format.type !== "json_schema") {
    throw unsupported("/text/format/type", "Amazon Bedrock routes take text.format type text or json_schema only");
  }
  for (const key of Object.keys(format)) {
    if (!TEXT_FORMAT_JSON_SCHEMA_KEYS.has(key)) {
      throw unsupported(`/text/format/${key}`, "Amazon Bedrock routes take text.format type, name, schema, strict and description only");
    }
  }
  if (typeof format.name !== "string" || format.name === "") {
    throw badValue("/text/format/name", "text.format.name is a non-empty string");
  }
  if (!isObj(format.schema)) {
    throw badValue("/text/format/schema", "text.format.schema is a JSON schema object");
  }
  // `strict` omitted, `strict: null`, `strict: false`, and `strict: true` all forward as Bedrock's schema-enforced
  // `outputConfig.textFormat` (AWS Bedrock Runtime API Reference `OutputConfig`/`JsonSchemaDefinition`, read
  // 2026-12-19). When `strict !== true`, disclose `"text_format_strict"` in `dropped`; non-boolean non-null values
  // are refused.
  if (format.strict !== undefined && format.strict !== null && typeof format.strict !== "boolean") {
    throw badValue("/text/format/strict", "text.format.strict is a boolean");
  }
  const droppedStrict = format.strict !== true;
  let description: string | undefined;
  if (format.description !== undefined && format.description !== null) {
    if (typeof format.description !== "string") {
      throw badValue("/text/format/description", "text.format.description is a string");
    }
    description = format.description;
  }
  const jsonSchema: Obj = {
    schema: JSON.stringify(format.schema),
    name: format.name,
  };
  if (description !== undefined) jsonSchema.description = description;
  return {
    outputConfig: {
      textFormat: {
        type: "json_schema",
        structure: { jsonSchema },
      },
    },
    droppedVerbosity,
    droppedStrict,
    hasNullVerbosity,
  };
}

function acceptsIncludeV2(value: unknown): boolean {
  if (value === null) return true;
  if (!Array.isArray(value)) return false;
  return value.every((item) => item === BEDROCK_V2_DROPPABLE_INCLUDE);
}

/**
 * `gray-bedrock-converse-v2` reasoning mapping: allows only `reasoning.effort` (closed allowlist) and
 * `reasoning.summary` (closed allowlist), producing `additionalModelRequestFields: { reasoning: { ... } }`
 * in fixed key order (`effort`, then `summary`). Never emits any other `additionalModelRequestFields` key.
 */
function reasoningFieldsV2(value: unknown): Obj | undefined {
  if (value === undefined || value === null) return undefined;
  if (!isObj(value)) throw badValue("/reasoning", "reasoning is an object");
  for (const key of Object.keys(value)) {
    if (key !== "effort" && key !== "summary") {
      throw unsupported(`/reasoning/${key}`, "Amazon Bedrock routes take reasoning.effort and reasoning.summary only");
    }
  }
  const reasoning: Obj = {};
  if (value.effort !== undefined && value.effort !== null) {
    if (typeof value.effort !== "string") throw badValue("/reasoning/effort", "reasoning.effort is a string");
    if (!BEDROCK_REASONING_EFFORT_SET.has(value.effort)) throw unsupported("/reasoning/effort", "Amazon Bedrock routes do not take this reasoning effort");
    reasoning.effort = value.effort;
  }
  if (value.summary !== undefined && value.summary !== null) {
    if (typeof value.summary !== "string") throw badValue("/reasoning/summary", "reasoning.summary is a string");
    if (!BEDROCK_REASONING_SUMMARY_SET.has(value.summary)) throw unsupported("/reasoning/summary", "Amazon Bedrock routes do not take this reasoning summary");
    reasoning.summary = value.summary;
  }
  return Object.keys(reasoning).length === 0 ? undefined : { reasoning };
}

function assertV2AdditionalFields(additional: unknown, version: 2 | 3 = 2): void {
  const fn = `encodeConverseV${version}`;
  if (!isObj(additional)) throw new Error(`${fn} wrote non-object additionalModelRequestFields`);
  const outerKeys = Object.keys(additional);
  if (outerKeys.length !== 1 || outerKeys[0] !== "reasoning") {
    throw new Error(`${fn} wrote disallowed additionalModelRequestFields keys: ${outerKeys.join(",")}`);
  }
  const reasoning = additional.reasoning;
  if (!isObj(reasoning)) throw new Error(`${fn} wrote non-object additionalModelRequestFields.reasoning`);
  const innerKeys = Object.keys(reasoning);
  if (innerKeys.length === 0) throw new Error(`${fn} wrote empty additionalModelRequestFields.reasoning`);
  for (const key of innerKeys) {
    if (key === "effort") {
      if (typeof reasoning.effort !== "string" || !BEDROCK_REASONING_EFFORT_SET.has(reasoning.effort)) {
        throw new Error(`${fn} wrote disallowed reasoning.effort`);
      }
    } else if (key === "summary") {
      if (typeof reasoning.summary !== "string" || !BEDROCK_REASONING_SUMMARY_SET.has(reasoning.summary)) {
        throw new Error(`${fn} wrote disallowed reasoning.summary`);
      }
    } else {
      throw new Error(`${fn} wrote disallowed reasoning key ${key}`);
    }
  }
}

function assertV3OutputConfig(outputConfig: unknown): void {
  if (!isObj(outputConfig)) throw new Error("encodeConverseV3 wrote non-object outputConfig");
  const outerKeys = Object.keys(outputConfig);
  if (outerKeys.length !== 1 || outerKeys[0] !== "textFormat") {
    throw new Error(`encodeConverseV3 wrote disallowed outputConfig keys: ${outerKeys.join(",")}`);
  }
  const textFormat = outputConfig.textFormat;
  if (!isObj(textFormat)) throw new Error("encodeConverseV3 wrote non-object outputConfig.textFormat");
  const tfKeys = Object.keys(textFormat);
  if (tfKeys.length !== 2 || tfKeys[0] !== "type" || tfKeys[1] !== "structure" || textFormat.type !== "json_schema") {
    throw new Error("encodeConverseV3 wrote malformed outputConfig.textFormat");
  }
  const structure = textFormat.structure;
  if (!isObj(structure)) throw new Error("encodeConverseV3 wrote non-object outputConfig.textFormat.structure");
  const structKeys = Object.keys(structure);
  if (structKeys.length !== 1 || structKeys[0] !== "jsonSchema") {
    throw new Error(`encodeConverseV3 wrote disallowed outputConfig.textFormat.structure keys: ${structKeys.join(",")}`);
  }
  const jsonSchema = structure.jsonSchema;
  if (!isObj(jsonSchema)) throw new Error("encodeConverseV3 wrote non-object outputConfig.textFormat.structure.jsonSchema");
  const jsKeys = Object.keys(jsonSchema);
  const validKeys =
    (jsKeys.length === 2 && jsKeys[0] === "schema" && jsKeys[1] === "name") ||
    (jsKeys.length === 3 && jsKeys[0] === "schema" && jsKeys[1] === "name" && jsKeys[2] === "description");
  if (!validKeys) {
    throw new Error(`encodeConverseV3 wrote disallowed jsonSchema keys: ${jsKeys.join(",")}`);
  }
  if (typeof jsonSchema.schema !== "string") throw new Error("encodeConverseV3 wrote non-string jsonSchema.schema");
  if (typeof jsonSchema.name !== "string" || jsonSchema.name === "") throw new Error("encodeConverseV3 wrote invalid jsonSchema.name");
  if (jsKeys.length === 3 && typeof jsonSchema.description !== "string") {
    throw new Error("encodeConverseV3 wrote non-string jsonSchema.description");
  }
}

function encode(body: Obj, version: 1 | 2 | 3): { readonly value: Obj; readonly stream: boolean; readonly dropped: string[] } {
  const dropped: string[] = [];
  for (const [key, value] of Object.entries(body)) {
    if (MAPPED_FIELDS.has(key)) continue;
    if (version >= 2 && key === "reasoning") continue;
    if (version >= 2 && key === "include") {
      if (!acceptsIncludeV2(value)) throw badValue("/include", "Amazon Bedrock routes do not take this value of the field");
      dropped.push("include");
      continue;
    }
    const accepts = DROPPED_FIELDS[key];
    if (accepts === undefined || !Object.hasOwn(DROPPED_FIELDS, key)) throw unsupported(`/${key}`, "Amazon Bedrock routes do not take this field");
    if (!accepts(value)) throw badValue(`/${key}`, "Amazon Bedrock routes do not take this value of the field");
    // `model` and `stream` are not the client's to lose: the path and the endpoint carry them.
    if (key !== "model" && key !== "stream") dropped.push(key);
  }
  let outputConfig: Obj | undefined;
  if (version === 3) {
    const textOut = outputConfigV3(body.text);
    outputConfig = textOut.outputConfig;
    if (textOut.droppedStrict) dropped.push("text_format_strict");
    if (textOut.droppedVerbosity) dropped.push("text_verbosity");
    if (!textOut.droppedVerbosity && !textOut.hasNullVerbosity && body.text !== undefined && outputConfig === undefined) {
      dropped.push("text");
    }
  } else {
    checkText(body.text);
    if (body.text !== undefined) dropped.push("text");
  }
  if (body.input === undefined) throw badValue("/input", "the request has an input");
  const talk = conversation(body.input);
  if (talk.messages.length === 0) throw badValue("/input", "the request has a user or assistant turn");
  if (talk.droppedReasoning) dropped.push("reasoning_items");
  const system: Block[] = [];
  if (body.instructions !== undefined && body.instructions !== null) system.push({ text: text(body.instructions, "/instructions") });
  system.push(...talk.system);
  const usesTools = talk.messages.some((m) => m.content.some((b) => "toolUse" in b || "toolResult" in b));
  const value: Obj = { messages: talk.messages.map((m) => ({ role: m.role, content: m.content })) };
  if (system.length > 0) value.system = system;
  const config = inferenceConfig(body);
  if (config !== undefined) value.inferenceConfig = config;
  const tools = toolConfig(body, usesTools);
  if (tools !== undefined) value.toolConfig = tools;
  if (outputConfig !== undefined) value.outputConfig = outputConfig;
  if (version >= 2) {
    const additional = reasoningFieldsV2(body.reasoning);
    if (additional !== undefined) value.additionalModelRequestFields = additional;
  }
  return { value, stream: body.stream === true, dropped: [...new Set(dropped)].sort() };
}

function runEncodeConverse(forwarded: Uint8Array, version: 1 | 2 | 3): ConverseEncoding | ConverseRefusal {
  const decoded = decodeUtf8(forwarded);
  if (!decoded.ok) return { ...refusal("invalid_utf8", "the body is not UTF-8 JSON"), param: "" };
  let body: unknown;
  try {
    body = parsePlain(decoded.text);
  } catch {
    return { ...refusal("invalid_json", "the body is not JSON"), param: "" };
  }
  if (!isObj(body)) return { ...refusal("invalid_json", "the body is not a JSON object"), param: "" };
  let encoded: ReturnType<typeof encode>;
  try {
    encoded = encode(body, version);
  } catch (error) {
    if (error instanceof Refused) return { ...refusal(error.code, error.detail), param: error.param };
    // A body nested past what the engine's JSON.stringify walks: no encoding, never a throw.
    return { ...refusal("invalid_json", "the body cannot be encoded"), param: "" };
  }
  const allowedMembers: readonly string[] =
    version === 1 ? CONVERSE_REQUEST_MEMBERS : version === 2 ? CONVERSE_V2_REQUEST_MEMBERS : CONVERSE_V3_REQUEST_MEMBERS;
  for (const key of Object.keys(encoded.value)) {
    if (!allowedMembers.includes(key)) throw new Error(`encodeConverseV${version} wrote ${key}`);
  }
  for (const member of CONVERSE_FORBIDDEN_MEMBERS) {
    if (member === "additionalModelRequestFields" && version >= 2) continue;
    if (Object.hasOwn(encoded.value, member)) throw new Error(`encodeConverseV${version} wrote forbidden member ${member}`);
  }
  if (version !== 1 && encoded.value.additionalModelRequestFields !== undefined) {
    assertV2AdditionalFields(encoded.value.additionalModelRequestFields, version);
  }
  if (version === 3 && encoded.value.outputConfig !== undefined) {
    assertV3OutputConfig(encoded.value.outputConfig);
  }
  const bytes = encodeUtf8(JSON.stringify(encoded.value));
  if (!bytes.ok) return { ...refusal("invalid_utf8", "the body holds text with no UTF-8 bytes"), param: "" };
  return { ok: true, bytes: bytes.bytes, stream: encoded.stream, dropped: encoded.dropped };
}

/**
 * `gray-bedrock-converse-v1`: the Converse body for the Responses body `forwarded` (`F`), or a refusal naming the field
 * it cannot carry. Frozen; never throws for anything a body can contain.
 */
export function encodeConverseV1(forwarded: Uint8Array): ConverseEncoding | ConverseRefusal {
  return runEncodeConverse(forwarded, 1);
}

/**
 * `gray-bedrock-converse-v2`: extends v1 with allowlisted `reasoning.effort` / `reasoning.summary` ->
 * `additionalModelRequestFields.reasoning` and receipt-disclosed drop of `include: ["reasoning.encrypted_content"]`.
 * Frozen; never throws for anything a body can contain.
 */
export function encodeConverseV2(forwarded: Uint8Array): ConverseEncoding | ConverseRefusal {
  return runEncodeConverse(forwarded, 2);
}

/**
 * `gray-bedrock-converse-v3`: extends v2 with `text.format` (`type: "json_schema"`) -> `outputConfig.textFormat`
 * and receipt-disclosed drop (`"text_verbosity"`) of allowlisted `text.verbosity` (`"low" | "medium" | "high"`).
 * Never throws for anything a body can contain.
 */
export function encodeConverseV3(forwarded: Uint8Array): ConverseEncoding | ConverseRefusal {
  return runEncodeConverse(forwarded, 3);
}

function needsConverseV3(body: Obj): boolean {
  if (!Object.hasOwn(body, "text") || !isObj(body.text)) return false;
  if (Object.hasOwn(body.text, "verbosity")) return true;
  if (!Object.hasOwn(body.text, "format")) return false;
  const format = body.text.format;
  return isObj(format) && format.type !== "text";
}

/**
 * Selects the lowest Bedrock Converse dialect encoder that handles `forwarded`:
 * - `gray-bedrock-converse-v3` when `text.verbosity` is present or `text.format` is a non-plain-text format object (e.g. `json_schema`);
 * - `gray-bedrock-converse-v2` when v3 is not needed and `reasoning` or a non-empty `include` is present;
 * - `gray-bedrock-converse-v1` otherwise (keeping plain and v2 receipts replayable by older `gray-lane-verify` releases).
 */
export function bedrockDialectPolicyForRequest(
  forwarded: Uint8Array,
): typeof GRAY_BEDROCK_CONVERSE_V1 | typeof GRAY_BEDROCK_CONVERSE_V2 | typeof GRAY_BEDROCK_CONVERSE_V3 {
  const decoded = decodeUtf8(forwarded);
  if (!decoded.ok) return GRAY_BEDROCK_CONVERSE_V1;
  let body: unknown;
  try {
    body = parsePlain(decoded.text);
  } catch {
    return GRAY_BEDROCK_CONVERSE_V1;
  }
  if (!isObj(body)) return GRAY_BEDROCK_CONVERSE_V1;
  if (needsConverseV3(body)) return GRAY_BEDROCK_CONVERSE_V3;
  if (Object.hasOwn(body, "reasoning")) return GRAY_BEDROCK_CONVERSE_V2;
  if (Array.isArray(body.include) && body.include.length > 0) return GRAY_BEDROCK_CONVERSE_V2;
  return GRAY_BEDROCK_CONVERSE_V1;
}

/** One frozen encoder: the Converse body for a Responses body, or the refusal. */
export type DialectEncoder = (forwarded: Uint8Array) => ConverseEncoding | ConverseRefusal;

/**
 * The encoders by the id a `request.dialect` names; the verifier replays a receipt with the one it names and no other.
 * deploy/tee/release/translation-verifier-order.mjs reads this table's keys from git: keep its shape.
 */
export const DIALECT_ENCODERS: Readonly<Record<string, DialectEncoder>> = Object.freeze({
  "gray-bedrock-converse-v1": encodeConverseV1,
  "gray-bedrock-converse-v2": encodeConverseV2,
  "gray-bedrock-converse-v3": encodeConverseV3,
});

/** The encoder `id` names, or null for an id this code does not carry. */
export function dialectEncoder(id: unknown): DialectEncoder | null {
  return typeof id === "string" && Object.hasOwn(DIALECT_ENCODERS, id) ? DIALECT_ENCODERS[id]! : null;
}

/**
 * The receipt's commitment to a Bedrock route's upstream model (option (a) of the design adjustments, section 7, the
 * owner's ruling of 2026-12-15): HMAC-SHA256 under the endpoint's salt over a domain tag and the model id. A profile ARN
 * names the supplier's AWS account and profile, which the supplier's integration note keeps private, so a receipt every
 * customer downloads carries this digest in its place. The salt is the endpoint's: 32 bytes gray-console derives from
 * Gray's master key and the endpoint id (`MasterKey.commitmentSalt`) and seals to the entry beside the key, never the
 * supplier's key, so it is the same across key rotations and the digest cannot be searched from a 12-digit account
 * number and a guessed profile id. The supplier is given the salt to match a receipt to its ARN.
 */
export function bedrockModelCommitment(upstreamModel: string, salt: Uint8Array): string {
  const message = encodeUtf8(`gray-bedrock-upstream-model-v1\u0000${upstreamModel}`);
  if (!message.ok) throw new Error("bedrockModelCommitment: the model id is not well formed text");
  if (salt.length < 32) throw new Error("bedrockModelCommitment: the salt is shorter than 32 bytes");
  return bytesToHex(hmac(sha256, salt, message.bytes));
}
