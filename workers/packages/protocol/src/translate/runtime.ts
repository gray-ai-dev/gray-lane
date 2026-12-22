/**
 * Stateless cross-protocol translation runtime shared between Gray Gateway (`@gray/protocol`)
 * and `gray-client`.
 *
 * Wraps the live `translateRequest`, `checkRequest`, `applyOutputCap`, `translateResponse`,
 * `ProtocolStreamDecoder`, `StreamTranslator`, `errorFrame`, and `scrubNative` primitives into
 * a self-contained, zero-gateway-state API covering all 12 directed pairs among OpenAI Chat,
 * OpenAI Responses, Anthropic Messages, and Gemini `generateContent`.
 *
 * Pure TypeScript with zero `cloudflare:*` or native addon dependencies.
 */
import { type Json, asStr, get, isObject, parseStrict, parseStrictBytes, toJsonString } from "@gray/json";
import { endpointPath, geminiPathModel, geminiStreams, protocolFromPath } from "../paths.ts";
import { ProtocolStreamDecoder } from "../stream.ts";
import { type Protocol, ProtocolError, isGeneration } from "../types.ts";
import {
  type NamespacedToolName,
  Refusal,
  type ResponseContext,
  StreamTranslator,
  TRANSLATION_CODES,
  type TranslationCode,
  applyOutputCap,
  checkRequest,
  errorFrame as translationErrorFrame,
  scrubNative,
  translateRequest,
  translateResponse,
} from "./index.ts";

export {
  ProtocolError,
  Refusal,
  TRANSLATION_CODES,
  endpointPath,
  geminiPathModel,
  geminiStreams,
  protocolFromPath,
  translationErrorFrame,
};
export type { NamespacedToolName, Protocol, ResponseContext, TranslationCode };

/** The four text-generation APIs supported by cross-protocol translation. */
export type TranslationProtocol = "open_ai_chat" | "open_ai_responses" | "anthropic_messages" | "gemini";

export const TRANSLATION_PROTOCOLS: readonly TranslationProtocol[] = Object.freeze([
  "open_ai_chat",
  "open_ai_responses",
  "anthropic_messages",
  "gemini",
]);

/** Type guard for the four text-generation protocols supported by translation. */
export function isTranslationProtocol(value: unknown): value is TranslationProtocol {
  return typeof value === "string" && (
    value === "open_ai_chat"
    || value === "open_ai_responses"
    || value === "anthropic_messages"
    || value === "gemini"
  );
}

/** Native auth header convention expected by Gray Gateway for each translated upstream protocol. */
export type UpstreamAuthHeader = "authorization" | "x-api-key" | "x-goog-api-key";

/** Header map shape accepted from Node `IncomingHttpHeaders` or plain records. */
export type HeaderRecord = Readonly<Record<string, string | readonly string[] | undefined>>;

/** Client request headers accepted from Fetch `Headers`, Node `IncomingHttpHeaders`, or plain records. */
export type ClientHeaders = Headers | HeaderRecord;

/** Protocol-specific client headers stripped before forwarding a translated request upstream. */
const CLIENT_PROTOCOL_HEADERS: readonly string[] = Object.freeze([
  "anthropic-version",
  "anthropic-beta",
  "openai-beta",
]);

const DEFAULT_ANTHROPIC_VERSION = "2023-06-01";
const utf8Encode = new TextEncoder();
const utf8Decode = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function decodeUtf8Strict(bytes: Uint8Array, invalidCode: TranslationCode): string {
  try {
    return utf8Decode.decode(bytes);
  } catch {
    throw new Refusal(invalidCode, "body");
  }
}

function parseBodyStrict(body: Uint8Array | string, invalidCode: TranslationCode): Json {
  try {
    return typeof body === "string" ? parseStrict(body) : parseStrictBytes(body);
  } catch {
    throw new Refusal(invalidCode, "body");
  }
}

function hasHeader(headers: ClientHeaders | undefined, targetLower: string): boolean {
  if (!headers) return false;
  if (headers instanceof Headers) {
    return (headers.get(targetLower)?.trim().length ?? 0) > 0;
  }
  for (const [name, value] of Object.entries(headers)) {
    if (name.toLowerCase() !== targetLower) continue;
    if (typeof value === "string") return value.trim().length > 0;
    if (Array.isArray(value)) return value.some((v) => typeof v === "string" && v.trim().length > 0);
  }
  return false;
}

function authHeaderFor(protocol: TranslationProtocol): UpstreamAuthHeader {
  if (protocol === "anthropic_messages") return "x-api-key";
  if (protocol === "gemini") return "x-goog-api-key";
  return "authorization";
}

function upstreamPathFor(protocol: TranslationProtocol, model: string, stream: boolean): string {
  const base = endpointPath(protocol, model, stream);
  return protocol === "gemini" && stream ? `${base}?alt=sse` : base;
}

/** Context returned by `translateClientRequest` and consumed by response/stream translators. */
export interface ClientResponseContext {
  /** Client (original) protocol A. */
  readonly from: TranslationProtocol;
  /** Upstream (translated) protocol B. */
  readonly to: TranslationProtocol;
  /** Request id seeding generated ids when upstream omits them. */
  readonly requestId: string;
  /** Unix timestamp in seconds (`bigint`) for `created` / `created_at`. */
  readonly created: bigint;
  /** Resolved model label used when upstream omits `model`. */
  readonly model: string;
  /** Whether a Chat client requested the final `choices: []` usage chunk. */
  readonly streamUsage: boolean;
  /** Flattened upstream tool name -> client Responses `{ namespace, name }` map, when declared. */
  readonly toolNamespaces?: ReadonlyMap<string, NamespacedToolName>;
  /** OpenAI Responses freeform `custom` tool names lowered to `{ input: string }` function tools. */
  readonly customTools?: ReadonlySet<string>;
}

function toResponseContext(ctx: ClientResponseContext): ResponseContext {
  return {
    requestId: ctx.requestId,
    created: ctx.created,
    model: ctx.model,
    streamUsage: ctx.streamUsage,
    ...(ctx.toolNamespaces !== undefined ? { toolNamespaces: ctx.toolNamespaces } : {}),
    ...(ctx.customTools !== undefined ? { customTools: ctx.customTools } : {}),
  };
}

export interface ClientRequestTranslationOptions {
  /** Source (client) protocol A. */
  readonly from: TranslationProtocol;
  /** Target (upstream) protocol B (must differ from `from`). */
  readonly to: TranslationProtocol;
  /** Raw UTF-8 JSON request body (bytes or string). */
  readonly body: Uint8Array | string;
  /** Model from a Gemini URL path (`geminiPathModel(pathname)`), when `from === "gemini"`. */
  readonly pathModel?: string;
  /**
   * Explicit stream mode; when omitted, read from `body.stream === true` for non-Gemini protocols
   * and `false` for Gemini (callers should pass `geminiStreams(pathname)` for Gemini requests).
   */
  readonly stream?: boolean;
  /** Client request headers used to detect dropped advisory headers (e.g. `anthropic-beta`). */
  readonly clientHeaders?: ClientHeaders;
  /** Request identifier seeding generated response/tool call ids. */
  readonly requestId: string;
  /** Unix timestamp in seconds (`bigint`) for `created` / `created_at`. */
  readonly created: bigint;
  /** Fallback model label used only in `responseContext.model` when upstream omits `model`; defaults to the decoded request model. */
  readonly model?: string;
  /** Optional u32 output cap written via `applyOutputCap` into the translated upstream body. */
  readonly outputCap?: number;
}

export interface TranslatedClientRequest {
  readonly from: TranslationProtocol;
  readonly to: TranslationProtocol;
  /** Serialized upstream JSON body text (serde_json compatible). */
  readonly bodyText: string;
  /** UTF-8 bytes of `bodyText`. */
  readonly bodyBytes: Uint8Array;
  /** Target upstream HTTP path (including `?alt=sse` for streamed Gemini calls). */
  readonly upstreamPath: string;
  /** Protocol headers required on the upstream request (e.g. `anthropic-version`). */
  readonly upstreamHeaders: readonly (readonly [string, string])[];
  /** Client protocol-specific header names (lowercase) to strip before forwarding. */
  readonly dropHeaders: readonly string[];
  /** Native Gray auth header for `to` (`authorization` | `x-api-key` | `x-goog-api-key`). */
  readonly authHeader: UpstreamAuthHeader;
  /** Whether the translated call is streaming. */
  readonly stream: boolean;
  /** Resolved model identifier. */
  readonly model: string;
  /** Sorted, deduplicated advisory dropped fields and headers (for `x-gray-translation-dropped`). */
  readonly dropped: readonly string[];
  /** Output cap decoded from the client request (or overridden via `outputCap`), if any. */
  readonly outputCap: bigint | undefined;
  /** Response translation context for `translateClientResponse` or `createClientStreamTranslator`. */
  readonly responseContext: ClientResponseContext;
}

/**
 * Validates that a client request in protocol `from` can be decoded for cross-protocol translation
 * independently of any target protocol. Throws `Refusal` on invalid or untranslatable requests.
 */
export function checkClientRequest(
  from: TranslationProtocol,
  body: Uint8Array | string,
  pathModel?: string,
): void {
  const parsed = parseBodyStrict(body, TRANSLATION_CODES.INVALID);
  checkRequest(from, parsed, pathModel);
}

/**
 * Translates a client request from protocol `from` to protocol `to`, producing the serialized
 * upstream body, target HTTP path, header adjustments, and response translation context.
 * Throws `Refusal` when the request cannot be faithfully translated.
 */
export function translateClientRequest(options: ClientRequestTranslationOptions): TranslatedClientRequest {
  const { from, to, pathModel, requestId, created, clientHeaders } = options;
  if (from === to || !isGeneration(from) || !isGeneration(to)) {
    throw new Refusal(TRANSLATION_CODES.FEATURE, "protocol");
  }
  const parsed = parseBodyStrict(options.body, TRANSLATION_CODES.INVALID);
  const stream = options.stream ?? (from !== "gemini" && isObject(parsed) && get(parsed, "stream") === true);
  const translated = translateRequest(from, to, parsed, pathModel, stream);

  const droppedSet = new Set<string>(translated.dropped);
  let outputCap = translated.outputCap;
  if (options.outputCap !== undefined) {
    for (const field of applyOutputCap(to, translated.body, options.outputCap)) {
      droppedSet.add(field);
    }
    outputCap = BigInt(options.outputCap);
  }
  if (from === "anthropic_messages" && hasHeader(clientHeaders, "anthropic-beta")) {
    droppedSet.add("anthropic_beta");
  }

  // Match `decodeRequest` (decode.ts): a non-null `body.model` wins over `pathModel`.
  const rawBodyModel = isObject(parsed) ? get(parsed, "model") : undefined;
  const bodyModel = rawBodyModel === undefined || rawBodyModel === null ? undefined : asStr(rawBodyModel);
  const wireModel = bodyModel ?? pathModel ?? "";
  const responseModel = options.model ?? wireModel;
  const bodyText = toJsonString(translated.body);
  const bodyBytes = utf8Encode.encode(bodyText);
  const dropped = [...droppedSet].sort();

  const responseContext: ClientResponseContext = {
    from,
    to,
    requestId,
    created,
    model: responseModel,
    streamUsage: translated.streamUsage,
    ...(translated.toolNamespaces !== undefined ? { toolNamespaces: translated.toolNamespaces } : {}),
    ...(translated.customTools !== undefined ? { customTools: translated.customTools } : {}),
  };

  return {
    from,
    to,
    bodyText,
    bodyBytes,
    upstreamPath: upstreamPathFor(to, wireModel, stream),
    upstreamHeaders: to === "anthropic_messages" ? [["anthropic-version", DEFAULT_ANTHROPIC_VERSION]] : [],
    dropHeaders: CLIENT_PROTOCOL_HEADERS,
    authHeader: authHeaderFor(to),
    stream,
    model: wireModel,
    dropped,
    outputCap,
    responseContext,
  };
}

export interface TranslatedClientResponse {
  /** Serialized client JSON body text (serde_json compatible). */
  readonly bodyText: string;
  /** UTF-8 bytes of `bodyText`. */
  readonly bodyBytes: Uint8Array;
}

/**
 * Translates a complete (non-streaming) upstream protocol B response body back into client
 * protocol A. Throws `Refusal` when the upstream response violates the translation contract.
 */
export function translateClientResponse(
  body: Uint8Array | string,
  ctx: ClientResponseContext,
): TranslatedClientResponse {
  const parsed = parseBodyStrict(body, TRANSLATION_CODES.UPSTREAM);
  const rendered = translateResponse(ctx.to, ctx.from, parsed, toResponseContext(ctx));
  const bodyText = toJsonString(rendered);
  return {
    bodyText,
    bodyBytes: utf8Encode.encode(bodyText),
  };
}

/** Incremental SSE stream translator from upstream protocol B back into client protocol A. */
export interface ClientStreamTranslator {
  /** Feeds decoded UTF-8 upstream SSE bytes and returns translated client SSE bytes. */
  push(chunk: Uint8Array): Uint8Array;
  /** Signals upstream EOF and emits any remaining/terminal client SSE frames. */
  end(): Uint8Array;
  /** Emits a protocol-native client SSE error frame for mid-stream failures after headers were sent. */
  errorFrame(code: string): Uint8Array;
  /** Whether terminal client SSE frames have been emitted. */
  isDone(): boolean;
}

/**
 * Creates a streaming SSE translator combining `ProtocolStreamDecoder(ctx.to)` and
 * `StreamTranslator(ctx.to -> ctx.from)` for low-latency incremental chunk translation.
 */
export function createClientStreamTranslator(ctx: ClientResponseContext): ClientStreamTranslator {
  const decoder = new ProtocolStreamDecoder(ctx.to);
  const translator = new StreamTranslator(ctx.to, ctx.from, toResponseContext(ctx));
  return {
    push(chunk: Uint8Array): Uint8Array {
      const events = decoder.push(chunk);
      return events.length === 0 ? new Uint8Array(0) : translator.push(events);
    },
    end(): Uint8Array {
      const events = decoder.finish();
      return events.length === 0 ? new Uint8Array(0) : translator.push(events);
    },
    errorFrame(code: string): Uint8Array {
      return translationErrorFrame(ctx.from, code, translator.sequenceNumber());
    },
    isDone(): boolean {
      return translator.isDone();
    },
  };
}

export interface ScrubbedNativeRequest {
  /** True when one or more translation-minted reasoning carriers were removed from `body`. */
  readonly changed: boolean;
  readonly bodyText: string;
  readonly bodyBytes: Uint8Array;
  /** Advisory dropped marker names (e.g. `["reasoning_signature"]` when modified). */
  readonly dropped: readonly string[];
}

/**
 * Removes translation-minted reasoning continuation carriers (`gr1.` / minted ids) from a native
 * OpenAI Responses request body when a multi-turn conversation returns to a native route.
 * Non-Responses protocols and untouched bodies return `changed: false` without re-serializing.
 */
export function scrubNativeRequest(
  protocol: TranslationProtocol,
  body: Uint8Array | string,
): ScrubbedNativeRequest {
  const originalText = typeof body === "string" ? body : decodeUtf8Strict(body, TRANSLATION_CODES.INVALID);
  const originalBytes = typeof body === "string" ? utf8Encode.encode(body) : body;
  if (protocol !== "open_ai_responses") {
    return { changed: false, bodyText: originalText, bodyBytes: originalBytes, dropped: [] };
  }
  const parsed = parseBodyStrict(originalText, TRANSLATION_CODES.INVALID);
  const dropped = scrubNative(protocol, parsed);
  if (dropped.length === 0) {
    return { changed: false, bodyText: originalText, bodyBytes: originalBytes, dropped: [] };
  }
  const bodyText = toJsonString(parsed);
  return {
    changed: true,
    bodyText,
    bodyBytes: utf8Encode.encode(bodyText),
    dropped,
  };
}
