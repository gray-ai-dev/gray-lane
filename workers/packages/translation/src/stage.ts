/**
 * The client side of a translated stream (crates/gray-gateway/src/translation/stream.rs). The
 * gateway's tool gate decodes and inspects every upstream frame first; only those inspected events
 * reach this stage, which translates them and immediately decodes the produced bytes again with
 * the client protocol's own validating decoder.
 *
 * And `translateBody` (crates/gray-gateway/src/inference.rs, `translate_body`): a buffered
 * answer, translated and checked the same way.
 */
import {
  type CanonicalEvent,
  type CanonicalResponse,
  carriesContent,
  type NamespacedToolName,
  PROJECTION_NODE_BYTES,
  type Protocol,
  ProtocolStreamDecoder,
  Refusal,
  type ResponseContext,
  StreamTranslator,
  TRANSLATION_CODES,
  type TranslationCode,
  parseResponse,
  rustTrim,
  stringHeapBytes,
  translateResponse,
  translationErrorFrame,
} from "@gray/protocol";
import { type Json, asStr, get, isArray, isObject, parseStrict, toJsonString } from "@gray/json";
import { CallSet, canonicalArguments } from "./calls.ts";

/** Failure codes of the translation stages (HTTP 502 before the first release). */
export const CLIENT_STREAM_INVALID = "translation_client_stream_invalid";
export const TOOL_CALL_MISMATCH = "translation_tool_call_mismatch";
/** The translated response body does not parse as the client protocol. */
export const CLIENT_RESPONSE_INVALID = "translation_client_response_invalid";

/**
 * A translated answer that cannot be released: `code` is a stage failure above, or the
 * translator's own (`translation_invalid_upstream`, `translation_invalid_upstream_arguments`).
 * Rust returns it as `Err(code)`.
 */
/** The codes a translation stage fails with: a stage failure above, or a refusal's (`TRANSLATION_CODES`). */
export type TranslationFailureCode = typeof CLIENT_STREAM_INVALID | typeof TOOL_CALL_MISMATCH | typeof CLIENT_RESPONSE_INVALID | TranslationCode;

export class TranslationFailure extends Error {
  override readonly name = "TranslationFailure";
  readonly code: TranslationFailureCode;

  constructor(code: TranslationFailureCode) {
    super(code);
    this.code = code;
  }
}

/**
 * Whether the attempt of a request that failed with `code` still counts as its route's answer
 * (`fail_request` in inference.rs): tool arguments that are not one JSON object cannot reach an
 * Anthropic or Gemini client, but the upstream answered as its own API allows, and a native route
 * serves the same answer, so the route did not fail. Every other translation failure counts
 * against the route. Either way the request is not charged and the supplier is not paid.
 */
export function answeredByUpstream(code: string): boolean {
  return code === TRANSLATION_CODES.UPSTREAM_ARGUMENTS;
}

/**
 * Tracks completed tool calls per stream index and reconciles repeated Responses completions
 * (`response.function_call_arguments.done` followed by `response.output_item.done`).
 *
 * - A repeated `tool_call_complete` for the same index whose canonical `(name, arguments)` matches
 *   the first completion (for example `""` followed by `"{}"`) reconciles as one call rather than
 *   double-counting it.
 * - A repeated completion or `native` `response.output_item.done` for a `function_call` whose
 *   canonical name or raw arguments disagree with the earlier completion (or that appears without
 *   any completed call for that index) flags a conflict so `finish()` refuses with
 *   `TOOL_CALL_MISMATCH`, because `StreamTranslator` already emitted the first completion to the
 *   client and ignores subsequent completions for the same index.
 */
function callIdentity(name: string, namespace: string | undefined): string {
  return namespace === undefined ? name : `${namespace}\u0000${name}`;
}

function upstreamCallIdentity(name: string, toolNamespaces: ReadonlyMap<string, NamespacedToolName> | undefined): string {
  const mapped = toolNamespaces?.get(name);
  return mapped === undefined ? name : callIdentity(mapped.name, mapped.namespace);
}

/**
 * Unwraps a lowered Responses `custom` tool's upstream JSON arguments (`{"input": "..."}`) into its raw
 * comparison key `r:${input}` so it matches the client's `custom_tool_call` raw input without colliding with
 * JSON-parsed `function_call` arguments (`j:...`). Returns `undefined` when malformed (letting the translator
 * fail with `UPSTREAM_ARGUMENTS` or the body check fail with `TOOL_CALL_MISMATCH`).
 */
function unwrapCustomToolKey(args: Json): string | undefined {
  let obj: Json | undefined;
  if (isObject(args)) {
    obj = args;
  } else if (typeof args === "string") {
    if (rustTrim(args) === "") return undefined;
    try {
      const parsed = parseStrict(args);
      if (isObject(parsed)) obj = parsed;
    } catch {
      return undefined;
    }
  }
  if (!isObject(obj)) return undefined;
  const keys = Object.keys(obj);
  if (keys.length !== 1 || keys[0] !== "input") return undefined;
  const input = get(obj, "input");
  return typeof input === "string" ? `r:${input}` : undefined;
}

class CallLedger {
  private readonly calls = new CallSet();
  private readonly byIndex = new Map<bigint, readonly [string, string]>();
  private readonly rawByIndex = new Map<bigint, string>();
  private readonly addedNamespaceByIndex = new Map<bigint, string | null>();
  private readonly addedCustomByIndex = new Map<bigint, boolean>();
  private readonly toolNamespaces: ReadonlyMap<string, NamespacedToolName> | undefined;
  private readonly customTools: ReadonlySet<string> | undefined;
  private readonly trackResponsesClient: boolean;
  private conflict = false;
  private extraHeap = 0;

  constructor(
    toolNamespaces?: ReadonlyMap<string, NamespacedToolName>,
    trackResponsesClient = false,
    customTools?: ReadonlySet<string>,
  ) {
    this.toolNamespaces = toolNamespaces;
    this.trackResponsesClient = trackResponsesClient;
    this.customTools = customTools;
  }

  observe(events: readonly CanonicalEvent[], seen: { tool: boolean }): void {
    if (this.trackResponsesClient) {
      for (const event of events) {
        if (event.type !== "native" || event.protocol !== "open_ai_responses" || !isObject(event.payload)) continue;
        if (asStr(get(event.payload, "type")) !== "response.output_item.added") continue;
        const item = get(event.payload, "item");
        if (!isObject(item)) continue;
        const itemType = asStr(get(item, "type"));
        if (itemType !== "function_call" && itemType !== "custom_tool_call") continue;
        const index = get(event.payload, "output_index");
        if (typeof index !== "bigint") continue;
        const isCustom = itemType === "custom_tool_call";
        const prevCustom = this.addedCustomByIndex.get(index);
        if (prevCustom === undefined) {
          this.addedCustomByIndex.set(index, isCustom);
          this.extraHeap += PROJECTION_NODE_BYTES.item;
        } else if (prevCustom !== isCustom) {
          this.conflict = true;
        }
        const ns = isCustom ? null : (asStr(get(item, "namespace")) ?? null);
        const prev = this.addedNamespaceByIndex.get(index);
        if (prev === undefined) {
          this.addedNamespaceByIndex.set(index, ns);
          this.extraHeap += PROJECTION_NODE_BYTES.item + (ns === null ? 0 : stringHeapBytes(ns));
        } else if (prev !== ns) {
          this.conflict = true;
        }
      }
    }
    for (const event of events) {
      if (event.type === "tool_call_complete") {
        seen.tool = true;
        const rawName = event.name ?? "";
        const isClientCustom = this.trackResponsesClient && this.addedCustomByIndex.get(event.index) === true;
        const name = this.trackResponsesClient
          ? isClientCustom
            ? rawName
            : callIdentity(rawName, this.addedNamespaceByIndex.get(event.index) ?? undefined)
          : upstreamCallIdentity(rawName, this.toolNamespaces);
        let key: string;
        if (isClientCustom) {
          if (typeof event.arguments === "string") {
            key = `r:${event.arguments}`;
          } else {
            this.conflict = true;
            key = canonicalArguments(event.arguments);
          }
        } else if (!this.trackResponsesClient && this.customTools?.has(rawName)) {
          key = unwrapCustomToolKey(event.arguments) ?? canonicalArguments(event.arguments);
        } else {
          key = canonicalArguments(event.arguments);
        }
        const existing = this.byIndex.get(event.index);
        if (existing === undefined) {
          this.byIndex.set(event.index, [name, key]);
          this.extraHeap += PROJECTION_NODE_BYTES.item + PROJECTION_NODE_BYTES.array + 2 * PROJECTION_NODE_BYTES.item;
          this.calls.pushKey(name, key);
        } else if (existing[0] !== name || existing[1] !== key) {
          this.conflict = true;
        }
      } else if (event.type === "tool_call_delta") {
        seen.tool = true;
      }
    }
    for (const event of events) {
      if (event.type !== "native" || event.protocol !== "open_ai_responses" || !isObject(event.payload)) continue;
      const kind = asStr(get(event.payload, "type"));
      if (kind === "response.function_call_arguments.done") {
        const index = get(event.payload, "output_index");
        const raw = get(event.payload, "arguments");
        if (typeof index === "bigint" && typeof raw === "string") this.recordRaw(index, canonicalArguments(raw));
      } else if (kind === "response.custom_tool_call_input.done") {
        const index = get(event.payload, "output_index");
        const raw = get(event.payload, "input");
        if (typeof index === "bigint" && typeof raw === "string") this.recordRaw(index, `r:${raw}`);
      } else if (kind === "response.output_item.done") {
        const item = get(event.payload, "item");
        if (!isObject(item)) continue;
        const itemType = asStr(get(item, "type"));
        if (itemType !== "function_call" && itemType !== "custom_tool_call") continue;
        seen.tool = true;
        const index = get(event.payload, "output_index");
        if (typeof index !== "bigint") continue;
        const recorded = this.byIndex.get(index);
        if (recorded === undefined) {
          this.conflict = true;
          continue;
        }
        const isCustom = itemType === "custom_tool_call";
        if (this.trackResponsesClient) {
          const addedCustom = this.addedCustomByIndex.get(index);
          if (addedCustom !== undefined && addedCustom !== isCustom) this.conflict = true;
        }
        const itemName = asStr(get(item, "name"));
        const doneNs = this.trackResponsesClient && !isCustom ? (asStr(get(item, "namespace")) ?? null) : null;
        if (this.trackResponsesClient && !isCustom) {
          const addedNs = this.addedNamespaceByIndex.get(index);
          if (addedNs !== undefined && addedNs !== doneNs) this.conflict = true;
        }
        if (itemName !== undefined) {
          const expected = this.trackResponsesClient
            ? isCustom
              ? itemName
              : callIdentity(itemName, doneNs ?? undefined)
            : upstreamCallIdentity(itemName, this.toolNamespaces);
          if (recorded[0] !== expected) this.conflict = true;
        }
        if (isCustom) {
          const raw = get(item, "input");
          if (typeof raw === "string") this.recordRaw(index, `r:${raw}`);
        } else {
          const raw = get(item, "arguments");
          if (typeof raw === "string") this.recordRaw(index, canonicalArguments(raw));
        }
      }
    }
  }

  private recordRaw(index: bigint, rawKey: string): void {
    const previous = this.rawByIndex.get(index);
    if (previous === undefined) {
      this.rawByIndex.set(index, rawKey);
      this.extraHeap += PROJECTION_NODE_BYTES.item + PROJECTION_NODE_BYTES.string + stringHeapBytes(rawKey);
    } else if (previous !== rawKey) {
      this.conflict = true;
    }
  }

  same(other: CallLedger): boolean {
    return !this.conflict && !other.conflict && this.calls.same(other.calls);
  }

  retainedBytes(): number {
    return this.calls.retainedBytes() + this.extraHeap;
  }
}

export class StreamStage {
  private readonly client: Protocol;
  private readonly translator: StreamTranslator;
  private readonly clientDecoder: ProtocolStreamDecoder;
  private readonly upstreamCalls: CallLedger;
  private readonly clientCalls: CallLedger;
  /** Sticky: a tool call was seen on either side, so nothing more may be released before the end-of-stream comparison. */
  private readonly seen = { tool: false };
  /** The client bytes of the last `push` carry content (@gray/protocol `carriesContent` of their decoded events). */
  private pushedContent = false;

  constructor(upstream: Protocol, client: Protocol, ctx: ResponseContext) {
    this.client = client;
    this.translator = new StreamTranslator(upstream, client, ctx);
    this.clientDecoder = new ProtocolStreamDecoder(client);
    this.upstreamCalls = new CallLedger(
      client === "open_ai_responses" ? ctx.toolNamespaces : undefined,
      false,
      client === "open_ai_responses" ? ctx.customTools : undefined,
    );
    this.clientCalls = new CallLedger(undefined, client === "open_ai_responses");
  }

  /** Translates the inspected events of one upstream frame. Returns the client bytes, which the caller holds or releases like native bytes. */
  push(events: readonly CanonicalEvent[]): Uint8Array {
    this.upstreamCalls.observe(events, this.seen);
    let bytes: Uint8Array;
    try {
      bytes = this.translator.push(events);
    } catch (error) {
      if (error instanceof Refusal) throw new TranslationFailure(error.code);
      throw error;
    }
    this.pushedContent = false;
    if (bytes.length > 0) {
      let decoded: CanonicalEvent[];
      try {
        decoded = this.clientDecoder.push(bytes);
      } catch {
        throw new TranslationFailure(CLIENT_STREAM_INVALID);
      }
      this.clientCalls.observe(decoded, this.seen);
      this.pushedContent = carriesContent(decoded);
    }
    return bytes;
  }

  /**
   * Whether the client bytes the last `push` returned carry content as the client reads them (the client protocol's
   * decoded events): a translated frame may be empty, or only a preamble its client sees no content in, though its
   * upstream frame carried content. The request's time to first token follows the client's bytes.
   */
  carriedContent(): boolean {
    return this.pushedContent;
  }

  /** True until the first tool call, on either side. */
  releasable(): boolean {
    return !this.seen.tool;
  }

  /**
   * Whether the client gets each call's arguments as the upstream streams them, else from the
   * complete call alone (`StreamTranslator.streamsCallArguments`: a Responses upstream's calls reach
   * the client whole). The gate's inspector of such a stream reads the fragments as unused.
   */
  streamsCallArguments(): boolean {
    return this.translator.streamsCallArguments();
  }

  /**
   * End of stream, after the upstream decoder finished and its last events were pushed: the client
   * stream must be complete and carry exactly the inspected upstream tool calls.
   */
  finish(): void {
    if (!this.translator.isDone()) throw new TranslationFailure(CLIENT_STREAM_INVALID);
    let decoded: CanonicalEvent[];
    try {
      decoded = this.clientDecoder.finish();
    } catch {
      throw new TranslationFailure(CLIENT_STREAM_INVALID);
    }
    this.clientCalls.observe(decoded, this.seen);
    if (!this.clientDecoder.isTerminal()) throw new TranslationFailure(CLIENT_STREAM_INVALID);
    if (!this.upstreamCalls.same(this.clientCalls)) throw new TranslationFailure(TOOL_CALL_MISMATCH);
  }

  /**
   * What the stage keeps of the stream so far, in heap bytes (the gateway weighs it with the frames a
   * translated stream holds): the translator's state (`StreamTranslator.retainedBytes`), the client
   * decoder's (`ProtocolStreamDecoder.retainedBytes`: its own parse of each call the client is given)
   * and both sides' calls as text for the end's comparison (`CallSet.retainedBytes`).
   */
  retainedBytes(): number {
    return this.translator.retainedBytes() + this.clientDecoder.retainedBytes() + this.upstreamCalls.retainedBytes() + this.clientCalls.retainedBytes();
  }

  /** The client protocol's error frame, for a failure after release. */
  errorFrame(code: string): Uint8Array {
    return translationErrorFrame(this.client, code, this.translator.sequenceNumber());
  }
}

const utf8 = new TextEncoder();

/**
 * `translate_body`: translates an inspected upstream response body (`payload`, natively parsed as
 * `parsed`) for the client, and checks that the client body carries exactly the inspected tool
 * calls. Returns the body's bytes as serde_json writes them; throws a TranslationFailure.
 */
export function translateBody(upstream: Protocol, client: Protocol, payload: Json, parsed: CanonicalResponse, ctx: ResponseContext): Uint8Array {
  let body;
  try {
    body = translateResponse(upstream, client, payload, ctx);
  } catch (error) {
    if (error instanceof Refusal) throw new TranslationFailure(error.code);
    throw error;
  }
  let reparsed: CanonicalResponse;
  try {
    reparsed = parseResponse(client, body);
  } catch {
    throw new TranslationFailure(CLIENT_RESPONSE_INVALID);
  }
  const inspected = new CallSet();
  const mapNamespaces = client === "open_ai_responses" ? ctx.toolNamespaces : undefined;
  const customTools = client === "open_ai_responses" ? ctx.customTools : undefined;
  for (const call of parsed.tool_calls) {
    const identity = upstreamCallIdentity(call.name, mapNamespaces);
    if (customTools?.has(call.name)) {
      const rawKey = unwrapCustomToolKey(call.arguments);
      if (rawKey === undefined) throw new TranslationFailure(TOOL_CALL_MISMATCH);
      inspected.pushKey(identity, rawKey);
    } else {
      inspected.push(identity, call.arguments);
    }
  }
  const delivered = new CallSet();
  if (client === "open_ai_responses") {
    const output = get(body, "output");
    const metas: Array<{ readonly custom: boolean; readonly namespace: string | undefined }> = [];
    if (isArray(output)) {
      for (const entry of output) {
        if (!isObject(entry)) continue;
        const typ = asStr(get(entry, "type"));
        if (typ === "function_call") {
          metas.push({ custom: false, namespace: asStr(get(entry, "namespace")) });
        } else if (typ === "custom_tool_call") {
          metas.push({ custom: true, namespace: undefined });
        }
      }
    }
    if (metas.length !== reparsed.tool_calls.length) throw new TranslationFailure(TOOL_CALL_MISMATCH);
    reparsed.tool_calls.forEach((call, idx) => {
      const meta = metas[idx]!;
      if (meta.custom) {
        if (typeof call.arguments !== "string") throw new TranslationFailure(TOOL_CALL_MISMATCH);
        delivered.pushKey(call.name, `r:${call.arguments}`);
      } else {
        delivered.push(callIdentity(call.name, meta.namespace), call.arguments);
      }
    });
  } else {
    for (const call of reparsed.tool_calls) delivered.push(call.name, call.arguments);
  }
  if (!inspected.same(delivered)) throw new TranslationFailure(TOOL_CALL_MISMATCH);
  return utf8.encode(toJsonString(body));
}
