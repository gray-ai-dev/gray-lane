/**
 * The rules the gateway applies while it relays a native stream (crates/gray-gateway/src/
 * inference.rs: `Frames`, `keep_alive`, `terminal_event`, the `final_usage_seen` part of
 * `Admission::observe_content`, and the checks of `Admission::finish` before it charges). They are pure and private
 * to the gateway in Rust; here they sit beside the decoder they drive. The conformance area
 * `relay` holds the decoding and billing half to Rust's output; the splitter is also held to the
 * gateway's own frame tests (test/relay.test.ts).
 */
import { type Json, type JsonObject, asStr, asU64, at, get, isArray, isObject, toJsonString } from "@gray/json";
import { SSE_BUFFER_KEEP_BYTES } from "./sse.ts";
import { isKeepAlive } from "./stream.ts";
import { utf8Length } from "./text.ts";
import { buildNativeUsageObject, tokensFromUtf8Bytes } from "./token-count.ts";
import type { CanonicalEvent, Protocol, Usage } from "./types.ts";
import { type BilledTokens, type BilledUsage, billedTokens, completeUsage, finalUsageMissingReason, missingUsageReason } from "./usage.ts";
export {
  disconnectSettlementDecision,
  type DisconnectSettlementAction,
  type DisconnectSettlementInput,
} from "./disconnect-settlement.ts";

const CR = 0x0d;
const LF = 0x0a;

/**
 * `Frames`: the bytes of an SSE stream not yet split into frames. A frame ends at a blank line;
 * LF, CRLF, CR and mixed endings are supported, and a trailing CR waits for the next byte so a
 * CRLF is never split. A returned frame may therefore end in a lone CR: decode it with
 * `ProtocolStreamDecoder.pushFrame`, which ends that line at once.
 *
 * The scan resumes where the last one stopped, so a single large event (a Gemini image streams as
 * one event of tens of MiB) arriving in small chunks is scanned once, not once per chunk.
 */
export class SseFrames {
  private bytes = new Uint8Array(0);
  private start = 0;
  private end = 0;
  /** Where the scan for the end of the first frame resumes (relative to `start`). */
  private cursor = 0;
  /** Where the line the cursor is in began (relative to `start`). */
  private lineStart = 0;

  push(chunk: Uint8Array): void {
    if (chunk.length === 0) return;
    if (this.end + chunk.length > this.bytes.length) {
      const length = this.end - this.start;
      const needed = length + chunk.length;
      if (needed <= this.bytes.length) {
        if (length > 0) this.bytes.copyWithin(0, this.start, this.end);
      } else {
        const next = new Uint8Array(Math.max(needed, this.bytes.length * 2, 256));
        if (length > 0) next.set(this.bytes.subarray(this.start, this.end), 0);
        this.bytes = next;
      }
      this.start = 0;
      this.end = length;
    }
    this.bytes.set(chunk, this.end);
    this.end += chunk.length;
  }

  /** Bytes after the last complete frame. */
  get length(): number {
    return this.end - this.start;
  }

  /** The bytes the buffer holds allocated, used or not. */
  get capacity(): number {
    return this.bytes.length;
  }

  isEmpty(): boolean {
    return this.end === this.start;
  }

  /** The bytes after the last complete frame (a copy). */
  rest(): Uint8Array {
    return this.bytes.slice(this.start, this.end);
  }

  /** Zero-copy prefix view of up to `maxBytes` bytes of the partial frame currently buffered (valid until the next `push` or `nextFrame`). */
  peek(maxBytes: number): Uint8Array {
    const len = Math.min(this.end - this.start, Math.max(0, maxBytes));
    return this.bytes.subarray(this.start, this.start + len);
  }

  /** Zero-copy suffix view of up to `maxBytes` bytes of the partial frame currently buffered (valid until the next `push` or `nextFrame`). */
  peekTail(maxBytes: number): Uint8Array {
    const len = Math.min(this.end - this.start, Math.max(0, maxBytes));
    return this.bytes.subarray(this.end - len, this.end);
  }

  /** Removes and returns the first complete frame (a copy), if one has arrived. */
  nextFrame(): Uint8Array | undefined {
    const frameEnd = this.frameEnd();
    if (frameEnd === undefined) return undefined;
    const frame = this.bytes.slice(this.start, this.start + frameEnd);
    this.start += frameEnd;
    this.cursor = 0;
    this.lineStart = 0;
    if (this.start === this.end) {
      this.start = 0;
      this.end = 0;
      if (this.bytes.length > SSE_BUFFER_KEEP_BYTES) this.bytes = new Uint8Array(0);
    } else if (this.bytes.length > SSE_BUFFER_KEEP_BYTES && this.end - this.start <= SSE_BUFFER_KEEP_BYTES / 2) {
      const length = this.end - this.start;
      const next = new Uint8Array(Math.max(length, 256));
      next.set(this.bytes.subarray(this.start, this.end), 0);
      this.bytes = next;
      this.start = 0;
      this.end = length;
    }
    return frame;
  }

  /** End of the first complete frame, scanning only bytes not scanned yet. */
  private frameEnd(): number | undefined {
    const length = this.end - this.start;
    while (this.cursor < length) {
      let at = -1;
      for (let i = this.start + this.cursor; i < this.end; i += 1) {
        const b = this.bytes[i];
        if (b === LF || b === CR) {
          at = i - this.start;
          break;
        }
      }
      if (at < 0) break;
      let width = 1;
      if (this.bytes[this.start + at] === CR) {
        if (at + 1 >= length) {
          this.cursor = at;
          return undefined;
        }
        width = this.bytes[this.start + at + 1] === LF ? 2 : 1;
      }
      const next = at + width;
      if (at === this.lineStart) return next;
      this.lineStart = next;
      this.cursor = next;
    }
    this.cursor = length;
    return undefined;
  }
}

/**
 * `keep_alive`: a frame that carries none of the answer: an SSE comment (no events), or a keep-alive
 * event of its protocol (`isKeepAlive`): Anthropic's `ping`, and the heartbeats relays send in a
 * Responses stream. Neither counts against a request's answer limit. Another API's event named
 * `ping` is not one.
 */
export function keepAlive(events: readonly CanonicalEvent[]): boolean {
  return events.every((event) => event.type === "native" && isKeepAlive(event.protocol, event.payload));
}

/**
 * `keep_alive_frame` (crates/gray-gateway/src/inference.rs): what a quiet stream to a client of
 * `protocol` gets, written only between whole frames. A comment line, which every SSE parser skips;
 * for Gemini a blank line instead, because google-genai's Python SDK parses any other line that is
 * not `data:` as JSON; for Anthropic the API's own `ping` event, which a client watching for events
 * (Claude Code's idle watchdog) sees.
 */
export function keepAliveFrame(protocol: Protocol): string {
  switch (protocol) {
    case "gemini":
      return "\n";
    case "anthropic_messages":
      return 'event: ping\ndata: {"type": "ping"}\n\n';
    default:
      return ": keep-alive\n\n";
  }
}

/**
 * Text no reader sees, the empty string included: Unicode White_Space (`char::is_whitespace`), control characters
 * (Cc), format characters (Cf: U+200B, U+200D, U+2060, U+FEFF, ...) and the other default-ignorable code points
 * (U+3164, U+FFA0, variation selectors, ...). Such text is no content: a stream that opened with a zero-width space
 * stamped its time to first token before the model produced anything (2026-12-15 audit, TTFT spoofing). Visible text
 * that contains these characters (an emoji joined by U+200D) still counts by its other characters.
 */
const BLANK = /^[\p{White_Space}\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]*$/u;

/**
 * One frame's content by `carriesContent`'s rule, split in two: `visible`, text (refusals included) that is not all
 * white space or a tool call; `reasoning`, reasoning that is not all white space.
 */
function frameContent(events: readonly CanonicalEvent[]): { readonly visible: boolean; readonly reasoning: boolean } {
  let visible = false;
  let reasoning = false;
  for (const e of events) {
    if (e.type === "text_delta") visible ||= !BLANK.test(e.text);
    else if (e.type === "reasoning_delta") reasoning ||= !BLANK.test(e.text);
    // A tool call's delta counts by a name or arguments that are not blank: arguments of white space alone (`" "`) are
    // valid JSON padding a relay can send before the model answered, so they start nothing.
    else if (e.type === "tool_call_delta") visible ||= (e.name !== null && !BLANK.test(e.name)) || !BLANK.test(e.arguments);
    else if (e.type === "tool_call_complete") visible = true;
  }
  return { visible, reasoning };
}

/**
 * `carries_content` (crates/gray-gateway/src/inference.rs): the events carry content a client sees as the
 * answer, from which the time to first token counts. Text or reasoning of whitespace alone is no content: a
 * relay's blank placeholder is held as preamble (@gray/errors `Preamble`), and the time to first token follows
 * the first real content, as the commit does (`Admission::observe`). A tool call delta counts with a name or
 * arguments that are not blank (`BLANK`), a complete call always.
 */
export function carriesContent(events: readonly CanonicalEvent[]): boolean {
  const { visible, reasoning } = frameContent(events);
  return visible || reasoning;
}

/** Responses' reasoning text deltas: reasoning only when their text is not all white space (`reasoning_delta`). */
const REASONING_TEXT_DELTAS: ReadonlySet<string> = new Set(["response.reasoning_text.delta", "response.reasoning_summary_text.delta"]);

/**
 * Whether the events show the model reasoned, whether or not they carry its text (docs/live-speed.md "Output
 * speed"): a reasoning signature (Anthropic's, Gemini's `thoughtSignature`), reasoning text that is not all white
 * space, an Anthropic `thinking` or `redacted_thinking` block opening, a Responses reasoning item added or done, or
 * any other Responses `response.reasoning*` event. Responses' two reasoning text deltas count only by their text, so a
 * blank one is no signal.
 */
export function reasoningSignal(events: readonly CanonicalEvent[]): boolean {
  return events.some((e) => {
    if (e.type === "reasoning_signature") return true;
    if (e.type === "reasoning_delta") return !BLANK.test(e.text);
    if (e.type !== "native") return false;
    if (e.protocol === "open_ai_chat") {
      const choices = get(e.payload, "choices");
      if (!isArray(choices)) return false;
      return choices.some((choice) => {
        const delta = get(choice, "delta");
        if (!isObject(delta)) return false;
        for (const key of ["reasoning_content", "reasoning"]) {
          const text = asStr(get(delta, key));
          if (text !== undefined && !BLANK.test(text)) return true;
        }
        return false;
      });
    }
    if (e.protocol === "gemini") {
      const candidates = get(e.payload, "candidates");
      if (!isArray(candidates)) return false;
      return candidates.some((candidate) => {
        const parts = get(get(candidate, "content"), "parts");
        if (!isArray(parts)) return false;
        return parts.some((part) => {
          if (asStr(get(part, "thoughtSignature")) !== undefined) return true;
          if (get(part, "thought") === true) {
            const text = asStr(get(part, "text"));
            if (text !== undefined && !BLANK.test(text)) return true;
          }
          return false;
        });
      });
    }
    const type = asStr(get(e.payload, "type"));
    if (type === undefined) return false;
    if (e.protocol === "anthropic_messages") {
      if (type !== "content_block_start") return false;
      const block = asStr(get(get(e.payload, "content_block"), "type"));
      return block === "thinking" || block === "redacted_thinking";
    }
    if (e.protocol === "open_ai_responses") {
      if (type === "response.output_item.added" || type === "response.output_item.done") return asStr(get(get(e.payload, "item"), "type")) === "reasoning";
      return type.startsWith("response.reasoning") && !REASONING_TEXT_DELTAS.has(type);
    }
    return false;
  });
}

/**
 * How an answer's content started, at its first content (`carriesContent`): visible content alone, reasoning alone, or
 * both in that frame (`mixed`); and whether any frame up to it showed the model reasoned (`reasoningSignal`).
 */
export interface ContentStart {
  readonly kind: "visible" | "reasoning" | "mixed";
  readonly reasoningSignal: boolean;
}

/**
 * A `ContentStart` that a `ContentStartObserver` made: the only thing an attempt's first-content stamp accepts
 * (workers/gateway/src/timing.ts). Its identity is a #private member, so an object literal or a spread copy
 * (`{ ...start, kind: "visible" }`) is not one, and the instance is frozen, so what was observed cannot be rewritten.
 * Exported as a type only: nothing outside this module constructs one.
 *
 * The type alone does not tell an instance from a copy: `structuredClone(start)` and `Object.assign({}, start)` have
 * this type, carry no identity and are not frozen. `isObservedContentStart` tells them apart at run time, and the
 * stamp asks it before it writes anything.
 */
class ObservedContentStart implements ContentStart {
  /** The identity. Take an observation from `ContentStartObserver.observe(events)`; never build one by hand. */
  readonly #madeByContentStartObserver = true;
  readonly kind: ContentStart["kind"];
  readonly reasoningSignal: boolean;

  constructor(kind: ContentStart["kind"], reasoningSignal: boolean) {
    this.kind = kind;
    this.reasoningSignal = reasoningSignal;
    Object.freeze(this);
  }

  /** Whether `value` holds the identity: only an object this constructor made does (a copy, a subobject or a proxy of one does not). */
  static made(value: unknown): value is ObservedContentStart {
    return typeof value === "object" && value !== null && #madeByContentStartObserver in value;
  }
}
export type { ObservedContentStart };

/**
 * Whether `value` is an observation a `ContentStartObserver` made, by its run-time identity: the very instance
 * `observe` returned, which is frozen. False for anything else of the same shape or type: a `structuredClone`, an
 * `Object.assign` or spread copy, an object literal behind a cast.
 */
export function isObservedContentStart(value: unknown): value is ObservedContentStart {
  return ObservedContentStart.made(value);
}

/**
 * Watches a stream's frames, in order, up to its first content: `observe` answers null until then, the content's start
 * for that frame, and null for every frame after it.
 */
export class ContentStartObserver {
  #done = false;
  #signal = false;

  observe(events: readonly CanonicalEvent[]): ObservedContentStart | null {
    if (this.#done) return null;
    this.#signal ||= reasoningSignal(events);
    const { visible, reasoning } = frameContent(events);
    if (!visible && !reasoning) return null;
    this.#done = true;
    return new ObservedContentStart(visible && reasoning ? "mixed" : reasoning ? "reasoning" : "visible", this.#signal);
  }
}

/** `terminal_event`: a finish reason or the end of the stream. */
export function isTerminalEvent(event: CanonicalEvent): boolean {
  return event.type === "finish" || event.type === "done";
}

/**
 * Whether one native event carries a stream's final usage (`Admission::observe_content`):
 * - Chat: a complete usage object once a choice finished (the usage chunk
 *   `stream_options.include_usage` asks for, or usage on the finishing chunk);
 * - Responses: the usage of `response.completed` or `response.incomplete`;
 * - Anthropic: a `message_delta` with a stop reason and an integer `usage.output_tokens`;
 * - Gemini: complete `usageMetadata` once a candidate finished.
 */
export function carriesFinalUsage(protocol: Protocol, sawFinish: boolean, payload: Json): boolean {
  switch (protocol) {
    case "open_ai_chat":
      return sawFinish && completeUsage(protocol, at(payload, "usage"));
    case "open_ai_responses": {
      const typ = asStr(get(payload, "type"));
      return (typ === "response.completed" || typ === "response.incomplete") && completeUsage(protocol, at(at(payload, "response"), "usage"));
    }
    case "anthropic_messages":
      return (
        get(payload, "type") === "message_delta" &&
        typeof get(get(payload, "delta"), "stop_reason") === "string" &&
        asU64(get(get(payload, "usage"), "output_tokens")) !== undefined
      );
    case "gemini":
      return sawFinish && completeUsage(protocol, at(payload, "usageMetadata"));
    default:
      return false;
  }
}

/**
 * Produced token usage assembled for server-side partial billing when a client disconnects while an
 * active upstream is still generating past the drain window (CASE-05).
 *
 * - `tokens` and `rawUsage` satisfy `@gray/protocol` `billedTokens` and `@gray/ledger-keys`
 *   `generationTokenCounters` across all four generation protocols.
 * - `inputSource` / `outputSource` record whether each side came from upstream-reported counters
 *   (`"upstream"`) or deterministic UTF-8 token counting on parsed request/output content (`"counted"`).
 */
export interface PartialProducedUsage {
  readonly tokens: BilledTokens<bigint>;
  readonly rawUsage: JsonObject;
  readonly reportedTier: string | null;
  readonly inputSource: "upstream" | "counted";
  readonly outputSource: "upstream" | "counted";
  /**
   * Uncapped cumulative output token count reported mid-stream by the upstream (if any), kept so
   * `checkOutputLimit` rejects an upstream that reports output above the request's cap even after
   * the billed count is capped to `min(upstreamOutput, outputUtf8Bytes)`.
   */
  readonly rawUpstreamOutputTokens: bigint | null;
}

interface UpstreamInputSnapshot {
  readonly tokens: BilledTokens<bigint>;
  readonly reportedTier: string | null;
}

/**
 * Extracts authoritative input/cache usage from an Anthropic `message_start` payload.
 * Always normalizes `output` to `0n` because Anthropic's `message_start` reports a placeholder
 * `output_tokens: 1` before generation starts.
 */
export function extractAnthropicMessageStartInputUsage(payload: Json): PartialProducedUsage | null {
  if (!isObject(payload) || get(payload, "type") !== "message_start") return null;
  const message = get(payload, "message");
  if (!isObject(message)) return null;
  const usage = get(message, "usage");
  if (!isObject(usage)) return null;
  const inputTokens = asU64(get(usage, "input_tokens"));
  if (inputTokens === undefined) return null;

  const normalized: JsonObject = {
    input_tokens: inputTokens,
    output_tokens: 0n,
  };

  const optionalCounter = (name: "cache_creation_input_tokens" | "cache_read_input_tokens"): boolean => {
    const raw = get(usage, name);
    if (raw === undefined || raw === null) return true;
    const count = asU64(raw);
    if (count === undefined) return false;
    normalized[name] = count;
    return true;
  };
  if (!optionalCounter("cache_creation_input_tokens")) return null;
  if (!optionalCounter("cache_read_input_tokens")) return null;

  const split = get(usage, "cache_creation");
  if (split !== undefined && split !== null) {
    if (!isObject(split)) return null;
    const splitObj: JsonObject = {};
    for (const key of ["ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens"] as const) {
      const raw = get(split, key);
      if (raw === undefined || raw === null) continue;
      const count = asU64(raw);
      if (count === undefined) return null;
      splitObj[key] = count;
    }
    if (Object.keys(splitObj).length > 0) normalized.cache_creation = splitObj;
  }

  const billed = billedTokens("anthropic_messages", normalized);
  if (billed.kind !== "billed" || billed.tokens.input <= 0n) return null;

  const reportedTier = asStr(get(usage, "speed")) ?? asStr(get(message, "speed")) ?? null;
  return {
    tokens: { ...billed.tokens, output: 0n },
    rawUsage: normalized,
    reportedTier,
    inputSource: "upstream",
    outputSource: "counted",
    rawUpstreamOutputTokens: null,
  };
}

const MAX_TRACKED_TOOL_CALL_INDICES = 4_096;
const MAX_INLINE_REASONING_ID_LENGTH = 64;
const FNV32_PRIME = 0x01000193;

function nonWhitespacePayload(text: string): { readonly stripped: string; readonly bytes: number } {
  const stripped = text.replace(/\s+/g, "");
  return stripped.length === 0 ? { stripped: "", bytes: 0 } : { stripped, bytes: utf8Length(stripped) };
}

function nonWhitespaceUtf8Length(text: string): number {
  return nonWhitespacePayload(text).bytes;
}

/**
 * Fast, allocation-free, fixed-size 128-bit digest + UTF-8 byte length (~38 ASCII chars) for
 * deduplicating opaque encrypted/redacted reasoning strings without retaining multi-KiB ciphertext
 * in the `StreamObserver` heap.
 */
function encryptedReasoningDigest(normalized: string, utf8Bytes: number): string {
  let h0 = 0x811c9dc5;
  let h1 = 0x9e3779b9;
  let h2 = 0x85ebca6b;
  let h3 = 0xc2b2ae35;
  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized.charCodeAt(i);
    h0 = Math.imul(h0 ^ ch, FNV32_PRIME);
    h1 = Math.imul(h1 ^ (ch + (i & 0xff) + 1), FNV32_PRIME);
    h2 = Math.imul(h2 ^ ((ch << 5) ^ (i & 0xffff)), FNV32_PRIME);
    h3 = Math.imul(h3 ^ (ch + ((i >>> 8) & 0xff) + 17), FNV32_PRIME);
  }
  return `${(h0 >>> 0).toString(16).padStart(8, "0")}${(h1 >>> 0).toString(16).padStart(8, "0")}${(h2 >>> 0).toString(16).padStart(8, "0")}${(h3 >>> 0).toString(16).padStart(8, "0")}:${utf8Bytes}`;
}

/**
 * Whether `protocol` defines cumulative mid-stream output usage on non-terminal streamed events
 * (CASE-05 T3):
 * - `gemini`: YES (`usageMetadata.candidatesTokenCount` + `thoughtsTokenCount` on streamed chunks).
 * - `anthropic_messages`: NO (`message_start` carries upfront input/cache and a placeholder output
 *   count; `message_delta` is the terminal usage event, not a cumulative mid-stream counter).
 * - `open_ai_chat`: NO (`usage` is defined only on the final trailing chunk after `finish_reason`).
 * - `open_ai_responses`: NO (`response.usage` is defined only on `response.completed` / `response.incomplete`).
 *
 * Mid-stream upstream output counters are trusted ONLY for protocols returning `true`; all other
 * protocols bill partial output via `floor(outputUtf8Bytes / 7)`.
 */
export function protocolDefinesCumulativeMidStreamOutput(protocol: Protocol): boolean {
  return protocol === "gemini";
}

/**
 * What a relay learns about a stream from the events it decoded, frame by frame, in order:
 * - whether a terminal event and the final usage were seen (`sawFinish`, `finalUsageSeen`),
 * - any authoritative upfront/cumulative usage defined by the protocol (`anthropic_messages`
 *   `message_start` input/cache, `gemini` `usageMetadata`), and
 * - exact UTF-8 byte counts (total and non-whitespace) of parsed output deltas actually received
 *   from the upstream (O(1) heap, excluding SSE framing and keep-alives) for output-byte-only
 *   liveness and server-side partial billing on active early disconnect.
 */
export class StreamObserver {
  readonly protocol: Protocol;
  private finish = false;
  private finalUsage = false;
  private upstreamInput: UpstreamInputSnapshot | null = null;
  private upstreamOutput: bigint | null = null;
  private outputUtf8Bytes = 0n;
  private nonWhitespaceOutputUtf8Bytes = 0n;

  /**
   * The UTF-8 bytes of the output deltas received so far (text, reasoning, tool names and arguments, each call's once):
   * what Gray itself saw of the answer, which bounds the output tokens a ranking sample may count (gateway
   * settle-pure.ts `throughputTokens`).
   */
  get outputBytes(): bigint {
    return this.outputUtf8Bytes;
  }
  private encryptedReasoningLivenessBytes = 0n;
  private readonly seenEncryptedReasoningLengths = new Map<string, number>();
  private readonly streamedToolNames = new Set<bigint>();
  private readonly streamedToolArgs = new Set<bigint>();

  constructor(protocol: Protocol) {
    this.protocol = protocol;
  }

  /** The events of one frame (or of the tail), as they were decoded. */
  observe(events: readonly CanonicalEvent[]): void {
    this.finish ||= events.some(isTerminalEvent);
    for (const event of events) {
      switch (event.type) {
        case "text_delta":
        case "reasoning_delta":
          this.outputUtf8Bytes += BigInt(utf8Length(event.text));
          this.nonWhitespaceOutputUtf8Bytes += BigInt(nonWhitespaceUtf8Length(event.text));
          break;
        case "tool_call_delta":
          if (event.name !== null && event.name.length > 0 && !this.streamedToolNames.has(event.index)) {
            this.outputUtf8Bytes += BigInt(utf8Length(event.name));
            this.nonWhitespaceOutputUtf8Bytes += BigInt(nonWhitespaceUtf8Length(event.name));
            if (this.streamedToolNames.size < MAX_TRACKED_TOOL_CALL_INDICES) this.streamedToolNames.add(event.index);
          }
          if (event.arguments.length > 0) {
            this.outputUtf8Bytes += BigInt(utf8Length(event.arguments));
            this.nonWhitespaceOutputUtf8Bytes += BigInt(nonWhitespaceUtf8Length(event.arguments));
            if (this.streamedToolArgs.size < MAX_TRACKED_TOOL_CALL_INDICES) this.streamedToolArgs.add(event.index);
          }
          break;
        case "tool_call_complete":
          if (event.name !== null && event.name.length > 0 && !this.streamedToolNames.has(event.index)) {
            this.outputUtf8Bytes += BigInt(utf8Length(event.name));
            this.nonWhitespaceOutputUtf8Bytes += BigInt(nonWhitespaceUtf8Length(event.name));
            if (this.streamedToolNames.size < MAX_TRACKED_TOOL_CALL_INDICES) this.streamedToolNames.add(event.index);
          }
          if (!this.streamedToolArgs.has(event.index)) {
            const rawArgs = toJsonString(event.arguments);
            this.outputUtf8Bytes += BigInt(utf8Length(rawArgs));
            this.nonWhitespaceOutputUtf8Bytes += BigInt(nonWhitespaceUtf8Length(rawArgs));
            if (this.streamedToolArgs.size < MAX_TRACKED_TOOL_CALL_INDICES) this.streamedToolArgs.add(event.index);
          }
          break;
        case "native":
          this.finalUsage ||= carriesFinalUsage(this.protocol, this.finish, event.payload);
          this.observeNativeUsage(event.payload);
          this.observeEncryptedReasoningLiveness(event.payload);
          break;
        default:
          break;
      }
    }
  }

  private observeNativeUsage(payload: Json): void {
    switch (this.protocol) {
      case "anthropic_messages": {
        // Anthropic defines upfront input/cache usage on `message_start` only; output is not
        // cumulative mid-stream (partial output uses `floor(outputUtf8Bytes / 7)`).
        if (this.upstreamInput === null) {
          const started = extractAnthropicMessageStartInputUsage(payload);
          if (started !== null) {
            this.upstreamInput = { tokens: started.tokens, reportedTier: started.reportedTier };
          }
        }
        break;
      }
      case "gemini": {
        // Gemini is the only generation protocol whose spec defines cumulative mid-stream `usageMetadata`.
        const meta = at(payload, "usageMetadata");
        if (!isObject(meta)) break;
        const billed = billedTokens("gemini", meta);
        if (billed.kind !== "billed") break;
        if (billed.tokens.input > 0n) {
          this.upstreamInput = { tokens: { ...billed.tokens, output: 0n }, reportedTier: null };
        }
        if (billed.tokens.output > 0n && (this.upstreamOutput === null || billed.tokens.output > this.upstreamOutput)) {
          this.upstreamOutput = billed.tokens.output;
        }
        break;
      }
      case "open_ai_chat":
      case "open_ai_responses":
      default:
        // OpenAI Chat and Responses define usage only on terminal events; ignore any non-standard
        // mid-stream usage counters so partial billing relies on counted visible input + floor(bytes / 7).
        break;
    }
  }

  /**
   * Tracks opaque/encrypted reasoning events carried only on `native` payloads as upstream output
   * liveness (Z26) without inflating plaintext `outputUtf8Bytes` with ciphertext overhead:
   * - OpenAI Responses: `response.output_item.added` / `response.output_item.done` with
   *   `item.type === "reasoning"` and non-whitespace `item.encrypted_content`.
   * - Anthropic Messages: `content_block_start` with `content_block.type === "redacted_thinking"`
   *   and non-whitespace `content_block.data`.
   * - Gemini: `candidates[].content.parts[]` with non-whitespace `thoughtSignature` (matching
   *   `parseGemini` in `stream.ts`, which emits `reasoning_signature` with or without `thought: true`).
   *
   * Keys are fixed-size (bounded IDs or 128-bit digests of the whitespace-normalized ciphertext) so
   * `StreamObserver` memory stays O(1) bounded, anonymous replays collide on the same key, and map
   * saturation past `MAX_TRACKED_TOOL_CALL_INDICES` fails closed without advancing liveness.
   */
  private observeEncryptedReasoningLiveness(payload: Json): void {
    if (!isObject(payload)) return;
    const recordItem = (key: string, bytes: number): void => {
      if (bytes <= 0) return;
      const prev = this.seenEncryptedReasoningLengths.get(key);
      if (prev === undefined) {
        if (this.seenEncryptedReasoningLengths.size >= MAX_TRACKED_TOOL_CALL_INDICES) return;
        this.seenEncryptedReasoningLengths.set(key, bytes);
        this.encryptedReasoningLivenessBytes += BigInt(bytes);
        return;
      }
      if (bytes <= prev) return;
      this.seenEncryptedReasoningLengths.set(key, bytes);
      this.encryptedReasoningLivenessBytes += BigInt(bytes - prev);
    };
    switch (this.protocol) {
      case "open_ai_responses": {
        const typ = asStr(get(payload, "type"));
        if (typ !== "response.output_item.added" && typ !== "response.output_item.done") break;
        const item = get(payload, "item");
        if (!isObject(item) || asStr(get(item, "type")) !== "reasoning") break;
        const encrypted = asStr(get(item, "encrypted_content"));
        if (encrypted === undefined) break;
        const { stripped, bytes } = nonWhitespacePayload(encrypted);
        if (bytes === 0) break;
        const itemId = asStr(get(item, "id"));
        const outIdx = asU64(get(payload, "output_index"));
        const key =
          itemId !== undefined && itemId.length > 0
            ? itemId.length <= MAX_INLINE_REASONING_ID_LENGTH
              ? `id:${itemId}`
              : `idh:${encryptedReasoningDigest(itemId, utf8Length(itemId))}`
            : outIdx !== undefined
              ? `idx:${outIdx}`
              : `anon:resp:${encryptedReasoningDigest(stripped, bytes)}`;
        recordItem(key, bytes);
        break;
      }
      case "anthropic_messages": {
        if (asStr(get(payload, "type")) !== "content_block_start") break;
        const block = get(payload, "content_block");
        if (!isObject(block) || asStr(get(block, "type")) !== "redacted_thinking") break;
        const data = asStr(get(block, "data"));
        if (data === undefined) break;
        const { stripped, bytes } = nonWhitespacePayload(data);
        if (bytes === 0) break;
        const idx = asU64(get(payload, "index"));
        recordItem(idx !== undefined ? `block:${idx}` : `anon:anth:${encryptedReasoningDigest(stripped, bytes)}`, bytes);
        break;
      }
      case "gemini": {
        const candidates = get(payload, "candidates");
        if (!isArray(candidates)) break;
        for (let ci = 0; ci < candidates.length; ci += 1) {
          const cand = candidates[ci];
          if (!isObject(cand)) continue;
          const content = get(cand, "content");
          if (!isObject(content)) continue;
          const parts = get(content, "parts");
          if (!isArray(parts)) continue;
          for (let pi = 0; pi < parts.length; pi += 1) {
            const part = parts[pi];
            if (!isObject(part)) continue;
            const sig = asStr(get(part, "thoughtSignature"));
            if (sig === undefined) continue;
            const { stripped, bytes } = nonWhitespacePayload(sig);
            if (bytes === 0) continue;
            recordItem(`gem:${ci}:${encryptedReasoningDigest(stripped, bytes)}`, bytes);
          }
        }
        break;
      }
      default:
        break;
    }
  }

  get sawFinish(): boolean {
    return this.finish;
  }

  get finalUsageSeen(): boolean {
    return this.finalUsage;
  }

  /** Total UTF-8 bytes of parsed output content deltas received from the upstream so far. */
  get producedOutputUtf8Bytes(): bigint {
    return this.outputUtf8Bytes;
  }

  /**
   * Total UTF-8 bytes of non-whitespace parsed output content deltas received from the upstream so far.
   */
  get producedNonWhitespaceOutputUtf8Bytes(): bigint {
    return this.nonWhitespaceOutputUtf8Bytes;
  }

  /**
   * Total live output progress bytes for post-disconnect upstream liveness (CASE-05 T3 + Z26):
   * non-whitespace parsed output deltas plus encrypted/redacted reasoning payloads. Empty deltas,
   * whitespace-only chunks, role-only chunks, keep-alives, and counter-only chunks never advance this.
   */
  get liveOutputProgressBytes(): bigint {
    return this.nonWhitespaceOutputUtf8Bytes + this.encryptedReasoningLivenessBytes;
  }

  /** Largest cumulative output token count reported mid-stream (Gemini only), or null. */
  get upstreamOutputTokens(): bigint | null {
    return this.upstreamOutput;
  }

  /**
   * Builds partial produced usage (input + output) for server-side billing when an active direct
   * stream is cut at drain expiry.
   *
   * - Protocol-defined upfront/cumulative input/cache counters (`anthropic_messages` `message_start`,
   *   `gemini` `usageMetadata`) are used when observed; otherwise `fallbackInputTokens` (counted from
   *   visible `CanonicalRequest` bytes, for `>4 MiB` Tier B/C bodies from the conversation text their layout
   *   scan counted, and 0 for hidden `previous_response_id` prior context) is placed in `cache_read` so unreported input bills at
   *   `min(input, cacheRead)`.
   * - Mid-stream upstream output counters are trusted ONLY on protocols that define cumulative
   *   mid-stream usage (`gemini`), capped at `min(upstreamOutput, outputUtf8Bytes)`; all other
   *   protocols bill `floor(outputUtf8Bytes / 7)`.
   * - Returns `null` when neither input nor output tokens are positive.
   */
  partialProducedUsage(fallbackInputTokens?: bigint | null): PartialProducedUsage | null {
    const inputSource: "upstream" | "counted" = this.upstreamInput !== null ? "upstream" : "counted";
    const countedInput =
      fallbackInputTokens !== undefined && fallbackInputTokens !== null && fallbackInputTokens > 0n ? fallbackInputTokens : 0n;
    const baseInput: BilledTokens<bigint> =
      this.upstreamInput !== null
        ? this.upstreamInput.tokens
        : {
            input: countedInput,
            output: 0n,
            // Unknown cached/uncached split on unreported input: bill at min(input, cacheRead).
            cache_read: countedInput,
            cache_write: 0n,
            cache_write_1h: 0n,
          };
    const reportedTier = this.upstreamInput?.reportedTier ?? null;

    const trustMidStreamOutput = protocolDefinesCumulativeMidStreamOutput(this.protocol);
    const rawUpstreamOutputTokens = trustMidStreamOutput ? this.upstreamOutput : null;
    let outputSource: "upstream" | "counted";
    let output: bigint;
    if (trustMidStreamOutput && this.upstreamOutput !== null) {
      // S1/T3: cap cumulative mid-stream counter at observed UTF-8 output bytes (<= 1 token/byte).
      const localUpperBound = this.outputUtf8Bytes;
      if (this.upstreamOutput <= localUpperBound) {
        output = this.upstreamOutput;
        outputSource = "upstream";
      } else {
        output = localUpperBound;
        outputSource = "counted";
      }
    } else {
      output = tokensFromUtf8Bytes(this.outputUtf8Bytes);
      outputSource = "counted";
    }

    const combined: BilledTokens<bigint> = { ...baseInput, output };
    if (combined.input <= 0n && combined.output <= 0n) return null;

    const rawUsage = buildNativeUsageObject(this.protocol, combined);
    if (rawUsage === null) return null;
    const verified = billedTokens(this.protocol, rawUsage);
    if (verified.kind !== "billed") return null;

    return {
      tokens: verified.tokens,
      rawUsage,
      reportedTier,
      inputSource,
      outputSource,
      rawUpstreamOutputTokens,
    };
  }
}

const U64_MAX = 18446744073709551615n;

/**
 * What an answer whose reported output passes the request's bound gets (gateway OUTPUT_OVERRUN): `refuse` fails it
 * uncharged (`upstream_usage_exceeds_limit`); `charge_limit` charges its output at the bound, the supplier carrying the
 * rest. Either way nothing is billed past the client's own cap.
 */
export type OutputOverrun = "refuse" | "charge_limit";

/**
 * The output a request may be billed for: `max_output_tokens × candidates`, the client's own cap. An endpoint's
 * declared output allowance (`output_overhead_tokens`) widens what is held and served for an answer, never this
 * bound: a supplier's declaration cannot let its own usage report bill past what the client allowed.
 */
export interface OutputLimit {
  /** The request's per-candidate output cap (`CanonicalRequest.max_output_tokens`), if it sets one. */
  readonly maxOutputTokens: number | undefined;
  /** `outputCandidateCount(protocol, body)`: Chat `n`, Gemini `candidateCount`, else 1. */
  readonly candidateCount: number;
  /**
   * The serving route's declared per-candidate output allowance (`output_overhead_tokens`, default 0).
   * Widens only the hard refusal guard `(maxOutputTokens + outputAllowance) × candidateCount` — never the
   * billing bound (`outputBound`). Any report past the hard guard is refused even under `charge_limit`.
   */
  readonly outputAllowance?: number | undefined;
  /** What an answer between the billing bound and the hard guard gets. */
  readonly overrun: OutputOverrun;
}

/**
 * How a finished answer settles: billed, or nothing billed with the reason kept. `missing` and
 * `invalid` are `billedTokens`'s; `output_over_limit` is the gateway's `OutputOverLimit` (an
 * upstream reporting more output than the request allowed, under OUTPUT_OVERRUN refuse: the request
 * fails with `upstream_usage_exceeds_limit` and is not charged).
 */
export type Settlement =
  | BilledUsage
  /** Billed at the bound (`charge_limit`): `tokens.output` is the bound, `cappedFrom` the output the upstream reported. */
  | { readonly kind: "billed"; readonly tokens: BilledTokens; readonly cappedFrom: bigint }
  | { readonly kind: "output_over_limit"; readonly reason: string };

/** The bound: `max_output_tokens × candidates`, saturating at u64; none when the request sets no cap. */
export function outputBound(limit: OutputLimit): bigint | undefined {
  const { maxOutputTokens, candidateCount } = limit;
  if (maxOutputTokens !== undefined && !(Number.isSafeInteger(maxOutputTokens) && maxOutputTokens >= 0)) {
    throw new RangeError("maxOutputTokens must be a non-negative integer");
  }
  if (!(Number.isSafeInteger(candidateCount) && candidateCount >= 1)) {
    throw new RangeError("candidateCount must be a positive integer");
  }
  if (maxOutputTokens === undefined) return undefined;
  const bound = BigInt(maxOutputTokens) * BigInt(candidateCount);
  return bound > U64_MAX ? U64_MAX : bound;
}

/**
 * `Admission::check_usage` up to the charge, then `billable_usage`. In order: a stream without its
 * final usage is not charged, whatever earlier frames reported (an Anthropic `message_start` counts
 * output 1), and its reason names the event and the counters it lacked (`finalUsageMissingReason`);
 * native output (`usage.output_tokens`, the decoder's or the parsed response's, plus per-entry
 * Anthropic `iterations`) above `limit`'s hard guard or bound (under `refuse`) is refused first;
 * otherwise `billedTokens` computes the billable counters and its `tokens.output` (including Gemini
 * thought tokens and summed Anthropic `iterations`) is checked against the same hard guard and
 * billing bound (`output_over_limit` past the hard guard or under `refuse`, or billed at the bound
 * with `cappedFrom` under `charge_limit`). Nothing here bills an estimate, and nothing bills past
 * the bound.
 */
function outputOverBound(protocol: Protocol, usage: Usage, rawUsage: Json, bound: bigint): bigint | undefined {
  if (usage.output_tokens > bound) return usage.output_tokens;
  if (protocol === "anthropic_messages") {
    const iterations = get(rawUsage, "iterations");
    if (isArray(iterations)) {
      for (const entry of iterations) {
        if (!isObject(entry)) continue;
        const out = asU64(get(entry, "output_tokens"));
        if (out !== undefined && out > bound) return out;
      }
    }
  }
  return undefined;
}

/** The hard refusal guard: `(max_output_tokens + outputAllowance) × candidates`, saturating at u64; none when no cap is set. */
export function outputHardBound(limit: OutputLimit): bigint | undefined {
  const { maxOutputTokens, candidateCount, outputAllowance = 0 } = limit;
  if (maxOutputTokens !== undefined && !(Number.isSafeInteger(maxOutputTokens) && maxOutputTokens >= 0)) {
    throw new RangeError("maxOutputTokens must be a non-negative integer");
  }
  if (!(Number.isSafeInteger(candidateCount) && candidateCount >= 1)) {
    throw new RangeError("candidateCount must be a positive integer");
  }
  if (!(Number.isSafeInteger(outputAllowance) && outputAllowance >= 0)) {
    throw new RangeError("outputAllowance must be a non-negative integer");
  }
  if (maxOutputTokens === undefined) return undefined;
  const hard = (BigInt(maxOutputTokens) + BigInt(outputAllowance)) * BigInt(candidateCount);
  return hard > U64_MAX ? U64_MAX : hard;
}

/**
 * Checks `outputTokens` against the hard refusal guard `(max_output_tokens + outputAllowance) × candidates`.
 * Reports past this ceiling are refused unconditionally under both `refuse` and `charge_limit`.
 */
export function checkOutputHardLimit(outputTokens: bigint, limit: OutputLimit): { readonly kind: "output_over_limit"; readonly reason: string } | null {
  const hard = outputHardBound(limit);
  if (hard === undefined || outputTokens <= hard) return null;
  const allowance = limit.outputAllowance ?? 0;
  return {
    kind: "output_over_limit",
    reason:
      allowance > 0
        ? `${outputTokens} output tokens reported, above the ${hard} hard limit (${limit.maxOutputTokens} + ${allowance} allowance per answer, for ${limit.candidateCount} answer(s))`
        : `${outputTokens} output tokens reported, above the ${hard} the request allowed: ${limit.maxOutputTokens} per answer, for ${limit.candidateCount} answer(s)`,
  };
}

/**
 * Checks `outputTokens` against the request's `max_output_tokens × candidates` bound (shared by
 * `streamSettlement`, `bufferedSettlement`, and early-disconnect partial settlement). Null when within it.
 */
export function checkOutputLimit(outputTokens: bigint, limit: OutputLimit): { readonly kind: "output_over_limit"; readonly reason: string } | null {
  const bound = outputBound(limit);
  if (bound === undefined || outputTokens <= bound) return null;
  return {
    kind: "output_over_limit",
    reason: `${outputTokens} output tokens reported, above the ${bound} the request allowed: ${limit.maxOutputTokens} per answer, for ${limit.candidateCount} answer(s)`,
  };
}

/** `tokens` with its output at most the bound (`charge_limit`): what is charged, and what the supplier is paid for. */
export function chargedAtLimit(tokens: BilledTokens, limit: OutputLimit): BilledTokens {
  const bound = outputBound(limit);
  return bound === undefined || tokens.output <= bound ? tokens : { ...tokens, output: bound };
}

function finish(protocol: Protocol, stream: StreamObserver | undefined, usage: Usage, rawUsage: Json, limit: OutputLimit): Settlement {
  if (stream !== undefined && !stream.finalUsageSeen) return { kind: "missing", reason: finalUsageMissingReason(protocol, rawUsage) };
  const hard = outputHardBound(limit);
  const overHard = hard === undefined ? undefined : outputOverBound(protocol, usage, rawUsage, hard);
  if (overHard !== undefined) return checkOutputHardLimit(overHard, limit)!;
  const bound = outputBound(limit);
  const over = bound === undefined ? undefined : outputOverBound(protocol, usage, rawUsage, bound);
  if (over !== undefined && limit.overrun === "refuse") return checkOutputLimit(over, limit)!;
  const billed = billedTokens(protocol, rawUsage);
  // A usage without a counter it is billed on says which (inference.rs `FinishError::of_counters`).
  if (billed.kind === "missing") return { kind: "missing", reason: missingUsageReason(protocol, rawUsage) };
  if (billed.kind !== "billed") return billed;
  // Also enforce the hard guard and billing bound on `billed.tokens.output` (e.g., Gemini thought
  // tokens added to `candidatesTokenCount`, or summed Anthropic `iterations`), matching Rust
  // `apply_output_overrun` (2027-01-02 billed output overrun parity).
  const billedOverHard = checkOutputHardLimit(billed.tokens.output, limit);
  if (billedOverHard !== null) return billedOverHard;
  const billedOver = checkOutputLimit(billed.tokens.output, limit);
  if (billedOver !== null && limit.overrun === "refuse") return billedOver;
  if (billedOver === null) return billed;
  // Marked capped only when the cap lowered the billed output: an overrun read in a native counter alone (one compaction
  // iteration) with the billed total within the cap is billed as reported, and its evidence states no cap.
  const capped = chargedAtLimit(billed.tokens, limit);
  return capped.output < billed.tokens.output ? { kind: "billed", tokens: capped, cappedFrom: billed.tokens.output } : billed;
}

/** `finish` for a relayed stream: `usage` and `rawUsage` from its decoder after `finish()`. */
export function streamSettlement(
  protocol: Protocol,
  observer: StreamObserver,
  usage: Usage,
  rawUsage: Json,
  limit: OutputLimit,
): Settlement {
  return finish(protocol, observer, usage, rawUsage, limit);
}

/** `finish` for a buffered answer: `usage` from `parseResponse`, `rawUsage` from `bufferedUsage`. */
export function bufferedSettlement(protocol: Protocol, usage: Usage, rawUsage: Json, limit: OutputLimit): Settlement {
  return finish(protocol, undefined, usage, rawUsage, limit);
}
