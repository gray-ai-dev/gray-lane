import { Preamble } from "@gray/errors";
import { get, type Json } from "@gray/json";
import {
  type AnswerChecks,
  type CanonicalEvent,
  type ObservedContentStart,
  type GeminiRefusal,
  type OutputLimit,
  type PartialProducedUsage,
  type Protocol,
  type Settlement,
  type StreamDefect,
  type Usage,
  ProtocolError,
  ProtocolStreamDecoder,
  RepairSites,
  ContentStartObserver,
  SseFrames,
  StreamObserver,
  carriesContent,
  completeUsage,
  disconnectSettlementDecision,
  dropNullsInFrame,
  isTerminalEvent,
  keepAlive,
  rewriteSseFrame,
  sseData,
  streamDefect,
  streamSettlement,
} from "@gray/protocol";
import { CODES as TOOL_ID_CODES, ToolIdFailure } from "@gray/tool-ids";
import { StreamArguments } from "./answer-arguments.ts";
import { type ClientPresence, type ClientStream, type RelayedSequence, type StreamTimers, platformTimers } from "./client.ts";
import type { GateVerdict, StreamInspector } from "./gate.ts";
import { OutputFill } from "./output-fill.ts";
import { classifySettlementResult, deliveryStageOf, settlementDeliveryAction } from "./inference/settlement-delivery.ts";
import type { AnswerShare, Retained } from "./retained.ts";
import type { AnswerSink } from "./sinks.ts";

/**
 * Relaying an upstream answer to the client (crates/gray-gateway/src/inference.rs `relay_open`,
 * `relay_gated`, `ToolGate`, `finish_stream_tail`, `Admission::read_body`):
 *
 * - Every complete SSE frame is decoded (`ProtocolStreamDecoder.pushFrame`) and inspected by the
 *   tool gate before any of its bytes are released; a partial frame is never sent.
 * - From the first terminal event on, frames are held, and so is everything after the first tool
 *   call when the gate holds tool calls (and in every translated stream); held frames go out only
 *   once the end-of-stream checks pass and the charge has committed in the account shard, so a
 *   client that stops at `[DONE]` or `message_stop` cannot leave before its charge is recorded
 *   (docs/cloudflare-native.md 5.1 rule 7).
 * - What is held is the upstream's raw frames as they arrived, or for a translated stream the client
 *   bytes the translation stage made of them, never a decoded copy (the gate's inspector keeps only
 *   the arguments of the calls still arriving).
 * - Nothing is read ahead of its consumer. The next upstream chunk is read only once the frames of
 *   the last one are written to the client or held; a write waits while the client has
 *   CLIENT_QUEUE_BYTES unread (client.ts). The held frames go out the same way, one after another,
 *   after the upstream's permit went back: a client that reads slowly holds no connection.
 * - A keep-alive from the upstream (@gray/protocol `isKeepAlive`: Anthropic's ping, a Responses
 *   relay's heartbeat or `keepalive` event, an SSE comment) counts against nothing, and one that
 *   arrives while frames are held, or after the final event, is dropped rather than buffered.
 * - A frame passes on as the upstream sent it, but for a null `usage.iterations` of an Anthropic
 *   answer, which is left out (`dropNullsInFrame`; the record notes it). A forwarded Responses
 *   stream held to its end gets each call's done-item text in place of argument deltas that fall
 *   short of it (@gray/protocol `RepairSites`), as the gate asked (`fragmentRepairs`).
 * - An upstream error event after the stream began ends it with Gray's own error event
 *   (`upstream_stream_interrupted`), never the relay's.
 * - A client that leaves does not end the stream: nothing more is written to it, and the upstream is
 *   read on to its end and charged by the usage received, as the server's `feed_client` reads it
 *   (docs/prepaid-billing.md item 4). A Worker runs at most 30 s after its client left (C3), so the read
 *   goes on only while that allows (`ClientPresence.readOnUntil`); if the drain budget ends while a
 *   non-stack upstream is still actively sending non-keepalive payload (`upstreamAlive`), the gateway
 *   stops it and settles input plus produced output tokens (upstream-reported counters when present,
 *   UTF-8 token counting on parsed content otherwise, capped at the hold). A stalled or failed upstream
 *   always releases the hold for $0 (docs/cloudflare-native.md 5.6).
 * - Each read waits at most until the request deadline and at most UPSTREAM_SILENCE_MS.
 * - The answer's bytes are bounded by its answer limit (@gray/limits `answerLimit`).
 *
 * - With tool-call id handles issued (tool-ids.ts `StreamIds`, TOOL_CALL_ID_MINTING on), each frame's
 *   ids not every client keeps are replaced in place after the frame is inspected, every other byte
 *   as the upstream sent it; from the first frame with a handle not stored yet the stream is held as
 *   from a terminal event, so no client holds a handle before its row is stored (with the charge);
 *   and no byte that still holds a replaced id at a site the rewriting does not know is released
 *   (`tool_call_id_rewrite_incomplete`).
 *
 * A gated stream (one that holds tool calls, or a translated one) fails with `relay_gated`'s codes,
 * an open one with `relay_open`'s (docs/cloudflare-native/trust.md section 2, item 4).
 */

/**
 * How the money of a finished answer went, as the request path reports it back. `blameless`: the
 * failure is Gray's own (its handles could not be stored), not the route's.
 */
/**
 * Every code a failed settle ends with: what a request fails with when its answer cannot be settled, and the record's
 * code when it was delivered all the same (the error-categories ratchet reads every one, rule 10).
 */
export type SettleCode =
  | "billing_finalize_delayed"
  | "billing_finalize_failed"
  | "billing_usage_invalid"
  | "early_disconnect_zero_cost"
  | "image_usage_unsplit"
  | "invalid_upstream_response"
  | "tool_call_id_store_unavailable"
  | "upstream_error"
  | "upstream_usage_exceeds_limit"
  | "upstream_usage_missing";

export type SettleOutcome =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly code: SettleCode;
      readonly reason: string;
      readonly why: string;
      readonly blameless?: boolean;
      readonly billingUnavailable?: boolean;
    };

/** The tool-call id handles of a stream's answer (tool-ids.ts `StreamIds`). */
export interface StreamIdHooks {
  /** The answer issued a handle not stored yet: frames from here on are held until it is. */
  readonly unstored: boolean;
  /** A native frame and its events: the frame with handles in place of the ids not every client keeps. Throws ToolIdFailure. */
  frame(frame: Uint8Array, events: readonly CanonicalEvent[]): Promise<Uint8Array>;
  /** A translated stream's upstream events, in place, before the stage composes the client's ids. */
  events(events: CanonicalEvent[]): Promise<void>;
  /** A translated stream's client bytes: composed ids get handles. */
  client(bytes: Uint8Array): Promise<Uint8Array>;
  /** Bytes about to reach the client still hold a replaced id as a whole JSON string. */
  releases(bytes: Uint8Array): boolean;
  /** The same over held frames, read one after another. */
  releasesAll(pieces: readonly Uint8Array[]): boolean;
}

/** The client side of a translated stream (@gray/translation `StreamStage`); a failure is an error with a string `code`. */
export interface TranslationStage {
  push(events: readonly CanonicalEvent[]): Uint8Array;
  /** The client bytes of the last `push` carry content as the client reads them (@gray/translation `StreamStage.carriedContent`). */
  carriedContent(): boolean;
  releasable(): boolean;
  finish(): void;
  /** What the stage keeps of the stream, in heap bytes (@gray/translation `StreamStage.retainedBytes`). */
  retainedBytes(): number;
}

/**
 * What a frame a stream holds costs beyond its bytes: its own buffer and view (`SseFrames` takes each
 * frame out with `slice`; the chunks a priming hands back are the same). Measured in workerd
 * (gateway/measure/answer-heap.ts, 2026-10-19): 1,000 slices of 32 bytes held 193,164 bytes, 161 a
 * frame beyond its bytes (161.2 in the largest of three runs).
 */
export const HELD_FRAME_BYTES = 162;

/**
 * What the frame being assembled will hold while it is decoded, in hundredths of its bytes: its copy
 * (`SseFrames.nextFrame`), the decoder's own copy (its `SseDecoder` buffer, let go after a large
 * frame), the text it decodes to and the parse, all alive at once when it completes. Measured in
 * workerd (gateway/measure/answer-heap.ts, 2026-10-19), a frame with its text and parse: 3.00 times
 * the frame for 4 MB of text in a Chat chunk, 2.84 for a Chat chunk with a 1 MB call of rows, 3.20 for
 * 1 MB of logprobs; the largest, and the decoder's copy (1.00). The frame buffer itself is weighed at
 * its capacity on top. So the largest frame a stream may take alone is about a fifth of
 * ANSWER_HELD_MAX_BYTES: 64 MiB / (4.20 and the buffer, up to twice the frame) is 10 to 12 MiB.
 */
export const FRAME_DECODE_HUNDREDTHS = 420;

/**
 * Maximum consecutive keep-alive frames (SSE comments or provider ping/keepalive events) and maximum
 * cumulative keep-alive bytes across a stream before the relay aborts it (`GW-06`).
 * Covers 1-2 Hz keep-alives across a full 600 s thinking window (`UPSTREAM_SILENCE_MS`) while still
 * bounding runaway keep-alive floods; total silence duration is bounded separately by `silenceMs`.
 */
export const MAX_CONSECUTIVE_KEEPALIVES = 1024;
export const MAX_KEEPALIVE_BYTES = 256 * 1024;

/**
 * Maximum silence before drain end for an upstream to still count as actively generating on early
 * client disconnect (`upstreamAlive = true`, B1). Scaled down to half of `drainMs` when a shorter
 * drain window is configured so a backpressure buffer flush right at disconnect followed by a hang
 * never reads as an active upstream.
 */
export const DRAIN_LIVENESS_MAX_SILENCE_MS = 10_000;

export function drainLivenessSilenceMs(drainMs: number): number {
  if (drainMs <= 0) return 0;
  return Math.min(DRAIN_LIVENESS_MAX_SILENCE_MS, Math.floor(drainMs / 2));
}

const LIVENESS_TEXT_DECODER = new TextDecoder();

/**
 * True iff `bytes` contains at least one non-whitespace character (for JSON / SSE text payloads).
 * Uses a zero-allocation byte loop for pure ASCII chunks and checks Unicode `\s` when non-ASCII
 * bytes are present so whitespace keepalives never mark a stalled upstream alive (CASE-05 R2).
 */
export function hasNonWhitespaceTextBytes(bytes: Uint8Array): boolean {
  let hasNonAscii = false;
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i]!;
    if (b >= 0x80) {
      hasNonAscii = true;
    } else if (b !== 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) {
      return true;
    }
  }
  if (!hasNonAscii) return false;
  return !/^\s*$/.test(LIVENESS_TEXT_DECODER.decode(bytes));
}

/**
 * True iff `bytes` contains at least one non-ASCII-whitespace byte (for binary media streams such
 * as `audio/mpeg` where bytes >= 0x80 are compressed binary payload rather than UTF-8 text).
 */
export function hasNonWhitespaceBinaryBytes(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i]!;
    if (b !== 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) return true;
  }
  return false;
}

const PARTIAL_PEEK_BYTES = 4096;
const PARTIAL_TAIL_BYTES = 512;
const partialUtf8 = new TextDecoder();

/** True when a `data:` line value is empty or could still be a provider keep-alive JSON payload. */
function isPotentialKeepaliveData(trimmed: string, complete: boolean): boolean {
  const compact = trimmed.replace(/\s+/g, "");
  if (compact.length === 0) return true;
  const PING = '{"type":"ping"}';
  const KEEPALIVE_PREFIX = '{"type":"keepalive"';
  const HEARTBEAT_PREFIX = '{"type":"response.output_text.delta"';
  if (compact === PING) return true;
  if (!complete && PING.startsWith(compact)) return true;
  if (compact.startsWith(KEEPALIVE_PREFIX) && compact.length <= 96) return true;
  if (!complete && KEEPALIVE_PREFIX.startsWith(compact)) return true;
  if (compact.includes('"SSE-Keep-Alive"')) return true;
  if (!complete && (HEARTBEAT_PREFIX.startsWith(compact) || (compact.startsWith(HEARTBEAT_PREFIX) && compact.length <= 200))) return true;
  return false;
}

/**
 * Classifies one SSE line inside a partial frame:
 * - `"progress"`: confirmed non-keepalive answer payload (`event:` or `data:`)
 * - `"non_progress"`: comment (`:`), empty line, `id:`/`retry:`, incomplete field name, or potential keep-alive
 */
function classifyPartialLine(line: string, complete: boolean): "progress" | "non_progress" {
  if (line.length === 0 || line.startsWith(":")) return "non_progress";
  const colon = line.indexOf(":");
  if (colon < 0) return "non_progress";
  const field = line.slice(0, colon);
  const value = line[colon + 1] === " " ? line.slice(colon + 2) : line.slice(colon + 1);
  if (field === "id" || field === "retry") return "non_progress";
  if (field === "event") {
    if (!complete) return "non_progress";
    const name = value.trim();
    if (name.length === 0 || name === "ping" || name === "keepalive" || name === "response.output_text.delta") return "non_progress";
    return "progress";
  }
  if (field === "data") {
    return isPotentialKeepaliveData(value.trimStart(), complete) ? "non_progress" : "progress";
  }
  return "non_progress";
}

/**
 * True only when the partial frame currently buffered in `frames` shows non-keepalive answer progress
 * (not an SSE comment fragment like `": "` / `": keep-alive"`, not a split ping/keepalive/heartbeat event,
 * and not a comment line appended inside an unclosed frame).
 */
export function partialHasAnswerProgress(frames: SseFrames): boolean {
  if (frames.length === 0) return false;
  if (frames.length > PARTIAL_PEEK_BYTES) {
    const tailText = partialUtf8.decode(frames.peekTail(PARTIAL_TAIL_BYTES));
    const tailLines = tailText.split(/\r\n|\r|\n/);
    // If a newline appears in the tail, ensure the active trailing non-empty line is not a comment.
    if (tailLines.length > 1) {
      for (let i = tailLines.length - 1; i >= 1; i -= 1) {
        const line = tailLines[i]!;
        if (line.length === 0) continue;
        if (line.startsWith(":")) return false;
        break;
      }
    }
  }
  let raw = partialUtf8.decode(frames.peek(PARTIAL_PEEK_BYTES));
  if (raw.startsWith("\uFEFF")) raw = raw.slice(1);
  if (raw.length === 0) return false;
  const endsWithBreak = raw[raw.length - 1] === "\n" || raw[raw.length - 1] === "\r";
  const lines = raw.split(/\r\n|\r|\n/);
  if (endsWithBreak && lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  if (lines.length === 0) return false;
  const truncated = frames.length > PARTIAL_PEEK_BYTES;
  let sawProgress = false;
  let lastNonEmptyKind: "progress" | "non_progress" | null = null;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (line.length === 0) continue;
    const isLast = i === lines.length - 1;
    const complete = !isLast || (endsWithBreak && !truncated);
    const kind = classifyPartialLine(line, complete);
    lastNonEmptyKind = kind;
    if (kind === "progress") sawProgress = true;
  }
  return sawProgress && lastNonEmptyKind === "progress";
}

/** What a stream keeps while it is relayed or primed, the parts `streamWeight` weighs. */
export interface StreamParts {
  /** The frames held back (or, translated, the client bytes made of them), and how many. */
  readonly heldBytes: number;
  readonly heldFrames: number;
  /** The frame buffer: the frame being assembled and the buffer's capacity. */
  readonly frames: SseFrames;
  /** The chunks a priming handed back, not yet read again, and how many. */
  readonly queuedBytes: number;
  readonly queuedChunks: number;
  /** The decoder, the tool gate's inspector, the translation stage and the repair sites: what each keeps of the stream. */
  readonly decoder: Retaining;
  readonly inspector: Retaining;
  readonly stage: Retaining | null;
  readonly repairs: Retaining | null;
  /**
   * A repaired stream's decode of what its client was sent, until its first content is queued: what it keeps of the
   * stream, read again over the repaired frames to find the frame whose content the client reads first. Absent or null
   * when the stream keeps none.
   */
  readonly mirror?: Retaining | null;
  /** The done items a Responses stream keeps for its terminal output (`fillOutput`). Absent or null when none are kept. */
  readonly fill?: Retaining | null;
  /** The parsed size of the tool arguments, and of the frame decoded next (answer-arguments.ts). */
  readonly args?: Retaining;
}

/** A part of a stream that says what it keeps, in heap bytes. */
export interface Retaining {
  retainedBytes(): number;
}

/**
 * What a stream holds in the isolate's heap, weighed against ANSWER_HELD_MAX_BYTES and summed in the
 * isolate's `AnswerPool` (docs/cloudflare-native/gateway.md section 9): the frames it holds and each
 * frame's own cost (`HELD_FRAME_BYTES`), the chunks a priming handed back, the frame buffer at its
 * capacity with the decode of the frame being assembled (`FRAME_DECODE_HUNDREDTHS`), and what the
 * decoder, the tool gate, the translation stage, the repair sites and a repaired stream's decode of its client's
 * bytes keep of the stream (each one's `retainedBytes`: argument fragments, complete calls, the translator's state).
 */
export function streamWeight(p: StreamParts): number {
  return (
    p.heldBytes +
    p.heldFrames * HELD_FRAME_BYTES +
    p.queuedBytes +
    p.queuedChunks * HELD_FRAME_BYTES +
    p.frames.capacity +
    Math.ceil((p.frames.length * FRAME_DECODE_HUNDREDTHS) / 100) +
    p.decoder.retainedBytes() +
    p.inspector.retainedBytes() +
    (p.stage?.retainedBytes() ?? 0) +
    (p.repairs?.retainedBytes() ?? 0) +
    (p.mirror?.retainedBytes() ?? 0) +
    (p.fill?.retainedBytes() ?? 0) +
    (p.args?.retainedBytes() ?? 0)
  );
}

/** Called with each chunk before it reaches the client (a Responses continuation binding, @gray/continuation `StreamBinding`). */
export interface ChunkTap {
  observe(chunk: Uint8Array): Promise<void>;
}

export interface StreamRelayInput {
  /** The protocol the upstream speaks (its decoder). */
  readonly protocol: Protocol;
  readonly body: ReadableStream<Uint8Array>;
  /**
   * The stream's priming, when it was read up to its commit first (`primeStream`): the relay reads the
   * stream again from its start through the priming's reader, the frames it held handed back to it.
   */
  readonly primed?: Primed;
  readonly client: ClientStream;
  readonly presence: ClientPresence;
  readonly inspector: StreamInspector;
  /** A translated stream's client side; null for a native one. */
  readonly stage: TranslationStage | null;
  /** The continuation binding of an untranslated Responses reply; null otherwise. */
  readonly tap: ChunkTap | null;
  readonly answerLimit: number;
  /**
   * The most bytes one frame may take while it is assembled (at most the answer limit; default the
   * answer limit), and the most the stream may weigh (`streamWeight`): the gateway holds no more of
   * one answer (ANSWER_HELD_MAX_BYTES; default none of its own).
   */
  readonly frameLimit?: number;
  readonly heldLimit?: number;
  /**
   * The request's part of what the isolate's answers hold (retained.ts `AnswerPool`): the held frames
   * and the frame being assembled, summed with every other answer's against `heldLimit`; a stream
   * that grows past the sum fails with `gateway_capacity`, Gray's limit, not charged.
   */
  readonly isolate?: AnswerShare;
  /** The request deadline (epoch ms). */
  readonly deadline: number;
  readonly silenceMs: number;
  readonly clock: () => number;
  /** Optional timers seam for deterministic deadline/silence/drain tests (defaults to `platformTimers`). */
  readonly timers?: StreamTimers;
  readonly outputLimit: OutputLimit;
  readonly settle: (settlement: Settlement, usage: Usage, rawUsage: Json, streamReleased?: boolean) => Promise<SettleOutcome>;
  /**
   * A Gemini upstream's stream, read event by event for the model's refusal (@gray/protocol
   * `GeminiRefusal`): a stream that is the model's refusal is settled by `settleRefused` (delivered as it
   * came, uncharged, needing no usage) instead of `settle`. Absent for the other protocols.
   */
  readonly refusal?: GeminiRefusal;
  readonly settleRefused?: (reason: string) => Promise<SettleOutcome>;
  /** The upstream finished and its answer is settled, before the held frames go out: its permit can go back. */
  readonly upstreamDone: () => void;
  /** The request's content writer, which seals each released byte as it passes (src/content.ts); null when the content has no writer. */
  readonly sink: AnswerSink | null;
  /**
   * The bytes Gray prepared and never released when the answer failed (main 9da4b74c): the frames held
   * until the end was validated and billed, or held behind a tool call, then the frame a check stopped.
   * The request decides whether its record keeps them as the answer not sent (inference.ts `keepUnsent`).
   */
  readonly unsent?: (frames: readonly Uint8Array[]) => void;
  /** Where the relay reports what it holds: the frames held back and the frame not yet complete. */
  readonly retained?: Retained;
  /** The first frame with content was released to the client (the request's time to first token, the server's `content_released`). */
  readonly onFirstContent: () => void;
  /**
   * The attempt's first content was observed (the server's `observe_content`, which sets the attempt's own `ttft_ms`): as
   * it is read, before any hold (a terminal frame, a tool call under the gate, a frame a stage cannot release yet) or the
   * client's write, and whether or not the client is still there (review r31 finding 3). A gated stream observes it
   * before the inspection (`ToolGate::accept`), an open one once the inspection passed (`relay_open`), the tail once its
   * inspection passed (`finish_stream_tail`). `atMs`: when it was observed, the upstream's end when the stream had ended
   * by then (a stream primed to its end, its frames read again later, or content in its tail): never past that end.
   * `start`: how that content started, from every frame up to it (@gray/protocol `ContentStartObserver`).
   */
  readonly onContentObserved?: (atMs: number, start: ObservedContentStart) => void;
  /**
   * The UTF-8 bytes of the output the stream carried (@gray/protocol `StreamObserver.outputBytes`), told once, right
   * before a stream that reached its end is settled: what Gray itself saw, which bounds the output tokens the
   * attempt's ranking sample counts (inference settle-pure.ts `throughputTokens`).
   */
  readonly onOutputBytes?: (bytes: number) => void;
  /**
   * The upstream's stream ended (`atMs`: when its reader first read the end, before the tail is decoded, the answer
   * settled or a held frame went out): once, for a stream that reached its end; never for one cut, silent, past its
   * deadline or left by its client before it. The attempt's end for its measure and its record, as a buffered
   * attempt's is when its body's read ended (inference `Attempt.timing`, timing.ts `readEnded`). The reader tells it
   * (`UpstreamReader.onEnd`): a stream its priming read to its end is told at once, before the relay reads a frame
   * again, so a relay that ends early after (the client gone, a frame refused) still tells it. A priming given its
   * own (`PrimeInput.onUpstreamEnd`) was told through the same reader; the same callback given to both is told once.
   */
  readonly onUpstreamEnd?: (atMs: number) => void;
  /** Every frame's decoded events, and the tail's, in upstream order (the record counts the answer's tool calls). */
  readonly onEvents?: (events: readonly CanonicalEvent[]) => void;
  /** What each inspection found (the record's trust findings). */
  readonly onVerdict?: (verdict: GateVerdict) => void;
  /** A null member left out of a frame, as a JSON pointer (the record's `dropped_nulls`). */
  readonly onDroppedNull?: (member: string) => void;
  /**
   * Fill a forwarded Responses stream's empty terminal `response.output` with the items its done events carried
   * (`OutputFill`, gray-lane-response-rewrites-v2 `fill_output`). The caller decides: an entry's own Codex lane
   * route, whose receipt hashes the bytes sent; a stack VM's Codex route only for an entry that named `fill_output`,
   * whose inner receipt declares it (lane/stack.ts). Ignored for a translated stream and for other protocols.
   */
  readonly fillOutput?: boolean;
  /** The bytes held back now, each time a frame is held (the record keeps the most). */
  readonly onHold?: (bytes: number) => void;
  /** The answer's tool-call id handles; none while TOOL_CALL_ID_MINTING is off. */
  readonly ids?: StreamIdHooks | null;
  /**
   * How long after the client left the rest of a stream whose final event is in may still be read:
   * the Worker keeps running at most 30 s after its client disconnects (C3), and the charge and the
   * record must fit in that too.
   */
  readonly drainMs: number;
  /** The client left before the upstream's final event (the per-key count of answers left unfinished). */
  readonly onLeftBeforeFinal?: () => void;
  /**
   * The error event a client that stopped reading (`client_read_timeout`) gets as the stream's last frame, when a frame
   * of the answer was not queued for it. A client that stopped on the last frame's write has the answer's end queued,
   * and nothing follows it. Made when it is sent, so it is numbered after the events relayed (`RelayedSequence`).
   */
  readonly stalledEnd?: () => Uint8Array;
  /** Follows this relay's decoder, for an error event Gray adds after the relayed ones (`RelayedSequence`). */
  readonly sequence?: RelayedSequence;
  /**
   * Counted prompt input tokens from `CanonicalRequest` when the request body was parsed whole, used
   * as fallback input count on active early disconnect when the protocol reports no upfront input usage.
   */
  readonly countedInputTokens?: bigint | null;
  /** True when the attempt runs over a confidential-lane stack peer hop (Z26: bills produced tokens like direct routes). */
  readonly stackPeer?: boolean;
}

/**
 * How a relayed stream ended, with the attempt's two answer checks (docs/error-rates.md, r14): the inspector's
 * (`StreamInspector.checks`), read once as the stream ended, told whether it reached the inspector's `finish`, whatever
 * that decided and whatever failed after it. Which of them count is the request's to say (sinks.ts `countedChecks`).
 */
export type StreamEnd = RelayEnd & { readonly checks: AnswerChecks };

/**
 * Which of Gray's own limits ended an answer, as the record and the client's error name it
 * (`limit_source`): the memory the gateway holds of one answer (ANSWER_HELD_MAX_BYTES,
 * `gateway_memory`), or the bytes the request's own output limit allows (@gray/limits `answerLimit`,
 * `request_output_limit`). Either is Gray's, never the supplier's failure: a bound derived from the
 * customer's `max_output_tokens` that a real answer passes would otherwise rest an honest route for
 * every customer of its model (staging 2026-11-17, docs/limits.md section 4).
 */
export type LimitSource = "gateway_memory" | "request_output_limit";

type RelayEnd =
  /**
   * Charged; `delivered`: the client was still there and took every held frame. A client that left has
   * every frame it did not take in the request's content all the same (`sink`): the answer is whole.
   */
  | {
      readonly kind: "settled";
      readonly received: number;
      readonly delivered: boolean;
      /**
       * Bytes of the answer the content got that the client was not sent: the rest read on after it left
       * (capture.rs `Captured::append`'s tail, which the server's response total counts).
       */
      readonly unsent: number;
    }
  /** The answer failed: the client gets `code`'s error event; nothing was charged (`reason`, `why` for the record). */
  | {
      readonly kind: "failed";
      readonly code: string;
      readonly reason: string;
      readonly why: string;
      /** The endpoint's outcome class: the supplier's failure, or none of its doing. */
      readonly supplierFailure: "timeout" | "upstream_error" | "invalid_response" | null;
      /** Gray stopped reading while the upstream may still be working. */
      readonly upstreamMayStillWork: boolean;
      readonly received: number;
      /** Set when a limit of Gray's own ended the answer (`LimitSource`): never the supplier's failure. */
      readonly limitSource?: LimitSource;
      /**
       * Set when a read ended the stream (the silence limit, the request deadline, or a connection
       * that broke): how long the upstream had sent nothing by then, since its last byte or, before
       * any, since its headers. A connection cut after a long silence is an edge's read timeout, not a
       * transfer that broke: Cloudflare ends a read from an origin that sends nothing for 125 s by
       * default (docs/edge-load-balancing.md proxy-1, proxy-5), as it cut a supplier's 220 s stall at
       * 124 s in staging on 2026-10-18.
       */
      readonly silenceMs?: number;
      /**
       * Gray's own request deadline ended the stream after it had begun to arrive: Gray's limit, not the
       * provider's failure, for the evidence of its mapping (traffic_evidence.rs `cut_by_deadline`).
       */
      readonly cutByDeadline?: boolean;
      /** Set when settlement failed specifically because the account shard was unavailable. */
      readonly billingUnavailable?: boolean;
    }
  /**
   * The client left and the upstream did not end while the Worker could still read (`client_left_unread`).
   * `upstreamAlive` records whether live output progress (non-whitespace output deltas or encrypted
   * reasoning items) grew during the post-disconnect drain window.
   * When `disconnectSettlementDecision` selects `settle_partial_produced` (active direct or stack-peer
   * upstream with non-zero produced input/output tokens), `partialUsage` carries the produced counters to settle.
   */
  | { readonly kind: "client_left"; readonly why: string; readonly received: number; readonly upstreamAlive?: boolean; readonly partialUsage?: PartialProducedUsage };

/**
 * `after_commit`: the code a frame the decoder refuses fails a stream with: an error event from the
 * upstream ends it with Gray's single error event (`upstream_stream_interrupted`), never the relay's
 * own; any other undecodable frame is `invalid`.
 */
export function afterCommit(error: unknown, invalid: string): string {
  return error instanceof ProtocolError && error.detail.kind === "provider" ? "upstream_stream_interrupted" : invalid;
}

/** A translation stage's failure code (@gray/translation `TranslationFailure`, or a protocol Refusal's). */
function stageCode(error: unknown): string | undefined {
  if (!(error instanceof Error)) return undefined;
  const code = (error as Error & { code?: unknown }).code;
  return typeof code === "string" ? code : undefined;
}

export type Read = { readonly kind: "chunk"; readonly bytes: Uint8Array } | { readonly kind: "eof" } | { readonly kind: "silence" } | { readonly kind: "deadline" } | { readonly kind: "left" } | { readonly kind: "broken" };

/**
 * Reads upstream chunks, each wait bounded by the deadline and the silence limit. A client that leaves before a byte
 * of the answer came ends the read at once, and nothing is charged (the owner's rule of 2026-12-24: who received nothing
 * pays nothing). Headers, blank bytes and, while a stream is primed, keep-alives are no byte of an answer. Once one
 * came, the read goes on until the client's read-on window ends (`ClientPresence.readOnUntil`), as the server reads an
 * answer already asked for to its end (`feed_client`; the rule of 2026-12-07); only then is the read `left`.
 */
export class UpstreamReader {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private pending: Promise<ReadableStreamReadResult<Uint8Array>> | null = null;
  private readonly presence: ClientPresence;
  private readonly clock: () => number;
  private readonly timers: StreamTimers;
  /** Chunks read once and handed back (`requeue`): the next reads return them first, in order. */
  private queued: Uint8Array[] = [];
  private queuedLength = 0;
  /** When a read first found the stream's end: a priming that read it hands it on with the reader. */
  private endedAtMs: number | null = null;
  /** A byte of the answer was read: from then on a client that leaves does not end the read at once. */
  private began = false;
  /** Whether a byte that is not blank begins the answer, or its reader says when it began (`begin`). */
  private told = false;
  /** Who is told the stream's end (`onEnd`), each once: when it was told, or will be. */
  private readonly endListeners = new Set<(atMs: number) => void>();
  constructor(body: ReadableStream<Uint8Array>, presence: ClientPresence, clock: () => number, timers: StreamTimers = platformTimers) {
    this.reader = body.getReader();
    this.presence = presence;
    this.clock = clock;
    this.timers = timers;
  }

  /**
   * Hands chunks back to be read again, before anything not yet read: the priming of a stream
   * (`primeStream`) reads up to its commit, and the relay then reads the stream from its start.
   */
  requeue(chunks: readonly Uint8Array[]): void {
    const kept = chunks.filter((chunk) => chunk.length > 0);
    this.queued = [...kept, ...this.queued];
    for (const chunk of kept) this.queuedLength += chunk.length;
  }

  /** The reader tells an answer's bytes from a stream's keep-alives itself (`primeStream`), and calls `begin`. */
  tellsBegin(): void {
    this.told = true;
  }

  /** Whether a byte of the answer was read. */
  get answerBegan(): boolean {
    return this.began;
  }

  /** The answer began. */
  begin(): void {
    this.began = true;
  }

  /** The bytes handed back and not yet read again (the relay counts them as held: they are in memory). */
  get queuedBytes(): number {
    return this.queuedLength;
  }

  /** How many chunks are handed back and not yet read again. */
  get queuedChunks(): number {
    return this.queued.length;
  }

  /** When a read first found the stream's end (epoch ms), the chunks handed back read again or not; null before. */
  get endedAt(): number | null {
    return this.endedAtMs;
  }

  /**
   * Tells `listener` when a read first finds the stream's end (`endedAt`), once: at once when one has (a priming read
   * the stream to its end, the relay reads its frames again after), else as that read returns, before its caller
   * reads on. A listener given again is not told again.
   */
  onEnd(listener: (atMs: number) => void): void {
    if (this.endListeners.has(listener)) return;
    this.endListeners.add(listener);
    if (this.endedAtMs !== null) listener(this.endedAtMs);
  }

  /**
   * The next chunk. `watchClient`: once the client is gone the wait is also bounded by its read-on
   * window, whose end is `left`; without it (a read whose final event is in, bounded by its caller) the
   * client is not watched.
   */
  async next(deadline: number, silenceMs: number, watchClient = true): Promise<Read> {
    const leftUntil = (): number | null => (!watchClient ? null : this.began ? this.presence.readOnUntil : this.presence.at);
    const first = leftUntil();
    if (first !== null && this.clock() >= first) return { kind: "left" };
    const queued = this.queued.shift();
    if (queued !== undefined) {
      this.queuedLength -= queued.length;
      return { kind: "chunk", bytes: queued };
    }
    for (;;) {
      const now = this.clock();
      const window = leftUntil();
      if (window !== null && now >= window) return { kind: "left" };
      const bound = window === null ? deadline : Math.min(deadline, window);
      const until = Math.min(bound, now + silenceMs);
      this.pending ??= this.reader.read();
      let timer: unknown = null;
      let unsubscribe: () => void = () => {};
      try {
        const result = await Promise.race([
          this.pending.then(
            (r) => ({ kind: "read" as const, r }),
            () => ({ kind: "broken" as const }),
          ),
          new Promise<{ kind: "timer" }>((resolve) => (timer = this.timers.setTimeout(() => resolve({ kind: "timer" }), Math.max(0, until - now)))),
          new Promise<{ kind: "left" }>((resolve) => {
            if (watchClient && window === null) unsubscribe = this.presence.onLeave(() => resolve({ kind: "left" }));
          }),
        ]);
        // The timer was set for the earlier bound, and the deadline or the window when it is that bound:
        // Node runs timers on the event loop's cached time, so one can fire a millisecond before the
        // clock reaches it.
        if (result.kind === "timer") {
          if (window !== null && until === window && window < deadline) return { kind: "left" };
          return until === deadline || this.clock() >= deadline ? { kind: "deadline" } : { kind: "silence" };
        }
        // The client left while the read waited: the wait goes on, bounded by its window from now on.
        if (result.kind === "left") continue;
        this.pending = null;
        if (result.kind === "broken") return { kind: "broken" };
        if (result.r.done) {
          this.markEnded(this.clock());
          return { kind: "eof" };
        }
        if (!this.told && !this.began) this.began = hasNonWhitespaceTextBytes(result.r.value);
        return { kind: "chunk", bytes: result.r.value };
      } finally {
        if (timer !== null) this.timers.clearTimeout(timer);
        unsubscribe();
      }
    }
  }

  /** Records the stream's end when a complete terminal event ends a slow-EOF relay. */
  markEnded(atMs: number): void {
    if (this.endedAtMs !== null) return;
    this.endedAtMs = atMs;
    for (const listener of this.endListeners) listener(atMs);
  }

  cancel(): void {
    this.reader.cancel().catch(() => {});
  }
}

/** Bytes that end in a CR: an SSE client reads the line it ends only with the next byte, or the stream's end (`SseFrames`). */
const endsInCr = (bytes: Uint8Array): boolean => bytes.length > 0 && bytes[bytes.length - 1] === 0x0d;

/**
 * Relays one stream to its end. Returns how it ended; on `failed` the caller sends the error event
 * (nothing held was released), on `settled` every held frame went out (or the client left while they
 * did); the caller releases the hold and the permit accordingly.
 *
 * The attempt's answer checks are read once (`StreamInspector.checks`), as the stream ends: `finished` once the relay
 * reached the inspector's `finish`, whatever it decided and whatever failed after it (the stream's tail, a repair, the
 * charge), not finished for a stream that failed before (a frame refused, a cut, a silence, the client gone). They are
 * read after the stream's end went out, a settled stream's after its held frames (`upstreamDone` comes before them),
 * so the observer's work never delays the answer (review r14 output-class finding 7); every end carries them.
 */
export async function relayStream(input: StreamRelayInput): Promise<StreamEnd> {
  const reached = { finish: false };
  const end = await relayAnswer(input, reached);
  return { ...end, checks: input.inspector.checks(reached.finish) };
}

async function relayAnswer(input: StreamRelayInput, reached: { finish: boolean }): Promise<RelayEnd> {
  const { protocol, client, presence, inspector, stage, clock } = input;
  const gated = inspector.holdsToolCalls || stage !== null;
  const decoder = new ProtocolStreamDecoder(protocol);
  input.sequence?.follow(decoder);
  const observer = new StreamObserver(protocol);
  const frames = new SseFrames();
  const args = new StreamArguments();
  const upstream = input.primed?.upstream ?? new UpstreamReader(input.body, presence, clock, input.timers);
  // A stream that committed began.
  if (input.primed !== undefined) upstream.begin();
  // The attempt's end for its measure and its record, before the tail, the charge and the held frames: told at once for
  // a stream its priming read to its end, so neither a slow client's writes since nor an early end of this relay is in it.
  if (input.onUpstreamEnd !== undefined) upstream.onEnd(input.onUpstreamEnd);
  /** When the upstream last made non-keepalive progress; its headers, before any. */
  let lastByteAt = clock();
  /** When the upstream last made non-keepalive progress from a network chunk received after the client left (B1). */
  let lastProgressAfterLeaveAt: number | null = null;
  let readFromNetwork = false;
  let readWhileGone = false;
  // The bytes the priming read and did not hand back (keep-alives it let go): the rest it handed
  // back are counted again as they are read again.
  let received = input.primed === undefined ? 0 : input.primed.received - upstream.queuedBytes;
  let total = 0;
  let totalBefore = 0;
  let partialBefore = 0;
  let consecutiveKeepalives = 0;
  let totalKeepaliveBytes = 0;
  let decodedAny = false;
  let released = false;
  let holding = false;
  /** The upstream's final event is in: a client leaving no longer ends the stream (5.6 rule 2). */
  let terminal = false;
  /** The request's first content was queued for the client (`onFirstContent`). */
  let contentReleased = false;
  /**
   * The client decode (`mirror`) failed on a released frame the upstream's decode took: where the client reads the first
   * content is no longer known, so the request's first content is not stamped (its time to first token stays unmeasured).
   */
  let firstContentUnknown = false;
  const firstContentQueued = (): void => {
    if (contentReleased || firstContentUnknown) return;
    contentReleased = true;
    mirror = null;
    input.onFirstContent();
  };
  /** Bytes given to the content (`sink`) that the client's stream never took (a write the stream refused, or one after it left). */
  let unsent = 0;
  /** The attempt's first content was told (`onContentObserved`): by the priming that read it, or by the frame that first carries it. */
  let contentObserved = false;
  /** Every frame up to the attempt's first content is watched for how it started. */
  const contentStart = new ContentStartObserver();
  const observeContent = (events: readonly CanonicalEvent[]): void => {
    if (contentObserved) return;
    const start = contentStart.observe(events);
    if (start === null) return;
    contentObserved = true;
    // A stream that ended before its content was read again (a priming that read it to its end) observed it no
    // later than its end: the wait for a slow client's write since is no part of the attempt.
    input.onContentObserved?.(upstream.endedAt ?? clock(), start);
  };
  // A priming that read the first content observed it then, and how it started: told before any frame is read again, so
  // the attempt keeps it when its client leaves during the replay; never past the upstream's end. Later frames observe
  // nothing more.
  const primedContent = input.primed?.content ?? null;
  if (primedContent !== null) {
    contentObserved = true;
    input.onContentObserved?.(Math.min(primedContent.at, upstream.endedAt ?? primedContent.at), primedContent.start);
  }
  const held: Uint8Array[] = [];
  /**
   * The index in `held` of the first held frame that carries content as its client reads it: the upstream frame's
   * events untranslated, the client protocol's decode of the stage's bytes translated (`StreamStage.carriedContent`), a
   * repairable stream's frames as its client decodes them after the repair (`mirror`). The request's first content is
   * that frame's, when the client's stream takes it; null while no held frame carries any.
   */
  let firstHeldContent: number | null = null;
  /** True when the repairable client decode (`mirror`) reads the last held frame's content only on stream end (EOF). */
  let firstHeldContentOnEnd = false;
  /**
   * True when the repairable client decode (`mirror`) reads the first held frame's content in an event that frame ends
   * with a lone CR: the client reads it with the next non-empty bytes its stream takes (a keep-alive included), not only
   * with the next held frame.
   */
  let firstHeldContentPends = false;
  let heldBytes = 0;
  /** A forwarded Responses stream: the held frames a repair of a call's argument text reads and rewrites. */
  const repairs = stage === null && protocol === "open_ai_responses" && inspector.holdsToolCalls ? new RepairSites() : null;
  /**
   * A repairable stream's decode of the bytes its client is sent, as the client decodes them, until its first content
   * is queued: the frames released, then, once the stream ended, the held frames as the repair left them. The repair
   * rewrites held frames' argument text, and a client reads a rewritten frame by what it was sent before (an added call
   * whose arguments became a complete object is the call's snapshot, no fragment); a frame that ends in a lone CR is an
   * event the client reads with the next frame's first byte. It is weighed with the stream (`streamWeight`) after every
   * frame it decodes, and let go once the first content is queued or the held frames were read. The upstream's decode
   * read every frame it sees, so a frame it cannot decode is Gray's making and names no supplier failure (review of
   * #2225): a released frame goes as it is and only the request's first content is not stamped (`firstContentUnknown`);
   * a held frame is not sent and the stream fails before it is charged. Null once it is no longer needed.
   */
  let mirror: ProtocolStreamDecoder | null = repairs === null ? null : new ProtocolStreamDecoder(protocol);
  const frameLimit = Math.min(input.frameLimit ?? input.answerLimit, input.answerLimit);
  // ANSWER_HELD_MAX_BYTES; tests that read one stream alone may leave it out (only the answer limit then).
  const heldLimit = input.heldLimit ?? Number.MAX_SAFE_INTEGER;
  // The done items kept for an empty terminal output (`fillOutput`); each frame goes on as it came until then.
  const fill = input.fillOutput === true && protocol === "open_ai_responses" ? new OutputFill() : null;

  const fail = (
    code: string,
    reason: string,
    why: string,
    supplierFailure: Extract<RelayEnd, { kind: "failed" }>["supplierFailure"],
    stillWorking: boolean,
    stopped: Uint8Array | null = null,
  ): RelayEnd => {
    if (stillWorking) upstream.cancel();
    // What Gray prepared and never released goes to the request, which may keep it as the answer not sent
    // (main 9da4b74c, `keep_unsent`): the held frames, then the frame a check stopped.
    const unsent = stopped === null || stopped.length === 0 ? held : [...held, stopped];
    if (unsent.length > 0) input.unsent?.(unsent);
    return { kind: "failed", code, reason, why, supplierFailure, upstreamMayStillWork: stillWorking, received };
  };
  const left = (why: string): RelayEnd => {
    upstream.cancel();
    const livenessBound = drainLivenessSilenceMs(input.drainMs);
    const upstreamAlive =
      lastProgressAfterLeaveAt !== null &&
      livenessBound > 0 &&
      clock() - lastProgressAfterLeaveAt <= livenessBound;
    const partial = observer.partialProducedUsage(input.countedInputTokens);
    const action = disconnectSettlementDecision({
      clientLeft: true,
      upstreamFinished: false,
      hasFinalUsage: observer.finalUsageSeen,
      upstreamAlive,
      hasProducedUsage: partial !== null,
      stackPeer: input.stackPeer === true,
    });
    const partialUsage = action === "settle_partial_produced" && partial !== null ? partial : undefined;
    return { kind: "client_left", why, received, upstreamAlive, ...(partialUsage === undefined ? {} : { partialUsage }) };
  };
  presence.onLeave(() => {
    if (!terminal) input.onLeftBeforeFinal?.();
  });
  // The held frames past ANSWER_HELD_MAX_BYTES: the answer is within what the request allows (its
  // answer limit is checked before), so the supplier did nothing wrong. The stream ends as an
  // upstream failure would for the client (upstream_stream_limit: "not charged"), free, and the
  // endpoint's breaker does not count it.
  const heldTooMuch = (stillWorking: boolean, stopped: Uint8Array | null = null): RelayEnd =>
    overLimit("upstream_stream_limit", `what the stream holds passed ${heldLimit} bytes (ANSWER_HELD_MAX_BYTES), the most of one answer the gateway holds`, stillWorking, "gateway_memory", stopped);
  /** A limit of Gray's own ended the answer (`LimitSource`): free, and not the supplier's failure. `stopped`: a frame it kept from the client. */
  const overLimit = (code: string, why: string, stillWorking: boolean, source: LimitSource, stopped: Uint8Array | null = null): RelayEnd => ({
    ...(fail(code, code, why, null, stillWorking, stopped) as Extract<RelayEnd, { kind: "failed" }>),
    limitSource: source,
  });
  /**
   * Weighs what the stream keeps (`streamWeight`: the held frames, the frames a priming handed back,
   * the frame buffer with the decode of the frame being assembled, the decoder's, the gate's, the
   * stage's and the repair sites' state), reports it by part, and ends the stream when it no longer
   * fits: past ANSWER_HELD_MAX_BYTES the answer's own bound (upstream_stream_limit; the pool's sum has
   * the same bound, so it is the one reached first then), else past what the isolate's answers hold
   * together (gateway_capacity). `stopped`: a frame about to be released that the end keeps from the client.
   */
  const weighed = (stillWorking: boolean, stopped: Uint8Array | null = null): RelayEnd | null => {
    const weight = streamWeight({ heldBytes, heldFrames: held.length, frames, queuedBytes: upstream.queuedBytes, queuedChunks: upstream.queuedChunks, decoder, inspector, stage, repairs, mirror, fill, args });
    const frame = frames.length + upstream.queuedBytes;
    input.retained?.set("held", heldBytes);
    input.retained?.set("frame", frame);
    input.retained?.set("stream_state", Math.max(0, weight - heldBytes - frame));
    if (weight > heldLimit) return heldTooMuch(stillWorking, stopped);
    if (input.isolate !== undefined && !input.isolate.hold(weight, heldLimit)) {
      return fail("gateway_capacity", "gateway_capacity", `the answers in flight in this isolate would hold more than the ${heldLimit} bytes the gateway holds of them together`, null, stillWorking, stopped);
    }
    return null;
  };
  const ids = input.ids ?? null;
  /** A failure of the answer's tool-call ids: too many id bytes is the route's (`upstream_tool_call_ids_too_large`), a rewrite that missed a site is not. */
  const idFailure = (error: ToolIdFailure, stillWorking: boolean): RelayEnd => fail(error.code, error.code, error.message, error.code === TOOL_ID_CODES.tooLarge ? "invalid_response" : null, stillWorking);
  const inspected = (verdict: GateVerdict): boolean => {
    input.onVerdict?.(verdict);
    return verdict.ok;
  };
  const refusal = (verdict: GateVerdict): string => (verdict.ok ? "" : verdict.violation);
  /**
   * The client bytes of a frame: the frame itself without a null member its client is not sent, a terminal frame with
   * its empty output filled (`fill`), or what the translation stage made of its events. Undefined when the member is
   * there and the frame does not read again.
   */
  const clientBytes = (upstreamFrame: Uint8Array, events: readonly CanonicalEvent[]): Uint8Array | undefined => {
    if (stage !== null) return stage.push(events);
    const native = events.find((event) => event.type === "native");
    let frame = upstreamFrame;
    if (fill !== null && native?.type === "native") {
      const data = sseData(frame);
      const type = get(native.payload, "type");
      const filled = data === undefined ? undefined : fill.take(data, typeof type === "string" ? type : "");
      // A frame with data lines always takes new data; should it not, the frame goes as it came.
      if (filled !== undefined) frame = rewriteSseFrame(frame, () => filled) ?? frame;
    }
    const dropped = dropNullsInFrame(protocol, frame, native?.type === "native" ? native.payload : undefined);
    if (dropped === undefined) return undefined;
    if (dropped.dropped !== null) input.onDroppedNull?.(dropped.dropped);
    return dropped.frame;
  };
  /**
   * Passes a frame on: to the request's content, and to the client while it is there (a client gone is written
   * nothing). `content`: the frame carries content as its upstream events read; while the client's decode is followed
   * (`mirror`), the frame carries the request's first content when the client decodes content in it, which may be a
   * later frame than the upstream's (a frame that ends in a lone CR is an event the client reads with the next byte).
   * A frame past what the stream may keep is not released: the stream fails. A frame the client decode cannot read goes
   * all the same, unstamped (`firstContentUnknown`): the upstream's decode read it, so the failure is only Gray's stamp.
   */
  const release = async (bytes: Uint8Array, content: boolean): Promise<RelayEnd | null> => {
    if (bytes.length === 0) return null;
    let carries = content;
    const followed = mirror !== null;
    if (mirror !== null) {
      let events: CanonicalEvent[] | null;
      try {
        events = mirror.push(bytes);
      } catch {
        // The upstream's decode read the frame: only the stamp fails, which is Gray's. The frame goes; no supplier failure.
        events = null;
        mirror = null;
        firstContentUnknown = true;
      }
      if (events !== null) {
        carries = carriesContent(events);
        const over = weighed(true, bytes);
        if (over !== null) return over;
      }
    }
    if (input.tap !== null) await input.tap.observe(bytes);
    input.sink?.push(bytes);
    released = true;
    if (presence.gone) {
      unsent += bytes.length;
      return null;
    }
    const before = client.written;
    // The request's first content counts when the client's stream takes it, not once a slow client has read it: content
    // in bytes that end in a lone CR when the client's stream takes the next non-empty bytes (keep-alives included) or
    // closes cleanly (`onNextBytesOrClose`).
    const pends = !contentReleased && endsInCr(bytes) && (followed ? !carries && content : carries);
    const stamp = !contentReleased && !firstContentUnknown
      ? pends
        ? () => {
            if (!contentReleased) client.onNextBytesOrClose(firstContentQueued);
          }
        : carries
          ? firstContentQueued
          : undefined
      : undefined;
    await client.write(bytes, stamp);
    if (client.written === before) unsent += bytes.length;
    return null;
  };
  const hold = (bytes: Uint8Array, content: boolean): void => {
    if (bytes.length === 0) return;
    if (content && firstHeldContent === null) firstHeldContent = held.length;
    held.push(bytes);
    heldBytes += bytes.length;
    input.onHold?.(heldBytes);
  };

  /** Decodes, inspects and releases or holds every complete frame; a failure or the client's leaving ends it. */
  const drain = async (): Promise<RelayEnd | null> => {
    for (let frame = frames.nextFrame(); frame !== undefined; frame = frames.nextFrame()) {
      if (args.ahead(frame, heldLimit)) {
        const over = weighed(true, frame);
        if (over !== null) return over;
      }
      let events: CanonicalEvent[];
      try {
        events = decoder.pushFrame(frame);
      } catch (error) {
        // `relay_gated` has one code for every frame; `relay_open` one for the first and one for the
        // rest; an upstream error event one of its own (`after_commit`).
        const code = afterCommit(error, gated || !decodedAny ? "invalid_upstream_stream" : "upstream_stream_invalid");
        return fail(code, code === "upstream_stream_interrupted" ? code : "upstream_stream_invalid", String((error as Error).message ?? error), code === "upstream_stream_interrupted" ? "upstream_error" : "invalid_response", true);
      }
      decodedAny = true;
      args.heard(events);
      input.onEvents?.(events);
      observeRefusal(input.refusal, events);
      const ka = keepAlive(events);
      if (ka) {
        consecutiveKeepalives += 1;
        totalKeepaliveBytes += frame.length;
        if (consecutiveKeepalives > MAX_CONSECUTIVE_KEEPALIVES || totalKeepaliveBytes > MAX_KEEPALIVE_BYTES) {
          return fail(
            "upstream_stream_limit",
            "upstream_stream_limit",
            `upstream keep-alive frames exceeded limit (${consecutiveKeepalives} consecutive, ${totalKeepaliveBytes} bytes)`,
            "invalid_response",
            true,
          );
        }
      } else {
        consecutiveKeepalives = 0;
        total += frame.length;
        if (total > input.answerLimit) return overLimit("upstream_stream_limit", `the answer passed its limit of ${input.answerLimit} bytes`, true, "request_output_limit");
      }
      if (gated) observeContent(events);
      const verdict = inspector.observe(events);
      if (!inspected(verdict)) return fail("upstream_trust_policy_rejected", "upstream_trust_policy_rejected", refusal(verdict), "invalid_response", true, frame);
      if (!gated) observeContent(events);
      observer.observe(events);
      if (events.some(isTerminalEvent)) terminal = true;
      // A keep-alive that comes while frames are held is let go (the client gets Gray's own).
      if (ka && holding) continue;
      let bytes: Uint8Array | undefined;
      try {
        if (ids !== null && stage !== null) await ids.events(events);
        bytes = clientBytes(ids !== null && stage === null ? await ids.frame(frame, events) : frame, events);
        if (ids !== null && stage !== null && bytes !== undefined) bytes = await ids.client(bytes);
      } catch (error) {
        if (error instanceof ToolIdFailure) return idFailure(error, true);
        const code = stageCode(error);
        if (code === undefined) throw error;
        return fail(code, code, "the translation stage refused the stream", "invalid_response", true);
      }
      if (bytes === undefined) return fail("upstream_stream_invalid", "upstream_stream_invalid", "a frame without its null member did not read again", "invalid_response", true);
      // What the client reads in these bytes: a translated frame's own (an empty frame, or a preamble, is no content).
      const content = stage !== null ? stage.carriedContent() : carriesContent(events);
      if (!holding && (terminal || !inspector.releasable() || (stage !== null && !stage.releasable()) || ids?.unstored === true)) holding = true;
      if (holding) {
        if (bytes.length > 0) repairs?.hold(events, held.length);
        hold(bytes, content);
        const over = weighed(true);
        if (over !== null) return over;
        continue;
      }
      if (ids?.releases(bytes) === true) return idFailure(new ToolIdFailure(TOOL_ID_CODES.rewriteIncomplete, "a frame still held a replaced tool-call id"), true);
      const stopped = await release(bytes, content);
      if (stopped !== null) return stopped;
    }
    if (frames.length > frameLimit) return overLimit("upstream_frame_limit", `a frame passed its limit of ${frameLimit} bytes`, true, frameLimitSource(frameLimit, input.answerLimit));
    return weighed(true);
  };

  for (;;) {
    const liveProgressBefore = observer.liveOutputProgressBytes;
    const ended = await drain();
    if (ended !== null) return ended;
    // Advance silence watchdog only on non-keepalive progress (a completed answer frame or a growing partial
    // frame carrying real non-keepalive payload), never on keepalive-only or comment fragments (GW-06).
    if (total > totalBefore || (frames.length > partialBefore && partialHasAnswerProgress(frames))) {
      lastByteAt = clock();
    }
    // B2 / T3 / Z26: Post-disconnect liveness advances ONLY on live output progress (non-whitespace parsed
    // output deltas or encrypted/redacted reasoning items) after client leave — NEVER on empty-delta
    // heartbeats, role-only chunks, whitespace-only deltas, counter-only chunks, or partial-frame trickles.
    if (readFromNetwork && readWhileGone && observer.liveOutputProgressBytes > liveProgressBefore) {
      lastProgressAfterLeaveAt = clock();
    }
    readFromNetwork = false;
    readWhileGone = false;
    totalBefore = total;
    partialBefore = frames.length;
    // A client gone after the final event: the rest is read only while the Worker still runs. A
    // client still there is watched after the final event too, so that its leaving during the wait
    // starts that bound at once (the wait begins again, draining).
    const draining = terminal && presence.at !== null;
    const until = draining ? Math.min(input.deadline, presence.at! + input.drainMs) : input.deadline;
    const silenceLeft = Math.max(0, lastByteAt + input.silenceMs - clock());
    const hadQueued = upstream.queuedChunks > 0;
    const next = await upstream.next(until, silenceLeft, !draining);
    if (next.kind === "left" && terminal) continue;
    if (next.kind === "chunk") {
      readFromNetwork = !hadQueued;
      readWhileGone = presence.gone;
      received += next.bytes.length;
      frames.push(next.bytes);
      // Weighed before a frame it completes is decoded: the decode's copy, text and parse.
      const over = weighed(true);
      if (over !== null) return over;
      continue;
    }
    // The reader told the upstream's end as it read it (`onUpstreamEnd`).
    if (next.kind === "eof") break;
    // P1-050: Once the formal terminal event and complete billable usage have already been observed
    // (with no partial frame buffered), a slow-EOF relay that fails to close TCP before the drain
    // window, client disconnect, silence bound, or deadline has already delivered the complete answer.
    // Treat it as normal EOF so the delivered answer settles accurately instead of failing for $0.
    // Normal streaming paths and TTFB are untouched; streams without a formal terminal marker
    // (for example OpenAI Chat without [DONE]) still fail as interrupted/incomplete.
    const terminalComplete =
      (decoder.isTerminal() || protocol === "gemini") &&
      terminal &&
      observer.finalUsageSeen &&
      completeUsage(protocol, decoder.rawUsage()) &&
      frames.length === 0;
    if (terminalComplete && (next.kind === "deadline" || next.kind === "silence")) {
      upstream.markEnded(lastByteAt);
      upstream.cancel();
      break;
    }
    // The client left and the upstream did not end while the Worker could still read it.
    if (next.kind === "left") return left("client_left_unread");
    // The silence limit, the request deadline or a broken connection before the end.
    const code = gated ? (released ? "upstream_stream_interrupted" : "upstream_stream_incomplete") : released || decodedAny ? "upstream_stream_interrupted" : "upstream_stream_empty";
    const silenceMs = Math.max(0, clock() - lastByteAt);
    const since = `${silenceMs} ms after its ${received > 0 ? `last byte (${received} bytes received)` : "headers"}`;
    const why =
      next.kind === "broken"
        ? `the upstream connection broke ${since}`
        : next.kind === "deadline"
          ? terminal && presence.at !== null && clock() < input.deadline
            ? "the client left after the final event, and the upstream did not end while the Worker could still read"
            : `the request deadline passed, ${since}`
          : `the upstream was silent past its limit, ${since}`;
    return {
      ...(fail(code, code, why, next.kind === "broken" ? "upstream_error" : "timeout", true) as Extract<RelayEnd, { kind: "failed" }>),
      silenceMs,
      ...(next.kind === "deadline" && received > 0 ? { cutByDeadline: true } : {}),
    };
  }
  // EOF: the tail, the complete stream and the charge, before the held frames go
  // (`finish_stream_tail`, `ToolGate::finish`). The upstream finished, so the charge stands
  // whether or not the client is still there to take the held frames (5.6 rule 2).
  const tail = frames.rest();
  if (args.ahead(tail, heldLimit)) {
    const over = weighed(false, tail);
    if (over !== null) return over;
  }
  let events: CanonicalEvent[];
  try {
    events = decoder.push(tail);
  } catch (error) {
    const code = gated ? "upstream_stream_incomplete" : "upstream_stream_invalid";
    return fail(code, "upstream_stream_invalid", String((error as Error).message ?? error), "invalid_response", false);
  }
  try {
    events.push(...decoder.finish());
  } catch (error) {
    const code = gated || decodedAny || tail.length > 0 ? "upstream_stream_incomplete" : "upstream_stream_empty";
    return fail(code, code, String((error as Error).message ?? error), "invalid_response", false);
  }
  input.onEvents?.(events);
  observeRefusal(input.refusal, events);
  const verdict = inspector.observe(events);
  // The tail a check stopped is what Gray would have released after the held frames (untranslated only:
  // a translation stage has not made its client bytes yet).
  if (!inspected(verdict)) return fail("upstream_trust_policy_rejected", "upstream_trust_policy_rejected", refusal(verdict), "invalid_response", false, stage === null ? tail : null);
  observeContent(events);
  try {
    // Handles go in where the upstream's ids were, before the null rule edits a native frame and before a
    // translation stage composes the client's ids (as in the frame loop).
    if (ids !== null && stage !== null) await ids.events(events);
    let last = clientBytes(ids !== null && stage === null ? await ids.frame(tail, events) : tail, events);
    if (last === undefined) return fail("upstream_stream_invalid", "upstream_stream_invalid", "a frame without its null member did not read again", "invalid_response", false);
    const lastContent = stage !== null ? stage.carriedContent() : carriesContent(events);
    if (ids !== null && stage !== null) last = await ids.client(last);
    hold(last, lastContent);
  } catch (error) {
    if (error instanceof ToolIdFailure) return idFailure(error, false);
    const code = stageCode(error);
    if (code === undefined) throw error;
    return fail(code, code, "the translation stage refused the stream", "invalid_response", false);
  }
  const overAtEnd = weighed(false);
  if (overAtEnd !== null) return overAtEnd;
  // The stream reached its finish: its answer checks read as finished, whatever follows (`relayStream`).
  reached.finish = true;
  const finished = inspector.finish();
  if (!inspected(finished)) return fail("upstream_trust_policy_rejected", "upstream_trust_policy_rejected", refusal(finished), "invalid_response", false);
  // A forwarded Responses call whose deltas fall short of its done item goes out with the done item's
  // text in its first delta (`ToolGate::repair_fragments`): the repaired frames replace theirs among
  // the held ones, every other frame goes as held, and what is held is weighed again.
  if (repairs !== null) {
    const fixes = inspector.fragmentRepairs();
    const repaired = repairs.repair(held, fixes);
    if (repaired === null) return fail("invalid_upstream_stream", "invalid_upstream_stream", "a repaired call's frames did not read", "invalid_response", false);
    // Copied in place, not spread into `splice`: a call written in one-character deltas holds more
    // frames than a call's arguments can take (about 125,000 in workerd).
    for (let i = 0; i < repaired.length; i++) held[i] = repaired[i]!;
    heldBytes = held.reduce((n, chunk) => n + chunk.length, 0);
    const overCopied = weighed(false);
    if (overCopied !== null) return overCopied;
    // The first held frame with content is the first the client reads content in: the held frames, repaired or not,
    // decoded after what it was sent (`mirror`), the last with the stream's end. The decode is weighed with the stream
    // after every frame, so what it keeps of a call it reads counts against the stream's bounds. A held frame the client
    // cannot decode is not sent: the stream fails before it is charged, with no supplier failure (the upstream's decode
    // read the frame; the repair is Gray's).
    if (!contentReleased && mirror !== null) {
      firstHeldContent = null;
      firstHeldContentOnEnd = false;
      firstHeldContentPends = false;
      for (let i = 0; i < held.length && firstHeldContent === null; i++) {
        try {
          const frame = held[i]!;
          // After a held frame that ends in a lone CR, the next frame's first byte alone ends that frame's last line:
          // content it reads is the earlier frame's, which the client reads with any next bytes its stream takes. One
          // byte cannot also end an event of its own frame. The rest of the frame is decoded as every frame is.
          const afterCr = i > 0 && frame.length > 0 && endsInCr(held[i - 1]!);
          if (afterCr && carriesContent(mirror.push(frame.subarray(0, 1)))) {
            firstHeldContent = i - 1;
            firstHeldContentPends = true;
            mirror.push(frame.subarray(1));
          } else if (carriesContent(mirror.push(afterCr ? frame.subarray(1) : frame))) {
            firstHeldContent = i;
          } else if (i === held.length - 1 && carriesContent(mirror.finish())) {
            firstHeldContent = i;
            firstHeldContentOnEnd = true;
          }
        } catch (error) {
          mirror = null;
          repairs.clear();
          return fail("invalid_upstream_stream", "invalid_upstream_stream", `a held frame its client is sent did not read: ${String((error as Error).message ?? error)}`, null, false);
        }
        const overDecoded = weighed(false);
        if (overDecoded !== null) {
          mirror = null;
          repairs.clear();
          return overDecoded;
        }
      }
    }
    // Nothing reads the sites or the client's decode again: what the stream keeps is the held frames.
    mirror = null;
    repairs.clear();
    const overRepaired = weighed(false);
    if (overRepaired !== null) return overRepaired;
  }
  if (!decoder.isTerminal()) {
    return fail(gated ? "billing_usage_invalid" : "upstream_stream_incomplete", "upstream_stream_incomplete", "the stream ended without its terminal event", "invalid_response", false);
  }
  const rawUsage = decoder.rawUsage();
  // The model's refusal is delivered uncharged, so it needs no usage.
  const refusedFor = input.refusal?.reason();
  if (stage !== null) {
    try {
      stage.finish();
    } catch (error) {
      const code = stageCode(error);
      if (code === undefined) throw error;
      return fail(code, code, "the translated stream did not end as the upstream's did", "invalid_response", false);
    }
  }
  observer.observe(events);
  // Nothing held goes out while it holds a replaced id at a site the rewriting does not know.
  if (ids?.releasesAll(held) === true) return idFailure(new ToolIdFailure(TOOL_ID_CODES.rewriteIncomplete, "the held frames still held a replaced tool-call id"), false);
  const deliveryStage = deliveryStageOf(true, released ? client.written : 0);
  let settled: SettleOutcome;
  if (refusedFor !== undefined && input.settleRefused !== undefined) {
    settled = await input.settleRefused(refusedFor);
  } else {
    // A stream without its final usage, or one missing a counter it is billed on, is `missing` and says which
    // (`finalUsageMissingReason`, `missingUsageReason`): delivered free, or refused under GRAY_USAGE_MISSING
    // refuse, by the settlement (inference.ts `settle`).
    const settlement: Settlement = streamSettlement(protocol, observer, decoder.usage(), rawUsage, input.outputLimit);
    input.onOutputBytes?.(Number(observer.outputBytes));
    settled = await input.settle(settlement, decoder.usage(), rawUsage, deliveryStage === "bytes_released");
  }
  if (!settled.ok) {
    const delivery = settlementDeliveryAction("sse_stream", deliveryStage, classifySettlementResult(settled));
    return {
      ...(fail(
        settled.code,
        settled.reason,
        settled.why,
        delivery.supplierFault ? "invalid_response" : null,
        false,
      ) as Extract<RelayEnd, { kind: "failed" }>),
      ...(settled.billingUnavailable === true ? { billingUnavailable: true } : {}),
    };
  }
  // The upstream's work is done and paid for: its permit goes back now, not once a slow client has
  // read the held frames.
  input.upstreamDone();
  // The held frames go out at the client's pace, bounded by the request deadline (`deliverBy`), and each
  // one leaves what the stream holds and its part of the isolate's answers once written (letting go always
  // succeeds), as a non-streaming answer's delivery does (answer.ts `deliver`).
  client.deliverBy(input.deadline);
  const sentFrame = new Uint8Array(0);
  let writtenBefore = 0;
  // A held frame the client's queue never took. Only then may the stall's error frame end the stream: a client that
  // stalls on the last frame's write already has the stream's end in its queue, and the confidential lane's receipt
  // chains every event queued (`ClientStream` tap), so an error event after the end would be in the receipt and not
  // in the bytes of a client that stops at the end.
  let notQueued = false;
  const delivered = await client.writeAll(
    held,
    async (chunk) => {
      if (input.tap !== null) await input.tap.observe(chunk);
      input.sink?.push(chunk);
      writtenBefore = client.written;
    },
    (chunk, index) => {
      if (client.written === writtenBefore) {
        unsent += chunk.length;
        if (chunk.length > 0) notQueued = true;
      }
      held[index] = sentFrame;
      heldBytes -= chunk.length;
      const weight = streamWeight({ heldBytes, heldFrames: held.length - index - 1, frames, queuedBytes: upstream.queuedBytes, queuedChunks: upstream.queuedChunks, decoder, inspector, stage, repairs, mirror });
      input.retained?.set("held", heldBytes);
      input.isolate?.hold(weight, heldLimit);
    },
    // The request's first content counts as its first held frame with content is queued for the client; if that frame
    // ends in a lone CR (or `mirror` read it only on EOF, or in the event the frame ends with a lone CR), when the
    // client's stream takes the next non-empty bytes (keep-alives included) or closes cleanly.
    (chunk, index) => {
      if (chunk.length === 0 || contentReleased || index !== firstHeldContent) return;
      if (firstHeldContentOnEnd || firstHeldContentPends || (repairs === null && endsInCr(chunk))) client.onNextBytesOrClose(firstContentQueued);
      else firstContentQueued();
    },
  );
  if (!delivered) {
    // The client left: the frames it was not given are the rest of the answer it was charged for, kept
    // with the request's content as the server's record keeps the whole answer.
    for (const chunk of held) {
      if (chunk === sentFrame) continue;
      if (input.tap !== null) await input.tap.observe(chunk);
      input.sink?.push(chunk);
      unsent += chunk.length;
      if (chunk.length > 0) notQueued = true;
    }
    held.length = 0;
    heldBytes = 0;
    input.retained?.set("held", 0);
  }
  client.end(!delivered && notQueued && presence.reason === "client_read_timeout" ? input.stalledEnd?.() : undefined);
  return { kind: "settled", received, delivered, unsent };
}

/**
 * The class of a failure before an answer committed, as @gray/errors `Class` names it (the server's
 * `Outcome::bare`): the upstream sent no event stream (`route_fault`), a frame the decoder or the
 * trust gate refused (`answer_defect`), the stream ended or broke (`transport`), or went silent
 * past its limit or the request's deadline (`timeout`).
 */
export type UncommittedClass = "route_fault" | "answer_defect" | "transport" | "timeout";

/**
 * An attempt's answer that failed before it committed (crates/gray-gateway/src/inference.rs
 * `Uncommitted`, from `prime`): nothing of it reached the client and nothing was charged, so another
 * attempt may serve the request (the dispatch rules decide), and the client gets one clean stream.
 *
 * The contract between the relay and the dispatch loop (docs/cloudflare-native/gateway.md 13.14):
 * an upstream error event is handed on as it came (`event`, its native payload; `class` null), for
 * the dispatch rules to classify (@gray/errors `classifyEvent`: its outcome, whether to retry and
 * the client's error); any other failure has its `class` and the code the client is told if no
 * attempt serves the request (502), as the server's `Outcome::bare(class)` with
 * `ApiError(BAD_GATEWAY, code)`.
 */
/** The codes a stream that fails before its commit ends with (the error-categories ratchet reads them, rule 10). */
export type UncommittedCode =
  | "invalid_upstream_stream"
  | "upstream_error"
  | "upstream_frame_limit"
  | "upstream_stream_empty"
  | "upstream_stream_incomplete"
  | "upstream_stream_limit"
  | "upstream_stream_type"
  | "upstream_trust_policy_rejected";

export interface Uncommitted {
  readonly kind: "uncommitted";
  readonly class: UncommittedClass | null;
  /** The upstream's error event, when that is what failed the attempt (`class` null). */
  readonly event: Json | null;
  /** The code the attempt ended with, and the client's if no attempt serves the request (502). */
  readonly code: UncommittedCode;
  readonly why: string;
  /** Bytes the attempt received after its headers. */
  readonly received: number;
  /** Gray stopped reading while the upstream may still be working. */
  readonly upstreamMayStillWork: boolean;
  /** The trust gate's refusal, when it refused a held frame. */
  readonly violation?: string;
  /** What was wrong with the frame that did not read (`streamDefect`). */
  readonly defect?: StreamDefect;
  /**
   * The endpoint's outcome of the failure as the request path counts it now (@gray/endpoint's
   * supplier failure, or null for none of the supplier's doing), when the class alone does not say it:
   * a translated answer the client's API cannot carry was still the route's answer.
   */
  readonly supplierFailure?: "timeout" | "upstream_error" | "invalid_response" | null;
  /** Gray's own request deadline ended the stream after it had begun to arrive (`StreamEnd`'s `cutByDeadline`). */
  readonly cutByDeadline?: boolean;
}

/** A stream that committed (`Primed`): the frames read so far are handed back to `upstream`, which the relay reads from its start. */
export interface Primed {
  readonly kind: "committed";
  readonly upstream: UpstreamReader;
  /** Bytes read before the commit, keep-alives held and let go included. */
  readonly received: number;
  /**
   * When the priming observed the attempt's first content (@gray/protocol `carriesContent` of a frame the trust gate
   * passed), and how that content started (`ContentStartObserver`, over the frames the priming read up to it); null when
   * the frames it read had none. The relay tells it at once (`onContentObserved`), so a client that leaves while the
   * frames are read again, or a slow write since, does not move or lose it.
   */
  readonly content: { readonly at: number; readonly start: ObservedContentStart } | null;
}

/**
 * A limit of Gray's own ended priming, which no other route lifts (the dispatch line's `final`): the
 * frames held alone passed ANSWER_HELD_MAX_BYTES (`upstream_stream_limit`, as the relay's held answer
 * does: the client is told 502 with `limit_source: gateway_memory`), the answer passed the bytes its
 * request's output limit allows (`upstream_stream_limit` or, for a frame, `upstream_frame_limit`, with
 * `limit_source: request_output_limit`), or the isolate's answers could not hold them besides the
 * others in flight (`gateway_capacity`, 429).
 */
export interface PrimeGray {
  readonly kind: "gray";
  readonly code: "upstream_stream_limit" | "upstream_frame_limit" | "gateway_capacity";
  /** Which limit: `gateway_memory` for `gateway_capacity`. */
  readonly limitSource: LimitSource;
  /** The limit's bytes, for the client's `limit_bytes`. */
  readonly limitBytes: number;
  readonly received: number;
  readonly why: string;
}

/** Which bound a frame passed: `min(frameLimit, answerLimit)` is the answer's own when that is the smaller. */
export function frameLimitSource(frameLimit: number, answerLimit: number): LimitSource {
  return frameLimit < answerLimit ? "gateway_memory" : "request_output_limit";
}

/**
 * The client left before the stream committed (zero non-preamble answer content was produced):
 * always releases for $0 (B1: stalled/uncommitted upstream is never charged).
 */
export interface PrimeLeft {
  readonly kind: "left";
  readonly received: number;
  /** Whether the upstream sent anything of an answer (not keep-alives alone). */
  readonly answered: boolean;
}

/** How reading a stream up to its commit ended (`primeStream`). */
export type PrimeEnd = Primed | Uncommitted | PrimeGray | PrimeLeft;

export interface PrimeInput {
  readonly protocol: Protocol;
  readonly response: Response;
  readonly presence: ClientPresence;
  /**
   * A fresh inspector of the stream (the same gate as the relay's): each frame held, the one that
   * commits included, passes it here as the relay would inspect it; the relay inspects the same
   * frames again from the start, with the same verdicts, and records what passes.
   */
  readonly inspector: StreamInspector;
  /** A refusal of a held frame, for the record (what passes is recorded by the relay). */
  readonly onRefused?: (verdict: GateVerdict) => void;
  /**
   * The relay that reads the committed stream is gated (its tool gate holds calls, or a translation stage makes its
   * client's bytes; `relayStream`): a frame's first content is then observed before the gate inspects it, an open
   * relay's once the gate passed it, the stream's last frame's once the gate passed it either way. Default: the
   * inspector holds calls.
   */
  readonly gated?: boolean;
  /**
   * The upstream's stream ended (`atMs`: when the reader first read the end): told through the reader
   * (`UpstreamReader.onEnd`) as priming reads it, whatever priming does after (it commits, it fails, a limit of Gray's
   * own), and as the relay that reads the committed stream on reads it (`StreamRelayInput.onUpstreamEnd`): once.
   */
  readonly onUpstreamEnd?: (atMs: number) => void;
  readonly answerLimit: number;
  /** The most bytes one frame may take while it is assembled (at most the answer limit). */
  readonly frameLimit?: number;
  /** The request deadline (epoch ms). */
  readonly deadline: number;
  /**
   * When the first bytes after the headers must have come (epoch ms), if earlier than the deadline:
   * the server's `first_bytes_by` (GRAY_UPSTREAM_ATTEMPT_SECONDS), which the dispatch rules set for an
   * attempt another operator's attempt could follow. Silence after the first bytes is bounded by
   * `silenceMs` alone: a reasoning model whose first content comes late is not cut. Keep-alives are
   * not the first bytes, and before the commit they are silence: neither ends this bound nor puts off
   * `silenceMs`.
   */
  readonly firstBytesBy?: number;
  readonly silenceMs: number;
  readonly clock: () => number;
  /** Optional timers seam for deterministic deadline/silence tests (defaults to `platformTimers`). */
  readonly timers?: StreamTimers;
  /** Where priming reports what it holds (the frames read before the commit). */
  readonly retained?: Retained;
  /**
   * The request's part of what the isolate's answers hold (retained.ts `AnswerPool`): the frames held
   * and the frame being assembled, against `heldLimit` (ANSWER_HELD_MAX_BYTES), as the relay counts
   * them; a stream that grows past the sum ends with `gateway_capacity`, Gray's limit, which no other
   * route lifts.
   */
  readonly isolate?: AnswerShare;
  readonly heldLimit?: number;
}

/**
 * `prime` (crates/gray-gateway/src/inference.rs, ca6e923f 4970e10a 832d56ab): reads a 2xx stream up
 * to its commit, its first frame outside the preamble (the closed list of @gray/errors `Preamble`:
 * `message_start`, a ping, an empty text block start, a role-only chunk, text of whitespace alone and
 * the frames around it ...), which is held with the preamble for the relay to release, in order,
 * exactly as received. Until then nothing of the answer reached the
 * client and nothing was charged, so the attempt may still fail and another one go (the client has
 * Gray's own keep-alives meanwhile, once its headers went): an error event (Anthropic's
 * `message_start` then `overloaded_error`, say) hands its payload on; the end of the stream or a cut
 * is a transport failure, silence or the deadline a timeout, and a frame that cannot be decoded or
 * that the trust gate refuses an answer defect. A frame past the answer limit is Gray's own limit
 * (`PrimeGray`, `request_output_limit`), never the supplier's failure.
 *
 * What is held: the frames that carry the answer, within the answer limit, and the keep-alives among
 * them while all that is held stays within it. A keep-alive carries none of the answer and any
 * number may come: one past that is let go, and the keep-alives held give their room to an answer
 * frame that needs it (`let_go`), so all that is held never passes the limit (4970e10a). The frames
 * held are handed back to the reader at the commit (`UpstreamReader.requeue`), still counted where
 * the request's memory is (`retained`, `isolate`) until the relay counts them as it reads them
 * again; the relay releases the commit frame as soon as it has read it again, with no wait of its
 * own: priming adds no wait to the first content.
 */
export async function primeStream(input: PrimeInput): Promise<PrimeEnd> {
  const { protocol, inspector, clock } = input;
  const gated = input.gated ?? inspector.holdsToolCalls;
  const upstream = input.response.body === null ? null : new UpstreamReader(input.response.body, input.presence, clock, input.timers);
  if (input.onUpstreamEnd !== undefined) upstream?.onEnd(input.onUpstreamEnd);
  upstream?.tellsBegin();
  const limit = input.answerLimit;
  // ANSWER_HELD_MAX_BYTES; tests that prime one stream alone may leave it out (only the answer limit then).
  const heldLimit = input.heldLimit ?? Number.MAX_SAFE_INTEGER;
  let received = 0;
  /**
   * When the answer last moved (its headers, before any): a frame other than a keep-alive came, or the
   * frame being assembled grew. Keep-alives are no progress: before the commit they neither end the
   * first bytes' bound nor put off the silence limit, so an upstream that sends only keep-alives fails
   * over like one that sends nothing (CI-35). `answered`: some answer byte has come; `receivedAtProgress`:
   * the bytes read by then, so a silence after keep-alives says so.
   */
  let progressAt = clock();
  let answered = false;
  let receivedAtProgress = 0;
  /** What was taken as answer and was being assembled before the last chunk was decoded. */
  let answerBefore = 0;
  let partialBefore = 0;
  /** What priming holds is let go: the attempt ended before its commit. */
  const forget = (): void => {
    input.retained?.set("frame", 0);
    input.retained?.set("stream_state", 0);
    input.isolate?.hold(0, heldLimit);
  };
  const failed = (cls: UncommittedClass, code: UncommittedCode, why: string, stillWorking: boolean, violation?: string): Uncommitted => {
    if (stillWorking) upstream?.cancel();
    forget();
    return { kind: "uncommitted", class: cls, event: null, code, why, received, upstreamMayStillWork: stillWorking, ...(violation === undefined ? {} : { violation }) };
  };
  if (!eventStream(input.response)) {
    input.response.body?.cancel().catch(() => {});
    return failed("route_fault", "upstream_stream_type", "the upstream answered a stream request with another content type", false);
  }
  if (upstream === null) return failed("transport", "upstream_stream_empty", "no body", false);
  const frameLimit = Math.min(input.frameLimit ?? limit, limit);
  const frames = new SseFrames();
  const args = new StreamArguments();
  const decoder = new ProtocolStreamDecoder(protocol);
  /** The frames held for the relay to read again, in order; keep-alives among them are let go when an answer frame needs their room. */
  let held: { readonly bytes: Uint8Array; readonly ping: boolean }[] = [];
  let heldPings = 0;
  let heldAnswer = 0;
  let consecutiveKeepalives = 0;
  let totalKeepaliveBytes = 0;
  /** What priming holds, weighed as the relay weighs a stream (`streamWeight`), with its own decoder and inspector. */
  const weight = (): number => streamWeight({ heldBytes: heldPings + heldAnswer, heldFrames: held.length, frames, queuedBytes: 0, queuedChunks: 0, decoder, inspector, stage: null, repairs: null, mirror: null, args });
  // A comment or an empty frame carries no event, and is preamble. A frame commits when one of its
  // native events is not preamble, or when it carries events without a native one (Chat's `[DONE]`).
  // The tracker sees every native event in order: blank text is preamble until the first content, and a
  // Messages block's stop is read by what its block held. A commit ends priming, so the first payload
  // that commits ends the reading too.
  const preamble = new Preamble(protocol);
  const commits = (events: readonly CanonicalEvent[]): boolean => {
    const natives = events.filter((event) => event.type === "native");
    if (natives.length === 0) return events.length > 0;
    return natives.some((event) => event.type === "native" && !preamble.holds(event.payload));
  };
  /**
   * What priming holds passed a limit of Gray's own, which no other route lifts: its own bound when it
   * alone passes ANSWER_HELD_MAX_BYTES (the pool's sum has the same bound, so it is the one reached
   * first then, as in the relay), else the isolate's answers together.
   */
  const gray = (bytes: number): PrimeGray => {
    upstream.cancel();
    forget();
    return bytes > heldLimit
      ? { kind: "gray", code: "upstream_stream_limit", limitSource: "gateway_memory", limitBytes: heldLimit, received, why: `what the stream held before it committed passed ${heldLimit} bytes (ANSWER_HELD_MAX_BYTES), the most of one answer the gateway holds` }
      : { kind: "gray", code: "gateway_capacity", limitSource: "gateway_memory", limitBytes: heldLimit, received, why: `the answers in flight in this isolate would hold more than the ${heldLimit} bytes the gateway holds of them together` };
  };
  /** The answer passed a bound of Gray's own before it committed (`PrimeGray`): free, no other route, not the supplier's failure. */
  const overLimit = (code: "upstream_stream_limit" | "upstream_frame_limit", bound: number, why: string): PrimeGray => {
    upstream.cancel();
    forget();
    return { kind: "gray", code, limitSource: code === "upstream_frame_limit" ? frameLimitSource(bound, limit) : "request_output_limit", limitBytes: bound, received, why };
  };
  /** Weighs what priming holds, reports it, and ends priming when it no longer fits (`gray`). */
  const weighed = (): PrimeGray | null => {
    const bytes = weight();
    const frame = heldPings + heldAnswer + frames.length;
    input.retained?.set("frame", frame);
    input.retained?.set("stream_state", Math.max(0, bytes - frame));
    if (bytes > heldLimit || (input.isolate !== undefined && !input.isolate.hold(bytes, heldLimit))) return gray(bytes);
    return null;
  };
  /** The keep-alives' room: what is held stays within the answer limit and ANSWER_HELD_MAX_BYTES. */
  const room = Math.min(limit, heldLimit);
  /** When a frame the trust gate passed first carried content, and how it started (`Primed.content`). */
  let content: { readonly at: number; readonly start: ObservedContentStart } | null = null;
  /**
   * Every frame up to the first content, as the relay's own observer would see them: the keep-alives priming lets go
   * never carry a reasoning signal.
   */
  const primedStart = new ContentStartObserver();
  /** One frame's events: null to read on, or how priming ends. */
  const take = (events: readonly CanonicalEvent[], frame: Uint8Array, tail: boolean): PrimeEnd | null => {
    if (keepAlive(events) && !tail) {
      consecutiveKeepalives += 1;
      totalKeepaliveBytes += frame.length;
      if (consecutiveKeepalives > MAX_CONSECUTIVE_KEEPALIVES || totalKeepaliveBytes > MAX_KEEPALIVE_BYTES) {
        return failed("answer_defect", "upstream_stream_limit", `upstream keep-alive frames exceeded limit (${consecutiveKeepalives} consecutive, ${totalKeepaliveBytes} bytes)`, true);
      }
      // Held while all that is held stays within its room; past that, let go (the relay drops it too).
      if (heldPings + heldAnswer + frame.length <= room) {
        held.push({ bytes: frame, ping: true });
        heldPings += frame.length;
      }
      return weighed();
    }
    consecutiveKeepalives = 0;
    // As the relay observes it (`gated`): a gated stream's frame when it was read, before the gate's inspection takes
    // its time; an open stream's, and the last frame, once the gate passed it.
    const start = content === null ? primedStart.observe(events) : null;
    const readAt = start !== null && gated && !tail ? clock() : null;
    const verdict = inspector.observe(events);
    if (!verdict.ok) {
      input.onRefused?.(verdict);
      return failed("answer_defect", "upstream_trust_policy_rejected", verdict.violation, true, verdict.violation);
    }
    // Kept only once the gate passed the frame: a refused frame ends priming uncommitted, and nothing past the
    // committing frame (the rest of its chunk) is decoded here.
    if (start !== null) content = { at: readAt ?? clock(), start };
    heldAnswer += frame.length;
    if (heldAnswer > limit) return overLimit("upstream_stream_limit", limit, `the answer passed its limit of ${limit} bytes before it committed`);
    // The keep-alives held give up their room to the answer.
    if (heldPings + heldAnswer > room) {
      held = held.filter((h) => !h.ping);
      heldPings = 0;
    }
    held.push({ bytes: frame, ping: false });
    // Past ANSWER_HELD_MAX_BYTES (within the answer limit), or past the isolate's sum: Gray's bound.
    const over = weighed();
    if (over !== null) return over;
    if (!commits(events)) return null;
    // The relay reads the held frames again, then what is left of the frame buffer. All of it stays
    // counted (`retained`, `isolate`), as the relay counts chunks handed back, until the relay's first
    // count replaces it with its own, which includes the chunks not yet read again.
    const handed = [...held.map((h) => h.bytes), ...(tail ? [] : [frames.rest()])].filter((chunk) => chunk.length > 0);
    const bytes = handed.reduce((n, chunk) => n + chunk.length, 0);
    const weighs = bytes + handed.length * HELD_FRAME_BYTES;
    if (weighs > heldLimit || (input.isolate !== undefined && !input.isolate.hold(weighs, heldLimit))) return gray(weighs);
    input.retained?.set("frame", bytes);
    input.retained?.set("stream_state", weighs - bytes);
    upstream.requeue(handed);
    held = [];
    return { kind: "committed", upstream, received, content };
  };
  for (;;) {
    for (let frame = frames.nextFrame(); frame !== undefined; frame = frames.nextFrame()) {
      if (args.ahead(frame, heldLimit)) {
        const over = weighed();
        if (over !== null) return over;
      }
      let events: CanonicalEvent[];
      try {
        events = decoder.pushFrame(frame);
      } catch (error) {
        if (error instanceof ProtocolError && error.detail.kind === "provider") {
          // The upstream's error event: handed on for the dispatch rules to classify. The upstream ended
          // its answer with it, so its slot is free at once (the server reads the error's tail for that).
          upstream.cancel();
          forget();
          return { kind: "uncommitted", class: null, event: error.detail.body, code: "upstream_error", why: error.message, received, upstreamMayStillWork: false };
        }
        return { ...failed("answer_defect", "invalid_upstream_stream", String((error as Error).message ?? error), true), defect: streamDefect(error) };
      }
      args.heard(events);
      const ended = take(events, frame, false);
      if (ended !== null) return ended;
    }
    // The last chunk moved the answer when it completed an answer frame or grew a partial frame with real
    // non-keepalive payload; keep-alives and split SSE comment/ping fragments did not (GW-06).
    if (heldAnswer > answerBefore || (frames.length > partialBefore && partialHasAnswerProgress(frames))) {
      progressAt = clock();
      answered = true;
      upstream.begin();
      receivedAtProgress = received;
    }
    answerBefore = heldAnswer;
    partialBefore = frames.length;
    // A frame still arriving is part of the answer, and no larger.
    if (frames.length > frameLimit) return overLimit("upstream_frame_limit", frameLimit, `a frame passed its limit of ${frameLimit} bytes`);
    const over = weighed();
    if (over !== null) return over;
    const code = received === 0 ? "upstream_stream_empty" : "upstream_stream_incomplete";
    const until = !answered && input.firstBytesBy !== undefined ? Math.min(input.deadline, input.firstBytesBy) : input.deadline;
    // The silence limit runs from the answer's last progress, not from the last keep-alive.
    const next = await upstream.next(until, Math.max(0, progressAt + input.silenceMs - clock()));
    if (next.kind === "left") {
      upstream.cancel();
      forget();
      // Reaching `left` in priming means no committing answer content was ever produced (`upstreamAlive = false`),
      // so `disconnectSettlementDecision` always yields `release_hold` ($0).
      return { kind: "left", received, answered };
    }
    if (next.kind === "chunk") {
      received += next.bytes.length;
      frames.push(next.bytes);
      // Weighed before a frame it completes is decoded: the decode's copy, text and parse.
      const weighedChunk = weighed();
      if (weighedChunk !== null) return weighedChunk;
      continue;
    }
    if (next.kind === "eof") {
      // A last frame without its blank line: the relay decodes it at the end of the stream, as it does any tail.
      if (!frames.isEmpty()) {
        if (args.ahead(frames.rest(), heldLimit)) {
          const over = weighed();
          if (over !== null) return over;
        }
        let events: CanonicalEvent[] = [];
        try {
          events = decoder.push(frames.rest());
        } catch {
          // Undecodable: the stream ended without committing.
        }
        try {
          events.push(...decoder.finish());
        } catch {
          // Incomplete: the stream ended without committing.
        }
        const ended = take(events, frames.rest(), true);
        if (ended !== null) return ended;
      }
      return failed("transport", code, "the upstream ended the stream before it committed", false);
    }
    if (next.kind === "broken") return failed("transport", code, "the upstream connection broke before the stream committed", true);
    // The silence limit, the first bytes' bound or the deadline.
    const keptAlive = received > receivedAtProgress;
    const why =
      next.kind === "silence"
        ? keptAlive
          ? "the upstream sent only keep-alives past its silence limit before the stream committed"
          : "the upstream was silent past its limit before the stream committed"
        : until < input.deadline
          ? keptAlive
            ? "the upstream sent only keep-alives by the attempt's bound for its first bytes"
            : "the upstream sent nothing by the attempt's bound for its first bytes"
          : "the request deadline passed before the stream committed";
    const timedOut = failed("timeout", code, why, true);
    return next.kind === "deadline" && received > 0 ? { ...timedOut, cutByDeadline: true } : timedOut;
  }
}

/** Feeds each Gemini event's payload to the refusal reader (`Admission::observe_content` on main). */
function observeRefusal(refusal: GeminiRefusal | undefined, events: readonly CanonicalEvent[]): void {
  if (refusal === undefined) return;
  for (const event of events) if (event.type === "native" && event.protocol === "gemini") refusal.observe(event.payload);
}

/** The codes a whole-body read fails with. */
export type BodyEndCode = "gateway_capacity" | "upstream_body_incomplete" | "upstream_body_limit";

export type BodyEnd =
  | { readonly kind: "body"; readonly bytes: Uint8Array }
  /** `supplierFailure` null: Gray's own limit (`gateway_capacity`), the endpoint is not blamed. */
  | {
      readonly kind: "failed";
      readonly code: BodyEndCode;
      readonly why: string;
      readonly supplierFailure: "timeout" | "upstream_error" | "invalid_response" | null;
      /** Gray's own request deadline ended the read (`read_whole`'s `cut_by_deadline`). */
      readonly cutByDeadline?: boolean;
      /** The bytes read when the answer passed the read's limit (`upstream_body_limit`). */
      readonly received?: number;
    }
  | { readonly kind: "client_left"; readonly received: number; readonly began: boolean };

/**
 * `Admission::read_body`: a whole buffered answer within the deadline and `limit` bytes, no gap longer
 * than the silence limit. `retained` hears what the read holds: the chunks, both copies while they are
 * joined, then the answer. Only a translated answer is read whole (the translation needs the whole
 * document, at most BODY_PARSE_MAX_BYTES); a native one passes as it arrives (answer.ts). `isolate`:
 * the request's part of what the isolate's answers hold (retained.ts `AnswerPool`), which hears the
 * same; when the isolate's answers would then hold more than its `limit` (ANSWER_HELD_MAX_BYTES), the
 * read ends with `gateway_capacity`, Gray's limit (review 2026-10-19: a translated answer is an answer).
 */
export async function readAnswer(
  body: ReadableStream<Uint8Array>,
  limit: number,
  deadline: number,
  silenceMs: number,
  presence: ClientPresence,
  clock: () => number,
  retained?: Retained,
  isolate?: { readonly share: AnswerShare; readonly limit: number },
): Promise<BodyEnd> {
  const upstream = new UpstreamReader(body, presence, clock);
  const chunks: Uint8Array[] = [];
  let length = 0;
  /** What the read holds now, in what the request holds and in the isolate's answers; false when the isolate's would hold too much. */
  const holds = (bytes: number): boolean => {
    if (isolate !== undefined && !isolate.share.hold(bytes, isolate.limit)) return false;
    retained?.set("answer", bytes);
    return true;
  };
  const letGo = (): void => {
    retained?.set("answer", 0);
    isolate?.share.hold(0, isolate.limit);
  };
  const capacity = (): BodyEnd => {
    upstream.cancel();
    letGo();
    return { kind: "failed", code: "gateway_capacity", why: `the answers in flight in this isolate would hold more than the ${isolate!.limit} bytes the gateway holds of them together`, supplierFailure: null };
  };
  for (;;) {
    const next = await upstream.next(deadline, silenceMs);
    if (next.kind === "chunk") {
      length += next.bytes.length;
      if (length > limit) {
        upstream.cancel();
        letGo();
        return { kind: "failed", code: "upstream_body_limit", why: `the answer passed its limit of ${limit} bytes`, supplierFailure: "invalid_response", received: length };
      }
      if (!holds(length)) return capacity();
      chunks.push(next.bytes);
      continue;
    }
    if (next.kind === "eof") break;
    upstream.cancel();
    letGo();
    if (next.kind === "left") return { kind: "client_left", received: length, began: upstream.answerBegan };
    return {
      kind: "failed",
      code: "upstream_body_incomplete",
      why: next.kind === "broken" ? "the upstream connection broke" : next.kind === "deadline" ? "the request deadline passed" : "the upstream was silent past its limit",
      supplierFailure: next.kind === "broken" ? "upstream_error" : "timeout",
      ...(next.kind === "deadline" ? { cutByDeadline: true } : {}),
    };
  }
  if (chunks.length === 1) return { kind: "body", bytes: chunks[0]! };
  // Both copies while they are joined.
  if (!holds(2 * length)) return capacity();
  const out = new Uint8Array(length);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  chunks.length = 0;
  holds(length);
  return { kind: "body", bytes: out };
}

/** The upstream answered with an event stream (RFC 9110 8.3: a media type is case-insensitive; parameters ignored). */
export function eventStream(response: Response): boolean {
  const type = response.headers.get("content-type");
  return type !== null && (type.split(";")[0] ?? "").trim().toLowerCase() === "text/event-stream";
}
