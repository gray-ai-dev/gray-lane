import { asStr, get, isObject, type Json, parseStrict } from "@gray/json";
import { type CanonicalEvent, ContentStartObserver, type ObservedContentStart, ProtocolError, ProtocolStreamDecoder, SseFrames, type StreamBillingObserver, jsonHeapBytes, jsonValueBytes, keepAlive, replaceJsonValue, sseData } from "@gray/protocol";
import { wholeAnswerWeight } from "../answer.ts";
import type { ClientPresence } from "../client.ts";
import type { StreamInspector } from "../gate.ts";
import { MAX_CONSECUTIVE_KEEPALIVES, MAX_KEEPALIVE_BYTES, type PrimeGray, type PrimeLeft, type Retaining, type Uncommitted, type UncommittedClass, type UncommittedCode, UpstreamReader, eventStream, frameLimitSource, partialHasAnswerProgress, streamWeight } from "../relay.ts";
import type { AnswerShare, Retained } from "../retained.ts";

/**
 * A buffered Responses request on a Codex route (D129). ChatGPT's Codex backend
 * (`chatgpt.com/backend-api/codex/responses`) takes streamed, unstored requests only (the lane notes'
 * D126 section), so the lane sends such a request with `stream: true` and `store: false` (declared
 * ops, `plan.ts`) and answers the customer the Responses object a buffered request gets: the
 * `response` of the stream's terminal event, `response.completed` or `response.incomplete` (both
 * carry the whole response object and its usage, OpenAI API reference, Responses streaming events;
 * an incomplete one is what a buffered request answers 200 with `status: "incomplete"`).
 *
 * The stream is read the way `primeStream` (relay.ts) reads one: every complete frame through the
 * protocol's decoder, which checks the event order and turns an error event (`error`,
 * `response.failed`) into the provider's error for the dispatch rules to classify; each wait bounded
 * by the deadline and UPSTREAM_SILENCE_MS; the answer's frames bounded by its answer limit, a frame
 * being assembled by `frameLimit`, and what the read holds weighed against ANSWER_HELD_MAX_BYTES and
 * the isolate's answers (`streamWeight`); each a limit of Gray's own (`PrimeGray`), never the
 * supplier's failure. The terminal event is kept: its data's `response`
 * bytes, exactly as the vendor wrote them, and their parse (weighed by `keptWeight`). So is each
 * `response.output_item.done` item, by its `output_index`: the Codex backend can end a stream whose
 * items it streamed with a terminal `response` whose `output` is empty (recorded 2026-12-14: a
 * `web_search_call` and a `message`, then `response.completed` with `output: []`). Such an answer gets
 * those items, in `output_index` order, written in place of the empty `output`, each as the vendor wrote
 * it, every other byte of the terminal `response` as it stood (`backfilled`). A terminal `output` that
 * is not empty is answered as it came, and so is an empty one with no done item before it. A streamed
 * request never comes here: its events go to the client as they came. After it the
 * stream is read to its end, as the decoder requires (a keep-alive may follow; any other event fails
 * the stream), and a client that leaves then no longer ends the read: the upstream's final event is
 * in, so the answer is charged by its usage (docs/cloudflare-native.md 5.6 rule 2), as a stream's is.
 * That read is bounded as the stream relay and the buffered AnswerRelay bound theirs: once the client
 * is gone, by `drainMs` after it left (what is left of AFTER_CLIENT_LEFT_MS, the time a Worker runs
 * after its client disconnected, less the settlement's budget). An upstream that has not ended by then
 * fails the read as one that stopped before its end does, uncharged (as those two fail it); with the
 * client gone the dispatcher sends no further attempt (`nextAttempt`).
 *
 * A stream that ends without a terminal event is `upstream_stream_incomplete` (`upstream_stream_empty`
 * when nothing came), a transport failure before the commit: nothing reached the client and nothing is
 * charged, as for any stream (relay.ts `Uncommitted`).
 *
 * The upstream streamed, so the attempt is timed as a streamed one (docs/live-speed.md): the read tells
 * its caller when it read the first content and the stream's end (`onContentObserved`, `onUpstreamEnd`),
 * as the stream relay tells a stream's, whatever the client asked for.
 */

/** The answer a buffered Codex request gets: the terminal event's `response`, as read and as its bytes. */
export interface CompletedResponse {
  readonly kind: "completed";
  /** The `response` object, as the decoder read it (`@gray/json`'s reader: integers are `bigint`). */
  readonly response: Json;
  /** The same object's bytes exactly as they stand in the event's data. */
  readonly bytes: Uint8Array;
  /** Bytes the attempt received after its headers. */
  readonly received: number;
}

/**
 * How the read ended, and whether the stream's inspector it was given failed while it was fed (`inspectorFailed`): its
 * reading is then Gray's own failure, which counts nothing (`UNCOUNTED_CHECKS`), as a failing inspector is in the relay.
 */
export type CompletedEnd = (CompletedResponse | Uncommitted | PrimeGray | PrimeLeft) & { readonly inspectorFailed?: true };

export interface CompletedInput {
  readonly response: Response;
  readonly presence: ClientPresence;
  /** The most bytes the answer's frames may take (`answerLimit`; keep-alives count against nothing). */
  readonly answerLimit: number;
  /** The most bytes one frame may take while it is assembled (at most the answer limit). */
  readonly frameLimit?: number;
  /** The request deadline (epoch ms). */
  readonly deadline: number;
  readonly silenceMs: number;
  /** How long after the client left a read whose terminal event is in may go on (AFTER_CLIENT_LEFT_MS less the settlement's budget, as relay.ts `drainMs`). */
  readonly drainMs: number;
  readonly clock: () => number;
  /** Where the read reports what it holds. */
  readonly retained?: Retained;
  /** The request's part of what the isolate's answers hold, against `heldLimit` (ANSWER_HELD_MAX_BYTES). */
  readonly isolate?: AnswerShare;
  readonly heldLimit?: number;
  /**
   * The gate's inspector of the stream (`ToolGate.stream`), for the attempt's answer checks (docs/error-rates.md, r14):
   * it hears every event the read decodes, and a read that ends before its terminal event has its reading, not
   * finished (`checks(false)`), as a stream that failed before its commit has its priming's. Its verdicts change
   * nothing: the gate's verdict is on the response object the client gets. What it keeps is weighed with the read.
   */
  readonly inspector?: StreamInspector;
  /**
   * What the answer is billed for beside its tokens (`StreamBillingObserver`): it hears every event the read decodes,
   * the terminal event's among them, so the hosted tool calls the stream reported stay counted when that event's output
   * is empty (P4-2). The caller reads it with the usage (`finish`), as a stream's is read.
   */
  readonly billing?: Pick<StreamBillingObserver, "observe">;
  /** Called with every decoded frame's events (including mid-stream items before the terminal response object). */
  readonly onEvents?: (events: readonly CanonicalEvent[]) => void;
  /**
   * The answer's first content was read (`atMs`), once: by the relay's own rule (@gray/protocol `carriesContent`: text,
   * refusal or reasoning that is not all white space, a function call's name or argument characters, a completed tool
   * call), in a frame or in the tail decoded at the end of the stream, before the answer is held or delivered. Never
   * inferred from the terminal event's object. `atMs` is when it was read, the upstream's end for content decoded at
   * the end of the stream (relay.ts `onContentObserved`): never past that end. `start`: how that content started, from
   * every frame up to it (@gray/protocol `ContentStartObserver`).
   */
  readonly onContentObserved?: (atMs: number, start: ObservedContentStart) => void;
  /**
   * The upstream's stream ended (`atMs`: when the reader first read the end, before the tail is decoded), once, whether
   * the read then completes or fails on its tail; never for a read cut, silent or past its deadline before it (relay.ts
   * `onUpstreamEnd`, `UpstreamReader.onEnd`).
   */
  readonly onUpstreamEnd?: (atMs: number) => void;
}

/** The terminal events of a Responses stream, each carrying the whole response object. */
const TERMINAL = new Set(["response.completed", "response.incomplete"]);

/**
 * What the kept terminal event holds: its `response` bytes and that object's parse. The parse is
 * weighed both ways the gateway weighs one, and the larger counts: at the whole answer's factor
 * (answer.ts `wholeAnswerWeight`, the bytes and a parse of 1.36 times them) and node by node
 * (@gray/protocol `jsonHeapBytes`, each node at its measured heap bytes), which a structure-dense
 * object (many small items) takes far past the factor.
 */
export function keptWeight(response: Json, bytes: number): number {
  return Math.max(wholeAnswerWeight(bytes), bytes + jsonHeapBytes(response));
}

/** A `response.output_item.done` item the read kept: its parse and its bytes as they stood in the event's data. */
interface DoneItem {
  readonly item: Json;
  readonly bytes: Uint8Array;
}

const utf8Text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** `output_index` as a non-negative safe integer, or undefined (ResponsesStateTap's rule). */
function outputIndex(raw: Json | undefined): number | undefined {
  if (typeof raw === "bigint") return raw >= 0n && raw <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(raw) : undefined;
  if (typeof raw === "number") return Number.isSafeInteger(raw) && raw >= 0 ? raw : undefined;
  return undefined;
}

/**
 * The terminal `response` whose `output` is an empty array given the done items, in `output_index` order, each written
 * as its bytes stood in the event's data; every other byte as the vendor wrote it. Undefined (the terminal answered as
 * it came) when `output` holds anything, when no item was kept, or when the edit does not read back as the same items.
 * A response with no `output` member at all is left as it is: it is no Responses object the client could be given, and
 * stays refused uncharged (P4-2, lane-codex-hosted-tools.test.ts), not made into one here.
 */
export function backfilled(response: Json, bytes: Uint8Array, done: ReadonlyMap<number, DoneItem>): { readonly response: Json; readonly bytes: Uint8Array } | undefined {
  if (done.size === 0 || !isObject(response)) return undefined;
  const output = get(response, "output");
  if (!Array.isArray(output) || output.length !== 0) return undefined;
  const items = [...done.entries()].sort(([a], [b]) => a - b).map(([, kept]) => kept);
  let list: string;
  try {
    list = `[${items.map((kept) => utf8Text.decode(kept.bytes)).join(",")}]`;
  } catch {
    return undefined;
  }
  const edited = replaceJsonValue(bytes, ["output"], list);
  if (edited === undefined) return undefined;
  let parsed: Json;
  try {
    parsed = parseStrict(utf8Text.decode(edited));
  } catch {
    return undefined;
  }
  const written = get(parsed, "output");
  if (!Array.isArray(written) || written.length !== items.length) return undefined;
  return { response: parsed, bytes: edited };
}

/** No stream inspector given: nothing kept beside the read's own. */
const NOTHING: Retaining = { retainedBytes: () => 0 };

/** Reads a Codex backend's answer stream to its end and returns its terminal event's `response` (D129). */
export async function completedResponse(input: CompletedInput): Promise<CompletedEnd> {
  const fed = { failed: false };
  const end = await readCompleted(input, fed);
  return fed.failed ? { ...end, inspectorFailed: true } : end;
}

async function readCompleted(input: CompletedInput, fed: { failed: boolean }): Promise<CompletedEnd> {
  const { clock } = input;
  const upstream = input.response.body === null ? null : new UpstreamReader(input.response.body, input.presence, clock);
  const limit = input.answerLimit;
  // ANSWER_HELD_MAX_BYTES; a test that reads one stream alone may leave it out (only the answer limit then).
  const heldLimit = input.heldLimit ?? Number.MAX_SAFE_INTEGER;
  let received = 0;
  let answer = 0;
  const forget = (): void => {
    input.retained?.set("frame", 0);
    input.retained?.set("stream_state", 0);
    input.isolate?.hold(0, heldLimit);
  };
  const failed = (cls: UncommittedClass, code: UncommittedCode, why: string, stillWorking: boolean): Uncommitted => {
    if (stillWorking) upstream?.cancel();
    forget();
    return { kind: "uncommitted", class: cls, event: null, code, why, received, upstreamMayStillWork: stillWorking };
  };
  if (!eventStream(input.response)) {
    // Cancelled through the reader: it holds the body's lock, and a locked stream's own `cancel()`
    // rejects without cancelling it (Streams standard, ReadableStream `cancel()`).
    upstream?.cancel();
    return failed("route_fault", "upstream_stream_type", "the upstream answered a stream request with another content type", false);
  }
  if (upstream === null) return failed("transport", "upstream_stream_empty", "no body", false);
  if (input.onUpstreamEnd !== undefined) upstream.onEnd(input.onUpstreamEnd);
  const frameLimit = Math.min(input.frameLimit ?? limit, limit);
  const frames = new SseFrames();
  const decoder = new ProtocolStreamDecoder("open_ai_responses");
  let terminal: { readonly response: Json; readonly bytes: Uint8Array; readonly weight: number } | null = null;
  // The done items, by output_index, for a terminal `output` that comes empty (`backfilled`), and what they weigh.
  const done = new Map<number, DoneItem>();
  let doneWeight = 0;
  let nextIndex = 0;
  const inspector = input.inspector;
  const contentStart = new ContentStartObserver();
  let consecutiveKeepalives = 0;
  let totalKeepaliveBytes = 0;
  let progressAt = clock();
  let answerBefore = 0;
  let partialBefore = 0;
  /** What the read holds, weighed as a stream is (`streamWeight`), with the terminal event's bytes and parse. */
  const weighed = (): PrimeGray | null => {
    const kept = (terminal?.weight ?? 0) + doneWeight;
    const bytes = streamWeight({ heldBytes: kept, heldFrames: 0, frames, queuedBytes: 0, queuedChunks: 0, decoder, inspector: inspector ?? NOTHING, stage: null, repairs: null });
    input.retained?.set("frame", frames.length);
    input.retained?.set("stream_state", Math.max(0, bytes - frames.length));
    if (bytes <= heldLimit && (input.isolate === undefined || input.isolate.hold(bytes, heldLimit))) return null;
    upstream.cancel();
    forget();
    return bytes > heldLimit
      ? { kind: "gray", code: "upstream_stream_limit", limitSource: "gateway_memory", limitBytes: heldLimit, received, why: `what the stream held passed ${heldLimit} bytes (ANSWER_HELD_MAX_BYTES), the most of one answer the gateway holds` }
      : { kind: "gray", code: "gateway_capacity", limitSource: "gateway_memory", limitBytes: heldLimit, received, why: `the answers in flight in this isolate would hold more than the ${heldLimit} bytes the gateway holds of them together` };
  };
  /** The answer passed a bound of Gray's own (relay.ts `PrimeGray`): free, no other route, not the supplier's failure. */
  const overLimit = (code: "upstream_stream_limit" | "upstream_frame_limit", bound: number, why: string): PrimeGray => {
    upstream.cancel();
    forget();
    return { kind: "gray", code, limitSource: code === "upstream_frame_limit" ? frameLimitSource(bound, limit) : "request_output_limit", limitBytes: bound, received, why };
  };
  /** One frame's events: null to read on, or how the read ends. */
  const take = (events: readonly CanonicalEvent[], frame: Uint8Array): CompletedEnd | null => {
    if (keepAlive(events)) {
      consecutiveKeepalives += 1;
      totalKeepaliveBytes += frame.length;
      if (consecutiveKeepalives > MAX_CONSECUTIVE_KEEPALIVES || totalKeepaliveBytes > MAX_KEEPALIVE_BYTES) {
        return failed("answer_defect", "upstream_stream_limit", `upstream keep-alive frames exceeded limit (${consecutiveKeepalives} consecutive, ${totalKeepaliveBytes} bytes)`, true);
      }
      return null;
    }
    consecutiveKeepalives = 0;
    // Observed as it is read, before anything holds or delivers the answer (relay.ts `observeContent`).
    const start = contentStart.observe(events);
    if (start !== null) input.onContentObserved?.(upstream.endedAt ?? clock(), start);
    // Heard for the answer checks alone; its verdict is not this read's, and nor is a failure of its own: it is heard no
    // more, what it keeps is still weighed, and the caller is told (`inspectorFailed`).
    if (!fed.failed) {
      try {
        inspector?.observe(events);
      } catch {
        fed.failed = true;
      }
    }
    answer += frame.length;
    if (answer > limit) return overLimit("upstream_stream_limit", limit, `the answer passed its limit of ${limit} bytes`);
    input.billing?.observe(events);
    input.onEvents?.(events);
    for (const event of events) {
      if (event.type !== "native") continue;
      const type = asStr(get(event.payload, "type")) ?? "";
      if (type === "response.output_item.done") {
        const item = get(event.payload, "item");
        const data = sseData(frame);
        const bytes = data === undefined ? undefined : jsonValueBytes(data, ["item"]);
        // An item not read byte for byte is not kept; the terminal's own output is then answered as it came.
        if (!isObject(item) || bytes === undefined) continue;
        const index = outputIndex(get(event.payload, "output_index")) ?? nextIndex;
        nextIndex = Math.max(nextIndex, index + 1);
        const before = done.get(index);
        if (before !== undefined) doneWeight -= keptWeight(before.item, before.bytes.length);
        done.set(index, { item, bytes });
        doneWeight += keptWeight(item, bytes.length);
        const over = weighed();
        if (over !== null) return over;
        continue;
      }
      if (!TERMINAL.has(type)) continue;
      const response = get(event.payload, "response");
      const data = sseData(frame);
      const bytes = data === undefined ? undefined : jsonValueBytes(data, ["response"]);
      if (response === undefined || bytes === undefined) return failed("answer_defect", "invalid_upstream_stream", "the terminal event carries no response object", false);
      const filled = backfilled(response, bytes, done);
      const kept = filled ?? { response, bytes };
      terminal = { response: kept.response, bytes: kept.bytes, weight: keptWeight(kept.response, kept.bytes.length) };
      // The items are in the terminal's bytes now, or not wanted: weighed once, there.
      done.clear();
      doneWeight = 0;
      return weighed();
    }
    return null;
  };
  for (;;) {
    for (let frame = frames.nextFrame(); frame !== undefined; frame = frames.nextFrame()) {
      let events: CanonicalEvent[];
      try {
        events = decoder.pushFrame(frame);
      } catch (error) {
        if (error instanceof ProtocolError && error.detail.kind === "provider") {
          // The upstream's error event, handed on for the dispatch rules to classify (as `primeStream`).
          upstream.cancel();
          forget();
          return { kind: "uncommitted", class: null, event: error.detail.body, code: "upstream_error", why: error.message, received, upstreamMayStillWork: false };
        }
        return failed("answer_defect", "invalid_upstream_stream", String((error as Error).message ?? error), true);
      }
      const ended = take(events, frame);
      if (ended !== null) return ended;
    }
    if (answer > answerBefore || (frames.length > partialBefore && partialHasAnswerProgress(frames))) {
      progressAt = clock();
    }
    answerBefore = answer;
    partialBefore = frames.length;
    if (frames.length > frameLimit) return overLimit("upstream_frame_limit", frameLimit, `a frame passed its limit of ${frameLimit} bytes`);
    const over = weighed();
    if (over !== null) return over;
    const code = received === 0 ? "upstream_stream_empty" : "upstream_stream_incomplete";
    // Rule 2: once the final event is in, a client that leaves no longer ends the read; the rest is then
    // read only while the Worker still runs (relay.ts). A client still there is watched after the final
    // event too, so that its leaving during the wait starts that bound at once (the wait begins again).
    const final = terminal !== null;
    const draining = final && input.presence.at !== null;
    const until = draining ? Math.min(input.deadline, input.presence.at! + input.drainMs) : input.deadline;
    const silenceLeft = Math.max(0, progressAt + input.silenceMs - clock());
    const next = await upstream.next(until, silenceLeft, !draining);
    if (next.kind === "left" && final) continue;
    if (next.kind === "left") {
      upstream.cancel();
      forget();
      return { kind: "left", received };
    }
    if (next.kind === "chunk") {
      received += next.bytes.length;
      frames.push(next.bytes);
      const weighedChunk = weighed();
      if (weighedChunk !== null) return weighedChunk;
      continue;
    }
    if (next.kind === "eof") {
      // The bytes after the last complete frame are decoded at the end of the stream together with what the
      // decoder's `finish` dispatches, and taken as one frame, as `primeStream` and `relayStream` (relay.ts)
      // decode a tail: a frame whose blank line ends in a lone CR stays there (the framer and the decoder
      // wait for an LF after that CR) and only `finish` dispatches it.
      try {
        const events: CanonicalEvent[] = frames.isEmpty() ? [] : decoder.push(frames.rest());
        events.push(...decoder.finish());
        const ended = take(events, frames.rest());
        if (ended !== null) return ended;
      } catch (error) {
        if (error instanceof ProtocolError && error.detail.kind === "provider") {
          forget();
          return { kind: "uncommitted", class: null, event: error.detail.body, code: "upstream_error", why: error.message, received, upstreamMayStillWork: false };
        }
        if (terminal !== null) return failed("answer_defect", "invalid_upstream_stream", String((error as Error).message ?? error), false);
        return failed("transport", code, "the upstream ended the stream before its terminal event", false);
      }
      const done = terminal as { readonly response: Json; readonly bytes: Uint8Array } | null;
      if (done === null) return failed("transport", code, "the upstream ended the stream before its terminal event", false);
      forget();
      return { kind: "completed", response: done.response, bytes: done.bytes, received };
    }
    if (next.kind === "broken") return failed("transport", code, "the upstream connection broke before the stream ended", true);
    const why =
      next.kind === "silence"
        ? "the upstream was silent past its limit before the stream ended"
        : draining && until < input.deadline
          ? "the client left after the final event, and the upstream did not end while the Worker could still read"
          : "the request deadline passed before the stream ended";
    const timedOut = failed("timeout", code, why, true);
    // Gray's own request deadline ended the read after bytes came: Gray's limit, not the provider's (`primeStream`).
    return next.kind === "deadline" && received > 0 ? { ...timedOut, cutByDeadline: true } : timedOut;
  }
}
