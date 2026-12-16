/**
 * An Amazon Bedrock route's answer as a Responses answer (the Bedrock design adjustments, section 3): the Converse JSON
 * of a buffered request, and the ConverseStream event stream of a streamed one, turned into the bytes a Responses route
 * answers with. Everything above (the trust gate, the usage parse, the relay, the settlement) reads those bytes as it
 * reads any Responses route's.
 *
 * What this module decides, and why:
 *
 * - It owns no cancel (F3). The stream is a transform under the relay: it never sees the client and never stops its
 *   source. A client that leaves is the relay's (relay.ts, the read-on window after the client left): the relay keeps
 *   reading these bytes, settles the final usage when `metadata` arrives in that window, and the produced part when it
 *   does not; the relay alone cancels the upstream at the end. A source the relay cancels is cancelled through
 *   `pipeThrough`, which is the relay's cancel, not this module's.
 * - Reasoning counts (F15). A `reasoningContent` delta becomes a Responses reasoning item with `response.reasoning_text`
 *   deltas, which @gray/protocol's decoder reads as `reasoning_delta`: produced output and liveness after the client
 *   left. It never fails the stream and is never dropped. The catalog declares no reasoning until a model is verified.
 * - Usage is billed by its parts only (F19): `inputTokens` and `outputTokens` become the Responses counters, and
 *   `total_tokens` is their sum. Bedrock's `totalTokens` is only compared (`onNote`, `bedrock_usage_total_mismatch`).
 *   Caching is off, so cache counters above zero fail the answer, as does a `serviceTier` other than `default` or a
 *   `performanceConfig` latency other than `standard`: those are other prices (`billing_usage_invalid`).
 * - Every stop reason of the API's nine maps by the finish-reason table of docs/design/cross-protocol-translation.md:
 *   `end_turn`, `stop_sequence` and `tool_use` complete; `max_tokens` and `model_context_window_exceeded` are incomplete
 *   (`max_output_tokens`); `content_filtered` and `guardrail_intervened` are incomplete (`content_filter`);
 *   `malformed_model_output` and `malformed_tool_use` are the table's error row, which Responses writes as completed.
 *   A stop reason not among the nine fails the answer, which is then not charged (F16).
 * - A `toolResult`, `citation` or `image` delta, or any delta or block member this code does not know, fails the
 *   answer rather than being dropped (F16).
 * - An exception message (`:message-type` exception or error), a frame past the answer limit, a corrupt frame, a
 *   stream that ends before its `metadata` frame, or bytes after it fail the stream: the transform errors, the relay
 *   reads a broken upstream, and nothing is charged. `onRefused` names the reason for the attempt's log.
 */
import { parsePlain } from "@gray/json";
import { EventFramer, FrameError, type EventMessage } from "./bedrock-frames.ts";

/** Why an answer failed: the code goes to the attempt's log, never to the client, which gets the relay's own error. */
export class BedrockAnswerError extends Error {
  override readonly name = "BedrockAnswerError";
  readonly code: BedrockAnswerCode;

  constructor(code: BedrockAnswerCode, message: string) {
    super(message);
    this.code = code;
  }
}

export type BedrockAnswerCode =
  | "bedrock_frame_too_large"
  | "bedrock_frame_invalid"
  | "bedrock_stream_exception"
  | "bedrock_stream_invalid"
  | "bedrock_stream_truncated"
  | "bedrock_stop_reason_unknown"
  | "bedrock_content_unsupported"
  | "billing_usage_invalid";

/** What an answer needs that the Converse answer does not say. */
export interface AnswerContext {
  /** The model the client asked for, which the Responses answer names. */
  readonly model: string;
  /** The Responses answer's id (`resp_...`). */
  readonly responseId: string;
  /** Seconds since the epoch, the answer's `created_at`. */
  readonly createdAt: number;
  /** A note for the attempt's log (`bedrock_usage_total_mismatch`); never content. */
  readonly onNote?: (event: Readonly<Record<string, string | number>>) => void;
}

type Obj = Record<string, unknown>;

function isObj(value: unknown): value is Obj {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function invalid(message: string): BedrockAnswerError {
  return new BedrockAnswerError("bedrock_stream_invalid", message);
}

/** The Responses ending of a Converse stop reason: completed, or incomplete with its reason. */
type Ending = { readonly status: "completed" } | { readonly status: "incomplete"; readonly reason: "max_output_tokens" | "content_filter" };

const STOP_REASONS: Readonly<Record<string, Ending>> = {
  end_turn: { status: "completed" },
  stop_sequence: { status: "completed" },
  tool_use: { status: "completed" },
  max_tokens: { status: "incomplete", reason: "max_output_tokens" },
  model_context_window_exceeded: { status: "incomplete", reason: "max_output_tokens" },
  content_filtered: { status: "incomplete", reason: "content_filter" },
  guardrail_intervened: { status: "incomplete", reason: "content_filter" },
  malformed_model_output: { status: "completed" },
  malformed_tool_use: { status: "completed" },
};

/** The ending a stop reason maps to; a value outside the API's nine fails the answer (F16). */
export function endingOf(stopReason: unknown): Ending {
  if (typeof stopReason !== "string" || !Object.hasOwn(STOP_REASONS, stopReason)) {
    throw new BedrockAnswerError("bedrock_stop_reason_unknown", `the answer's stopReason ${typeof stopReason === "string" ? JSON.stringify(stopReason.slice(0, 64)) : "is missing"} is none of the nine Bedrock documents`);
  }
  return STOP_REASONS[stopReason]!;
}

function count(value: unknown, name: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw new BedrockAnswerError("billing_usage_invalid", `usage.${name} is not a non-negative integer`);
  return value;
}

/**
 * The Responses usage of a Converse answer (`usage`, plus its `serviceTier` and `performanceConfig`), billed by parts.
 * Throws `billing_usage_invalid` for counters that are not counts, cache counters above zero (caching is off), or a
 * tier or latency that is not the default price.
 */
export function usageOf(answer: Obj, context: AnswerContext): Obj {
  const usage = answer.usage;
  if (!isObj(usage)) throw new BedrockAnswerError("billing_usage_invalid", "the answer has no usage");
  const input = count(usage.inputTokens, "inputTokens");
  const output = count(usage.outputTokens, "outputTokens");
  for (const name of ["cacheReadInputTokens", "cacheWriteInputTokens"]) {
    // Gray never asks Bedrock to cache until the joint test measures what `inputTokens` holds then (F19).
    if (usage[name] !== undefined && usage[name] !== null && count(usage[name], name) > 0) throw new BedrockAnswerError("billing_usage_invalid", `usage.${name} is above zero, but Gray does not cache on Bedrock`);
  }
  if (usage.totalTokens !== undefined && usage.totalTokens !== null) {
    // Reconciliation only: the bill is the parts' (F19).
    const total = count(usage.totalTokens, "totalTokens");
    if (total !== input + output) context.onNote?.({ event: "bedrock_usage_total_mismatch", input_tokens: input, output_tokens: output, total_tokens: total });
  }
  const tier = answer.serviceTier;
  if (tier !== undefined && tier !== null && !(isObj(tier) && tier.type === "default")) throw new BedrockAnswerError("billing_usage_invalid", "the answer's serviceTier is not the default tier");
  const performance = answer.performanceConfig;
  if (performance !== undefined && performance !== null && !(isObj(performance) && performance.latency === "standard")) throw new BedrockAnswerError("billing_usage_invalid", "the answer's performanceConfig is not standard latency");
  return { input_tokens: input, input_tokens_details: { cached_tokens: 0 }, output_tokens: output, output_tokens_details: { reasoning_tokens: 0 }, total_tokens: input + output };
}

function responseBase(context: AnswerContext): Obj {
  return { id: context.responseId, object: "response", created_at: context.createdAt, model: context.model };
}

function finished(context: AnswerContext, ending: Ending, output: Obj[], usage: Obj): Obj {
  return {
    ...responseBase(context),
    status: ending.status,
    ...(ending.status === "incomplete" ? { incomplete_details: { reason: ending.reason } } : {}),
    output,
    usage,
  };
}

function textOf(value: unknown, what: string): string {
  if (typeof value !== "string") throw invalid(`${what} is not a string`);
  return value;
}

/** A tool call's arguments as Responses carries them: JSON text, `{}` for none. */
function argumentsText(input: unknown): string {
  if (input === undefined || input === null) return "{}";
  if (!isObj(input)) throw invalid("a toolUse input is not an object");
  return JSON.stringify(input);
}

/**
 * A buffered request's answer: the Converse JSON `body` as the Responses JSON answer's bytes. Throws BedrockAnswerError.
 */
export function converseAnswer(body: Uint8Array, context: AnswerContext): Uint8Array {
  let answer: unknown;
  try {
    answer = parsePlain(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(body));
  } catch {
    throw invalid("the Converse answer is not UTF-8 JSON");
  }
  if (!isObj(answer)) throw invalid("the Converse answer is not an object");
  const message = isObj(answer.output) ? answer.output.message : undefined;
  if (!isObj(message) || message.role !== "assistant" || !Array.isArray(message.content)) throw invalid("the Converse answer has no assistant message");
  const ending = endingOf(answer.stopReason);
  const usage = usageOf(answer, context);
  const output: Obj[] = [];
  const id = (prefix: string) => `${prefix}_${context.responseId.slice("resp_".length)}_${output.length}`;
  for (const block of message.content) {
    if (!isObj(block)) throw invalid("a content block is not an object");
    const keys = Object.keys(block);
    if (keys.length !== 1) throw new BedrockAnswerError("bedrock_content_unsupported", "a content block has more or less than one member");
    const key = keys[0]!;
    if (key === "text") {
      output.push({ type: "message", id: id("msg"), status: "completed", role: "assistant", content: [{ type: "output_text", text: textOf(block.text, "a text block"), annotations: [] }] });
    } else if (key === "toolUse") {
      const use = block.toolUse;
      if (!isObj(use)) throw invalid("a toolUse block is not an object");
      output.push({ type: "function_call", id: id("fc"), status: "completed", call_id: textOf(use.toolUseId, "toolUseId"), name: textOf(use.name, "a tool name"), arguments: argumentsText(use.input) });
    } else if (key === "reasoningContent") {
      const reasoning = block.reasoningContent;
      if (!isObj(reasoning)) throw invalid("a reasoningContent block is not an object");
      if (isObj(reasoning.reasoningText)) {
        output.push({ type: "reasoning", id: id("rs"), summary: [], content: [{ type: "reasoning_text", text: textOf(reasoning.reasoningText.text, "reasoning text") }] });
      } else if (typeof reasoning.redactedContent === "string") {
        output.push({ type: "reasoning", id: id("rs"), summary: [], encrypted_content: reasoning.redactedContent });
      } else {
        throw new BedrockAnswerError("bedrock_content_unsupported", "a reasoningContent block has neither reasoningText nor redactedContent");
      }
    } else {
      // toolResult, image, document, citationsContent and anything newer: not an answer Gray passes on (F16).
      throw new BedrockAnswerError("bedrock_content_unsupported", `a content block of kind ${JSON.stringify(key.slice(0, 64))} is not one Gray passes on`);
    }
  }
  return new TextEncoder().encode(JSON.stringify(finished(context, ending, output, usage)));
}

interface Block {
  readonly kind: "message" | "reasoning" | "function_call";
  readonly outputIndex: number;
  readonly id: string;
  text: string;
  readonly callId?: string;
  readonly name?: string;
  redacted?: string;
  done: boolean;
}

/**
 * The ConverseStream events of one answer as Responses stream events. `push` takes one decoded message and returns the
 * SSE bytes it makes; `end` checks the stream ended whole. Each throws BedrockAnswerError, after which it takes nothing.
 */
export class ConverseStreamConverter {
  readonly #context: AnswerContext;
  readonly #encoder = new TextEncoder();
  readonly #blocks = new Map<number, Block>();
  readonly #output: Obj[] = [];
  #sequence = 0;
  #started = false;
  #ending: Ending | null = null;
  #terminal = false;

  constructor(context: AnswerContext) {
    this.#context = context;
  }

  /** Whether the terminal event went out: the stream is whole once its source ends now. */
  get terminal(): boolean {
    return this.#terminal;
  }

  #event(type: string, fields: Obj): Uint8Array {
    const payload = { type, sequence_number: this.#sequence, ...fields };
    this.#sequence += 1;
    return this.#encoder.encode(`event: ${type}\ndata: ${JSON.stringify(payload)}\n\n`);
  }

  push(message: EventMessage): Uint8Array[] {
    const kind = message.headers.get(":message-type");
    if (kind === "exception" || kind === "error") {
      const type = message.headers.get(":exception-type") ?? message.headers.get(":error-code") ?? "unknown";
      throw new BedrockAnswerError("bedrock_stream_exception", `the stream ended with ${kind} ${JSON.stringify(type.slice(0, 64))}`);
    }
    if (kind !== "event") throw invalid(`a message of type ${JSON.stringify(String(kind).slice(0, 32))}`);
    if (this.#terminal) throw invalid("an event after the metadata event");
    const event = message.headers.get(":event-type");
    let payload: unknown;
    try {
      payload = parsePlain(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(message.body));
    } catch {
      throw invalid(`the ${String(event)} event's payload is not UTF-8 JSON`);
    }
    if (!isObj(payload)) throw invalid(`the ${String(event)} event's payload is not an object`);
    if (event !== "messageStart" && !this.#started) throw invalid(`${String(event)} before messageStart`);
    switch (event) {
      case "messageStart":
        if (this.#started) throw invalid("a second messageStart");
        if (payload.role !== "assistant") throw invalid("messageStart names no assistant");
        this.#started = true;
        return [
          this.#event("response.created", { response: { ...responseBase(this.#context), status: "in_progress", output: [] } }),
          this.#event("response.in_progress", { response: { ...responseBase(this.#context), status: "in_progress", output: [] } }),
        ];
      case "contentBlockStart":
        return this.#start(payload);
      case "contentBlockDelta":
        return this.#delta(payload);
      case "contentBlockStop":
        return this.#stop(payload);
      case "messageStop":
        if (this.#ending !== null) throw invalid("a second messageStop");
        if ([...this.#blocks.values()].some((block) => !block.done)) throw invalid("messageStop before every content block stopped");
        this.#ending = endingOf(payload.stopReason);
        return [];
      case "metadata": {
        if (this.#ending === null) throw invalid("metadata before messageStop");
        const usage = usageOf(payload, this.#context);
        this.#terminal = true;
        const type = this.#ending.status === "completed" ? "response.completed" : "response.incomplete";
        return [this.#event(type, { response: finished(this.#context, this.#ending, this.#output, usage) })];
      }
      default:
        throw invalid(`an event of type ${JSON.stringify(String(event).slice(0, 64))}`);
    }
  }

  /** The stream's source ended: whole only after its metadata event. */
  end(): void {
    if (!this.#terminal) {
      throw new BedrockAnswerError("bedrock_stream_truncated", this.#ending === null ? "the stream ended before messageStop" : "the stream ended before its metadata event (no usage)");
    }
  }

  #index(payload: Obj): number {
    const index = payload.contentBlockIndex;
    if (typeof index !== "number" || !Number.isSafeInteger(index) || index < 0) throw invalid("a content block event has no contentBlockIndex");
    if (this.#ending !== null) throw invalid("a content block event after messageStop");
    return index;
  }

  #open(index: number, kind: Block["kind"], extra: { callId?: string; name?: string } = {}): Uint8Array[] {
    if (this.#blocks.has(index)) throw invalid(`content block ${index} opened twice`);
    // Blocks take output indexes in the order they open, one each.
    const outputIndex = this.#blocks.size;
    const prefix = kind === "message" ? "msg" : kind === "reasoning" ? "rs" : "fc";
    const block: Block = { kind, outputIndex, id: `${prefix}_${this.#context.responseId.slice("resp_".length)}_${outputIndex}`, text: "", done: false, ...extra };
    this.#blocks.set(index, block);
    if (kind === "message") {
      return [
        this.#event("response.output_item.added", { output_index: outputIndex, item: { type: "message", id: block.id, status: "in_progress", role: "assistant", content: [] } }),
        this.#event("response.content_part.added", { item_id: block.id, output_index: outputIndex, content_index: 0, part: { type: "output_text", text: "", annotations: [] } }),
      ];
    }
    if (kind === "reasoning") {
      return [this.#event("response.output_item.added", { output_index: outputIndex, item: { type: "reasoning", id: block.id, summary: [] } })];
    }
    return [this.#event("response.output_item.added", { output_index: outputIndex, item: { type: "function_call", id: block.id, status: "in_progress", call_id: block.callId, name: block.name, arguments: "" } })];
  }

  #start(payload: Obj): Uint8Array[] {
    const index = this.#index(payload);
    const start = payload.start;
    if (!isObj(start) || Object.keys(start).length !== 1 || !isObj(start.toolUse)) {
      throw new BedrockAnswerError("bedrock_content_unsupported", "a content block starts as something other than a toolUse");
    }
    return this.#open(index, "function_call", { callId: textOf(start.toolUse.toolUseId, "toolUseId"), name: textOf(start.toolUse.name, "a tool name") });
  }

  #delta(payload: Obj): Uint8Array[] {
    const index = this.#index(payload);
    const delta = payload.delta;
    if (!isObj(delta) || Object.keys(delta).length !== 1) throw new BedrockAnswerError("bedrock_content_unsupported", "a delta has more or less than one member");
    const key = Object.keys(delta)[0]!;
    const out: Uint8Array[] = [];
    let block = this.#blocks.get(index);
    if (block?.done === true) throw invalid(`a delta of content block ${index} after its stop`);
    if (key === "text") {
      if (block === undefined) {
        out.push(...this.#open(index, "message"));
        block = this.#blocks.get(index)!;
      }
      if (block.kind !== "message") throw invalid(`a text delta in a ${block.kind} block`);
      const text = textOf(delta.text, "a text delta");
      block.text += text;
      out.push(this.#event("response.output_text.delta", { item_id: block.id, output_index: block.outputIndex, content_index: 0, delta: text }));
      return out;
    }
    if (key === "toolUse") {
      if (block === undefined || block.kind !== "function_call") throw invalid("a toolUse delta outside a toolUse block");
      const use = delta.toolUse;
      if (!isObj(use)) throw invalid("a toolUse delta is not an object");
      const args = textOf(use.input, "a toolUse delta's input");
      block.text += args;
      out.push(this.#event("response.function_call_arguments.delta", { item_id: block.id, output_index: block.outputIndex, delta: args }));
      return out;
    }
    if (key === "reasoningContent") {
      // F15: reasoning is produced output, counted and kept alive, never a failure and never dropped.
      if (block === undefined) {
        out.push(...this.#open(index, "reasoning"));
        block = this.#blocks.get(index)!;
      }
      if (block.kind !== "reasoning") throw invalid(`a reasoning delta in a ${block.kind} block`);
      const reasoning = delta.reasoningContent;
      if (!isObj(reasoning) || Object.keys(reasoning).length !== 1) throw new BedrockAnswerError("bedrock_content_unsupported", "a reasoning delta has more or less than one member");
      if (typeof reasoning.text === "string") {
        block.text += reasoning.text;
        out.push(this.#event("response.reasoning_text.delta", { item_id: block.id, output_index: block.outputIndex, content_index: 0, delta: reasoning.text }));
      } else if (typeof reasoning.redactedContent === "string") {
        // Opaque reasoning: carried as the item's encrypted content when it is done, which counts toward liveness then.
        block.redacted = (block.redacted ?? "") + reasoning.redactedContent;
      } else if (typeof reasoning.signature !== "string") {
        throw new BedrockAnswerError("bedrock_content_unsupported", "a reasoning delta is neither text, a signature nor redacted content");
      }
      // A signature verifies the reasoning to Bedrock on a later turn, which a Responses client cannot send back.
      return out;
    }
    // toolResult, citation, image and anything newer (F16): failed, never dropped.
    throw new BedrockAnswerError("bedrock_content_unsupported", `a delta of kind ${JSON.stringify(key.slice(0, 64))} is not one Gray passes on`);
  }

  #stop(payload: Obj): Uint8Array[] {
    const index = this.#index(payload);
    const block = this.#blocks.get(index);
    if (block === undefined || block.done) throw invalid(`content block ${index} stopped without being open`);
    block.done = true;
    let item: Obj;
    const out: Uint8Array[] = [];
    if (block.kind === "message") {
      out.push(this.#event("response.output_text.done", { item_id: block.id, output_index: block.outputIndex, content_index: 0, text: block.text }));
      out.push(this.#event("response.content_part.done", { item_id: block.id, output_index: block.outputIndex, content_index: 0, part: { type: "output_text", text: block.text, annotations: [] } }));
      item = { type: "message", id: block.id, status: "completed", role: "assistant", content: [{ type: "output_text", text: block.text, annotations: [] }] };
    } else if (block.kind === "reasoning") {
      if (block.text !== "") out.push(this.#event("response.reasoning_text.done", { item_id: block.id, output_index: block.outputIndex, content_index: 0, text: block.text }));
      item = {
        type: "reasoning",
        id: block.id,
        summary: [],
        ...(block.text === "" ? {} : { content: [{ type: "reasoning_text", text: block.text }] }),
        ...(block.redacted === undefined ? {} : { encrypted_content: block.redacted }),
      };
    } else {
      const args = block.text === "" ? "{}" : block.text;
      out.push(this.#event("response.function_call_arguments.done", { item_id: block.id, output_index: block.outputIndex, arguments: args }));
      item = { type: "function_call", id: block.id, status: "completed", call_id: block.callId, name: block.name, arguments: args };
    }
    out.push(this.#event("response.output_item.done", { output_index: block.outputIndex, item }));
    this.#output[block.outputIndex] = item;
    return out;
  }
}

/**
 * A streamed request's answer: the ConverseStream body `source` as a Responses event stream. A transform only (see the
 * file comment): the relay reads it and cancels it; it takes no signal and stops nothing of its own accord. A failure
 * errors the stream, and `onRefused` names it.
 */
export function converseStreamAnswer(
  source: ReadableStream<Uint8Array>,
  context: AnswerContext & { readonly maxFrameBytes: number; readonly onRefused?: (code: BedrockAnswerCode, message: string) => void },
): ReadableStream<Uint8Array> {
  const framer = new EventFramer(context.maxFrameBytes);
  const converter = new ConverseStreamConverter(context);
  const refuse = (error: unknown): never => {
    const failure =
      error instanceof BedrockAnswerError ? error : error instanceof FrameError ? new BedrockAnswerError(error.code, error.message) : new BedrockAnswerError("bedrock_stream_invalid", String(error));
    context.onRefused?.(failure.code, failure.message);
    throw failure;
  };
  return source.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        try {
          for (const message of framer.push(chunk)) for (const bytes of converter.push(message)) controller.enqueue(bytes);
        } catch (error) {
          refuse(error);
        }
      },
      flush() {
        try {
          if (framer.buffered > 0) throw new BedrockAnswerError("bedrock_stream_truncated", `the stream ended inside a frame (${framer.buffered} bytes)`);
          converter.end();
        } catch (error) {
          refuse(error);
        }
      },
    }),
  );
}

/**
 * A buffered request's answer: the Converse JSON body `source`, gathered up to `maxBytes` (the request's answer limit),
 * as the Responses JSON answer, which goes out when the source ends. A transform only, as `converseStreamAnswer`.
 */
export function converseJsonAnswer(
  source: ReadableStream<Uint8Array>,
  context: AnswerContext & { readonly maxBytes: number; readonly onRefused?: (code: BedrockAnswerCode, message: string) => void },
): ReadableStream<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  const refuse = (error: unknown): never => {
    const failure = error instanceof BedrockAnswerError ? error : new BedrockAnswerError("bedrock_stream_invalid", String(error));
    context.onRefused?.(failure.code, failure.message);
    throw failure;
  };
  return source.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk) {
        size += chunk.length;
        if (size > context.maxBytes) refuse(new BedrockAnswerError("bedrock_frame_too_large", `the Converse answer passed the answer limit of ${context.maxBytes} bytes`));
        chunks.push(chunk);
      },
      flush(controller) {
        const body = new Uint8Array(size);
        let at = 0;
        for (const chunk of chunks) {
          body.set(chunk, at);
          at += chunk.length;
        }
        try {
          controller.enqueue(converseAnswer(body, context));
        } catch (error) {
          refuse(error);
        }
      },
    }),
  );
}


/** The error types Bedrock names in `x-amzn-ErrorType`, and the answer the classifier reads. The body is not read. */
const BEDROCK_ERRORS: Readonly<Record<string, { readonly status: number; readonly type: string; readonly code: string }>> = {
  // 429: the (endpoint, model) cools down, as every route's 429 does; nothing else of the account is touched.
  ThrottlingException: { status: 429, type: "rate_limit_error", code: "rate_limit_exceeded" },
  ServiceQuotaExceededException: { status: 429, type: "rate_limit_error", code: "rate_limit_exceeded" },
  // Bedrock answers 429 for a model still loading. It is no rate limit: as a 503 it is the upstream's failure, which
  // the attempt's failover retries within the request's attempt cap, and it does not lower the route's rank (F17).
  ModelNotReadyException: { status: 503, type: "server_error", code: "model_not_ready" },
  // 424 and 408: the model failed or timed out. An upstream failure, not charged, never the client's error (F17).
  ModelErrorException: { status: 502, type: "server_error", code: "upstream_model_error" },
  ModelStreamErrorException: { status: 502, type: "server_error", code: "upstream_model_error" },
  ModelTimeoutException: { status: 504, type: "server_error", code: "upstream_timeout" },
  // 401 and 403: the key. They carry the supplier error contract's `credential_refused` (docs/supplier-error-codes.md),
  // which rests the whole endpoint (@gray/errors `contractCause`, cause `auth`) and alerts, as F17 asks.
  AccessDeniedException: { status: 403, type: "permission_error", code: "credential_refused" },
  UnrecognizedClientException: { status: 401, type: "authentication_error", code: "credential_refused" },
  ExpiredTokenException: { status: 401, type: "authentication_error", code: "credential_refused" },
  ValidationException: { status: 400, type: "invalid_request_error", code: "invalid_request" },
  ResourceNotFoundException: { status: 404, type: "not_found_error", code: "model_not_found" },
  InternalServerException: { status: 500, type: "server_error", code: "server_error" },
  ServiceUnavailableException: { status: 503, type: "server_error", code: "server_error" },
};

/** The error type an `x-amzn-ErrorType` value names: the part before its first `:` (Bedrock appends a namespace URL). */
export function bedrockErrorType(value: string | null): string | null {
  if (value === null) return null;
  const name = value.split(":")[0]!.trim();
  return /^[A-Za-z]{1,64}$/.test(name) ? name : null;
}

/**
 * A non-2xx Bedrock answer as a Responses error answer, by its `x-amzn-ErrorType` header (F17). The provider's message
 * is not passed on: an AWS message can name the supplier's account or profile, which a receipt and a client never see.
 */
export function bedrockErrorResponse(response: Response): Response {
  const type = bedrockErrorType(response.headers.get("x-amzn-errortype"));
  void response.body?.cancel().catch(() => {});
  const known = type === null ? undefined : Object.hasOwn(BEDROCK_ERRORS, type) ? BEDROCK_ERRORS[type] : undefined;
  const status = known?.status ?? (response.status >= 400 && response.status <= 599 ? response.status : 502);
  const body = {
    error: {
      message: `Amazon Bedrock returned ${type ?? "an error"} (HTTP ${response.status}).`,
      type: known?.type ?? (status >= 500 ? "server_error" : "invalid_request_error"),
      code: known?.code ?? null,
    },
  };
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}
