/**
 * Whether an answer shows the model's reasoning, in the vendor's own fields: its text, an opaque form of it (a
 * signature, encrypted content), or a count in the usage. The one place these fields are read for that question, of a
 * whole answer (`reasoningEvidence`) and of a streamed one (`ReasoningWatch`), by the same rules.
 */
import { asArray, asStr, get, type Json } from "@gray/json";
import type { CanonicalEvent, Protocol } from "./types.ts";
import { gateReasoningTokens } from "./usage.ts";

/** What one answer shows of the model's reasoning, in the vendor's own fields. */
export interface ReasoningEvidence {
  readonly reported: boolean;
  /** The count the answer gives; null when it gives none. */
  readonly tokens: number | null;
  readonly visibleChars: number;
}

const filled = (v: Json | undefined): boolean => (typeof v === "string" ? v !== "" : (asArray(v)?.length ?? 0) > 0);
const textOf = (parts: Json | undefined): number => (typeof parts === "string" ? parts.length : (asArray(parts) ?? []).reduce((n: number, p) => n + (asStr(get(p, "text"))?.length ?? 0), 0));

const CHAT_FIELDS = ["reasoning_content", "reasoning", "reasoning_details"];
/** A Chat message, or a delta of one. */
const chatShows = (message: Json | undefined): boolean => CHAT_FIELDS.some((k) => filled(get(message, k)));
/** An output item of Responses; one that is empty shows nothing. */
const itemShows = (item: Json | undefined): boolean => get(item, "type") === "reasoning" && ["summary", "content", "encrypted_content"].some((k) => filled(get(item, k)));
/** A content block of Messages. */
const blockShows = (block: Json | undefined): boolean => {
  const type = get(block, "type");
  if (type === "thinking") return filled(get(block, "thinking")) || filled(get(block, "signature"));
  return type === "redacted_thinking" && filled(get(block, "data"));
};
const candidateParts = (answer: Json): readonly Json[] => asArray(get(get(asArray(get(answer, "candidates"))?.[0], "content"), "parts")) ?? [];
const partShows = (part: Json): boolean => get(part, "thought") === true && filled(get(part, "text"));

export function reasoningEvidence(protocol: Protocol, answer: Json): ReasoningEvidence {
  const usage = get(answer, protocol === "gemini" ? "usageMetadata" : "usage");
  const count = usage === undefined ? undefined : gateReasoningTokens(protocol, usage);
  const tokens = count === undefined || count > BigInt(Number.MAX_SAFE_INTEGER) ? null : Number(count);
  let shown = false;
  let visibleChars = 0;
  if (protocol === "open_ai_chat") {
    const message = get(asArray(get(answer, "choices"))?.[0], "message");
    shown = chatShows(message);
    visibleChars = textOf(get(message, "content"));
  } else if (protocol === "open_ai_responses") {
    for (const item of asArray(get(answer, "output")) ?? []) {
      shown ||= itemShows(item);
      if (get(item, "type") === "message") visibleChars += textOf(get(item, "content"));
    }
  } else if (protocol === "anthropic_messages") {
    for (const block of asArray(get(answer, "content")) ?? []) {
      shown ||= blockShows(block);
      if (get(block, "type") === "text") visibleChars += asStr(get(block, "text"))?.length ?? 0;
    }
  } else if (protocol === "gemini") {
    for (const part of candidateParts(answer)) {
      shown ||= partShows(part);
      if (get(part, "thought") !== true) visibleChars += asStr(get(part, "text"))?.length ?? 0;
    }
  }
  return { reported: shown || (tokens ?? 0) > 0, tokens, visibleChars };
}

/** Whether one frame's native payload shows reasoning its vendor streams outside the text deltas, or in them. */
function frameShows(protocol: Protocol, payload: Json): boolean {
  switch (protocol) {
    case "open_ai_chat":
      return chatShows(get(asArray(get(payload, "choices"))?.[0], "delta"));
    case "open_ai_responses": {
      const type = asStr(get(payload, "type"));
      if (type === "response.reasoning_text.delta" || type === "response.reasoning_summary_text.delta") return filled(get(payload, "delta"));
      if (type === "response.output_item.added" || type === "response.output_item.done") return itemShows(get(payload, "item"));
      return (type === "response.completed" || type === "response.incomplete") && (asArray(get(get(payload, "response"), "output")) ?? []).some(itemShows);
    }
    case "anthropic_messages": {
      const type = get(payload, "type");
      if (type === "content_block_start") return blockShows(get(payload, "content_block"));
      const delta = type === "content_block_delta" ? get(payload, "delta") : undefined;
      return (get(delta, "type") === "thinking_delta" && filled(get(delta, "thinking"))) || (get(delta, "type") === "signature_delta" && filled(get(delta, "signature")));
    }
    case "gemini":
      return candidateParts(payload).some(partShows);
    default:
      return false;
  }
}

/** Hears a stream's events in order: `shown` once a frame showed the model's reasoning. Its usage's count is read where the usage is. */
export class ReasoningWatch {
  shown = false;

  observe(events: readonly CanonicalEvent[]): void {
    if (!this.shown) this.shown = events.some((e) => e.type === "native" && frameShows(e.protocol, e.payload));
  }
}
