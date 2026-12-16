/**
 * Conversation text of a body too large to parse whole (tier B and C, `parsed.whole === false`), counted while the
 * layout scan tokenizes it (A-28). Its UTF-8 bytes feed the same `floor(bytes / 7)` lower bound
 * (`tokensFromUtf8Bytes`, token-count.ts) that a whole body's visible input gets from `countCanonicalRequestInputTokens`,
 * so an early disconnect on a large OpenAI Chat or Responses stream bills the conversation's text instead of 0.
 *
 * What it counts, inside the protocol's conversation members (`conversationFields`) only:
 * - a conversation member whose value is a string (a Responses `input` or `instructions` string, an Anthropic
 *   `system` string);
 * - string values under `TEXT_KEYS`: message and part `text`, string `content`, tool-call `arguments`, tool `output`,
 *   Anthropic `thinking`.
 *
 * What it leaves out, so the count stays at or below what a whole parse counts: object keys, roles, types, ids, names,
 * image URLs, base64 payloads (`data`, `file_data`, `encrypted_content`, `inlineData`), and any counted-key string
 * that is a `data:` URL. Image tokens are not counted: `familyTokens` gives the most an image of a size can cost
 * (an image sent with `detail: "low"` costs less), so it cannot serve as a floor.
 *
 * Bytes are the decoded UTF-8 length of each string (`LayoutListener`'s `bytes`, escapes resolved), never its raw
 * JSON span: `"A"` is 1 byte, not 6. JSON reads the last of several equal keys, so a repeated key replaces what
 * the earlier one counted, at every depth. An object holding more than `MAX_COUNTED_KEYS` keys with counted text
 * makes the whole count 0 (`textBytes`), which bounds the scan's memory and errs toward the customer.
 */
import { TokenType } from "@streamparser/json";
import { conversationFields } from "./request.ts";
import { utf8Length } from "./text.ts";
import type { Protocol } from "./types.ts";
import type { LayoutListener } from "./upstream.ts";

/** Keys whose string values are conversation text a provider bills as input. */
export const CONVERSATION_TEXT_KEYS: ReadonlySet<string> = new Set(["text", "content", "arguments", "output", "thinking"]);

/** The most keys with counted text one object may hold before the count is given up (0). */
export const MAX_COUNTED_KEYS = 256;

interface Frame {
  readonly object: boolean;
  /** The object's current key: the member being read. */
  key: string | null;
  expectKey: boolean;
  /** Objects: counted bytes by key, the last of equal keys winning; only keys with text, or replaced ones. */
  readonly byKey: Map<string, bigint> | null;
  /** Arrays: counted bytes of the elements so far. */
  sum: bigint;
}

function isDataUrl(text: string): boolean {
  return text.length >= 5 && text.slice(0, 5).toLowerCase() === "data:";
}

export class ConversationTextScan {
  private readonly stack: Frame[] = [];
  private readonly fields: readonly string[];
  private total = 0n;
  private overflow = false;

  constructor(fields: readonly string[]) {
    this.fields = fields;
  }

  static of(protocol: Protocol): ConversationTextScan {
    return new ConversationTextScan(conversationFields(protocol));
  }

  /** The counted UTF-8 bytes of the body's conversation text, or 0 when an object held too many counted keys. */
  get textBytes(): bigint {
    return this.overflow ? 0n : this.total;
  }

  /** The layout scan's listener (`LayoutListener`): every token it reads, in order. */
  readonly listen: LayoutListener = (token, value, _offset, bytes) => {
    switch (token) {
      case TokenType.LEFT_BRACE:
      case TokenType.LEFT_BRACKET: {
        const object = token === TokenType.LEFT_BRACE;
        this.stack.push({ object, key: null, expectKey: object, byKey: object ? new Map() : null, sum: 0n });
        return;
      }
      case TokenType.RIGHT_BRACE:
      case TokenType.RIGHT_BRACKET: {
        const frame = this.stack.pop();
        if (frame === undefined) return;
        let value = frame.sum;
        if (frame.byKey !== null) for (const v of frame.byKey.values()) value += v;
        if (this.stack.length === 0) this.total = value;
        else this.assign(value);
        return;
      }
      case TokenType.COMMA: {
        const top = this.stack.at(-1);
        if (top !== undefined && top.object) top.expectKey = true;
        return;
      }
      case TokenType.STRING: {
        const top = this.stack.at(-1);
        if (top === undefined) return;
        if (top.object && top.expectKey) {
          top.key = value as string;
          top.expectKey = false;
          return;
        }
        const text = value as string;
        this.assign(this.counts(top) && !isDataUrl(text) ? BigInt(bytes ?? utf8Length(text)) : 0n);
        return;
      }
      case TokenType.NUMBER:
      case TokenType.TRUE:
      case TokenType.FALSE:
      case TokenType.NULL:
        if (this.stack.length > 0) this.assign(0n);
        return;
      default:
        return;
    }
  };

  /**
   * Whether a string value read now, in `top`, may be conversation text: a top-level member's own string, or a string
   * under `CONVERSATION_TEXT_KEYS`. Which top-level members count is decided once, where their totals land (`assign`).
   */
  private counts(top: Frame): boolean {
    if (this.stack.length === 1) return true;
    return top.object && top.key !== null && CONVERSATION_TEXT_KEYS.has(top.key);
  }

  /** A value of the top frame is complete and holds `value` counted bytes: the object's current key gets them, or the array adds them. */
  private assign(value: bigint): void {
    const top = this.stack.at(-1)!;
    if (top.byKey === null) {
      top.sum += value;
      return;
    }
    const key = top.key;
    if (key === null) return;
    // At the top level only the conversation members count; other members are read for their keys' sake only.
    const counted = this.stack.length === 1 && !this.fields.includes(key) ? 0n : value;
    if (counted === 0n && !top.byKey.has(key)) return;
    if (!top.byKey.has(key) && top.byKey.size >= MAX_COUNTED_KEYS) {
      this.overflow = true;
      return;
    }
    top.byKey.set(key, counted);
  }
}
