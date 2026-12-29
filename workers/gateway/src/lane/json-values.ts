import { isObject, type Json } from "@gray/json";
import { carriedJson } from "./carried-json.ts";

/**
 * Counts the values of a JSON text as its bytes arrive, without parsing it: every `,`, `:`, `[` and `{` outside a string.
 * Each value of a document but the first follows one of them, so the count is never below what a parse creates, and a key
 * counts as one more. The text need not be valid JSON; the parse that follows decides that.
 */
export class JsonValueCount {
  /** The count so far. */
  values = 0;
  private inString = false;
  /** The bytes read end in an odd run of backslashes inside a string: the next byte is escaped. */
  private escaped = false;

  /** Reads the next bytes of the text and returns the count so far. */
  push(chunk: Uint8Array): number {
    const end = chunk.length;
    let at = 0;
    while (at < end) {
      if (this.inString) {
        if (this.escaped) {
          this.escaped = false;
          at += 1;
          continue;
        }
        // Strings are most of a body's bytes: from quote to quote with the platform's search.
        const quote = chunk.indexOf(QUOTE, at);
        const stop = quote === -1 ? end : quote;
        let slashes = 0;
        while (stop - slashes > at && chunk[stop - slashes - 1] === BACKSLASH) slashes += 1;
        const odd = slashes % 2 === 1;
        if (quote === -1) {
          this.escaped = odd;
          return this.values;
        }
        if (!odd) this.inString = false;
        at = quote + 1;
        continue;
      }
      const byte = chunk[at] as number;
      at += 1;
      if (byte === QUOTE) this.inString = true;
      else if (byte === COMMA || byte === COLON || byte === OPEN_ARRAY || byte === OPEN_OBJECT) this.values += 1;
    }
    return this.values;
  }
}

const QUOTE = 0x22;
const BACKSLASH = 0x5c;
const COMMA = 0x2c;
const COLON = 0x3a;
const OPEN_ARRAY = 0x5b;
const OPEN_OBJECT = 0x7b;

const encoder = new TextEncoder();

/** The values of `text` read as JSON (`JsonValueCount`). */
function valuesOf(text: string): number {
  return new JsonValueCount().push(encoder.encode(text));
}

/**
 * How many trees at most one request holds at once of what it parses from a string or from its history: its own reading,
 * a continuation written out, a translation and the translation's replay.
 */
export const REQUEST_TREES = 4;

/**
 * The values the request path parses out of the strings of a parsed body, which the count over its bytes takes for one
 * value each: a tool call's `arguments` (@gray/protocol `requestArgumentValue`, and each translation), a tool result whose
 * text is an object or an array (the translation to Gemini), and the reasoning carriers an earlier translated turn left.
 * Counted once, for REQUEST_TREES, wherever such a string sits, before any of them is parsed. No string inside them is
 * parsed again.
 */
export function jsonTextValues(root: Json): number {
  let values = 0;
  const stack: Json[] = [root];
  while (stack.length > 0) {
    const node = stack.pop() as Json;
    if (typeof node !== "object" || node === null) continue;
    if (Array.isArray(node)) {
      for (const item of node) if (typeof item === "object" && item !== null) stack.push(item);
      continue;
    }
    values += resultValues(node);
    for (const [key, value] of Object.entries(node)) {
      if (typeof value !== "string") stack.push(value);
      else if (key === "arguments") values += valuesOf(value);
      else values += carrierValues(value, key.endsWith("id"));
    }
  }
  return values * REQUEST_TREES;
}

/**
 * The values of a tool result's text when it may read as an object or an array: of `tool_result`, a Chat `tool` message and every
 * Responses item that is a call's output. Its text is a string or its parts' strings joined, a refusal's among them.
 */
function resultValues(node: { readonly [key: string]: Json }): number {
  if (node.role !== "tool" && !(typeof node.type === "string" && (node.type === "tool_result" || node.type.endsWith("_output")))) return 0;
  let values = 0;
  for (const content of [node.content, node.output]) {
    const texts = typeof content === "string" ? [content] : Array.isArray(content) ? content.flatMap((part) => (typeof part === "string" ? [part] : isObject(part) ? Object.values(part).filter((text) => typeof text === "string") : [])) : [];
    if (texts.some((text) => /^[ \t\r\n]*[{[]/.test(text))) values += texts.reduce((sum, text) => sum + valuesOf(text), 0);
  }
  return values;
}

/** The values of the JSON the reasoning carriers of a string hold (`carriedJson`); `id` for a tool call id. */
function carrierValues(text: string, id: boolean): number {
  return carriedJson(text, id).reduce((sum, json) => sum + valuesOf(json), 0);
}
