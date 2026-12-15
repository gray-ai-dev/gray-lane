/**
 * A streamed Responses answer whose terminal `response.output` comes empty after its items streamed
 * (`gray-lane-response-rewrites-v2` `fill_output`, @gray/lane response-rewrites.ts). ChatGPT's Codex backend can end a
 * stream whose items it sent in `response.output_item.done` events with a terminal `response.completed` (or
 * `response.incomplete`) whose `response.output` is `[]` (recorded 2026-12-14: a `web_search_call` and a `message`,
 * then `output: []`). Clients that read the terminal object alone (the OpenAI SDKs' `finalResponse()`, Codex's own
 * `response.output` read) then see an answer with nothing in it.
 *
 * `OutputFill` keeps each done item's bytes, as they stand in its event's data, by `output_index`, and writes them in
 * place of the terminal event's empty array, in ascending `output_index` order, every other byte of the event as the
 * vendor wrote it. Earlier frames are not held: each done frame goes on as it came, and only its item's bytes are kept
 * (`retainedBytes`, weighed with the stream). A terminal `output` that is not empty, or an empty one with no done item
 * before it, is left as it came.
 *
 * The producer follows the verifier's rule (@gray/lane `stackVendorEventsSha256`), so a stack receipt that declares the
 * fill can be undone: a done item is one whose `output_index` is a JSON integer and whose `item` is an object; a later
 * done event for the same index replaces the earlier one. A done event without such an index is one the verifier does
 * not read, so the stream is then not filled at all.
 *
 * The buffered path's backfill (lane/codex.ts `backfilled`) writes the terminal `response` itself, and shares the
 * splice (`filledOutput`).
 */
import { asStr, get, isObject, parseStrict, type Json } from "@gray/json";
import { type JsonPath, jsonValueBytes, replaceJsonValue } from "@gray/protocol";

const DONE = "response.output_item.done";
const TERMINAL: ReadonlySet<string> = new Set(["response.completed", "response.incomplete"]);
const TERMINAL_OUTPUT: JsonPath = ["response", "output"];

const utf8Text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * `bytes` (a JSON object) with the value at `path` replaced by an array of `items`, in their order, each as its bytes
 * stand; every other byte as it was. Undefined when the value is not there, the edit does not parse, or it does not
 * read back as an array of that many items. The caller checks that the value it replaces is an empty array.
 */
export function filledOutput(bytes: Uint8Array, path: JsonPath, items: readonly Uint8Array[]): { readonly value: Json; readonly bytes: Uint8Array } | undefined {
  let list: string;
  try {
    list = `[${items.map((item) => utf8Text.decode(item)).join(",")}]`;
  } catch {
    return undefined;
  }
  const edited = replaceJsonValue(bytes, path, list);
  if (edited === undefined) return undefined;
  let value: Json;
  try {
    value = parseStrict(utf8Text.decode(edited));
  } catch {
    return undefined;
  }
  let written: Json | undefined = value;
  for (const key of path) written = written === undefined ? undefined : get(written, key);
  if (!Array.isArray(written) || written.length !== items.length) return undefined;
  return { value, bytes: edited };
}

/** The done items of one Responses stream, and the terminal event's data filled with them (see the file's header). */
export class OutputFill {
  readonly #done = new Map<number, Uint8Array>();
  #bytes = 0;
  /** A done event the verifier would not read was seen: this stream is not filled. */
  #off = false;

  /** What the kept items hold, for the stream's weight. */
  retainedBytes(): number {
    return this.#bytes;
  }

  /**
   * One event's data (`type`: its payload's `type` when the caller has read it, so other events are not parsed
   * again). A done item is kept. For a terminal event whose `response.output` is empty after at least one done item,
   * the data with those items written in; undefined for every other event (it goes as it came).
   */
  take(data: Uint8Array, type?: string): Uint8Array | undefined {
    if (this.#off || (type !== undefined && type !== DONE && !TERMINAL.has(type))) return undefined;
    let payload: Json;
    try {
      payload = parseStrict(utf8Text.decode(data));
    } catch {
      return undefined;
    }
    const kind = asStr(get(payload, "type"));
    if (kind === DONE) {
      this.#note(payload, data);
      return undefined;
    }
    if (kind === undefined || !TERMINAL.has(kind)) return undefined;
    const items = [...this.#done.entries()].sort(([a], [b]) => a - b).map(([, bytes]) => bytes);
    // The items are written once, here, or not at all: the stream ends with its terminal event.
    this.#done.clear();
    this.#bytes = 0;
    const output = get(get(payload, "response") ?? null, "output");
    if (items.length === 0 || !Array.isArray(output) || output.length !== 0) return undefined;
    return filledOutput(data, TERMINAL_OUTPUT, items)?.bytes;
  }

  #note(payload: Json, data: Uint8Array): void {
    const index = get(payload, "output_index");
    const item = get(payload, "item");
    const bytes = jsonValueBytes(data, ["item"]);
    // The verifier reads an `output_index` that is a JSON integer (the reader's bigint) and an object item only.
    if (typeof index !== "bigint" || index < 0n || index > BigInt(Number.MAX_SAFE_INTEGER) || !isObject(item) || bytes === undefined) {
      this.#off = true;
      this.#done.clear();
      this.#bytes = 0;
      return;
    }
    const at = Number(index);
    this.#bytes -= this.#done.get(at)?.length ?? 0;
    this.#done.set(at, bytes);
    this.#bytes += bytes.length;
  }
}
