import { type Json, parsePlain } from "@gray/json";
import { type CanonicalEvent, type ProjectionObserver, sseData } from "@gray/protocol";
import { JSON_VALUE_PARSED_BYTES } from "./lane/body-limits.ts";
import { JsonValueCount, REQUEST_TREES, jsonTextValues } from "./lane/json-values.ts";

/**
 * The parsed size of an answer's JSON, counted from its text before anything parses it, by the weight a request's has
 * (lane/body-limits.ts JSON_VALUE_PARSED_BYTES). It is part of what the answer holds, against ANSWER_HELD_MAX_BYTES and the
 * isolate's answers together. A tool call's arguments are a string in most answers, which the decoder, the tool gate and a
 * translation each read as a tree: they count for REQUEST_TREES.
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** What the JSON of `bytes` counts at as one tree; the JSON inside its strings is `textParsedBytes`'. */
export function parsedBytes(bytes: Uint8Array): number {
  return new JsonValueCount().push(bytes) * JSON_VALUE_PARSED_BYTES;
}

/** What the JSON inside the strings of a parsed answer counts at (`jsonTextValues`). */
export function textParsedBytes(answer: Json): number {
  return jsonTextValues(answer) * JSON_VALUE_PARSED_BYTES;
}

/** What one call's argument text counts at. */
export function argumentsParsedBytes(text: string): number {
  return parsedBytes(encoder.encode(text)) * REQUEST_TREES;
}

/**
 * `inner` with every call's argument text told to `counted` first. Once `counted` answers false, `inner` hears nothing more:
 * the answer is refused, and the gate must not read the call.
 */
export function countingArguments(inner: ProjectionObserver | null, counted: (text: string) => boolean): ProjectionObserver {
  let full = false;
  return {
    open: (path, array, offset) => void (full || inner?.open(path, array, offset)),
    key: (path, key, offset) => void (full || inner?.key(path, key, offset)),
    value: (path, value, offset) => {
      if (!full && typeof value === "string" && path[path.length - 1] === "arguments") full = !counted(value);
      if (!full) inner?.value(path, value, offset);
    },
    close: (path, node, offset) => void (full || inner?.close(path, node, offset)),
    stringRuns: (path, offset) => void (full || inner?.stringRuns?.(path, offset)),
  };
}

/** A frame with fewer separators than this, in its strings or outside them, is not looked into: it counts at most 0.75 MiB. */
const FRAME_SEPARATORS_MIN = 4_096;
/** What a stream's arguments count at before they are weighed ahead of each frame, and not only with the others. */
const WEIGHED_AHEAD_BYTES = 1024 * 1024;

const SEPARATORS = new Uint8Array(256);
for (const byte of [0x2c, 0x3a, 0x5b, 0x7b]) SEPARATORS[byte] = 1;

/**
 * The parsed size of a stream's tool arguments and of the frame about to be decoded. A call's counts until the frame after the
 * one that completed it: by then the decoder, the gate and a translation have read it, and the decoder weighs the tree it keeps.
 */
export class StreamArguments {
  private readonly counts = new Map<bigint, JsonValueCount>();
  /** The calls the last frame completed. */
  private readonly completed = new Set<bigint>();
  private kept = 0;
  private frame = 0;

  /**
   * `frame` is decoded next: whether to weigh the stream before it is. `limit` is the most a stream may weigh; the strings of
   * a frame past it already are not read.
   */
  ahead(frame: Uint8Array, limit: number): boolean {
    this.frame = 0;
    for (const index of this.completed) {
      this.kept -= this.counted(index);
      this.counts.delete(index);
    }
    this.completed.clear();
    let separators = 0;
    for (let i = 0; i < frame.length; i++) separators += SEPARATORS[frame[i] as number] as number;
    if (separators >= FRAME_SEPARATORS_MIN) {
      const data = sseData(frame) ?? frame;
      this.frame = parsedBytes(data);
      if (this.frame <= limit) {
        try {
          this.frame += textParsedBytes(parsePlain(decoder.decode(data)) as Json);
        } catch {
          // Not JSON: the decoder refuses it.
        }
      }
    }
    return this.retainedBytes() >= WEIGHED_AHEAD_BYTES;
  }

  /** The events a frame decoded to: the argument fragments among them, parsed together once their call is complete. */
  heard(events: readonly CanonicalEvent[]): void {
    this.frame = 0;
    for (const event of events) {
      if (event.type === "tool_call_complete") this.completed.add(event.index);
      if (event.type !== "tool_call_delta" || event.arguments === "") continue;
      let count = this.counts.get(event.index);
      if (count === undefined) this.counts.set(event.index, (count = new JsonValueCount()));
      this.kept -= this.counted(event.index);
      count.push(encoder.encode(event.arguments));
      this.kept += this.counted(event.index);
    }
  }

  private counted(index: bigint): number {
    return (this.counts.get(index)?.values ?? 0) * JSON_VALUE_PARSED_BYTES * REQUEST_TREES;
  }

  retainedBytes(): number {
    return this.kept + this.frame;
  }
}
