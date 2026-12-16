/**
 * Amazon Bedrock's event stream framing (`application/vnd.amazon.eventstream`, the ConverseStream answer): each message
 * is a 4-byte total length, a 4-byte headers length, a 4-byte prelude CRC32, the headers, the payload and a 4-byte
 * message CRC32, all big-endian.
 *
 * The framing is Gray's own and the decode is `EventStreamCodec.decode` (@smithy/eventstream-codec, pinned exactly in
 * package.json), which checks both CRCs and reads the headers. The package's own stream reader is not used: it
 * allocates the length a prelude claims (up to 4 GiB) before any CRC is checked (the design review, F14). Here a prelude
 * whose length is past `maxFrameBytes` (the request's answer limit) fails the attempt before anything is allocated for
 * it, and a frame is decoded only once all its bytes are in.
 */
import { EventStreamCodec } from "@smithy/eventstream-codec";

/** The 12-byte prelude and the 4-byte message CRC: the smallest message. */
const MIN_FRAME_BYTES = 16;

const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
const UTF8_ENCODER = new TextEncoder();
const CODEC = new EventStreamCodec(
  (bytes) => UTF8_DECODER.decode(bytes),
  (text) => UTF8_ENCODER.encode(text),
);

/** One decoded message: its string headers (`:message-type`, `:event-type`, `:exception-type`, ...) and its payload. */
export interface EventMessage {
  readonly headers: ReadonlyMap<string, string>;
  readonly body: Uint8Array;
}

/** Why the framing failed: a prelude past the cap or below the minimum, a CRC or header the codec refused. */
export class FrameError extends Error {
  override readonly name = "FrameError";
  readonly code: "bedrock_frame_too_large" | "bedrock_frame_invalid";

  constructor(code: "bedrock_frame_too_large" | "bedrock_frame_invalid", message: string) {
    super(message);
    this.code = code;
  }
}

/** Gathers the bytes of an event stream and hands out each whole message, decoded and checked. */
export class EventFramer {
  readonly #maxFrameBytes: number;
  #chunks: Uint8Array[] = [];
  #buffered = 0;
  /** The length the current frame's prelude claims, once its first four bytes are in. */
  #want: number | null = null;

  constructor(maxFrameBytes: number) {
    this.#maxFrameBytes = maxFrameBytes;
  }

  /** The bytes held for a frame not yet whole. */
  get buffered(): number {
    return this.#buffered;
  }

  /** Takes `bytes` and returns every message they complete, in order. Throws FrameError on a frame it refuses. */
  push(bytes: Uint8Array): EventMessage[] {
    if (bytes.length > 0) {
      this.#chunks.push(bytes);
      this.#buffered += bytes.length;
    }
    const out: EventMessage[] = [];
    for (;;) {
      if (this.#want === null) {
        if (this.#buffered < 4) return out;
        const head = this.#peek(4);
        const total = new DataView(head.buffer, head.byteOffset, 4).getUint32(0, false);
        if (total < MIN_FRAME_BYTES) throw new FrameError("bedrock_frame_invalid", `a frame's prelude claims ${total} bytes, less than a frame's ${MIN_FRAME_BYTES}`);
        // Checked on the claim alone, before the frame's bytes are gathered or anything is allocated for them.
        if (total > this.#maxFrameBytes) throw new FrameError("bedrock_frame_too_large", `a frame's prelude claims ${total} bytes, past the answer limit of ${this.#maxFrameBytes}`);
        this.#want = total;
      }
      if (this.#buffered < this.#want) return out;
      const frame = this.#take(this.#want);
      this.#want = null;
      let decoded: { headers: Record<string, { type: string; value: unknown }>; body: Uint8Array };
      try {
        decoded = CODEC.decode(frame) as typeof decoded;
      } catch (error) {
        throw new FrameError("bedrock_frame_invalid", `a frame did not decode: ${error instanceof Error ? error.message : String(error)}`);
      }
      const headers = new Map<string, string>();
      for (const [name, header] of Object.entries(decoded.headers)) {
        // Bedrock's headers are strings; one of another type is no header this adapter reads.
        if (header.type === "string" && typeof header.value === "string") headers.set(name, header.value);
      }
      out.push({ headers, body: decoded.body });
    }
  }

  /** Copies the first `n` buffered bytes without taking them. */
  #peek(n: number): Uint8Array {
    const out = new Uint8Array(n);
    let filled = 0;
    for (const chunk of this.#chunks) {
      const part = chunk.subarray(0, n - filled);
      out.set(part, filled);
      filled += part.length;
      if (filled === n) break;
    }
    return out;
  }

  /** Takes the first `n` buffered bytes as one array. */
  #take(n: number): Uint8Array {
    const out = new Uint8Array(n);
    let filled = 0;
    while (filled < n) {
      const chunk = this.#chunks[0]!;
      const need = n - filled;
      if (chunk.length <= need) {
        out.set(chunk, filled);
        filled += chunk.length;
        this.#chunks.shift();
      } else {
        out.set(chunk.subarray(0, need), filled);
        this.#chunks[0] = chunk.subarray(need);
        filled += need;
      }
    }
    this.#buffered -= n;
    return out;
  }
}
