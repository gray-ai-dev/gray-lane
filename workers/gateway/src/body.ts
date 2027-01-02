import { ApiError } from "@gray/errors";
import { requestLimit, requestLimitSource } from "@gray/limits";
import type { Protocol } from "@gray/protocol";
import type { RequestBudget } from "./budget.ts";
import { isDisabledBucket, LaneContentDisabled } from "./lane/deps.ts";
import { formatMiB } from "./lane/peer-model.ts";
import type { ContentBucket } from "./outbound.ts";
import type { SlowRead } from "./retained.ts";
import { SPOOL_PREFIX, Spool, spoolPartBytes } from "./spool.ts";
import { gatewayMemoryCapacityError } from "./lane/body-limits.ts";

export { formatMiB };

/**
 * Reading a request body in three tiers (docs/cloudflare-native.md section 3, the owner's rule that
 * every limit has a real source and every tunable is configuration):
 *
 * - A, up to BODY_PARSE_MAX_BYTES: held in memory and parsed whole; every feature.
 * - B, up to BODY_RAW_MAX_BYTES: held as raw bytes only; the top-level members other than the
 *   conversation are parsed from their byte spans, fields are edited by offset, native routes only.
 * - C, above that and up to the API's own limit (@gray/limits `requestLimit`): spooled to R2 as it
 *   arrives (a multipart upload), sealed to an identity only this request holds (spool.ts,
 *   docs/cloudflare-native/content.md 3.8), its layout read from the stored object, and the upstream
 *   body streamed from it, decrypted, with its exact length.
 *
 * The body has REQUEST_BODY_MS to arrive (the server's GRAY_REQUEST_BODY_SECONDS), a tier C body's spool
 * writes included: R2 taking its parts slowly or not at all counts against it as the client's upload does
 * (docs/request-path-availability.md, T4). The refusals are the server's (`body_refusal`): 413
 * `request_body_limit` naming the limit and whose it is, 408 `request_body_timeout`, 400
 * `request_body_incomplete`; and Gray's own, 503 `request_body_store_unavailable` when R2 failed a write.
 *
 * Memory while it arrives (the owner's rule that no body is ever held whole beyond its tier): a body
 * whose Content-Length is stated is read into one buffer of that length, never held twice; one whose
 * stated length is past BODY_RAW_MAX_BYTES goes to R2 from its first byte, a part buffer at a time.
 * Only a body of unknown length is held in chunks and joined (tiers A and B) or copied into the spool
 * once it passes BODY_RAW_MAX_BYTES. The key is checked before the body is read (inference.ts), so
 * only a client with a valid key makes the gateway allocate the length it states.
 */

export type Body =
  | { readonly tier: "A" | "B"; readonly bytes: Uint8Array; readonly length: number }
  /** Spooled, sealed to `identity`, which only this request holds (spool.ts). */
  | { readonly tier: "C"; readonly key: string; readonly length: number; readonly identity: string };

export type BodyRead = { readonly ok: true; readonly body: Body } | { readonly ok: false; readonly error: ApiError };

export { SPOOL_PART_BYTES, SPOOL_PREFIX } from "./spool.ts";

export interface BodyLimits {
  readonly protocol: Protocol;
  /** The API's own limit (`requestLimit`). */
  readonly limit: number;
  readonly parseMax: number;
  readonly rawMax: number;
  /** REQUEST_BODY_MS. */
  readonly waitMs: number;
  /**
   * Optional inter-chunk upload idle timeout in ms: aborts stalled uploads before `waitMs` expires. This bound, `slow` and
   * `largeBody.progress` count the time the isolate runs (`afterRunning`); `waitMs` is the clock's.
   */
  readonly idleMs?: number;
  /**
   * Optional incremental pool reservation check as held bytes grow; returning false cancels the read with 429
   * gateway_capacity. `transient` is the part of `bytes` held only for an instant: the joined copy of a body read in
   * chunks, while the chunks are still held, given back as the read returns. A caller may let that part past a
   * per-owner cap, never past its pool's total.
   */
  readonly reserve?: (bytes: number, transient?: number) => boolean;
  /**
   * Optional: hears every chunk of a held body, decoded, before it is kept (lane/body-limits.ts `LaneJsonReservation.weigh`
   * counts the size its JSON takes once parsed); an error it returns ends the read with that error.
   */
  readonly weigh?: (chunk: Uint8Array) => ApiError | null;
  /**
   * Optional bound on what slow bodies hold together (lane/body-limits.ts `slowBodyLimits`): once the read has run
   * `afterMs`, what it reserved also counts in `open()`'s hold, and the read ends with 408 `request_body_timeout` when
   * that has no room for it, then or as it grows.
   */
  readonly slow?: { readonly afterMs: number; readonly open: () => SlowRead };
  /** The timers REQUEST_BODY_MS runs on: the platform's when absent (production); a fault test's held clock (`GatewayDeps.waitTimers`). */
  readonly timers?: { setTimeout(handler: () => void, ms: number): unknown; clearTimeout(handle: unknown): void };
  /**
   * The caller made room for the stated length before this read (the entry's forms, lane/standard-api.ts
   * `readEntryBody`, whose key is checked and whose pool is reserved first): the buffer is that length from the first
   * byte, so no smaller one is copied into a larger one as the body arrives.
   */
  readonly whole?: boolean;
  /** Whose limit applies when `limit` (or `rawMax` without a spool) is below the provider API's `requestLimit`. */
  readonly limitSource?: string;
  /**
   * Optional large-body concurrency gate for held (non-spooled) bodies above `thresholdBytes` (4 MiB).
   * Checked before allocating a declared >threshold buffer and as soon as a chunked held body crosses
   * `thresholdBytes`, releasing automatically if the body spills to Tier C R2 or fails. Returning false
   * fails closed with 503 `gateway_capacity` + `Retry-After`.
   */
  readonly largeBody?: {
    readonly thresholdBytes: number;
    readonly acquire: () => boolean;
    /**
     * For a body whose length is stated: takes the slot and the room for its bytes, waiting for them at an entry
     * (lane/large-body-line.ts) before a byte is read. Null once it has them, else the answer. Absent: `acquire` alone.
     */
    readonly place?: (declaredBytes: number) => Promise<ApiError | null>;
    /** Whether `place` took the room for the stated bytes; false: only the slot, and the read holds its bytes as they come. */
    readonly placeHolds?: boolean;
    readonly release?: () => void;
    /** The body is in (or its read ended): the slot, kept for what comes after, no longer counts as reading. */
    readonly read?: () => void;
    readonly error: () => ApiError;
    /**
     * The progress a read that holds a slot must make (lane/body-limits.ts LARGE_BODY_PROGRESS): from `graceMs` after it
     * took the slot, every `everyMs` it must have brought in at least `minBytesPerSecond` for the time since `graceMs`,
     * or it ends with 408 `request_body_timeout` and the slot goes back. Absent: the slot is held while the read runs.
     */
    readonly progress?: { readonly graceMs: number; readonly everyMs: number; readonly minBytesPerSecond: number };
  };
}

const BYTES_PER_MIB = 1024 * 1024;

/** The longest piece of a client's time counted at once (`afterRunning`). */
export const BODY_RUN_SLICE_MS = 250;
/** The most that counting the time the isolate runs (`afterRunning`) lengthens a client's time by the clock. */
export const BODY_BUSY_MAX_MS = 30_000;

/**
 * Runs `fire` once the isolate has run for `ms`, or `ms` and BODY_BUSY_MAX_MS after the start by the clock, and returns
 * what stops it. The time is counted in pieces, and a piece whose timer comes late counts as its own length.
 */
function afterRunning(timers: BodyLimits["timers"], ms: number, fire: () => void): () => void {
  const set = (run: () => void, after: number): unknown => (timers === undefined ? setTimeout(run, after) : timers.setTimeout(run, after));
  const clear = (handle: unknown): void => (timers === undefined ? clearTimeout(handle as ReturnType<typeof setTimeout>) : timers.clearTimeout(handle));
  const slice = Math.min(BODY_RUN_SLICE_MS, Math.max(1, Math.ceil(ms / 8)));
  let left = ms;
  let piece: unknown = null;
  const stop = (): void => {
    clear(piece);
    clear(latest);
  };
  const end = (): void => {
    stop();
    fire();
  };
  const arm = (): void => {
    const step = Math.min(slice, left);
    piece = set(() => {
      left -= step;
      if (left > 0) arm();
      else end();
    }, step);
  };
  const latest = set(end, ms + BODY_BUSY_MAX_MS);
  arm();
  return stop;
}

export function bodyTooLarge(protocol: Protocol, limit: number, limitSource?: string, actualBytes?: number): ApiError {
  const source = BigInt(limit) < requestLimit(protocol) ? (limitSource ?? "the gateway's configured limit") : requestLimitSource(protocol);
  const ceiling = limit >= BYTES_PER_MIB ? `${formatMiB(limit)} (${limit} bytes)` : `${limit} bytes`;
  const actual =
    actualBytes !== undefined && Number.isFinite(actualBytes) && actualBytes > limit
      ? actualBytes >= BYTES_PER_MIB
        ? ` This request is ${formatMiB(actualBytes)} (${actualBytes} bytes).`
        : ` This request is ${actualBytes} bytes.`
      : "";
  return new ApiError(413, "request_body_limit")
    .withMessage(`The request body is larger than ${ceiling}, ${source}.${actual}`)
    .withMeta("limit_bytes", BigInt(limit));
}

/**
 * Formats a client-facing 413 `request_body_limit` when upstream egress itself returns `413 egress_body_too_large`.
 * When `actualBytes > configuredCap`, names `configuredCap` and attaches `limit_bytes`; when `actualBytes <= configuredCap`
 * (e.g. a rolling upgrade where egress has a lower ceiling than the gateway), omits any contradictory `limit_bytes`
 * so the client is never told a 5 MiB request is "larger than 32 MiB".
 */
export function egressBodyTooLarge(protocol: Protocol, configuredCap: number, actualBytes?: number, limitSource?: string): ApiError {
  if (actualBytes !== undefined && Number.isFinite(actualBytes) && actualBytes > configuredCap) {
    return bodyTooLarge(protocol, configuredCap, limitSource, actualBytes);
  }
  const actual =
    actualBytes !== undefined && Number.isFinite(actualBytes) && actualBytes > 0
      ? actualBytes >= BYTES_PER_MIB
        ? ` (${formatMiB(actualBytes)}, ${actualBytes} bytes)`
        : ` (${actualBytes} bytes)`
      : "";
  return new ApiError(413, "request_body_limit").withMessage(
    `The request body${actual} exceeds the size limit accepted by the upstream egress path. Send a smaller request.`,
  );
}

type InboundCoding = "gzip" | "deflate";
const MAX_INBOUND_CODINGS = 2;
const DECODE_PIECE_BYTES = 4096;

/** RFC 9110 §5.6.3 OWS trim. */
function trimOws(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && (text[start] === " " || text[start] === "\t")) start += 1;
  while (end > start && (text[end - 1] === " " || text[end - 1] === "\t")) end -= 1;
  return text.slice(start, end);
}

/**
 * Parses an inbound `Content-Encoding` header (RFC 9110 §8.4).
 * Returns `[]` for uncompressed/identity, the list of codings (`gzip`/`deflate`) in application order,
 * or `null` when an unsupported coding or more than {@link MAX_INBOUND_CODINGS} layers are listed.
 */
export function parseInboundCodings(header: string | null): readonly InboundCoding[] | null {
  if (header === null) return [];
  const codings: InboundCoding[] = [];
  for (const part of header.split(",")) {
    const token = trimOws(part).toLowerCase();
    if (token === "" || token === "identity") continue;
    if (token === "gzip" || token === "x-gzip") codings.push("gzip");
    else if (token === "deflate") codings.push("deflate");
    else return null;
  }
  return codings.length <= MAX_INBOUND_CODINGS ? codings : null;
}

/** RFC 1950 §2.2 zlib header check so `deflate` handles both zlib-wrapped and bare DEFLATE (`deflate-raw`). */
function zlibHeader(cmf: number, flg: number): boolean {
  return (cmf & 0x0f) === 8 && cmf >> 4 <= 7 && ((cmf << 8) | flg) % 31 === 0;
}

class WireLimitExceeded extends Error {}
class InvalidEncodingStream extends Error {}

function decodeInboundStream(
  rawBody: ReadableStream<Uint8Array>,
  codings: readonly InboundCoding[],
  wireLimit: number,
  onWireTooLarge: () => void,
  onRawBroken: () => void,
): ReadableStream<Uint8Array> {
  const rawReader = rawBody.getReader();
  let outerCancelled = false;
  let baseCancelled = false;
  let wireRead = 0;
  let held: Uint8Array | null = null;
  const cancelLayers: Array<(reason?: unknown) => Promise<void>> = [
    (reason) => {
      baseCancelled = true;
      return rawReader.cancel(reason).catch(() => {});
    },
  ];
  let stream: ReadableStream<Uint8Array> = new ReadableStream<Uint8Array>(
    {
      async pull(controller) {
        for (;;) {
          if (baseCancelled || outerCancelled) return;
          if (held !== null && held.length > 0) {
            const piece = held.subarray(0, DECODE_PIECE_BYTES);
            held = held.subarray(piece.length);
            controller.enqueue(piece);
            return;
          }
          let next: ReadableStreamReadResult<Uint8Array>;
          try {
            next = await rawReader.read();
          } catch (error) {
            if (baseCancelled || outerCancelled) return;
            onRawBroken();
            controller.error(error);
            return;
          }
          if (baseCancelled || outerCancelled) return;
          if (next.done) {
            controller.close();
            return;
          }
          if (next.value.length === 0) continue;
          wireRead += next.value.length;
          if (wireRead > wireLimit) {
            onWireTooLarge();
            await rawReader.cancel().catch(() => {});
            controller.error(new WireLimitExceeded());
            return;
          }
          held = next.value;
        }
      },
      cancel(reason) {
        baseCancelled = true;
        return rawReader.cancel(reason);
      },
    },
    { highWaterMark: 0 },
  );

  // Undo codings in reverse order of application (RFC 9110 §8.4).
  for (let i = codings.length - 1; i >= 0; i -= 1) {
    const coding = codings[i]!;
    const upstream = stream;
    let layerCancelled = false;
    let upstreamReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    let decodedReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    const cancelThisLayer = (reason?: unknown): Promise<void> => {
      layerCancelled = true;
      return Promise.allSettled([
        decodedReader !== null ? decodedReader.cancel(reason) : Promise.resolve(),
        upstreamReader !== null ? upstreamReader.cancel(reason) : Promise.resolve(),
      ]).then(() => {});
    };
    cancelLayers.push(cancelThisLayer);
    const open = async (): Promise<void> => {
      const r = upstream.getReader();
      upstreamReader = r;
      const head: Uint8Array[] = [];
      const first: number[] = [];
      const need = coding === "deflate" ? 2 : 1;
      while (first.length < need) {
        const res = await r.read();
        if (layerCancelled || outerCancelled) return;
        if (res.done) {
          await r.cancel().catch(() => {});
          throw new InvalidEncodingStream();
        }
        if (res.value.length === 0) continue;
        head.push(res.value);
        for (const byte of res.value.subarray(0, need - first.length)) first.push(byte);
      }
      const format: "gzip" | "deflate" | "deflate-raw" = coding === "gzip" ? "gzip" : zlibHeader(first[0]!, first[1]!) ? "deflate" : "deflate-raw";
      let feedCancelled = false;
      const feed = new ReadableStream<Uint8Array>(
        {
          async pull(controller) {
            if (feedCancelled || layerCancelled || outerCancelled) return;
            const buffered = head.shift();
            if (buffered !== undefined) {
              controller.enqueue(buffered);
              return;
            }
            const next = await r.read();
            if (feedCancelled || layerCancelled || outerCancelled) return;
            if (next.done) controller.close();
            else controller.enqueue(next.value);
          },
          cancel(reason) {
            // An inner DecompressionStream abort cancels only `feed` and its upstream reader,
            // leaving `layerCancelled`/`outerCancelled` untouched so the outer `decodedReader.read()`
            // surfaces the decompression error immediately instead of stalling until body timeout.
            feedCancelled = true;
            return r.cancel(reason);
          },
        },
        { highWaterMark: 0 },
      );
      decodedReader = feed.pipeThrough(new DecompressionStream(format)).getReader();
    };
    const isOuter = i === 0;
    stream = new ReadableStream<Uint8Array>(
      {
        async pull(controller) {
          if (layerCancelled || outerCancelled) return;
          if (decodedReader === null) {
            await open();
            if (layerCancelled || outerCancelled || decodedReader === null) return;
          }
          const res = await decodedReader.read();
          if (layerCancelled || outerCancelled) return;
          if (res.done) controller.close();
          else controller.enqueue(res.value);
        },
        async cancel(reason) {
          layerCancelled = true;
          if (isOuter) {
            outerCancelled = true;
            await Promise.allSettled(cancelLayers.map((fn) => fn(reason)));
          } else {
            await cancelThisLayer(reason);
          }
        },
      },
      { highWaterMark: 0 },
    );
  }
  return stream;
}

/**
 * Reads `request`'s body within its limits; tier C needs `spool` (the content bucket). `held` hears
 * the bytes the read holds in memory as it goes: its buffer or chunks, the spool's part buffer.
 * `watch` sees every chunk as it arrives (whether the body can hold a tool-call id handle, which a
 * tier C body is never held whole to tell: @gray/tool-ids `HandleWatch`).
 */
export async function readBody(request: Request, limits: BodyLimits, spool: ContentBucket | undefined, held?: (bytes: number) => void, watch?: (chunk: Uint8Array) => void): Promise<BodyRead> {
  const codings = parseInboundCodings(request.headers.get("content-encoding"));
  if (codings === null) {
    await request.body?.cancel().catch(() => {});
    return {
      ok: false,
      error: new ApiError(415, "unsupported_content_encoding").withMessage(
        `Unsupported Content-Encoding ${JSON.stringify(request.headers.get("content-encoding") ?? "")}. Send an uncompressed body or compress with gzip or deflate.`,
      ),
    };
  }
  const encoded = codings.length > 0;
  const header = request.headers.get("content-length");
  const declared = header !== null && /^[0-9]+$/.test(header) ? Number(header) : null;
  if (declared !== null && declared > limits.limit) {
    await request.body?.cancel().catch(() => {});
    return { ok: false, error: bodyTooLarge(limits.protocol, limits.limit, limits.limitSource, declared) };
  }
  const activeSpool = isDisabledBucket(spool) ? undefined : spool;
  if (request.body === null) {
    if (encoded) return { ok: false, error: new ApiError(400, "invalid_content_encoding") };
    return { ok: true, body: { tier: "A", bytes: new Uint8Array(0), length: 0 } };
  }
  if (!encoded && declared !== null && declared > limits.rawMax && activeSpool === undefined) {
    await request.body.cancel().catch(() => {});
    return { ok: false, error: bodyTooLarge(limits.protocol, limits.rawMax, limits.limitSource, declared) };
  }
  // Enforce large-body concurrency gate before allocating any buffer when Content-Length declares a >threshold held body.
  let largeAcquired = false;
  // What `largeBody.place` reserved of the pool before the body came: the least the read holds of it.
  let placedBytes = 0;
  const timers = limits.timers;
  // While the read holds a slot, it runs against the slot's progress floor too (`largeBody.progress`): a checkpoint
  // timer that resolves `slotExpired` when the bytes brought in since the slot was taken fall behind the floor.
  const progress = limits.largeBody?.progress;
  let stopSlotTimer: (() => void) | null = null;
  let slotExpired: Promise<"timeout"> | null = null;
  let slotBytes = 0;
  const stopSlotClock = (): void => {
    stopSlotTimer?.();
    stopSlotTimer = null;
    slotExpired = null;
  };
  const takeSlot = (): void => {
    largeAcquired = true;
    if (progress === undefined) return;
    slotBytes = 0;
    let checkpoints = 0;
    slotExpired = new Promise<"timeout">((resolve) => {
      const check = (): void => {
        checkpoints++;
        if (slotBytes < (progress.minBytesPerSecond * progress.everyMs * checkpoints) / 1000) {
          stopSlotTimer = null;
          resolve("timeout");
          return;
        }
        stopSlotTimer = afterRunning(timers, progress.everyMs, check);
      };
      stopSlotTimer = afterRunning(timers, progress.graceMs + progress.everyMs, check);
    });
  };
  const releaseLarge = (): void => {
    stopSlotClock();
    if (!largeAcquired) return;
    largeAcquired = false;
    limits.largeBody?.release?.();
  };
  if (limits.largeBody !== undefined && !encoded && declared !== null && declared <= limits.rawMax && declared > limits.largeBody.thresholdBytes) {
    if (limits.largeBody.placeHolds === true) placedBytes = declared;
    const refused = limits.largeBody.place !== undefined ? await limits.largeBody.place(declared) : limits.largeBody.acquire() ? null : limits.largeBody.error();
    if (refused !== null) {
      await request.body.cancel().catch(() => {});
      return { ok: false, error: refused };
    }
    takeSlot();
  }
  const wireLimit = activeSpool === undefined ? Math.min(limits.limit, limits.rawMax + 1024) : limits.limit;
  const wireLimitReported = activeSpool === undefined && limits.rawMax < limits.limit ? limits.rawMax : limits.limit;
  let wireTooLarge = false;
  let rawBroken = false;
  const sourceStream = encoded
    ? decodeInboundStream(
        request.body,
        codings,
        wireLimit,
        () => {
          wireTooLarge = true;
        },
        () => {
          rawBroken = true;
        },
      )
    : request.body;
  const reader = sourceStream.getReader();
  const newSpool = (): Promise<Spool> => Spool.open(activeSpool!, `${SPOOL_PREFIX}${crypto.randomUUID()}`, spoolPartBytes(encoded ? null : declared));
  // A stated length (tiers A and B): start with a modest buffer (at most 64 KiB) and grow as bytes arrive so an
  // unauthenticated request naming a 64 MiB Content-Length cannot pre-allocate 64 MiB before sending a byte.
  const INITIAL_DECLARED_BUFFER = 65_536;
  const initialBufferSize = !encoded && declared !== null && declared <= limits.rawMax ? (limits.whole === true ? declared : Math.min(declared, INITIAL_DECLARED_BUFFER)) : null;
  if (initialBufferSize !== null && initialBufferSize > 0 && limits.reserve !== undefined && !limits.reserve(initialBufferSize)) {
    releaseLarge();
    await reader.cancel().catch(() => {});
    return { ok: false, error: gatewayMemoryCapacityError() };
  }
  let buffer: Uint8Array | null = initialBufferSize !== null ? new Uint8Array(initialBufferSize) : null;
  let spooled: Spool | null = null;
  if (!encoded && declared !== null && declared > limits.rawMax) {
    try {
      spooled = await newSpool();
    } catch (error) {
      releaseLarge();
      await reader.cancel().catch(() => {});
      if (error instanceof LaneContentDisabled) return { ok: false, error: bodyTooLarge(limits.protocol, limits.rawMax, limits.limitSource, declared) };
      return { ok: false, error: storeUnavailable() };
    }
  }
  const chunks: Uint8Array[] = [];
  let chunked = 0;
  let length = 0;
  const report = () => held?.((buffer?.length ?? 0) + chunked + (spooled?.bufferBytes ?? 0));
  report();
  let timer: unknown = null;
  const timeout = new Promise<"timeout">((resolve) => {
    const fire = () => resolve("timeout");
    timer = timers === undefined ? setTimeout(fire, limits.waitMs) : timers.setTimeout(fire, limits.waitMs);
  });
  // What the read reserved, and once it is slow, its part of the slow bodies' hold.
  let reservedBytes = Math.max(placedBytes, initialBufferSize ?? 0);
  let slowRead: SlowRead | null = null;
  let stopSlowTimer: (() => void) | null = null;
  const slowRefused =
    limits.slow === undefined
      ? null
      : new Promise<"timeout">((resolve) => {
          const fire = () => {
            stopSlowTimer = null;
            slowRead = limits.slow!.open();
            if (!slowRead.hold(reservedBytes)) resolve("timeout");
          };
          stopSlowTimer = afterRunning(timers, limits.slow!.afterMs, fire);
        });
  const endSlow = (): void => {
    stopSlowTimer?.();
    stopSlowTimer = null;
    slowRead?.end();
  };
  // A spool's write, its completion and its abort, within what REQUEST_BODY_MS leaves: "timeout" past it,
  // "disabled" when the content bucket is disabled (413), "failed" when R2 failed the step.
  const store = async <T>(step: () => Promise<T>): Promise<T | "timeout" | "failed" | "disabled"> => {
    try {
      return await Promise.race([step(), timeout]);
    } catch (error) {
      if (error instanceof LaneContentDisabled) return "disabled";
      return "failed";
    }
  };
  const fail = async (error: ApiError): Promise<BodyRead> => {
    releaseLarge();
    await reader.cancel().catch(() => {});
    // A lifecycle rule on the spool prefix removes what an abort that did not answer leaves.
    if (spooled !== null) await store(() => spooled!.abort());
    return { ok: false, error };
  };
  const reserveOrFail = async (bytes: number, transient?: number): Promise<BodyRead | null> => {
    if (limits.reserve !== undefined && !limits.reserve(bytes, transient)) {
      return await fail(gatewayMemoryCapacityError());
    }
    reservedBytes = Math.max(placedBytes, bytes - (transient ?? 0));
    if (slowRead !== null && !slowRead.hold(reservedBytes)) return await fail(new ApiError(408, "request_body_timeout"));
    return null;
  };
  // Every spool step: past REQUEST_BODY_MS the client's 408, disabled bucket 413, a failed one Gray's store's 503.
  const spoolFailure = (outcome: unknown): Promise<BodyRead> | null =>
    outcome === "timeout"
      ? fail(new ApiError(408, "request_body_timeout"))
      : outcome === "disabled"
        ? fail(bodyTooLarge(limits.protocol, limits.rawMax, limits.limitSource))
        : outcome === "failed"
          ? fail(storeUnavailable())
          : null;
  try {
    for (;;) {
      let next: ReadableStreamReadResult<Uint8Array> | "timeout" | "broken" | "wire_limit" | "bad_encoding";
      let stopIdleTimer = (): void => {};
      const bounds = [timeout, ...(slotExpired === null ? [] : [slotExpired]), ...(slowRefused === null ? [] : [slowRefused])];
      try {
        if (limits.idleMs !== undefined) {
          const idle = new Promise<"timeout">((resolve) => {
            stopIdleTimer = afterRunning(timers, limits.idleMs!, () => resolve("timeout"));
          });
          next = await Promise.race([reader.read(), idle, ...bounds]);
        } else {
          next = await Promise.race([reader.read(), ...bounds]);
        }
      } catch (err) {
        if (wireTooLarge || err instanceof WireLimitExceeded) next = "wire_limit";
        else if (rawBroken) next = "broken";
        else if (encoded) next = "bad_encoding";
        else next = "broken";
      } finally {
        stopIdleTimer();
      }
      if (next === "timeout") return await fail(new ApiError(408, "request_body_timeout"));
      if (next === "wire_limit") return await fail(bodyTooLarge(limits.protocol, wireLimitReported, limits.limitSource));
      if (next === "bad_encoding") return await fail(new ApiError(400, "invalid_content_encoding"));
      if (next === "broken") return await fail(new ApiError(400, "request_body_incomplete"));
      if (next.done) break;
      const chunk = next.value;
      length += chunk.length;
      if (largeAcquired) slotBytes += chunk.length;
      if (length > limits.limit) return await fail(bodyTooLarge(limits.protocol, limits.limit, limits.limitSource, length));
      const tooHeavy = limits.weigh?.(chunk) ?? null;
      if (tooHeavy !== null) return await fail(tooHeavy);
      watch?.(chunk);
      if (spooled !== null) {
        const wrote = spoolFailure(await store(() => spooled!.write(chunk)));
        if (wrote !== null) return await wrote;
        continue;
      }
      if (limits.largeBody !== undefined && !largeAcquired && length > limits.largeBody.thresholdBytes && length <= limits.rawMax) {
        if (!limits.largeBody.acquire()) return await fail(limits.largeBody.error());
        takeSlot();
      }
      if (buffer !== null) {
        // More than the client stated: the body is not what its header says.
        if (declared !== null && length > declared) return await fail(new ApiError(400, "request_body_incomplete"));
        if (length > buffer.length) {
          const nextSize = Math.min(declared ?? limits.rawMax, Math.max(buffer.length * 2, length));
          const capped = await reserveOrFail(nextSize);
          if (capped !== null) return capped;
          const grown = new Uint8Array(nextSize);
          grown.set(buffer.subarray(0, length - chunk.length), 0);
          buffer = grown;
          report();
        }
        buffer.set(chunk, length - chunk.length);
        continue;
      }
      chunks.push(chunk);
      chunked += chunk.length;
      if (length > limits.rawMax) {
        if (activeSpool === undefined) return await fail(bodyTooLarge(limits.protocol, limits.rawMax, limits.limitSource, length));
        try {
          spooled = await newSpool();
        } catch (error) {
          if (error instanceof LaneContentDisabled) return await fail(bodyTooLarge(limits.protocol, limits.rawMax, limits.limitSource, length));
          return await fail(storeUnavailable());
        }
        releaseLarge();
        report();
        for (const piece of chunks) {
          const wrote = spoolFailure(await store(() => spooled!.write(piece)));
          if (wrote !== null) return await wrote;
        }
        chunks.length = 0;
        chunked = 0;
      } else {
        const capped = await reserveOrFail(chunked);
        if (capped !== null) return capped;
      }
      report();
    }
    if (spooled !== null) {
      const completed = spoolFailure(await store(() => spooled!.complete()));
      if (completed !== null) return await completed;
      return { ok: true, body: { tier: "C", key: spooled.key, length, identity: spooled.identity } };
    }
  } finally {
    if (timer !== null) {
      if (timers === undefined) clearTimeout(timer as ReturnType<typeof setTimeout>);
      else timers.clearTimeout(timer);
    }
    // The body is in (or the read failed): the slot, if still held, is held for what comes after, not for an upload.
    stopSlotClock();
    endSlow();
    if (largeAcquired) limits.largeBody?.read?.();
  }
  let bytes: Uint8Array;
  if (buffer !== null) {
    bytes = length === buffer.length ? buffer : buffer.subarray(0, length);
  } else if (chunks.length === 1) {
    bytes = chunks[0]!;
  } else {
    // Unknown length: the chunks and their join are both held until the join is done; the join is the transient part.
    const capped = await reserveOrFail(chunked + length, length);
    if (capped !== null) return capped;
    held?.(chunked + length);
    bytes = joinChunks(chunks, length);
  }
  buffer = null;
  chunks.length = 0;
  // If Content-Length declared >threshold (acquiring a large-body slot) but the client closed early with <=threshold bytes,
  // release the slot immediately so Tier A bodies never occupy a large-body slot.
  if (largeAcquired && limits.largeBody !== undefined && length <= limits.largeBody.thresholdBytes) {
    releaseLarge();
  }
  return { ok: true, body: { tier: length <= limits.parseMax ? "A" : "B", bytes, length } };
}

/**
 * A tier C body read back from its spool before the first upstream byte (its parse, its tool-call id scan, the Gemini
 * image path's read): with the pre phase's clock stopped, and within what REQUEST_BODY_MS left the body (`deadline`, on
 * `clock`). The read is the size of the client's body, as the spool's writes are, so it is the body's time, not Gray's
 * wait on a dependency (docs/request-path-availability.md M1); counted, a slow read left admission nothing (503
 * billing_admission_unavailable: the e2e's 25 MB body read for 0.8 s at a box load of 70). The pre phase was never its
 * bound: an R2 read that does not answer is given up at the body's deadline, as a write is, and answered 503
 * `request_body_store_unavailable` (Gray's store, not the client); the read goes on in the background.
 */
export async function spoolReadBack<T>(
  read: () => Promise<T>,
  o: { readonly budget: Pick<RequestBudget, "paused" | "pause" | "resume">; readonly deadline: number; readonly clock: () => number; readonly timers?: BodyLimits["timers"] },
): Promise<T | ApiError> {
  const running = !o.budget.paused;
  if (running) o.budget.pause();
  let timer: unknown = null;
  try {
    const waitMs = Math.max(0, o.deadline - o.clock());
    const timeout = new Promise<"timeout">((resolve) => {
      const fire = () => resolve("timeout");
      timer = o.timers === undefined ? setTimeout(fire, waitMs) : o.timers.setTimeout(fire, waitMs);
    });
    const out = await Promise.race([read(), timeout]);
    return out === "timeout" ? storeUnavailable() : out;
  } finally {
    if (timer !== null) {
      if (o.timers === undefined) clearTimeout(timer as ReturnType<typeof setTimeout>);
      else o.timers.clearTimeout(timer);
    }
    if (running) o.budget.resume();
  }
}

function storeUnavailable(): ApiError {
  return new ApiError(503, "request_body_store_unavailable");
}

function joinChunks(chunks: readonly Uint8Array[], length: number): Uint8Array {
  const out = new Uint8Array(length);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}
