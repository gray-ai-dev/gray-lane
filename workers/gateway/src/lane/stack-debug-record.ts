import { jcsBytes, type RelayStackChanges } from "@gray/attest";
import type { Json, JsonObject } from "@gray/json";
import type { LaneProtocol } from "@gray/lane";
import { STACK_ATTEMPT_CLASSES, STACK_VENDOR_CODES, type StackAttemptClass, type StackVendorCode } from "@gray/lane-wire";
import { STACK_BODY_MAX_BYTES } from "./body-limits.ts";
import type { StackFeedAttempt } from "./stack.ts";

/**
 * The most raw bytes of one body (the client's, or a forwarded one) a capture keeps: 4 MiB (`STACK_BODY_MAX_BYTES`), as
 * much as a record can carry (`RELAY_DEBUG_RECORD_MAX_BYTES`). A larger body is kept as a copy of its first bytes and its
 * full size, so a 32 MiB request's buffer is never held for a grant (the record cuts it anyway).
 */
export const DEBUG_BODY_KEPT_MAX_BYTES = STACK_BODY_MAX_BYTES;

/**
 * A request's debug record (docs/design/relay-debug-sharing.md §2, P0-10): what Gray's own programs in the relay's VM
 * saw of one call to the relay's container, and nothing else. Nothing in it comes from the relay's software: the
 * client's request is the bytes the entry forwarded over the hop; each attempt's forwarded body, its vendor's status,
 * headers, structured error metadata (never free-text upstream error bodies), its account, timing and end are egress's
 * records of the calls that named this rid (egress numbers a call by the rid it carries and records the bytes it
 * forwards and receives itself); the answer is what this lane released to the client after checking it against egress's
 * record. The relay's own logs are not in it: they stay in its container's memory.
 *
 * `debugRecordOf` writes it as canonical JCS (RFC 8785 / ACI canonical JSON: sorted keys, exact integers, no
 * whitespace) within `maxBytes`: when the whole bodies do not fit, every body is cut to one common length (the longest
 * that fits), at a UTF-8 character boundary, and says so (`truncated`, with its full size).
 */

export const DEBUG_RECORD_FORMAT = "gray-debug-record/1";

const ATTEMPT_CLASSES: ReadonlySet<string> = new Set(STACK_ATTEMPT_CLASSES);
const VENDOR_CODES: ReadonlySet<string> = new Set(STACK_VENDOR_CODES);
const ASCII_KEY = /^[\u0000-\u007f]*$/;

/**
 * One attempt sanitized for debug capture (P0-10): drops raw upstream `errorBody` bytes and `events` hashes at
 * capture time, keeping only `errorBodyBytes` length and `eventCount` so `capturedBytes` accurately bounds memory
 * and raw vendor error bodies never sit in memory.
 */
export interface CapturedAttempt {
  readonly n: number;
  readonly accepted: StackFeedAttempt["accepted"];
  readonly refused: StackFeedAttempt["refused"];
  readonly response: StackFeedAttempt["response"];
  readonly eventCount: number;
  /** Length in bytes of the raw upstream error body, or null when no error body was observed. */
  readonly errorBodyBytes: number | null;
  readonly errorBody?: never;
  readonly forwarded: StackFeedAttempt["forwarded"];
  readonly end: StackFeedAttempt["end"];
  readonly class: StackFeedAttempt["class"];
  readonly vendorCode: StackFeedAttempt["vendorCode"];
  readonly at: number;
  readonly responseAt: number | null;
  readonly endedAt: number | null;
}

/** One call as the backend saw it, sanitized and kept by the stack VM's debug store until a grant takes it or it expires. */
export interface CapturedCall {
  /** The `X-Gray-Request` of the call: the container's id of the request. */
  readonly rid: string;
  /** The lane's clock when the call started. */
  readonly startedAt: number;
  readonly protocol: LaneProtocol;
  /** The client's path and raw query (no `?`). */
  readonly path: string;
  readonly query: string;
  /** The client's headers the record names (behaviour headers, `user-agent`, `accept`): never a credential. */
  readonly headers: Readonly<Record<string, string>>;
  /** The client's bytes, up to `DEBUG_BODY_KEPT_MAX_BYTES` of them. */
  readonly body: Uint8Array;
  /** The client's body's full size (more than `body` when the capture cut it). */
  readonly bodySize: number;
  /** Sanitized records of each egress call that named the rid (never holds raw `errorBody` bytes). */
  readonly attempts: readonly CapturedAttempt[];
  readonly answer: {
    readonly status: number;
    readonly stream: boolean;
    /** The peer hop's outcome and code (`end`). */
    readonly outcome: string;
    readonly code: string | null;
    readonly servedAttempt: number | null;
    /** The bytes the client was written, up to the capture bound, and how many it was written in all. */
    readonly bytes: Uint8Array;
    readonly size: number;
  };
}

/** Input accepted by `capture()` / `debugRecordOf()`: raw `StackFeedAttempt` entries are stripped at capture time. */
export interface CapturedCallInput extends Omit<CapturedCall, "attempts" | "bodySize"> {
  readonly attempts: readonly (CapturedAttempt | StackFeedAttempt)[];
  /** Absent: the whole body was passed. */
  readonly bodySize?: number;
}

/** A body's first `DEBUG_BODY_KEPT_MAX_BYTES`, copied (a view would keep the whole buffer), or the body itself. */
export function keptDebugBody(bytes: Uint8Array): Uint8Array {
  return bytes.length > DEBUG_BODY_KEPT_MAX_BYTES ? bytes.slice(0, DEBUG_BODY_KEPT_MAX_BYTES) : bytes;
}

/** Strip raw `errorBody` bytes (and event digest arrays) from an attempt, retaining only `errorBodyBytes` and `eventCount`. */
export function sanitizeCapturedAttempt(attempt: CapturedAttempt | StackFeedAttempt): CapturedAttempt {
  const errorBodyBytes = "errorBodyBytes" in attempt ? attempt.errorBodyBytes : attempt.errorBody === null ? null : attempt.errorBody.length;
  const eventCount = "eventCount" in attempt ? attempt.eventCount : attempt.events.length;
  return {
    n: attempt.n,
    accepted: attempt.accepted,
    refused: attempt.refused,
    response: attempt.response,
    eventCount,
    errorBodyBytes,
    forwarded: attempt.forwarded === null || attempt.forwarded.bytes === null ? attempt.forwarded : { bytes: keptDebugBody(attempt.forwarded.bytes), size: attempt.forwarded.size },
    end: attempt.end,
    class: attempt.class,
    vendorCode: attempt.vendorCode,
    at: attempt.at,
    responseAt: attempt.responseAt,
    endedAt: attempt.endedAt,
  };
}

/** Strip raw `errorBody` bytes from every attempt on a call, and cut every body to `DEBUG_BODY_KEPT_MAX_BYTES`, before storing it in memory. */
export function sanitizeCapturedCall(call: CapturedCallInput): CapturedCall {
  return {
    rid: call.rid,
    startedAt: call.startedAt,
    protocol: call.protocol,
    path: call.path,
    query: call.query,
    headers: call.headers,
    body: keptDebugBody(call.body),
    bodySize: call.bodySize ?? call.body.length,
    attempts: call.attempts.map(sanitizeCapturedAttempt),
    answer: call.answer,
  };
}

/** The bytes a captured call holds in memory (raw `errorBody` bytes are dropped at capture time). */
export function capturedBytes(call: CapturedCallInput): number {
  let total = call.body.length + call.answer.bytes.length;
  for (const attempt of call.attempts) total += attempt.forwarded?.bytes?.length ?? 0;
  return total;
}

interface Part {
  readonly bytes: Uint8Array | null;
  /** The body's full size (more than `bytes` when the capture already cut it). */
  readonly size: number;
}

const STRICT = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function intOf(value: number | bigint): bigint {
  if (typeof value === "bigint") return value;
  if (!Number.isFinite(value)) return 0n;
  return BigInt(Math.trunc(value));
}

function closedAttemptClass(value: StackAttemptClass | null): StackAttemptClass | null {
  return typeof value === "string" && ATTEMPT_CLASSES.has(value) ? value : null;
}

function closedVendorCode(value: StackVendorCode | null): StackVendorCode | null {
  return typeof value === "string" && VENDOR_CODES.has(value) ? value : null;
}

function asciiHeaders(headers: Readonly<Record<string, string>>): JsonObject {
  const out: JsonObject = {};
  for (const [key, value] of Object.entries(headers)) {
    if (ASCII_KEY.test(key) && typeof value === "string") out[key] = value;
  }
  return out;
}

function canonicalChanged(changed: RelayStackChanges | null): Json {
  if (changed === null) return null;
  return {
    added_bytes: intOf(changed.added_bytes),
    body: changed.body.map((entry) => ({
      added_bytes: intOf(entry.added_bytes),
      op: entry.op,
      path: entry.path,
      removed_bytes: intOf(entry.removed_bytes),
      ...(entry.value_jcs === undefined ? {} : { value_jcs: entry.value_jcs }),
    })),
    headers: changed.headers.map((entry) => ({
      added_bytes: intOf(entry.added_bytes),
      name: entry.name,
      op: entry.op,
      removed_bytes: intOf(entry.removed_bytes),
      ...(entry.value === undefined ? {} : { value: entry.value }),
    })),
    omitted: intOf(changed.omitted),
    removed_bytes: intOf(changed.removed_bytes),
    values: changed.values,
  };
}

/** Bounded structured error metadata for a failing attempt (P0-10): never includes raw upstream error body bytes. */
function errorMeta(attempt: CapturedAttempt): Json {
  const status = attempt.response === null ? null : attempt.response.status;
  if (attempt.errorBodyBytes === null && (status === null || status < 400)) return null;
  return {
    bytes: intOf(attempt.errorBodyBytes ?? 0),
    class: closedAttemptClass(attempt.class),
    status: status === null ? null : intOf(status),
    vendor_code: closedVendorCode(attempt.vendorCode),
  };
}

/** `bytes` cut to at most `max`, back to a UTF-8 character boundary. */
function cut(bytes: Uint8Array, max: number): Uint8Array {
  if (bytes.length <= max) return bytes;
  let end = max;
  while (end > 0 && (bytes[end]! & 0xc0) === 0x80) end -= 1;
  return bytes.subarray(0, end);
}

function base64(bytes: Uint8Array): string {
  let binary = "";
  for (let at = 0; at < bytes.length; at += 0x8000) binary += String.fromCharCode(...bytes.subarray(at, at + 0x8000));
  return btoa(binary);
}

/** A body in the record: UTF-8 text when it is, else base64; with its full size and whether it was cut. */
function bodyJson(part: Part | null, max: number): Json {
  if (part === null) return null;
  if (part.bytes === null) return { bytes: intOf(part.size), omitted: true };
  const kept = cut(part.bytes, max);
  const truncated = kept.length < part.size;
  let text: string | null = null;
  try {
    text = STRICT.decode(kept);
  } catch {
    text = null;
  }
  return text === null
    ? { bytes: intOf(part.size), data: base64(kept), encoding: "base64", truncated }
    : { bytes: intOf(part.size), data: text, encoding: "utf8", truncated };
}

function document(call: CapturedCall, relayId: string, max: number): JsonObject {
  return {
    answer: {
      body: bodyJson({ bytes: call.answer.bytes, size: call.answer.size }, max),
      code: call.answer.code,
      outcome: call.answer.outcome,
      served_attempt: call.answer.servedAttempt === null ? null : intOf(call.answer.servedAttempt),
      status: intOf(call.answer.status),
      stream: call.answer.stream,
    },
    attempts: call.attempts.map((attempt) => ({
      account_id: attempt.accepted?.accountId ?? attempt.refused?.accountId ?? null,
      at_ms: intOf(Math.floor(attempt.at)),
      body: attempt.forwarded === null ? null : bodyJson({ bytes: attempt.forwarded.bytes, size: attempt.forwarded.size }, max),
      changed: canonicalChanged(attempt.accepted?.changed ?? null),
      end:
        attempt.end === null
          ? null
          : {
              at_ms: attempt.endedAt === null ? null : intOf(Math.floor(attempt.endedAt)),
              bytes: intOf(attempt.end.bytes),
              class: closedAttemptClass(attempt.class),
              reason: attempt.end.reason,
              vendor_code: closedVendorCode(attempt.vendorCode),
            },
      error: errorMeta(attempt),
      events: intOf(attempt.eventCount),
      method: attempt.accepted?.method ?? null,
      n: intOf(attempt.n),
      path: attempt.accepted?.path ?? null,
      proxy_id: attempt.accepted?.proxyId ?? attempt.refused?.proxyId ?? null,
      refused: attempt.refused === null ? null : { code: attempt.refused.code, header: attempt.refused.header, path: attempt.refused.path },
      response:
        attempt.response === null
          ? null
          : {
              at_ms: attempt.responseAt === null ? null : intOf(Math.floor(attempt.responseAt)),
              headers: asciiHeaders(attempt.response.headers),
              status: intOf(attempt.response.status),
              stream: attempt.response.stream,
            },
    })),
    format: DEBUG_RECORD_FORMAT,
    relay_id: relayId,
    request: {
      body: bodyJson({ bytes: call.body, size: call.bodySize }, max),
      headers: asciiHeaders(call.headers),
      path: call.path,
      protocol: call.protocol,
      query: call.query,
    },
    rid: call.rid,
    started_at_ms: intOf(Math.floor(call.startedAt)),
  };
}

/**
 * The record's canonical JCS bytes, at most `maxBytes`: whole when it fits, else with every body cut to the longest
 * common length that fits (found by bisection). Null when even empty bodies do not fit (a record of metadata alone over
 * the bound: never, for attempts_max calls).
 */
export function debugRecordOf(call: CapturedCallInput, relayId: string, maxBytes: number): Uint8Array | null {
  const sanitized = sanitizeCapturedCall(call);
  const encode = (max: number): Uint8Array => jcsBytes(document(sanitized, relayId, max));
  const whole = encode(Number.MAX_SAFE_INTEGER);
  if (whole.length <= maxBytes) return whole;
  let low = 0;
  let high = Math.max(sanitized.body.length, sanitized.answer.bytes.length, ...sanitized.attempts.map((attempt) => attempt.forwarded?.bytes?.length ?? 0));
  let best = encode(0);
  if (best.length > maxBytes) return null;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    const tried = encode(mid);
    if (tried.length <= maxBytes) {
      low = mid;
      best = tried;
    } else {
      high = mid - 1;
    }
  }
  return best;
}
