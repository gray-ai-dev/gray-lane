/**
 * Strict, fail-closed JSON, byte-cap, hex, and base64 helpers for the C8s verifier.
 *
 * Uses `@gray/json`'s `readSerdeBytes` so duplicate keys at any depth (including escaped-key
 * collisions) are distinguished deterministically from syntax errors, and runs identically in
 * Node and workerd.
 */
import { utf8Bytes } from "@gray/attest";
import { get, isObject, parsePlain, readSerdeBytes, type Json, type JsonObject } from "@gray/json";
import { fail } from "./types.ts";

const HEX_64 = /^[0-9a-f]{64}$/;
const HEX_96 = /^[0-9a-f]{96}$/;
const CANONICAL_B64URL = /^[A-Za-z0-9_-]*$/;
const STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

export function toBytes(input: Uint8Array | string): Uint8Array {
  return typeof input === "string" ? utf8Bytes(input) : input;
}

export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) {
    fail("invalid_schema", "expected even-length lowercase hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Enforces an explicit byte cap BEFORE decoding UTF-8 or parsing JSON, and distinguishes
 * `input_too_large`, `invalid_json`, and `duplicate_json_key`.
 */
export function parseStrictJsonCapped(
  input: Uint8Array | string,
  maxBytes: number,
  label: string,
): { readonly bytes: Uint8Array; readonly text: string; readonly value: Json } {
  const bytes = toBytes(input);
  if (bytes.length > maxBytes) {
    fail("input_too_large", `${label}: ${bytes.length} bytes exceeds maximum ${maxBytes} bytes`);
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes);
  } catch {
    fail("invalid_json", `${label}: invalid UTF-8`);
  }
  let parsed: { readonly value: Json; readonly duplicateKeys: boolean };
  try {
    parsed = readSerdeBytes(bytes);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    fail("invalid_json", `${label}: ${msg}`);
  }
  if (parsed.duplicateKeys) {
    fail("duplicate_json_key", `${label}: duplicate JSON object key`);
  }
  return { bytes, text, value: parsed.value };
}

/**
 * Validates that `value` is a JSON object carrying every `required` member and NO member outside
 * `required` U `optional`. Extra keys always fail with `unknown_field`; missing keys or wrong
 * container type fail with `invalid_schema`.
 */
export function readStrictObject(
  value: Json | undefined,
  label: string,
  required: readonly string[],
  optional: readonly string[] = [],
): JsonObject {
  if (value === undefined || !isObject(value)) {
    fail("invalid_schema", `${label}: expected JSON object`);
  }
  const allowed = new Set<string>([...required, ...optional]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      fail("unknown_field", `${label}: unexpected field "${key}"`);
    }
  }
  for (const key of required) {
    if (get(value, key) === undefined) {
      fail("invalid_schema", `${label}: missing required field "${key}"`);
    }
  }
  return value;
}

export function readString(value: Json | undefined, label: string): string {
  if (typeof value !== "string") {
    fail("invalid_schema", `${label}: expected string`);
  }
  return value;
}

export function readNonEmptyString(value: Json | undefined, label: string): string {
  const s = readString(value, label);
  if (s.length === 0) fail("invalid_schema", `${label}: expected non-empty string`);
  return s;
}

/** Reads an exact non-negative safe integer (handling `@gray/json`'s `bigint` integers). */
export function readSafeInt(value: Json | undefined, label: string, min = 0, max = Number.MAX_SAFE_INTEGER): number {
  let n: number;
  if (typeof value === "bigint") {
    if (value < BigInt(min) || value > BigInt(max)) {
      fail("invalid_schema", `${label}: integer out of range [${min}, ${max}]`);
    }
    n = Number(value);
  } else if (typeof value === "number" && Number.isSafeInteger(value)) {
    if (value < min || value > max) {
      fail("invalid_schema", `${label}: integer out of range [${min}, ${max}]`);
    }
    n = value;
  } else {
    fail("invalid_schema", `${label}: expected integer`);
  }
  return n;
}

export function readHex64(value: Json | undefined, label: string): string {
  const s = readString(value, label);
  if (!HEX_64.test(s)) fail("invalid_schema", `${label}: expected 64 lowercase hex characters`);
  return s;
}

export function readHex96(value: Json | undefined, label: string): string {
  const s = readString(value, label);
  if (!HEX_96.test(s)) fail("invalid_schema", `${label}: expected 96 lowercase hex characters`);
  return s;
}

export function readStringArray(value: Json | undefined, label: string, allowNull = false): string[] {
  if (allowNull && value === null) return [];
  if (!Array.isArray(value)) fail("invalid_schema", `${label}: expected array`);
  const out: string[] = [];
  for (let i = 0; i < value.length; i += 1) {
    out.push(readString(value[i], `${label}[${i}]`));
  }
  return out;
}

/** Decodes standard padded base64 (skipping CR/LF as Go's `encoding/base64.StdEncoding` does). */
export function decodeBase64Std(src: string, label: string): Uint8Array {
  const cleaned = src.replace(/[\r\n]/g, "");
  if (cleaned.length === 0) return new Uint8Array(0);
  if (cleaned.length % 4 !== 0) {
    fail("invalid_schema", `${label}: invalid standard base64 length`);
  }
  const out = new Uint8Array((cleaned.length / 4) * 3);
  let o = 0;
  for (let i = 0; i < cleaned.length; i += 4) {
    const c0 = cleaned[i]!;
    const c1 = cleaned[i + 1]!;
    const c2 = cleaned[i + 2]!;
    const c3 = cleaned[i + 3]!;
    const v0 = STD_ALPHABET.indexOf(c0);
    const v1 = STD_ALPHABET.indexOf(c1);
    if (v0 < 0 || v1 < 0) fail("invalid_schema", `${label}: invalid base64 character`);
    const pad2 = c2 === "=";
    const pad3 = c3 === "=";
    if (pad2 && !pad3) fail("invalid_schema", `${label}: invalid base64 padding`);
    if ((pad2 || pad3) && i + 4 !== cleaned.length) {
      fail("invalid_schema", `${label}: interior base64 padding`);
    }
    const v2 = pad2 ? 0 : STD_ALPHABET.indexOf(c2);
    const v3 = pad3 ? 0 : STD_ALPHABET.indexOf(c3);
    if (v2 < 0 || v3 < 0) fail("invalid_schema", `${label}: invalid base64 character`);
    const bits = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[o++] = (bits >> 16) & 0xff;
    if (!pad2) out[o++] = (bits >> 8) & 0xff;
    if (!pad3) out[o++] = bits & 0xff;
  }
  return out.subarray(0, o);
}

/**
 * Decodes canonical unpadded base64url (rejects padding, whitespace, and non-zero trailing bits).
 */
export function decodeBase64UrlStrict(src: string, label: string): Uint8Array {
  if (src.length % 4 === 1 || !CANONICAL_B64URL.test(src)) {
    fail("invalid_schema", `${label}: expected canonical unpadded base64url`);
  }
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  const fullQuads = Math.floor(src.length / 4);
  const rem = src.length % 4;
  const byteLen = fullQuads * 3 + (rem === 2 ? 1 : rem === 3 ? 2 : 0);
  const out = new Uint8Array(byteLen);
  let o = 0;
  for (let i = 0; i < fullQuads * 4; i += 4) {
    const bits =
      (alphabet.indexOf(src[i]!) << 18) |
      (alphabet.indexOf(src[i + 1]!) << 12) |
      (alphabet.indexOf(src[i + 2]!) << 6) |
      alphabet.indexOf(src[i + 3]!);
    out[o++] = (bits >> 16) & 0xff;
    out[o++] = (bits >> 8) & 0xff;
    out[o++] = bits & 0xff;
  }
  if (rem === 2) {
    const v0 = alphabet.indexOf(src[fullQuads * 4]!);
    const v1 = alphabet.indexOf(src[fullQuads * 4 + 1]!);
    if ((v1 & 0x0f) !== 0) {
      fail("invalid_schema", `${label}: non-canonical base64url trailing bits`);
    }
    out[o++] = (v0 << 2) | (v1 >> 4);
  } else if (rem === 3) {
    const v0 = alphabet.indexOf(src[fullQuads * 4]!);
    const v1 = alphabet.indexOf(src[fullQuads * 4 + 1]!);
    const v2 = alphabet.indexOf(src[fullQuads * 4 + 2]!);
    if ((v2 & 0x03) !== 0) {
      fail("invalid_schema", `${label}: non-canonical base64url trailing bits`);
    }
    const bits = (v0 << 12) | (v1 << 6) | v2;
    out[o++] = (bits >> 10) & 0xff;
    out[o++] = (bits >> 2) & 0xff;
  }
  return out;
}

/**
 * Extracts the exact raw JSON substring of a nested object member path (e.g. `["payload", "allowlist"]`)
 * from an ALREADY strict-validated JSON document, without re-serializing.
 * Preserving exact bytes is essential so SHA-256 digests match RTMR[3] policy measurements.
 */
export function extractRawJsonMemberSlice(text: string, path: readonly string[]): string | null {
  let pos = skipWs(text, 0);
  for (let step = 0; step < path.length; step += 1) {
    const targetKey = path[step]!;
    if (text[pos] !== "{") return null;
    pos = skipWs(text, pos + 1);
    let foundStart = -1;
    let foundEnd = -1;
    while (pos < text.length && text[pos] !== "}") {
      const keyRange = scanJsonString(text, pos);
      if (keyRange === null) return null;
      const decodedKey = parsePlain(text.slice(keyRange.start, keyRange.end)) as string;
      pos = skipWs(text, keyRange.end);
      if (text[pos] !== ":") return null;
      const valStart = skipWs(text, pos + 1);
      const valEnd = scanJsonValueEnd(text, valStart);
      if (valEnd === null) return null;
      if (decodedKey === targetKey) {
        foundStart = valStart;
        foundEnd = valEnd;
        break;
      }
      pos = skipWs(text, valEnd);
      if (text[pos] === ",") pos = skipWs(text, pos + 1);
      else if (text[pos] !== "}") return null;
    }
    if (foundStart < 0) return null;
    if (step === path.length - 1) {
      return text.slice(foundStart, foundEnd);
    }
    pos = foundStart;
  }
  return null;
}

function skipWs(text: string, pos: number): number {
  while (pos < text.length) {
    const c = text.charCodeAt(pos);
    if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) pos += 1;
    else break;
  }
  return pos;
}

function scanJsonString(text: string, start: number): { readonly start: number; readonly end: number } | null {
  if (text[start] !== '"') return null;
  let i = start + 1;
  while (i < text.length) {
    const c = text[i]!;
    if (c === "\\") {
      i += 2;
      continue;
    }
    if (c === '"') return { start, end: i + 1 };
    i += 1;
  }
  return null;
}

function scanJsonValueEnd(text: string, start: number): number | null {
  const ch = text[start];
  if (ch === undefined) return null;
  if (ch === '"') return scanJsonString(text, start)?.end ?? null;
  if (ch === "{" || ch === "[") {
    let depth = 0;
    let i = start;
    while (i < text.length) {
      const c = text[i]!;
      if (c === '"') {
        const s = scanJsonString(text, i);
        if (s === null) return null;
        i = s.end;
        continue;
      }
      if (c === "{" || c === "[") depth += 1;
      else if (c === "}" || c === "]") {
        depth -= 1;
        if (depth === 0) return i + 1;
      }
      i += 1;
    }
    return null;
  }
  // Primitive (number, true, false, null).
  let i = start;
  while (i < text.length) {
    const c = text[i]!;
    if (c === "," || c === "}" || c === "]" || c === " " || c === "\t" || c === "\n" || c === "\r") break;
    i += 1;
  }
  return i > start ? i : null;
}
