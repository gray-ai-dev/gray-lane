import { bytesToLowerHex, utf8Bytes } from "@gray/attest";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";

/**
 * Prompt and KV cache isolation token (`X-Gray-Cache-Scope`) and pre-delivery echo verification
 * (`X-Gray-Cache-Scope-Sha256`) for attested external upstreams (docs/design/attested-upstream-rollout.md §6,
 * docs/api-provider-standard.en.md §15).
 *
 * ```text
 * scope = base64url(truncate_128(HMAC-SHA256(k_scope, LP("gray-cache-scope/v1")
 *                                            || LP(upstream_id) || LP(workspace_id))))
 * ```
 *
 * `LP(s)` is a u32 big-endian UTF-8 byte length prefix followed by `UTF8(s)`, matching `affinity.ts`
 * so field boundaries cannot collide. `truncate_128` takes the first 16 bytes, encoded with unpadded
 * RFC 4648 §5 base64url (22 ASCII characters matching `/^[A-Za-z0-9_-]{22}$/`).
 *
 * Pure functional core: zero I/O, zero global clock, zero network.
 */

export const CACHE_SCOPE_DOMAIN = "gray-cache-scope/v1";

/** Guest agent `GetKey` path for `k_scope` (app_id + path scoped, stable across entry image releases and replicas). */
export const CACHE_SCOPE_KEY_PATH = "gray-lane/v1/cache-scope";

/** HKDF-SHA256 info binding raw `GetKey` material into the 32-byte `k_scope` key. */
export const CACHE_SCOPE_KEY_INFO = "gray-lane-cache-scope-key-v1";

/** Request header sent to attested upstreams carrying the opaque 22-character unpadded base64url scope token. */
export const CACHE_SCOPE_HEADER = "x-gray-cache-scope";

/** Response header echoed by attested upstreams on `2xx` responses: lowercase 64-hex `sha256(UTF8(scope))`. */
export const CACHE_SCOPE_SHA256_HEADER = "x-gray-cache-scope-sha256";

/** Closed refusal and alert code emitted when a `2xx` attested response omits or mismatches the scope echo. */
export const CACHE_SCOPE_ECHO_MISMATCH = "cache_scope_echo_mismatch";

/** Exact wire grammar for `X-Gray-Cache-Scope`: 128 bits as 22 unpadded base64url characters. */
export const CACHE_SCOPE_TOKEN_PATTERN = /^[A-Za-z0-9_-]{22}$/;

/** Exact wire grammar for `X-Gray-Cache-Scope-Sha256` and `upstream.verified.cache_scope_sha256`. */
export const CACHE_SCOPE_SHA256_PATTERN = /^[0-9a-f]{64}$/;

const B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const U32_MAX = 0xffff_ffff;
const encoder = new TextEncoder();

export interface CacheScopeToken {
  /** Opaque 22-character unpadded base64url token sent in `X-Gray-Cache-Scope`. */
  readonly token: string;
  /** Bare 64 lowercase hex `sha256(UTF8(token))` expected in `X-Gray-Cache-Scope-Sha256` and recorded in receipts. */
  readonly sha256: string;
}

export type CacheScopeEchoFailureReason = "missing" | "duplicate" | "malformed" | "mismatch";

export type CacheScopeEchoResult =
  | { readonly ok: true; readonly observedSha256: string }
  | { readonly ok: false; readonly reason: CacheScopeEchoFailureReason };

/**
 * Derives the 32-byte `k_scope` key from 32-byte dstack guest-agent `GetKey(CACHE_SCOPE_KEY_PATH)` material
 * via HKDF-SHA256 with empty salt and `CACHE_SCOPE_KEY_INFO`. Callers must zero `material` after use.
 */
export async function cacheScopeKeyFromMaterial(material: Uint8Array): Promise<Uint8Array> {
  if (material.length !== 32) throw new Error("the cache-scope GetKey answer is 32 bytes");
  const base = await crypto.subtle.importKey("raw", material, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: encoder.encode(CACHE_SCOPE_KEY_INFO) },
    base,
    256,
  );
  return new Uint8Array(bits);
}

/** Encodes `bytes` as unpadded RFC 4648 §5 base64url. */
export function encodeBase64UrlUnpadded(bytes: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out += B64URL_ALPHABET[(n >>> 18) & 0x3f]!;
    out += B64URL_ALPHABET[(n >>> 12) & 0x3f]!;
    out += B64URL_ALPHABET[(n >>> 6) & 0x3f]!;
    out += B64URL_ALPHABET[n & 0x3f]!;
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i]!;
    out += B64URL_ALPHABET[(n >>> 2) & 0x3f]!;
    out += B64URL_ALPHABET[(n & 0x03) << 4]!;
  } else if (rem === 2) {
    const n = (bytes[i]! << 8) | bytes[i + 1]!;
    out += B64URL_ALPHABET[(n >>> 10) & 0x3f]!;
    out += B64URL_ALPHABET[(n >>> 4) & 0x3f]!;
    out += B64URL_ALPHABET[(n & 0x0f) << 2]!;
  }
  return out;
}

function lengthPrefixed(text: string): Uint8Array {
  const bytes = encoder.encode(text);
  if (bytes.length > U32_MAX) throw new Error("a cache-scope input exceeds u32 length prefix");
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length, false);
  out.set(bytes, 4);
  return out;
}

function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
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

/** Constant-time byte comparison for fixed-length ASCII digests. */
function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/** Computes the bare 64-lowercase-hex SHA-256 of the UTF-8 `X-Gray-Cache-Scope` token value. */
export function cacheScopeSha256(token: string): string {
  return bytesToLowerHex(sha256(utf8Bytes(token)));
}

/**
 * Derives one opaque 128-bit cache-isolation scope token and its expected SHA-256 echo digest for
 * `(upstreamId, workspaceId)` under the 32-byte `key` (`k_scope`). Callers derive this once per
 * attempt before sending and verify the response echo against the returned `sha256`.
 */
export function deriveCacheScope(key: Uint8Array, upstreamId: string, workspaceId: string): CacheScopeToken {
  if (key.length !== 32) throw new Error("k_scope must be 32 bytes");
  if (upstreamId.length === 0) throw new Error("upstreamId must be non-empty");
  if (workspaceId.length === 0) throw new Error("workspaceId must be non-empty");
  const message = concatBytes(
    lengthPrefixed(CACHE_SCOPE_DOMAIN),
    lengthPrefixed(upstreamId),
    lengthPrefixed(workspaceId),
  );
  const digest = hmac(sha256, key, message);
  const token = encodeBase64UrlUnpadded(digest.subarray(0, 16));
  return { token, sha256: cacheScopeSha256(token) };
}

/**
 * Removes every header whose lowercased `_`-to-`-` normalized name equals `x-gray-cache-scope` or
 * starts with `x-gray-cache-scope-` (covering `X-Gray-Cache-Scope`, `X-Gray-Cache-Scope-Sha256`,
 * and underscore/case smuggling variants).
 */
export function stripCacheScopeHeaders(headers: Headers): void {
  const toDelete: string[] = [];
  for (const [name] of headers) {
    const normalized = name.toLowerCase().replaceAll("_", "-");
    if (normalized === CACHE_SCOPE_HEADER || normalized.startsWith(`${CACHE_SCOPE_HEADER}-`)) {
      toDelete.push(name);
    }
  }
  for (const name of toDelete) headers.delete(name);
}

/**
 * Verifies the `X-Gray-Cache-Scope-Sha256` echo header on a `2xx` attested upstream response
 * against `expectedSha256` (computed from the exact token sent on this attempt).
 *
 * Fails closed on:
 * - missing header (`missing`)
 * - multiple header spellings (e.g. underscore variant alongside hyphenated) or comma-joined duplicates (`duplicate`)
 * - underscore-only header name or value not matching strict 64 lowercase hex (`malformed`)
 * - constant-time digest mismatch (`mismatch`)
 */
export function verifyCacheScopeEcho(headers: Headers, expectedSha256: string): CacheScopeEchoResult {
  if (!CACHE_SCOPE_SHA256_PATTERN.test(expectedSha256)) {
    return { ok: false, reason: "malformed" };
  }
  const matches: { readonly name: string; readonly value: string }[] = [];
  for (const [name, value] of headers) {
    const normalized = name.toLowerCase().replaceAll("_", "-");
    if (normalized === CACHE_SCOPE_SHA256_HEADER) {
      matches.push({ name, value });
    }
  }
  if (matches.length === 0) return { ok: false, reason: "missing" };
  if (matches.length > 1) return { ok: false, reason: "duplicate" };
  const single = matches[0]!;
  if (single.name.includes("_")) return { ok: false, reason: "malformed" };
  if (single.value.includes(",")) return { ok: false, reason: "duplicate" };
  const observed = single.value.trim();
  if (!CACHE_SCOPE_SHA256_PATTERN.test(observed)) return { ok: false, reason: "malformed" };
  if (!constantTimeEqualBytes(utf8Bytes(observed), utf8Bytes(expectedSha256))) {
    return { ok: false, reason: "mismatch" };
  }
  return { ok: true, observedSha256: observed };
}
