import { toJsonString } from "@gray/json";
import { SESSION_ID_PATTERN, SESSION_OBJECT_MAX_BYTES, verifyAttestedSessionBytes } from "@gray/lane-wire";
import { clientIpOf } from "./attestation.ts";
import { aciHeaders } from "./receipts.ts";

/**
 * Unauthenticated content-addressed attested session route (`GET /v1/aci/sessions/{id}`).
 *
 * Serves immutable `c8s-session/1` documents verified against their SHA-256 content address before
 * caching or returning bytes. Listing (`""`) and any malformed identifier return 404 before rate
 * limiting, negative caching, or bridge reads.
 */

export const SESSIONS_PATH = "/v1/aci/sessions/";
export const SESSION_ROUTE_BURST_LIMIT = 60;
export const SESSION_ROUTE_REFILL_PER_SECOND = 10;
export const SESSION_ROUTE_GLOBAL_BURST_LIMIT = 120;
export const SESSION_ROUTE_GLOBAL_REFILL_PER_SECOND = 20;
export const SESSION_ROUTE_MAX_INFLIGHT = 16;
export const SESSION_POSITIVE_CACHE_MAX_ENTRIES = 256;
export const SESSION_POSITIVE_CACHE_MAX_BYTES = 2 * 1024 * 1024;
export const SESSION_NEGATIVE_CACHE_TTL_MS = 5_000;
export const SESSION_GUARD_MAX_ENTRIES = 4_096;

interface IpBucket {
  tokens: number;
  atMs: number;
}

export interface AttestedSessionRouteGuardOptions {
  readonly burstLimit?: number;
  readonly refillPerSecond?: number;
  readonly globalBurstLimit?: number;
  readonly globalRefillPerSecond?: number;
  readonly maxInflight?: number;
  readonly positiveCacheMaxEntries?: number;
  readonly positiveCacheMaxBytes?: number;
  readonly negativeCacheTtlMs?: number;
  readonly maxGuardEntries?: number;
}

/**
 * Per-boot guard for `GET /v1/aci/sessions/{id}`: global and per-IP token buckets (preventing
 * `cf-connecting-ip` rotation bypass behind Spectrum L4), bounded in-flight lookup concurrency,
 * byte- and entry-bounded positive LRU cache of verified canonical JCS bytes, and short-TTL
 * negative LRU cache keyed by session ID.
 */
export class AttestedSessionRouteGuard {
  readonly #burstLimit: number;
  readonly #refillPerSecond: number;
  readonly #globalBurstLimit: number;
  readonly #globalRefillPerSecond: number;
  readonly #maxInflight: number;
  readonly #positiveMaxEntries: number;
  readonly #positiveMaxBytes: number;
  readonly #negativeTtlMs: number;
  readonly #maxGuardEntries: number;

  #globalBucket: IpBucket | null = null;
  readonly #buckets = new Map<string, IpBucket>();
  readonly #positive = new Map<string, Uint8Array>();
  readonly #missing = new Map<string, number>();
  #positiveBytes = 0;
  #inflight = 0;

  constructor(options: AttestedSessionRouteGuardOptions = {}) {
    this.#burstLimit = options.burstLimit ?? SESSION_ROUTE_BURST_LIMIT;
    this.#refillPerSecond = options.refillPerSecond ?? SESSION_ROUTE_REFILL_PER_SECOND;
    this.#globalBurstLimit = options.globalBurstLimit ?? SESSION_ROUTE_GLOBAL_BURST_LIMIT;
    this.#globalRefillPerSecond = options.globalRefillPerSecond ?? SESSION_ROUTE_GLOBAL_REFILL_PER_SECOND;
    this.#maxInflight = options.maxInflight ?? SESSION_ROUTE_MAX_INFLIGHT;
    this.#positiveMaxEntries = options.positiveCacheMaxEntries ?? SESSION_POSITIVE_CACHE_MAX_ENTRIES;
    this.#positiveMaxBytes = options.positiveCacheMaxBytes ?? SESSION_POSITIVE_CACHE_MAX_BYTES;
    this.#negativeTtlMs = options.negativeCacheTtlMs ?? SESSION_NEGATIVE_CACHE_TTL_MS;
    this.#maxGuardEntries = options.maxGuardEntries ?? SESSION_GUARD_MAX_ENTRIES;
  }

  get inflight(): number {
    return this.#inflight;
  }

  get positiveCacheEntries(): number {
    return this.#positive.size;
  }

  get positiveCacheBytes(): number {
    return this.#positiveBytes;
  }

  take(ip: string, nowMs: number): { readonly allowed: true } | { readonly allowed: false; readonly retryAfterSeconds: number } {
    // Evaluate the global bucket first so a global rejection never burns a per-IP token.
    const globalTokens =
      this.#globalBucket === null
        ? this.#globalBurstLimit
        : Math.min(
            this.#globalBurstLimit,
            this.#globalBucket.tokens +
              Math.max(0, (nowMs - this.#globalBucket.atMs) / 1000) * this.#globalRefillPerSecond,
          );
    if (globalTokens < 1) {
      this.#globalBucket = { tokens: globalTokens, atMs: nowMs };
      const retryAfterSeconds =
        this.#globalRefillPerSecond > 0 ? Math.max(1, Math.ceil((1 - globalTokens) / this.#globalRefillPerSecond)) : 1;
      return { allowed: false, retryAfterSeconds };
    }

    // Evaluate the per-IP bucket before deducting from either bucket so a per-IP rejection never burns a global token.
    const existing = this.#buckets.get(ip);
    let ipTokens: number;
    if (existing !== undefined) {
      const elapsedSec = Math.max(0, (nowMs - existing.atMs) / 1000);
      ipTokens = Math.min(this.#burstLimit, existing.tokens + elapsedSec * this.#refillPerSecond);
      this.#buckets.delete(ip);
      if (ipTokens < 1) {
        this.#buckets.set(ip, { tokens: ipTokens, atMs: nowMs });
        const retryAfterSeconds =
          this.#refillPerSecond > 0 ? Math.max(1, Math.ceil((1 - ipTokens) / this.#refillPerSecond)) : 1;
        return { allowed: false, retryAfterSeconds };
      }
    } else {
      if (this.#burstLimit < 1) {
        return { allowed: false, retryAfterSeconds: 1 };
      }
      ipTokens = this.#burstLimit;
      while (this.#buckets.size >= this.#maxGuardEntries && this.#maxGuardEntries > 0) {
        const oldest = this.#buckets.keys().next().value;
        if (oldest === undefined) break;
        this.#buckets.delete(oldest);
      }
    }

    this.#globalBucket = { tokens: globalTokens - 1, atMs: nowMs };
    if (existing !== undefined || this.#maxGuardEntries > 0) {
      this.#buckets.set(ip, { tokens: ipTokens - 1, atMs: nowMs });
    }
    return { allowed: true };
  }

  acquireInflight(): boolean {
    if (this.#inflight >= this.#maxInflight) return false;
    this.#inflight += 1;
    return true;
  }

  releaseInflight(): void {
    if (this.#inflight > 0) this.#inflight -= 1;
  }

  getCached(id: string): Uint8Array | null {
    const hit = this.#positive.get(id);
    if (hit === undefined) return null;
    this.#positive.delete(id);
    this.#positive.set(id, hit);
    return hit;
  }

  putCached(id: string, bytes: Uint8Array): void {
    if (
      bytes.byteLength === 0 ||
      bytes.byteLength > SESSION_OBJECT_MAX_BYTES ||
      bytes.byteLength > this.#positiveMaxBytes ||
      this.#positiveMaxEntries <= 0
    ) {
      return;
    }
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const prev = this.#positive.get(id);
    if (prev !== undefined) {
      this.#positiveBytes -= prev.byteLength;
      this.#positive.delete(id);
    }
    while (this.#positive.size >= this.#positiveMaxEntries || this.#positiveBytes + copy.byteLength > this.#positiveMaxBytes) {
      const oldest = this.#positive.entries().next().value;
      if (oldest === undefined) break;
      this.#positive.delete(oldest[0]);
      this.#positiveBytes -= oldest[1].byteLength;
    }
    this.#positive.set(id, copy);
    this.#positiveBytes += copy.byteLength;
    this.#missing.delete(id);
  }

  isMissing(id: string, nowMs: number): boolean {
    if (this.#negativeTtlMs <= 0) return false;
    const until = this.#missing.get(id);
    if (until === undefined) return false;
    if (nowMs >= until) {
      this.#missing.delete(id);
      return false;
    }
    this.#missing.delete(id);
    this.#missing.set(id, until);
    return true;
  }

  markMissing(id: string, nowMs: number): void {
    if (this.#negativeTtlMs <= 0 || this.#maxGuardEntries <= 0) return;
    this.#missing.delete(id);
    if (this.#missing.size >= this.#maxGuardEntries) {
      for (const [key, until] of this.#missing) {
        if (nowMs >= until) this.#missing.delete(key);
      }
      while (this.#missing.size >= this.#maxGuardEntries) {
        const oldest = this.#missing.keys().next().value;
        if (oldest === undefined) break;
        this.#missing.delete(oldest);
      }
    }
    this.#missing.set(id, nowMs + this.#negativeTtlMs);
  }
}

export interface SessionRouteDeps {
  readonly keysetDigest: string;
  readonly laneOrigin?: string | null;
  readonly clock: () => number;
  readonly fetchSession: (sessionId: string) => Promise<string | null>;
  readonly guard?: AttestedSessionRouteGuard;
}

const defaultGuards = new WeakMap<SessionRouteDeps["fetchSession"], AttestedSessionRouteGuard>();

function guardFor(deps: SessionRouteDeps): AttestedSessionRouteGuard {
  if (deps.guard !== undefined) return deps.guard;
  let guard = defaultGuards.get(deps.fetchSession);
  if (guard === undefined) {
    guard = new AttestedSessionRouteGuard();
    defaultGuards.set(deps.fetchSession, guard);
  }
  return guard;
}

function sessionJson(
  status: number,
  value: Record<string, unknown>,
  deps: Pick<SessionRouteDeps, "keysetDigest" | "laneOrigin">,
  extra: Record<string, string> = {},
): Response {
  const headers = new Headers(aciHeaders(deps.keysetDigest, deps.laneOrigin ?? null));
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("cache-control", "no-store");
  headers.set("x-content-type-options", "nosniff");
  for (const [name, headerValue] of Object.entries(extra)) headers.set(name, headerValue);
  return new Response(toJsonString(value as never), { status, headers });
}

function sessionNotFound(deps: Pick<SessionRouteDeps, "keysetDigest" | "laneOrigin">): Response {
  return sessionJson(
    404,
    { error: { type: "invalid_request_error", code: "session_not_found", message: "Attested session not found." } },
    deps,
  );
}

function sessionDocumentResponse(bytes: Uint8Array, deps: Pick<SessionRouteDeps, "keysetDigest" | "laneOrigin">): Response {
  const headers = new Headers(aciHeaders(deps.keysetDigest, deps.laneOrigin ?? null));
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("cache-control", "public, max-age=31536000, immutable");
  headers.set("x-content-type-options", "nosniff");
  return new Response(bytes, { status: 200, headers });
}

/** Serves `GET /v1/aci/sessions/{id}`; `rest` is the path suffix after `/v1/aci/sessions/`. */
export async function serveAttestedSession(request: Request, deps: SessionRouteDeps, rest: string): Promise<Response> {
  if (request.method !== "GET") {
    return sessionJson(405, { error: "METHOD_NOT_ALLOWED" }, deps, { allow: "GET" });
  }
  if (!SESSION_ID_PATTERN.test(rest)) {
    return sessionNotFound(deps);
  }
  const guard = guardFor(deps);
  const nowMs = deps.clock();
  const limit = guard.take(clientIpOf(request.headers), nowMs);
  if (!limit.allowed) {
    return sessionJson(
      429,
      { error: { type: "rate_limit_error", code: "session_rate_limit", message: "Too many attested session requests." } },
      deps,
      { "retry-after": String(limit.retryAfterSeconds) },
    );
  }
  const cached = guard.getCached(rest);
  if (cached !== null) {
    return sessionDocumentResponse(cached, deps);
  }
  if (guard.isMissing(rest, nowMs)) {
    return sessionNotFound(deps);
  }
  if (!guard.acquireInflight()) {
    return sessionJson(
      429,
      { error: { type: "rate_limit_error", code: "session_concurrency_limit", message: "Too many concurrent attested session lookups." } },
      deps,
      { "retry-after": "1" },
    );
  }
  try {
    let raw: string | null;
    try {
      raw = await deps.fetchSession(rest);
    } catch {
      return sessionJson(
        503,
        { error: { type: "api_error", code: "session_lookup_unavailable", message: "Attested session lookup is temporarily unavailable." } },
        deps,
        { "retry-after": "2" },
      );
    }
    if (raw === null) {
      guard.markMissing(rest, deps.clock());
      return sessionNotFound(deps);
    }
    const verified = await verifyAttestedSessionBytes(rest, raw);
    if (!verified.ok) {
      return sessionJson(
        502,
        { error: { type: "api_error", code: "session_corrupt", message: "Stored attested session failed integrity verification." } },
        deps,
      );
    }
    guard.putCached(rest, verified.bytes);
    return sessionDocumentResponse(verified.bytes, deps);
  } finally {
    guard.releaseInflight();
  }
}
