/**
 * The gateway's side of continuation pinning (crates/gray-gateway/src/continuation.rs `restrict`,
 * `bind` and `StreamBinding`), over the continuation stores.
 *
 * Where a binding lives: in the region that served the reply, in bucket SHA-256(kind, reference)
 * mod CONTINUATION_BUCKETS, so no single object takes a workspace's continuations (no single point on
 * the request path, docs/cloudflare-native.md section 2.3). A lookup asks that bucket of its own region
 * first; only when it is not there does it ask, in parallel, the same reference's bucket under every
 * other power-of-two bucket count (CONTINUATION_BUCKETS may have been raised or lowered since it was
 * bound: a bucket's references split between it and one new bucket when the count doubles) and the
 * current bucket of every other region (the client's requests may have moved region). A miss is rare:
 * a reference Gray never bound, or one bound before the count or the region changed. One case is not
 * covered: a reference bound in another region before the count changed is found only when its bucket
 * is the same under both counts (asking every count in every region would be 11 x 11 calls a miss).
 *
 * A caller that knows where its bindings can be names those places (`PinOptions.regions`, `PinOptions.earlierBuckets`)
 * and a miss asks only them. The lane bridge writes every binding in one region under a count that is a constant of
 * its code, so its lookup asks one store whether it hits or misses (workers/lane-bridge/src/continuation.ts).
 */
import {
  type GatewayConfig,
  LOCATION_HINTS,
  type LocationHint,
  GATEWAY_SETTINGS as SETTINGS,
  durableObjectOverloaded,
  durableObjectRetryable,
  retryOnceIfRetryable,
} from "@gray/config/gateway";
import { ApiError } from "@gray/errors";
import { type Json, parseSerdeBytes } from "@gray/json";
import type { Protocol } from "@gray/protocol";
import { CONTINUATION_STATE_MAX_TTL_MS, CONTINUATION_STATE_TTL_MS } from "./limits.ts";
import { type Reference, type ReferenceKind, ResponseTap, continuationReferences, replyReferences } from "./references.ts";
import type { BindAnswer, BindInput, LookupAnswer, LookupInput } from "./store.ts";

const bucketsRow = SETTINGS.find((row) => row.name === "CONTINUATION_BUCKETS");
if (bucketsRow?.max === undefined) throw new Error("@gray/config has no CONTINUATION_BUCKETS bound");
/** The most buckets a workspace's region can have: the upper bound of CONTINUATION_BUCKETS (@gray/config, with its source). */
export const MAX_BUCKETS: number = bucketsRow.max;

export interface ContinuationAddress {
  readonly workspace: string;
  readonly region: LocationHint;
  readonly bucket: number;
}

/** What the gateway calls on a continuation store (`ContinuationDO`). */
export interface ContinuationRpc {
  lookup(input: LookupInput): Promise<LookupAnswer>;
  bind(input: BindInput): Promise<BindAnswer>;
}

/** A fresh stub for an address, created with the region as its location hint (workers/gateway/src/continuation.ts). */
export type ContinuationLocator = (address: ContinuationAddress) => ContinuationRpc;

/** The store's Durable Object name. `/` cannot occur in a workspace id. */
export function continuationStoreName(a: ContinuationAddress): string {
  return `${a.workspace}/${a.region}/${a.bucket}`;
}

const ENCODER = new TextEncoder();

/** The first four bytes of SHA-256(kind, reference), as an unsigned big-endian integer (as @gray/account's `shardIndex`). */
export async function referenceHash(ref: Reference): Promise<number> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", ENCODER.encode(`${ref.kind}\n${ref.reference}`)));
  return ((digest[0]! << 24) | (digest[1]! << 16) | (digest[2]! << 8) | digest[3]!) >>> 0;
}

function checkBuckets(buckets: number): void {
  if (!Number.isInteger(buckets) || buckets < 1 || buckets > MAX_BUCKETS || (buckets & (buckets - 1)) !== 0) {
    throw new RangeError(`bucket count ${buckets} is not a power of two in 1..${MAX_BUCKETS}`);
  }
}

/** The bucket of a reference under a bucket count. */
export function bucketOf(hash: number, buckets: number): number {
  checkBuckets(buckets);
  return hash % buckets;
}

export interface StoreTiming {
  /** CONTINUATION_BUCKETS. */
  readonly buckets: number;
  /**
   * CONTINUATION_CALL_TIMEOUT_MS: one deadline for a whole lookup (the local store and, on a miss,
   * the other stores after it) or a whole binding, read when the lookup or binding starts: the gateway cuts it to
   * what its request's phase has left, and 0 asks no store at all.
   */
  readonly timeoutMs: number;
  /**
   * Coupled clock + timers pair so a caller can never forward timers without their matching `now()` clock:
   * omitted in production (uses `Date.now` and platform timers). A test hands a held clock (`@gray/faults`
   * `HeldClock`), so "no answer within the deadline" is always measured on that clock.
   */
  readonly clockTimers?: CallClockTimers;
}

/** The two timer calls a deadline makes (the gateway's `StreamTimers` and @gray/faults' `HeldClock` have them). */
export interface CallTimers {
  setTimeout(handler: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}

/** Coupled clock + timers pair for continuation store deadlines (`HeldClock` satisfies this directly). */
export interface CallClockTimers extends CallTimers {
  now(): number;
}

/** Pairs a `now` clock with `timers` (or platform `setTimeout`/`clearTimeout` when `timers` is omitted). */
export function callClockTimers(now: () => number, timers?: CallTimers): CallClockTimers {
  if (timers === undefined) {
    return {
      now,
      setTimeout: (handler, ms) => globalThis.setTimeout(handler, ms),
      clearTimeout: (handle) => globalThis.clearTimeout(handle as ReturnType<typeof setTimeout>),
    };
  }
  return {
    now,
    setTimeout: (handler, ms) => timers.setTimeout(handler, ms),
    clearTimeout: (handle) => timers.clearTimeout(handle),
  };
}

/** The store settings of a gateway configuration. */
export function continuationTiming(cfg: Pick<GatewayConfig, "continuationBuckets" | "continuationCallTimeoutMs">): StoreTiming {
  return { buckets: cfg.continuationBuckets, timeoutMs: cfg.continuationCallTimeoutMs };
}

/** Every bucket count there can be: the powers of two up to MAX_BUCKETS, ascending. */
const EVERY_COUNT: readonly number[] = Array.from({ length: Math.log2(MAX_BUCKETS) + 1 }, (_, i) => 2 ** i);

class Timeout extends Error {}

/** `promise`, or a Timeout after `ms` (as @gray/account's `within`) on `timers` (the platform's when absent); a late answer is ignored. */
function within<T>(promise: Promise<T>, ms: number, timers?: CallTimers): Promise<T> {
  let timer: unknown = null;
  promise.catch(() => {});
  return Promise.race([
    promise,
    new Promise<never>((_, reject) => {
      const fire = () => reject(new Timeout(`no answer within ${ms} ms`));
      timer = timers === undefined ? setTimeout(fire, ms) : timers.setTimeout(fire, ms);
    }),
  ]).finally(() => {
    if (timer === null) return;
    if (timers === undefined) clearTimeout(timer as ReturnType<typeof setTimeout>);
    else timers.clearTimeout(timer);
  });
}

/** Bounded worker-pool concurrency for multi-reference pin/bind lookups (item_reference lists up to 256). */
const REFERENCE_POOL_CONCURRENCY = 16;

async function mapConcurrent<T, U>(items: readonly T[], limit: number, fn: (item: T, index: number) => Promise<U>): Promise<U[]> {
  if (items.length <= limit) return Promise.all(items.map(fn));
  const out = new Array<U>(items.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    for (;;) {
      const index = next++;
      if (index >= items.length) return;
      out[index] = await fn(items[index]!, index);
    }
  };
  await Promise.all(Array.from({ length: limit }, worker));
  return out;
}

type Resolution =
  | {
      readonly kind: "found";
      readonly endpoint: string;
      readonly model: string;
      readonly createdAt: number;
      readonly sealed?: string;
      readonly stateExpiresAt?: number;
      readonly parentTokens?: number;
      readonly hasMedia?: boolean;
      readonly contextFloor?: number;
    }
  | { readonly kind: "missing" }
  /** `unanswered`: the stores with no answer within the deadline. */
  | { readonly kind: "unavailable"; readonly unanswered: readonly ContinuationAddress[] };

/** Maximum fresh-stub attempts for one idempotent read-only `lookup()` within a shared deadline. */
export const CONTINUATION_LOOKUP_MAX_ATTEMPTS = 2;

/**
 * Minimum per-attempt timeout before splitting a `lookup()` across two fresh-stub attempts.
 * Direct gateway lookups run under `CONTINUATION_CALL_TIMEOUT_MS = 1,000 ms`, where healthy cold or
 * cross-region Durable Object calls can take 600–900 ms; keeping attempt 0 at least 1,000 ms avoids
 * prematurely cutting those calls while still splitting lane-bridge's 3,000 ms budget (1,500 + 1,500 ms)
 * and rebased budgets above 1,000 ms (e.g. 2,000 ms -> 1,000 + 1,000 ms; 1,500 ms -> 1,000 + 500 ms).
 */
export const CONTINUATION_LOOKUP_MIN_ATTEMPT_MS = 1_000;

/**
 * Per-attempt timeout for a read-only `lookup()` split across up to `CONTINUATION_LOOKUP_MAX_ATTEMPTS`
 * fresh-stub attempts inside one shared deadline. Attempt 0 takes `min(remainingMs, max(1_000, floor(remainingMs / 2)))`,
 * leaving the remainder for a fresh-stub retry when `remainingMs > 1_000`; attempt 1 takes the full
 * remaining budget up to the shared deadline.
 */
export function continuationAttemptMs(remainingMs: number, attempt: number): number {
  if (remainingMs <= 0) return 0;
  if (attempt === 0) {
    return Math.min(remainingMs, Math.max(CONTINUATION_LOOKUP_MIN_ATTEMPT_MS, Math.floor(remainingMs / 2)));
  }
  return remainingMs;
}

/**
 * One store's answer within the shared `deadline`. `lookup()` is a pure read-only SQL SELECT, so on a
 * per-attempt timeout or a non-overloaded retryable Durable Object failure (`.retryable === true` or a
 * deploy / storage reset, never `.overloaded === true`), it is asked once more on a fresh stub within
 * what is left of `deadline` (docs/request-path-availability.md M4); the binding lives in that store
 * alone, so no other one would know it.
 */
async function ask(
  locate: ContinuationLocator,
  address: ContinuationAddress,
  ref: Reference,
  deadline: number,
  clockTimers?: CallClockTimers,
): Promise<Resolution> {
  const clock = clockTimers === undefined ? Date.now : () => clockTimers.now();
  for (let tries = 0; tries < CONTINUATION_LOOKUP_MAX_ATTEMPTS; tries++) {
    const left = deadline - clock();
    if (left <= 0) return { kind: "unavailable", unanswered: [address] };
    const attemptMs = continuationAttemptMs(left, tries);
    try {
      const answer = await within(locate(address).lookup({ kind: ref.kind, reference: ref.reference }), attemptMs, clockTimers);
      // A refused lookup is a bug in this code, not an answer: it counts as no answer.
      if (!answer.ok) return { kind: "unavailable", unanswered: [address] };
      if (!answer.found) return { kind: "missing" };
      return {
        kind: "found",
        endpoint: answer.endpoint,
        model: answer.model,
        createdAt: answer.createdAt,
        ...(answer.sealed === undefined ? {} : { sealed: answer.sealed }),
        ...(answer.sealed !== undefined && answer.stateExpiresAt !== undefined ? { stateExpiresAt: answer.stateExpiresAt } : {}),
        ...(answer.parentTokens === undefined ? {} : { parentTokens: answer.parentTokens }),
        ...(answer.hasMedia === undefined ? {} : { hasMedia: answer.hasMedia }),
        ...(answer.contextFloor === undefined ? {} : { contextFloor: answer.contextFloor }),
      };
    } catch (error) {
      if (durableObjectOverloaded(error)) return { kind: "unavailable", unanswered: [address] };
      const retryable = error instanceof Timeout || durableObjectRetryable(error);
      if (tries + 1 >= CONTINUATION_LOOKUP_MAX_ATTEMPTS || !retryable || deadline - clock() <= 0) {
        return { kind: "unavailable", unanswered: [address] };
      }
    }
  }
  return { kind: "unavailable", unanswered: [address] };
}

/**
 * The endpoint a reference is bound to, wherever it was bound. The local store, the probes after it,
 * and every reference of the same `pinReferences` call share one `deadline`, so a lookup never waits
 * longer than `timeoutMs` in all: the probes get what earlier work left, and none left is no answer.
 * A binding found in another store while the local one answered that it has none is copied to the
 * local one (`copyHere`), so the next turn of the conversation from this region asks one store, not
 * every other again.
 */
async function resolve(o: PinOptions, ref: Reference, deadline: number): Promise<Resolution> {
  const hash = await referenceHash(ref);
  const current = bucketOf(hash, o.timing.buckets);
  const here: ContinuationAddress = { workspace: o.workspace, region: o.region, bucket: current };
  const clockTimers = o.timing.clockTimers;
  const now = clockTimers === undefined ? Date.now : () => clockTimers.now();
  // A deadline already spent (the gateway's request budget or an earlier reference left none): no store is asked.
  if (o.timing.timeoutMs <= 0 || deadline - now() <= 0) return { kind: "unavailable", unanswered: [here] };
  const local = await ask(o.locate, here, ref, deadline, clockTimers);
  if (local.kind === "found") return local;
  const addresses: ContinuationAddress[] = [];
  const seen = new Set<number>([current]);
  for (const count of o.earlierBuckets ?? EVERY_COUNT) {
    const bucket = bucketOf(hash, count);
    if (seen.has(bucket)) continue;
    seen.add(bucket);
    addresses.push({ workspace: o.workspace, region: o.region, bucket });
  }
  for (const region of o.regions ?? LOCATION_HINTS) {
    if (region !== o.region) addresses.push({ workspace: o.workspace, region, bucket: current });
  }
  // No other store can hold the binding: the local store's answer is the lookup's, a miss as soon as a hit.
  if (addresses.length === 0) return local;
  // No time left: none of the other stores could answer in time.
  if (deadline - now() <= 0) return { kind: "unavailable", unanswered: [...(local.kind === "unavailable" ? local.unanswered : []), ...addresses] };
  const answers = await Promise.all(addresses.map((address) => ask(o.locate, address, ref, deadline, clockTimers)));
  let best: Resolution | undefined;
  for (const answer of answers) {
    if (answer.kind === "found" && (best === undefined || best.kind !== "found" || answer.createdAt > best.createdAt)) best = answer;
  }
  if (best !== undefined) {
    if (best.kind === "found" && local.kind === "missing") copyHere(o, here, ref, best);
    return best;
  }
  const unanswered = [local, ...answers].flatMap((a) => (a.kind === "unavailable" ? a.unanswered : []));
  return unanswered.length > 0 ? { kind: "unavailable", unanswered } : { kind: "missing" };
}

/**
 * Copies a binding found in another store to `here`, in the background the caller gives (`PinOptions.background`; none,
 * no copy): with the binding's own time, so it expires with it and never replaces a later binding (`ContinuationStore.bind`).
 * Best effort within the store timeout: a copy that fails leaves the next turn to ask every store again, as before.
 */
function copyHere(o: PinOptions, here: ContinuationAddress, ref: Reference, found: Extract<Resolution, { kind: "found" }>): void {
  if (o.background === undefined) return;
  const timeoutMs = o.timing.timeoutMs;
  if (timeoutMs <= 0) return;
  const clockTimers = o.timing.clockTimers;
  const clock = clockTimers === undefined ? Date.now : () => clockTimers.now();
  const now = clock();
  const deadline = now + timeoutMs;
  let sealedFields: { readonly sealed: string; readonly stateTtlMs: number } | undefined;
  if (found.sealed !== undefined) {
    // Preserve the source store's sealed-state deadline so cross-region/cross-bucket copies never
    // extend the fixed 2-hour zero-retention ceiling.
    const remainingMs =
      found.stateExpiresAt !== undefined
        ? Math.min(CONTINUATION_STATE_MAX_TTL_MS, Math.floor(found.stateExpiresAt - now))
        : Math.min(CONTINUATION_STATE_TTL_MS, Math.floor(found.createdAt + CONTINUATION_STATE_TTL_MS - now));
    if (remainingMs > 0) {
      sealedFields = { sealed: found.sealed, stateTtlMs: remainingMs };
    }
  }
  const copy: BindInput = {
    kind: ref.kind,
    reference: ref.reference,
    endpoint: found.endpoint,
    model: found.model,
    createdAt: found.createdAt,
    ...(sealedFields ?? {}),
    ...(found.parentTokens === undefined ? {} : { parentTokens: found.parentTokens }),
    ...(found.hasMedia === undefined ? {} : { hasMedia: found.hasMedia }),
    ...(found.contextFloor === undefined ? {} : { contextFloor: found.contextFloor }),
  };
  o.background(
    retryOnceIfRetryable(
      () => within(o.locate(here).bind(copy), Math.max(1, deadline - clock()), clockTimers),
      () => deadline - clock(),
    ).then(
      (answer) => answer.ok,
      () => false,
    ),
  );
}

/** The public errors of continuation pinning (continuation.rs `restrict`; their sentences are @gray/errors' catalog). */
export const CONTINUATION_ERRORS = {
  invalidReference: () => new ApiError(400, "invalid_continuation_reference"),
  notFound: () => new ApiError(404, "continuation_not_found"),
  lookupUnavailable: () => new ApiError(503, "continuation_lookup_unavailable"),
  endpointConflict: () => new ApiError(409, "continuation_endpoint_conflict"),
  endpointUnavailable: () => new ApiError(409, "continuation_endpoint_unavailable"),
  stateTooLarge: () =>
    new ApiError(413, "request_body_limit").withMessage(
      "The referenced zero-retention continuation state exceeds the request size limit. Send the conversation directly or start a new turn.",
    ),
} as const;

export interface PinOptions {
  readonly locate: ContinuationLocator;
  readonly workspace: string;
  /** The region serving the request. */
  readonly region: LocationHint;
  readonly timing: StoreTiming;
  /** The regions a binding may live in; default every location hint. */
  readonly regions?: readonly LocationHint[];
  /**
   * The bucket counts a binding still alive may have been written under, other than `timing.buckets`: a miss asks the
   * reference's bucket under each. Default every power of two up to MAX_BUCKETS, for a count that is a setting an
   * operator may have changed (CONTINUATION_BUCKETS). A caller whose count is a constant of its code names the counts
   * that constant had within a binding's life (CONTINUATION_TTL_MS), none when it never changed; with `regions` its
   * own region alone, a lookup then asks one store.
   */
  readonly earlierBuckets?: readonly number[];
  /**
   * Where a binding found in another store is copied to the local one, after the answer (the gateway's `waitUntil`);
   * absent: no copy.
   */
  readonly background?: (work: Promise<unknown>) => void;
  /** Maximum cumulative UTF-8 bytes of sealed zero-retention state returned by one `pinReferences` call. */
  readonly maxSealedBytes?: number;
}

/** One reference's live encrypted zero-retention continuation state returned by a pin lookup. */
export interface SealedContinuationHit {
  readonly kind: ReferenceKind;
  readonly reference: string;
  readonly sealed: string;
  /** Store row expiry timestamp in Unix milliseconds (`continuation_states.expires_at`), when returned by the store/bridge. */
  readonly stateExpiresAt?: number;
}

/**
 * `unanswered` names the stores that gave no answer within the deadline when the error is 503
 * `continuation_lookup_unavailable`, and is empty for every other error. A lookup that misses asks
 * every region, so one slow region turns every unknown reference into a 503 everywhere: the gateway
 * counts these per region (the store's `region`) so operators see which one.
 */
export type PinResult =
  | {
      readonly ok: true;
      readonly pinned: string | null;
      readonly sealed?: readonly SealedContinuationHit[];
      /** Common model stored across every resolved parent reference; omitted when any reference lacks a model or references disagree on model. */
      readonly parentModel?: string;
      readonly parentTokens?: number;
      readonly hasMedia?: boolean;
      /**
       * Lower bound (A-28) of the hidden context the `response` reference (`previous_response_id`) carries, as its
       * binding stored it; omitted when that reference has none or the request continues no response.
       */
      readonly contextFloor?: number;
    }
  | { readonly ok: false; readonly error: ApiError; readonly unanswered: readonly ContinuationAddress[] };

/**
 * The endpoint that created the response or conversation a Responses request continues (`restrict`
 * without its route filter, which is `restrictToPinned`): null for a request that continues nothing
 * or for another protocol; unknown, expired or another workspace's references fail closed before any
 * provider sees them, and so do references of two endpoints. The references are looked up in
 * parallel and judged in Rust's order, so the error is the one Rust's sequential lookups give.
 */
export async function pinContinuation(o: PinOptions & { readonly protocol: Protocol; readonly body: Json }): Promise<PinResult> {
  if (o.protocol !== "open_ai_responses") return { ok: true, pinned: null };
  const refs = continuationReferences(o.body);
  if (refs === undefined) return { ok: false, error: CONTINUATION_ERRORS.invalidReference(), unanswered: [] };
  return pinReferences(o, refs);
}

/**
 * `pinContinuation` for references already read: the endpoint they are all bound to, null for none. The lane bridge
 * calls it with the references a lane entry hashed (`hashedReference`), so the stores it asks never hold an id.
 * When any matched reference carries live sealed zero-retention state, `sealed` lists each hit in `refs` order.
 */
export async function pinReferences(o: PinOptions, refs: readonly Reference[]): Promise<PinResult> {
  if (refs.length === 0) return { ok: true, pinned: null };
  const clockTimers = o.timing.clockTimers;
  const clock = clockTimers === undefined ? Date.now : () => clockTimers.now();
  const timeoutMs = o.timing.timeoutMs;
  const addressOf = async (ref: Reference): Promise<ContinuationAddress> => ({
    workspace: o.workspace,
    region: o.region,
    bucket: bucketOf(await referenceHash(ref), o.timing.buckets),
  });
  if (timeoutMs <= 0) {
    return { ok: false, error: CONTINUATION_ERRORS.lookupUnavailable(), unanswered: [await addressOf(refs[0]!)] };
  }
  // One shared deadline across refs[0] and the bounded lookup worker pool.
  const deadline = clock() + timeoutMs;
  let cumulativeSealedBytes = 0;
  let sealedOverflow = false;
  let aborted = false;
  let firstEndpoint: string | null = null;
  const maxSealedBytes = o.maxSealedBytes;
  type Entry = { readonly kind: "resolved"; readonly res: Resolution; readonly sealedBytes: number } | { readonly kind: "skipped" };

  const resolveOne = async (ref: Reference): Promise<Entry> => {
    if (aborted || sealedOverflow) return { kind: "skipped" };
    if (deadline - clock() <= 0) {
      aborted = true;
      return { kind: "resolved", res: { kind: "unavailable", unanswered: [await addressOf(ref)] }, sealedBytes: 0 };
    }
    const res = await resolve(o, ref, deadline);
    if (res.kind !== "found") {
      aborted = true;
      return { kind: "resolved", res, sealedBytes: 0 };
    }
    if (firstEndpoint === null) firstEndpoint = res.endpoint;
    else if (firstEndpoint !== res.endpoint) aborted = true;
    let sealedBytes = 0;
    if (res.sealed !== undefined && maxSealedBytes !== undefined) {
      sealedBytes = ENCODER.encode(res.sealed).byteLength;
      cumulativeSealedBytes += sealedBytes;
      if (cumulativeSealedBytes > maxSealedBytes) {
        sealedOverflow = true;
        aborted = true;
      }
    }
    return { kind: "resolved", res, sealedBytes };
  };

  let answers: Entry[];
  if (refs.length > REFERENCE_POOL_CONCURRENCY) {
    // Probe refs[0] first on large item_reference lists so an unknown set fails fast without fanning out 16+ parallel misses (GW-07).
    const first = await resolveOne(refs[0]!);
    if (first.kind === "resolved" && first.res.kind === "unavailable") {
      return { ok: false, error: CONTINUATION_ERRORS.lookupUnavailable(), unanswered: first.res.unanswered };
    }
    if (first.kind === "resolved" && first.res.kind === "missing") {
      return { ok: false, error: CONTINUATION_ERRORS.notFound(), unanswered: [] };
    }
    if (sealedOverflow) {
      return { ok: false, error: CONTINUATION_ERRORS.stateTooLarge(), unanswered: [] };
    }
    if (deadline - clock() <= 0) {
      return { ok: false, error: CONTINUATION_ERRORS.lookupUnavailable(), unanswered: [await addressOf(refs[1]!)] };
    }
    const rest = await mapConcurrent(refs.slice(1), REFERENCE_POOL_CONCURRENCY, resolveOne);
    answers = [first, ...rest];
  } else {
    answers = await mapConcurrent(refs, REFERENCE_POOL_CONCURRENCY, resolveOne);
  }

  let pinned: string | null = null;
  const sealed: SealedContinuationHit[] = [];
  let checkedSealedBytes = 0;
  let sawSkipped = false;
  let sameParentModel = true;
  let resolvedParentModel: string | undefined;
  let allHaveParentTokens = true;
  let totalParentTokens = 0n;
  let anyMediaTrue = false;
  let allMediaFalse = true;
  let contextFloor: number | undefined;
  for (let i = 0; i < answers.length; i++) {
    const entry = answers[i];
    if (entry === undefined || entry.kind === "skipped") {
      sawSkipped = true;
      continue;
    }
    const answer = entry.res;
    const ref = refs[i]!;
    if (answer.kind === "unavailable") return { ok: false, error: CONTINUATION_ERRORS.lookupUnavailable(), unanswered: answer.unanswered };
    if (answer.kind === "missing") return { ok: false, error: CONTINUATION_ERRORS.notFound(), unanswered: [] };
    if (pinned !== null && pinned !== answer.endpoint) return { ok: false, error: CONTINUATION_ERRORS.endpointConflict(), unanswered: [] };
    pinned = answer.endpoint;
    if (typeof answer.model !== "string" || answer.model.length === 0) {
      sameParentModel = false;
    } else if (resolvedParentModel === undefined) {
      resolvedParentModel = answer.model;
    } else if (resolvedParentModel !== answer.model) {
      sameParentModel = false;
    }
    if (answer.parentTokens === undefined) {
      allHaveParentTokens = false;
    } else if (allHaveParentTokens) {
      totalParentTokens += BigInt(answer.parentTokens);
      if (totalParentTokens > BigInt(Number.MAX_SAFE_INTEGER)) allHaveParentTokens = false;
    }
    // Only a response carries its whole context into the request; a conversation or one item does not by this bound.
    if (ref.kind === "response" && answer.contextFloor !== undefined) contextFloor = answer.contextFloor;
    if (answer.hasMedia === true) {
      anyMediaTrue = true;
      allMediaFalse = false;
    } else if (answer.hasMedia !== false) {
      allMediaFalse = false;
    }
    if (answer.sealed !== undefined) {
      if (maxSealedBytes !== undefined) {
        checkedSealedBytes += entry.sealedBytes;
        if (checkedSealedBytes > maxSealedBytes) return { ok: false, error: CONTINUATION_ERRORS.stateTooLarge(), unanswered: [] };
      }
      sealed.push({
        kind: ref.kind,
        reference: ref.reference,
        sealed: answer.sealed,
        ...(answer.stateExpiresAt === undefined ? {} : { stateExpiresAt: answer.stateExpiresAt }),
      });
    }
  }
  if (sealedOverflow) return { ok: false, error: CONTINUATION_ERRORS.stateTooLarge(), unanswered: [] };
  if (sawSkipped) return { ok: false, error: CONTINUATION_ERRORS.lookupUnavailable(), unanswered: [] };
  const parentModel = sameParentModel ? resolvedParentModel : undefined;
  const parentTokens = allHaveParentTokens ? Number(totalParentTokens) : undefined;
  const hasMedia = anyMediaTrue ? true : allMediaFalse ? false : undefined;
  return {
    ok: true,
    pinned,
    ...(sealed.length === 0 ? {} : { sealed }),
    ...(parentModel === undefined ? {} : { parentModel }),
    ...(parentTokens === undefined ? {} : { parentTokens }),
    ...(hasMedia === undefined ? {} : { hasMedia }),
    ...(contextFloor === undefined ? {} : { contextFloor }),
  };
}

/**
 * `restrict`'s route filter: only the pinned endpoint's routes; none left is 409
 * `continuation_endpoint_unavailable`. Without a pin the routes are left as they are.
 */
export function restrictToPinned<R>(routes: readonly R[], endpointOf: (route: R) => string, pinned: string | null): { readonly ok: true; readonly routes: R[] } | { readonly ok: false; readonly error: ApiError } {
  if (pinned === null) return { ok: true, routes: [...routes] };
  const kept = routes.filter((route) => endpointOf(route) === pinned);
  return kept.length === 0 ? { ok: false, error: CONTINUATION_ERRORS.endpointUnavailable() } : { ok: true, routes: kept };
}

export interface BindOptions {
  readonly locate: ContinuationLocator;
  readonly workspace: string;
  readonly region: LocationHint;
  readonly timing: StoreTiming;
  /** The endpoint that served the reply. */
  readonly endpoint: string;
  readonly model: string;
  /** Default TTL in milliseconds for any sealed state in this batch (overridden per reference if set). */
  readonly stateTtlMs?: number;
  /**
   * Optional settled parent token upper bound (`input_tokens + output_tokens`) applied to `response`
   * references in this batch unless overridden per reference. Not applied to mutable `conversation`
   * or individual `item` references by default.
   */
  readonly parentTokens?: number;
  /**
   * Optional media presence flag (`false` only when proven text-only) applied to `response` references
   * in this batch unless overridden per reference.
   */
  readonly hasMedia?: boolean;
  /** Optional hidden-context lower bound (A-28) applied to `response` references in this batch unless overridden per reference. */
  readonly contextFloor?: number;
}

/** One reference to bind, optionally carrying encrypted zero-retention continuation state or parent usage bounds. */
export interface BindReference extends Reference {
  readonly sealed?: string | null;
  readonly stateTtlMs?: number;
  readonly parentTokens?: number | null;
  readonly hasMedia?: boolean | null;
  readonly contextFloor?: number | null;
}

/**
 * Binds the references a successful Responses reply creates to the endpoint that served it
 * (`Binding::record`), in this region's buckets, in parallel. Best effort, as in Rust: a reply
 * that could not be bound is still the client's paid result, and its continuation fails closed;
 * the answer counts what was bound and what was not, for the caller's log.
 */
export async function bindContinuation(o: BindOptions & { readonly reply: Json }): Promise<{ readonly bound: number; readonly failed: number; readonly conflicts?: number }> {
  return bindReferences(o, replyReferences(o.reply));
}

/** `bindContinuation` for references already read (the lane bridge's, hashed by the lane entry that read the reply). */
export async function bindReferences(o: BindOptions, refs: readonly BindReference[]): Promise<{ readonly bound: number; readonly failed: number; readonly conflicts?: number }> {
  // A deadline already spent (the gateway's request budget left none): nothing is asked, nothing bound.
  const timeoutMs = o.timing.timeoutMs;
  if (timeoutMs <= 0) return { bound: 0, failed: refs.length };
  const clockTimers = o.timing.clockTimers;
  const clock = clockTimers === undefined ? Date.now : () => clockTimers.now();
  const deadline = clock() + timeoutMs;
  const results = await mapConcurrent(refs, REFERENCE_POOL_CONCURRENCY, async (ref): Promise<"bound" | "conflict" | "failed"> => {
    try {
      if (deadline - clock() <= 0) return "failed";
      const bucket = bucketOf(await referenceHash(ref), o.timing.buckets);
      const stateTtlMs = ref.stateTtlMs ?? o.stateTtlMs;
      const parentTokens = ref.parentTokens !== undefined ? ref.parentTokens : ref.kind === "response" ? o.parentTokens : undefined;
      const hasMedia = ref.hasMedia !== undefined ? ref.hasMedia : ref.kind === "response" ? o.hasMedia : undefined;
      const contextFloor = ref.contextFloor !== undefined ? ref.contextFloor : ref.kind === "response" ? o.contextFloor : undefined;
      const payload: BindInput = {
        kind: ref.kind,
        reference: ref.reference,
        endpoint: o.endpoint,
        model: o.model,
        ...(ref.sealed === undefined || ref.sealed === null ? {} : { sealed: ref.sealed }),
        ...(stateTtlMs === undefined ? {} : { stateTtlMs }),
        ...(parentTokens === undefined || parentTokens === null ? {} : { parentTokens }),
        ...(hasMedia === undefined || hasMedia === null ? {} : { hasMedia }),
        ...(contextFloor === undefined || contextFloor === null ? {} : { contextFloor }),
      };
      const address: ContinuationAddress = { workspace: o.workspace, region: o.region, bucket };
      const answer = await retryOnceIfRetryable(
        () => within(o.locate(address).bind(payload), Math.max(1, deadline - clock()), clockTimers),
        () => deadline - clock(),
      );
      if (answer.ok) return "bound";
      return answer.code === "conflict" ? "conflict" : "failed";
    } catch {
      return "failed";
    }
  });
  let bound = 0;
  let conflicts = 0;
  for (const r of results) {
    if (r === "bound") bound += 1;
    else if (r === "conflict") conflicts += 1;
  }
  return { bound, failed: results.length - bound, ...(conflicts > 0 ? { conflicts } : {}) };
}

/** Which replies leave references to continue from (`bind`, `StreamBinding::new` and their call sites in inference.rs). */
export interface ReplyFacts {
  /** The protocol the upstream spoke. */
  readonly protocol: Protocol;
  /** `storesContinuation(protocol, upstreamBody)`, read from the body that was sent. */
  readonly stores: boolean;
  /** A translated call never binds a Responses continuation. */
  readonly translated: boolean;
}

function binds(facts: ReplyFacts): boolean {
  return facts.protocol === "open_ai_responses" && facts.stores && !facts.translated;
}

/**
 * `bind` for a buffered reply: a successful, untranslated Responses reply to a request that stores
 * has its references bound before its body is returned to the client. The body is read as
 * serde_json's `from_slice` reads it (of two equal keys the last); a body that does not parse binds
 * nothing. Resolves once the stores answered; best effort, as `bindContinuation`.
 */
export async function bindBufferedReply(o: BindOptions & ReplyFacts & { readonly status: number; readonly body: Uint8Array }): Promise<{ readonly bound: number; readonly failed: number }> {
  if (!binds(o) || o.status < 200 || o.status > 299) return { bound: 0, failed: 0 };
  let reply: Json;
  try {
    reply = parseSerdeBytes(o.body);
  } catch {
    return { bound: 0, failed: 0 };
  }
  return bindContinuation({ ...o, reply });
}

/**
 * `bind` for a non-streaming reply the gateway read as it arrived (@gray/protocol `AnswerProjection`):
 * the replies `bindBufferedReply` binds, with the references read from the projection, which keeps
 * the `id` and the `conversation` as the body states them (the projection keeps every string of at
 * most @gray/protocol KEPT_STRING_UNITS bytes whole, and MAX_REFERENCE_BYTES is no more: a longer
 * reference binds nothing either way). Resolves once the stores answered; best effort.
 */
export async function bindReplyReferences(o: BindOptions & ReplyFacts & { readonly status: number; readonly reply: Json }): Promise<{ readonly bound: number; readonly failed: number }> {
  if (!binds(o) || o.status < 200 || o.status > 299) return { bound: 0, failed: 0 };
  return bindContinuation(o);
}

/**
 * The references of a streamed Responses reply, bound to the endpoint that serves it as soon as the
 * stream first names them (`StreamBinding`): call `observe` with every chunk before it reaches the
 * client. `StreamBinding.forReply` makes one only for a reply that leaves references.
 */
export class StreamBinding {
  private readonly tap = new ResponseTap();
  private readonly bind: (reply: Json) => Promise<unknown>;
  private readonly seen = new Set<string>();

  constructor(options: BindOptions | ((reply: Json) => Promise<unknown>)) {
    this.bind = typeof options === "function" ? options : (reply) => bindContinuation({ ...options, reply });
  }

  /**
   * `StreamBinding::new`: null for a reply that leaves nothing to continue from (another upstream
   * protocol, a request with `store: false`, a translated call).
   */
  static forReply(o: BindOptions & ReplyFacts): StreamBinding | null {
    return binds(o) ? new StreamBinding(o) : null;
  }

  /**
   * A binding whose stream's first `response` object goes to `bind` instead of the stores: the lane entry's, which
   * hashes the references and binds them through its bridge. The caller decides whether the reply leaves any.
   */
  static through(bind: (reply: Json) => Promise<unknown>): StreamBinding {
    return new StreamBinding(bind);
  }

  /** Whether this binding already submitted a bind for `(kind, reference)` during streaming. */
  hasBound(kind: ReferenceKind, reference: string): boolean {
    return this.seen.has(`${kind}:${reference}`);
  }

  /** Records the first `response` object `chunk` completes; resolves once it is bound (or the binding failed). */
  async observe(chunk: Uint8Array): Promise<void> {
    if (!this.tap.reading) return;
    const reply = this.tap.observe(chunk);
    if (reply !== undefined) {
      const result = await this.bind(reply);
      const failed =
        typeof result === "object" &&
        result !== null &&
        "failed" in result &&
        typeof (result as { readonly failed?: unknown }).failed === "number" &&
        (result as { readonly failed: number }).failed > 0;
      if (!failed) {
        for (const ref of replyReferences(reply)) this.seen.add(`${ref.kind}:${ref.reference}`);
      }
    }
  }
}
