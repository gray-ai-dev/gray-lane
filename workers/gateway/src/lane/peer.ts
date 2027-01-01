import { bytesToLowerHex, isValidNonce, lowerHexBytes, sha256BareHex, verifyReportBinding } from "@gray/attest";
import type { Json } from "@gray/json";
import type { PeerReleaseList, QuoteVerifier } from "@gray/lane-verify";
import { readReleaseListText, verifyPeerAttestation } from "@gray/lane-verify/peer";
import { collateralQuoteVerifier, collateralWithChain, quoteCollateralKey, type Collateral } from "@gray/lane-verify/dcap-offline";
import {
  checkPeerDebugEnvelope,
  checkPeerEnvelope,
  collateralNextUpdateMs,
  LANE_BACKGROUND_CALL_MS,
  PEER_ISSUED_SKEW_MS,
  type CollateralCa,
  type CollateralDto,
  type PeerAttemptState,
  type PeerDebugEnvelopeDto,
  type PeerEnvelopeDto,
  type PeerEnvelopeUse,
  type PeerRefusalCode,
  type ReleaseListsAnswer,
  type StackTraceDto,
} from "@gray/lane-wire";
import { bodySha256Hex } from "./body-sha256.ts";

/**
 * A stack VM's side of the peer hop (docs/confidential-lane-stack-routing.md sections 4.3, 4.5, 4.6): which entries it
 * serves, and the checks an enveloped request passes before anything is registered at egress.
 *
 * - **Hello** (`GET /v1/peer/challenge`, `POST /v1/peer/hello`): the entry answers a nonce this VM issued (kept
 *   PEER_CHALLENGE_MS, taken once) with its own ACI report, which `@gray/lane-verify`'s `verifyPeerAttestation` checks
 *   against the environment's **default** list: DCAP with the collateral the bridge delivered, the OS image and compose
 *   hash, a default-layout boot (no relay slot), `report_data` over the keyset and the nonce. The entry is then kept
 *   under its keyset digest with its one receipt key until `min(keyset not_after, the list's current end, now + 1 h)`.
 * - **The envelope** of every later request (`x-gray-peer`, `@gray/lane-wire` peer.ts), checked in the design's order:
 *   1. signed by an entry in the table (`peer_unknown`; a header that is not an envelope is `peer_malformed` first);
 *   2. `aud` is this boot's keyset digest (`peer_audience`);
 *   3. `issued_ms` within PEER_ISSUED_SKEW_MS of this clock and its nonce unseen (`peer_replayed`);
 *   4. `(entry, rid, n)` unseen (`peer_replayed`; the attempts table, `PeerAttempts`);
 *   5. the body's SHA-256 is `received_sha256` (`peer_body_mismatch`), once the body is read (`bodyMatches`).
 *   Check 6 (the route is one of this relay's) needs the stack configuration and is the backend's (`backend.ts`). The
 *   late-facts follow-up takes checks 1 to 3 under its own domain line.
 *
 * The release lists and the collateral the hello needs come from the bridge's background reads and are kept here: a
 * list for LISTS_REFRESH_MS (then the hello that finds it stale waits for the read, at most BRIDGE_READ_HOLD_MS, and the
 * stale copy answers past that, or when what was read does not verify and the copy still counts; read again at once, at most every LIST_REREAD_MS, for a hello whose release it does not
 * name or whose OS image measurements alone fail), collateral until its own `nextUpdate`. Only a hello waits for them;
 * no inference request does (L5).
 */

/** How long an issued challenge nonce may be answered (section 4.3). */
export const PEER_CHALLENGE_MS = 60_000;

/** The longest an entry stays in the table without a new hello (section 4.3: `now + 1 h`). */
export const PEER_ENTRY_MAX_MS = 3_600_000;

/** How long a release list read from the bridge is used before it is read again (section 4.2: every 30 min). */
export const LISTS_REFRESH_MS = 30 * 60_000;

/**
 * The shortest time between two reads of the list a hello forces (`reread`), when the held copy does not name the
 * report's compose or OS image. A release's list is published before its entries boot (production 2026-10-31: the
 * list at 14:43:26, the first hello at 14:47:40), so one read after the publication finds it; within this bound the
 * held copy answers, and the entry hellos again at its recheck (PEER_RECHECK_MS). It keeps a caller who sends reports
 * of releases no list names to two bridge reads a minute.
 */
export const LIST_REREAD_MS = 30_000;

/** What BRIDGE_READ_HOLD_MS adds to a background read's own bound before the read is let go. */
export const BRIDGE_READ_HOLD_MARGIN_MS = 5_000;

/**
 * How long a read of a list or a collateral document from the bridge is shared with later callers before one lets it
 * go and reads again: the read's own bound (`remote/background.ts` BACKGROUND_CALL_MS, `@gray/lane-wire`'s
 * LANE_BACKGROUND_CALL_MS, 15 s) and a margin (BRIDGE_READ_HOLD_MARGIN_MS), 20 s. A read and
 * its timer belong to the fetch that started it, often one that does not wait for it (`list` refreshing a stale copy):
 * once that fetch's context ends, neither settles (D116 (c)), and a read shared without a bound kept every later read
 * of the isolate waiting on it (production 2026-11-06: the VM's list read again for a new entry release never settled,
 * and its entry link waited on it until the VM restarted).
 */
export const BRIDGE_READ_HOLD_MS = LANE_BACKGROUND_CALL_MS + BRIDGE_READ_HOLD_MARGIN_MS;

/** The checks a release the held list does not name yet fails (`@gray/lane-verify` attestation.ts): read again first. */
const LIST_MISSES: ReadonlySet<string> = new Set(["compose_hash_allowlist", "os_image_hash_allowlist"]);

/**
 * The checks that cannot pass once a list miss failed, because they look the release up in the list by the missed hash
 * (`@gray/lane-verify`): `layout` finds no release of an unlisted compose hash ("not checked"), and
 * `os_image_measurements` no MRTD/RTMR0-2 of an unlisted OS image. Each counts as part of its miss, never alone.
 */
const LIST_MISS_FOLLOWERS: Readonly<Record<string, string>> = { compose_hash_allowlist: "layout", os_image_hash_allowlist: "os_image_measurements" };

/** The timers a refresh's bound runs on (`BridgePeerVerifier`); a test drives its own. */
export interface ListTimers {
  setTimeout(handler: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}

const PLATFORM_LIST_TIMERS: ListTimers = {
  setTimeout: (handler, ms) => setTimeout(handler, ms),
  clearTimeout: (handle) => clearTimeout(handle as ReturnType<typeof setTimeout>),
};

/** A verification's checks, as `@gray/lane-verify` reports them. */
type Checks = readonly { readonly id: string; readonly status: string }[];

/** Whether a failed verification failed a list miss: the list may name the release once it is read again. */
function missesList(checks: Checks): boolean {
  return checks.some((check) => check.status === "fail" && LIST_MISSES.has(check.id));
}

/**
 * Whether a failed verification failed the OS image's measurements and nothing else: the held copy names the image, but
 * a re-sign may have changed its MRTD/RTMR0-2 since (one shape per image: an entry resized from tdx.medium to tdx.large,
 * production 2026-12-16). Read again first, as for a list miss; a refusal after a current list stays a refusal.
 */
function failsMeasurementsAlone(checks: Checks): boolean {
  const failed = checks.filter((check) => check.status === "fail");
  return failed.length === 1 && failed[0]!.id === "os_image_measurements";
}

/**
 * Whether a failed verification failed on list misses alone: every failed check is a list miss or a check that follows
 * one (LIST_MISS_FOLLOWERS). Such a report is of a release the list does not name yet, or of none; one that also fails
 * anything else (the quote, a measurement, the relay, the TLS key, the keyset) is refused on that.
 */
export function onlyListMiss(checks: Checks): boolean {
  const failed = new Set(checks.filter((check) => check.status === "fail").map((check) => check.id));
  if (![...failed].some((id) => LIST_MISSES.has(id))) return false;
  for (const id of failed) if (!LIST_MISSES.has(id) && ![...LIST_MISSES].some((miss) => failed.has(miss) && LIST_MISS_FOLLOWERS[miss] === id)) return false;
  return true;
}

/**
 * A report verified against the held list and, when that fails on a list miss, once more against the list read again
 * (`reread`, at most every LIST_REREAD_MS; null within the bound, when the held copy answers): a release the held copy
 * does not name may have been published since it was read (D3). A refusal after a current list stays a refusal. Null
 * when the list read again cannot be had. Both a stack VM's hello of an entry (`verifyEntryReport`) and an entry's
 * attestation of a stack peer (`peer-client.ts` PeerRegistry) verify through it.
 */
export async function verifyWithReread<R extends { readonly ok: boolean; readonly checks: Checks }>(list: PeerReleaseList, reread: ((verified: PeerReleaseList) => Promise<PeerReleaseList | null>) | undefined, verify: (list: PeerReleaseList) => Promise<R>): Promise<R | null> {
  const verified = await verify(list);
  if (verified.ok || reread === undefined || !(missesList(verified.checks) || failsMeasurementsAlone(verified.checks))) return verified;
  let fresh: PeerReleaseList | null;
  try {
    fresh = await reread(list);
  } catch {
    return null;
  }
  return fresh === null ? verified : verify(fresh);
}

/**
 * The most challenges outstanding at once: an entry asks one per hello, a few entries hello once an hour, so this
 * bounds only a caller that asks without answering. The oldest is dropped past it.
 */
export const PEER_CHALLENGES_MAX = 256;

/** The most entries the table holds: phase 2 runs a handful of entry instances. Past it, the one lapsing first goes. */
export const PEER_ENTRIES_MAX = 256;

/** The envelope nonces remembered at most: one per request within the issued window. Past it the oldest goes. */
export const PEER_NONCES_MAX = 100_000;

/** The attempts remembered at most (the receipt store's bound, `state.ts` DEFAULT_RECEIPT_MAX_ENTRIES). */
export const PEER_ATTEMPTS_MAX = 10_000;

/** The 32 random bytes of a challenge nonce, 64 lower-case hex (the ACI nonce form). */
export function newPeerNonce(): string {
  return bytesToLowerHex(crypto.getRandomValues(new Uint8Array(32)));
}

/** One entry the hello verified: its receipt key and when it must hello again. */
interface PeerEntry {
  readonly publicKey: Uint8Array;
  readonly notAfterMs: number;
}

/** Why a hello was not accepted: a closed code and its status. */
export const PEER_HELLO_REFUSAL_STATUS = Object.freeze({
  /** The body is not `{nonce, report}`. */
  peer_malformed: 400,
  /** The nonce is not one this VM issued, was answered already or is past PEER_CHALLENGE_MS. */
  peer_challenge_unknown: 401,
  /** The report does not verify against the default list (or names more than one receipt key). */
  peer_hello_refused: 403,
  /** The default list or the report's collateral could not be had from the bridge: hello again later. */
  peer_hello_unavailable: 503,
} as const);
export type PeerHelloRefusal = keyof typeof PEER_HELLO_REFUSAL_STATUS;

/** What an attempt the stack VM served looks like to the follow-up (section 4.5's late facts). */
interface PeerAttempt {
  state: PeerAttemptState;
  /** True once `dialed()` was observed for this attempt (even after transitioning to `done`). */
  everDialed: boolean;
  receipt: Json | null;
  /** The attempt's S43 trace once done (`end.trace`), for a follow-up that names `attempts_trace`. */
  trace: StackTraceDto | null;
  expiresAt: number;
}

/**
 * The attempts this boot took, by `(entry, rid, n)`, for STREAM_TOTAL_SECONDS: check 4 (an attempt taken once) and the
 * follow-up's answer.
 *
 * Safety invariants (DP2-13):
 * 1. Live in-flight attempts (`registered` and `dialed`) are NEVER evicted on saturation; in-flight `dialed` attempts
 *    are never swept while running. When all `#max` slots are live, `take()` returns `false` so the caller refuses the
 *    new attempt before egress (503, `dialed: false`).
 * 2. When `#max` is reached with completed (`done`) attempts, non-dialed `done` entries are reclaimed first. If an
 *    unexpired dialed `done` entry must be reclaimed to admit new traffic, `#evictedDialedUntil` records its expiry so
 *    any missing attempt queried before that deadline answers `{ state: "dialed", receipt: null, trace: null }`
 *    ("dialed, unknown outcome") and NEVER `"unknown"` / `not_dialed`, preventing duplicate upstream execution.
 */
export class PeerAttempts {
  readonly #entries = new Map<string, PeerAttempt>();
  readonly #ttlMs: number;
  readonly #max: number;
  readonly #now: () => number;
  /** High-water expiry timestamp of any unexpired dialed `done` attempt that was reclaimed under pressure. */
  #evictedDialedUntil = 0;

  constructor(ttlMs: number, max = PEER_ATTEMPTS_MAX, now: () => number = Date.now) {
    this.#ttlMs = ttlMs;
    this.#max = max;
    this.#now = now;
  }

  static key(envelope: Pick<PeerEnvelopeDto, "entry" | "rid" | "n">): string {
    return `${envelope.entry} ${envelope.rid} ${envelope.n}`;
  }

  #sweep(now: number): void {
    for (const [key, entry] of this.#entries) {
      // Never sweep an in-flight dialed attempt even if a long stream exceeds ttlMs.
      if (entry.state === "dialed") continue;
      if (entry.expiresAt <= now) this.#entries.delete(key);
    }
    if (this.#evictedDialedUntil <= now) this.#evictedDialedUntil = 0;
  }

  /** Whether `#entries` cannot admit a new attempt without evicting a live (`registered`/`dialed`) entry. */
  isSaturated(now: number): boolean {
    this.#sweep(now);
    if (this.#entries.size < this.#max) return false;
    for (const entry of this.#entries.values()) {
      if (entry.state === "done") return false;
    }
    return true;
  }

  has(key: string, now: number): boolean {
    this.#sweep(now);
    return this.#entries.has(key);
  }

  /**
   * Reserves an attempt slot (`registered` until the feed shows a vendor dialed).
   * Returns `false` when all `#max` slots are occupied by live attempts (never evicts live entries).
   */
  take(key: string, now: number): boolean {
    this.#sweep(now);
    if (this.#entries.has(key)) return false;
    if (this.#entries.size >= this.#max) {
      // Reclaim oldest completed non-dialed entry first; fall back to oldest completed dialed entry while raising
      // `#evictedDialedUntil` so follow-up never misclassifies an evicted dialed attempt as `unknown` / `not_dialed`.
      let victimKey: string | null = null;
      let victimEntry: PeerAttempt | null = null;
      for (const [k, entry] of this.#entries) {
        if (entry.state !== "done") continue;
        if (!entry.everDialed) {
          victimKey = k;
          victimEntry = entry;
          break;
        }
        if (victimKey === null) {
          victimKey = k;
          victimEntry = entry;
        }
      }
      if (victimKey === null || victimEntry === null) return false;
      if (victimEntry.everDialed && victimEntry.expiresAt > this.#evictedDialedUntil) {
        this.#evictedDialedUntil = victimEntry.expiresAt;
      }
      this.#entries.delete(victimKey);
    }
    this.#entries.set(key, { state: "registered", everDialed: false, receipt: null, trace: null, expiresAt: now + this.#ttlMs });
    return true;
  }

  dialed(key: string): void {
    const entry = this.#entries.get(key);
    if (entry !== undefined && entry.state === "registered") {
      entry.state = "dialed";
      entry.everDialed = true;
    }
  }

  /** The attempt ended; its inner receipt, when it made one, and its trace. */
  done(key: string, receipt: Json | null, trace: StackTraceDto | null = null, now: number = this.#now()): void {
    const entry = this.#entries.get(key);
    if (entry === undefined) return;
    entry.state = "done";
    entry.receipt = receipt;
    entry.trace = trace;
    entry.expiresAt = Math.max(entry.expiresAt, now + this.#ttlMs);
  }

  answer(key: string, now: number): { readonly state: PeerAttemptState; readonly receipt: Json | null; readonly trace: StackTraceDto | null } {
    this.#sweep(now);
    const entry = this.#entries.get(key);
    if (entry === undefined) {
      if (now < this.#evictedDialedUntil) return { state: "dialed", receipt: null, trace: null };
      return { state: "unknown", receipt: null, trace: null };
    }
    return entry.state === "done" ? { state: "done", receipt: entry.receipt, trace: entry.trace } : { state: entry.state, receipt: null, trace: null };
  }
}

/** What the hello verifies with: the default list, a quote verifier for the report, and the clock. */
export interface PeerVerifier {
  /** The environment's default list as published, with its freshness document; throws when it cannot be had. */
  defaultList(): Promise<PeerReleaseList>;
  /** The list read again now, or null when the held copy was read within LIST_REREAD_MS; throws when it cannot be had. */
  reread?(verified?: PeerReleaseList): Promise<PeerReleaseList | null>;
  /**
   * A quote verifier whose collateral is the bridge's; `unavailable` says whether a fetch failed during the check, and
   * `onCollateral`, when given, is told the collateral each quote is checked with.
   */
  quoteVerifier(onCollateral?: (collateral: Collateral) => void): { readonly verifier: QuoteVerifier; readonly unavailable: () => boolean };
}

/** What a hello's report verified to: the entry's keyset digest, its receipt key and how long it may stay. */
export type HelloVerdict =
  | { readonly ok: true; readonly entry: string; readonly publicKey: Uint8Array; readonly notAfterMs: number }
  /**
   * `listMiss`: refused on list misses alone (`onlyListMiss`), against a list read within LIST_REREAD_MS: a list read
   * again after that may name the release. The hello answers the code alone; a VM's own dial of an entry
   * (`entry-link.ts`) rests LIST_REREAD_MS on it, not ENTRY_REFUSED_MS.
   */
  | { readonly ok: false; readonly code: PeerHelloRefusal; readonly listMiss?: true };

export interface PeerStateOptions {
  /** This boot's keyset digest: every envelope's `aud`. */
  readonly keysetDigest: string;
  /** How a hello's report is verified: `verifyEntryReport` with the bridge's lists and collateral. */
  readonly verify: (report: Json, nonce: string) => Promise<HelloVerdict>;
  readonly now: () => number;
  /** STREAM_TOTAL_SECONDS in ms: how long an attempt's facts are kept. */
  readonly attemptsMs: number;
  /** The challenge nonce source; when omitted, stateless HMAC-SHA256 challenges are minted per boot. */
  readonly nonce?: () => string;
  /** Maximum attempts held in PeerAttempts (default PEER_ATTEMPTS_MAX); injectable for tests. */
  readonly maxAttempts?: number;
  /** Maximum unexpired envelope nonces remembered (default PEER_NONCES_MAX); injectable for tests. */
  readonly maxNonces?: number;
}

export type PeerCheck =
  | { readonly ok: true; readonly envelope: PeerEnvelopeDto }
  | { readonly ok: false; readonly code: PeerRefusalCode | "peer_overloaded" };

const CHALLENGE_DOMAIN_ENCODER = new TextEncoder();

/** Synchronous RFC 2104 HMAC-SHA256 using `@gray/attest`'s SHA-256 primitive (32-byte key). */
function hmacSha256(key: Uint8Array, message: Uint8Array): Uint8Array {
  const ipad = new Uint8Array(64 + message.length);
  const opad = new Uint8Array(64 + 32);
  for (let i = 0; i < 64; i += 1) {
    const k = i < key.length ? key[i]! : 0;
    ipad[i] = k ^ 0x36;
    opad[i] = k ^ 0x5c;
  }
  ipad.set(message, 64);
  opad.set(lowerHexBytes(sha256BareHex(ipad))!, 64);
  return lowerHexBytes(sha256BareHex(opad))!;
}

function challengeMacInput(keysetDigest: string, payload16: Uint8Array): Uint8Array {
  const prefix = CHALLENGE_DOMAIN_ENCODER.encode(`gray-peer-challenge/v1\n${keysetDigest}\n`);
  const out = new Uint8Array(prefix.length + payload16.length);
  out.set(prefix);
  out.set(payload16, prefix.length);
  return out;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/** The stack VM's peer state: one per boot. */
export class PeerState {
  readonly attempts: PeerAttempts;
  readonly #options: PeerStateOptions;
  readonly #challengeSecret = crypto.getRandomValues(new Uint8Array(32));
  /** Used ONLY when a test injects a deterministic `options.nonce` seam (recorded-quote fixtures). */
  readonly #injectedChallenges = new Map<string, number>();
  /** Successfully consumed challenge nonces (bounded by PEER_CHALLENGE_MS expiry) to guarantee one-time use. */
  readonly #usedChallenges = new Map<string, number>();
  /** Currently verifying challenge nonces to block concurrent replay of the same nonce. */
  readonly #inFlightChallenges = new Set<string>();
  readonly #entries = new Map<string, PeerEntry>();
  readonly #nonces = new Map<string, number>();
  readonly #noncesMax: number;

  constructor(options: PeerStateOptions) {
    this.#options = options;
    this.#noncesMax = options.maxNonces ?? PEER_NONCES_MAX;
    this.attempts = new PeerAttempts(options.attemptsMs, options.maxAttempts ?? PEER_ATTEMPTS_MAX, options.now);
  }

  /** How many entries are in the table now (lapsed ones dropped). */
  get entries(): number {
    const now = this.#options.now();
    for (const [digest, entry] of this.#entries) if (entry.notAfterMs <= now) this.#entries.delete(digest);
    return this.#entries.size;
  }

  /**
   * `GET /v1/peer/challenge`: mints a stateless HMAC-SHA256 challenge nonce (64 lower hex, 32 bytes:
   * 8-byte big-endian issued_ms || 8-byte random || 16-byte HMAC tag). Allocates zero server state so
   * unauthenticated GET floods cannot evict an entry's challenge (DP2-11b).
   */
  challenge(): string {
    const now = this.#options.now();
    if (this.#options.nonce !== undefined) {
      for (const [nonce, until] of this.#injectedChallenges) if (until <= now) this.#injectedChallenges.delete(nonce);
      const nonce = this.#options.nonce();
      this.#injectedChallenges.set(nonce, now + PEER_CHALLENGE_MS);
      while (this.#injectedChallenges.size > PEER_CHALLENGES_MAX) {
        const oldest = this.#injectedChallenges.keys().next();
        if (oldest.done === true) break;
        this.#injectedChallenges.delete(oldest.value);
      }
      return nonce;
    }
    const out = new Uint8Array(32);
    const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
    view.setBigUint64(0, BigInt(Math.max(0, Math.trunc(now))), false);
    crypto.getRandomValues(out.subarray(8, 16));
    const tag = hmacSha256(this.#challengeSecret, challengeMacInput(this.#options.keysetDigest, out.subarray(0, 16)));
    out.set(tag.subarray(0, 16), 16);
    return bytesToLowerHex(out);
  }

  /** Verifies a stateless HMAC challenge nonce and returns its expiry timestamp, or null when invalid/expired. */
  #verifyStatelessChallenge(nonce: string, now: number): number | null {
    const raw = lowerHexBytes(nonce);
    if (raw === null || raw.length !== 32) return null;
    const expectedTag = hmacSha256(this.#challengeSecret, challengeMacInput(this.#options.keysetDigest, raw.subarray(0, 16))).subarray(0, 16);
    if (!constantTimeEqual(raw.subarray(16, 32), expectedTag)) return null;
    const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    const issuedAtMs = Number(view.getBigUint64(0, false));
    if (!Number.isSafeInteger(issuedAtMs) || issuedAtMs > now) return null;
    const until = issuedAtMs + PEER_CHALLENGE_MS;
    if (until <= now) return null;
    return until;
  }

  /**
   * `POST /v1/peer/hello {nonce, report}`: the entry's report for a nonce this VM issued, verified against the default
   * list. Accepted, the entry's one receipt key is kept under its keyset digest until the earliest of its keyset's
   * `not_after`, the list's current end and PEER_ENTRY_MAX_MS from now.
   */
  async hello(nonce: unknown, report: Json): Promise<{ readonly ok: true; readonly entry: string; readonly notAfterMs: number } | { readonly ok: false; readonly code: PeerHelloRefusal }> {
    if (!isValidNonce(nonce)) return { ok: false, code: "peer_malformed" };
    const now = this.#options.now();
    for (const [seen, until] of this.#usedChallenges) if (until <= now) this.#usedChallenges.delete(seen);
    if (this.#usedChallenges.has(nonce) || this.#inFlightChallenges.has(nonce)) {
      return { ok: false, code: "peer_challenge_unknown" };
    }
    let until: number | null;
    if (this.#options.nonce !== undefined) {
      const held = this.#injectedChallenges.get(nonce);
      this.#injectedChallenges.delete(nonce);
      until = held !== undefined && held > now ? held : null;
    } else {
      until = this.#verifyStatelessChallenge(nonce, now);
    }
    if (until === null) return { ok: false, code: "peer_challenge_unknown" };

    this.#inFlightChallenges.add(nonce);
    let verdict: HelloVerdict;
    try {
      verdict = await this.#options.verify(report, nonce);
    } finally {
      this.#inFlightChallenges.delete(nonce);
    }
    if (!verdict.ok) return { ok: false, code: verdict.code };
    // Record only verified hellos as consumed so unauthenticated callers sending forged reports cannot fill `#usedChallenges`.
    if (this.#usedChallenges.has(nonce)) return { ok: false, code: "peer_challenge_unknown" };
    this.#usedChallenges.set(nonce, until);
    this.#entries.delete(verdict.entry);
    this.#entries.set(verdict.entry, { publicKey: verdict.publicKey, notAfterMs: verdict.notAfterMs });
    while (this.#entries.size > PEER_ENTRIES_MAX) {
      let first: string | null = null;
      for (const [digest, held] of this.#entries) if (first === null || held.notAfterMs < this.#entries.get(first)!.notAfterMs) first = digest;
      if (first === null) break;
      this.#entries.delete(first);
    }
    return { ok: true, entry: verdict.entry, notAfterMs: verdict.notAfterMs };
  }

  /** The receipt key of an entry in the table, or null (never helloed, lapsed, or this VM rebooted). */
  #keyFor(entry: string): Uint8Array | null {
    const held = this.#entries.get(entry);
    if (held === undefined) return null;
    if (held.notAfterMs <= this.#options.now()) {
      this.#entries.delete(entry);
      return null;
    }
    return held.publicKey;
  }

  /**
   * Checks 1 to 4 of an inference request (`request`) or 1 to 3 of the follow-up (`attempts`), in order, from the header
   * alone: no body is read for a caller that is not an entry. A passing envelope's nonce is remembered; its `(entry, rid,
   * n)` is taken by the caller when the attempt starts (`attempts.take`), so a request refused at check 5 or 6 can be
   * sent again. Check 5 is `bodyMatches`, once the body is read.
   */
  async check(header: string | null, use: PeerEnvelopeUse): Promise<PeerCheck> {
    const now = this.#options.now();
    const signed = await checkPeerEnvelope(header, use, (entry) => this.#keyFor(entry));
    if (!signed.ok) return signed;
    const envelope = signed.envelope;
    if (envelope.aud !== this.#options.keysetDigest) return { ok: false, code: "peer_audience" };
    const issued = Number(envelope.issued_ms);
    if (Math.abs(issued - now) > PEER_ISSUED_SKEW_MS) return { ok: false, code: "peer_replayed" };
    if (use === "request") {
      if (this.attempts.has(PeerAttempts.key(envelope), now)) return { ok: false, code: "peer_replayed" };
      if (this.attempts.isSaturated(now)) return { ok: false, code: "peer_overloaded" };
    }
    const fresh = this.#freshNonce(envelope.nonce, now);
    if (fresh === "replayed") return { ok: false, code: "peer_replayed" };
    if (fresh === "overloaded") return { ok: false, code: "peer_overloaded" };
    return { ok: true, envelope };
  }

  /**
   * A debug hop's envelope (docs/design/relay-debug-sharing.md §4): checks 1 to 3 as for the follow-up, under the debug
   * domain line (`@gray/lane-wire` `peer-debug.ts`). The envelope names no body; a hop asked twice answers the first share.
   */
  async checkDebug(header: string | null): Promise<{ readonly ok: true; readonly envelope: PeerDebugEnvelopeDto } | { readonly ok: false; readonly code: "peer_malformed" | "peer_unknown" | "peer_audience" | "peer_replayed" | "peer_overloaded" }> {
    const now = this.#options.now();
    const signed = await checkPeerDebugEnvelope(header, (entry) => this.#keyFor(entry));
    if (!signed.ok) return signed;
    const envelope = signed.envelope;
    if (envelope.aud !== this.#options.keysetDigest) return { ok: false, code: "peer_audience" };
    if (Math.abs(Number(envelope.issued_ms) - now) > PEER_ISSUED_SKEW_MS) return { ok: false, code: "peer_replayed" };
    const fresh = this.#freshNonce(envelope.nonce, now);
    if (fresh === "replayed") return { ok: false, code: "peer_replayed" };
    if (fresh === "overloaded") return { ok: false, code: "peer_overloaded" };
    return { ok: true, envelope };
  }

  /** Check 5: the body's SHA-256 is the envelope's `received_sha256`. */
  bodyMatches(envelope: PeerEnvelopeDto, body: Uint8Array): boolean {
    return bodySha256Hex(body) === envelope.received_sha256;
  }

  /**
   * Whether `nonce` is unseen within the issued window, remembering it: kept for twice the window, the longest an
   * envelope that carries it can be accepted, as the bridge keeps its own (`BridgeReplayWindow`). Never evicts an
   * unexpired nonce at capacity: returns `"overloaded"` instead so the caller refuses fail-closed (DP2-13).
   */
  #freshNonce(nonce: string, now: number): "ok" | "replayed" | "overloaded" {
    for (const [seen, until] of this.#nonces) {
      if (until > now) break;
      this.#nonces.delete(seen);
    }
    if (this.#nonces.has(nonce)) return "replayed";
    if (this.#nonces.size >= this.#noncesMax) return "overloaded";
    this.#nonces.set(nonce, now + 2 * PEER_ISSUED_SKEW_MS + 1);
    return "ok";
  }
}

/**
 * What the stack VM observed of an entry it dialed itself (docs/design/relay-outbound-only.md section 3.3): the leaf SPKI
 * peerlink saw on the attestation fetch and the entry name it dialed. With it, the report must bind that SPKI and name
 * that host; without it (the hello), the keyset's own TLS entry stands for them.
 */
export interface ObservedEntry {
  readonly spkiSha256: string;
  readonly host: string;
}

/**
 * The hello's verification (section 4.3): the report verified against the default list (`verifyPeerAttestation`, layout
 * `default`). The keyset it binds has one ed25519 receipt key, which signs the entry's envelopes, and its TLS entry
 * stands for the SPKI a client would observe: the stack VM observes no TLS of the entry's own (the entry is its
 * client), so what binds the entry here is the quote's report_data over this keyset and this VM's nonce. The entry may
 * stay until the earliest of its keyset's `not_after`, the list's current end and PEER_ENTRY_MAX_MS from now.
 */
export async function verifyEntryReport(report: Json, nonce: string, verifier: PeerVerifier, now: () => number, observed?: ObservedEntry): Promise<HelloVerdict> {
  const binding = verifyReportBinding(report, nonce);
  const keyset = binding.binding?.keyset ?? null;
  const tls = keyset?.tls_public_keys[0];
  const receiptKeys = keyset?.receipt_signing_keys ?? [];
  const publicKey = receiptKeys.length === 1 && receiptKeys[0]!.algo === "ed25519" ? lowerHexBytes(receiptKeys[0]!.public_key) : null;
  if (!binding.ok || binding.binding === null || tls === undefined || publicKey === null || publicKey.length !== 32) return { ok: false, code: "peer_hello_refused" };
  let list: PeerReleaseList;
  try {
    list = await verifier.defaultList();
  } catch {
    return { ok: false, code: "peer_hello_unavailable" };
  }
  const quote = verifier.quoteVerifier();
  const verify = (releaseList: PeerReleaseList) =>
    verifyPeerAttestation(report, {
      layout: "default",
      releaseList,
      nonce,
      tlsSpkiSha256: observed?.spkiSha256 ?? tls.spki_sha256,
      host: observed?.host ?? tls.domain ?? "",
      nowSecs: BigInt(Math.floor(now() / 1000)),
      quoteVerifier: quote.verifier,
    });
  const verified = await verifyWithReread(list, verifier.reread?.bind(verifier), verify);
  if (verified === null) return { ok: false, code: "peer_hello_unavailable" };
  if (!verified.ok || verified.listCurrentUntil === null) {
    if (quote.unavailable()) return { ok: false, code: "peer_hello_unavailable" };
    return !verified.ok && onlyListMiss(verified.checks) ? { ok: false, code: "peer_hello_refused", listMiss: true } : { ok: false, code: "peer_hello_refused" };
  }
  const notAfterMs = Math.min(Number(binding.binding.keyset.not_after) * 1000, Number(verified.listCurrentUntil) * 1000, now() + PEER_ENTRY_MAX_MS);
  return { ok: true, entry: binding.binding.keyset_digest, publicKey, notAfterMs };
}

/** The bridge's two background reads, as the verifier takes them (`remote/background.ts`). */
export interface PeerBackground {
  lists(list: "default" | "stack"): Promise<ReleaseListsAnswer>;
  collateral(fmspc: string, ca: CollateralCa): Promise<CollateralDto>;
}

/**
 * The verifier of a stack VM's hellos over the bridge (section 4.2): the default list read through `release.lists`
 * and kept LISTS_REFRESH_MS (a stale copy answers while one read refreshes it), and each platform's collateral through
 * `attest.collateral`, kept until its `nextUpdate`. One read per list or platform at a time; a failed read is not kept.
 * The public keys are the VM's measured literals (`LANE_RELEASE_PUBLIC_KEY`, `LANE_RELEASE_FRESHNESS_PUBLIC_KEY`).
 * An entry verifies its stack peers with the same reads of the stack list (`which: "stack"`, `peer-client.ts`).
 */
export class BridgePeerVerifier implements PeerVerifier {
  readonly #background: PeerBackground;
  readonly #keys: { readonly release: Uint8Array; readonly freshness: Uint8Array };
  readonly #now: () => number;
  readonly #which: "default" | "stack";
  readonly #timers: ListTimers;
  /**
   * The list held, when it was read (`at`), when it is read again (`refreshAt`), its `issued_at` in seconds, and until when
   * it counts as a signed and current one (`until`, 0 for one that did not verify when it was read).
   */
  #list: { readonly list: PeerReleaseList; readonly at: number; readonly refreshAt: number; readonly issuedAt: number; readonly until: number } | null = null;
  /** The read out now and the clock until which later callers share it (BRIDGE_READ_HOLD_MS). */
  #listRead: { read: Promise<PeerReleaseList>; readonly until: number } | null = null;
  readonly #collateral = new Map<string, { readonly collateral: Collateral; readonly until: number }>();
  readonly #collateralRead = new Map<string, { read: Promise<Collateral>; readonly until: number }>();

  constructor(
    background: PeerBackground,
    keys: { readonly release: Uint8Array; readonly freshness: Uint8Array },
    now: () => number,
    which: "default" | "stack" = "default",
    timers: ListTimers = PLATFORM_LIST_TIMERS,
  ) {
    this.#background = background;
    this.#keys = keys;
    this.#now = now;
    this.#which = which;
    this.#timers = timers;
  }

  /** The list this verifier reads (`which`): kept, refreshed and answered as `defaultList` says. */
  defaultList(): Promise<PeerReleaseList> {
    return this.list();
  }

  /**
   * The held list, or, once it is LISTS_REFRESH_MS old, the list read again. A refresh that is due is awaited here, in
   * the caller's context, for at most BRIDGE_READ_HOLD_MS; past that, or on a failed read, the held copy answers. A
   * read left running in the background is dropped when the fetch that started it ends (D116 (c)), and a stack VM whose
   * entry link runs in short fetches then never refreshed its copy (production 2026-12-16: a relay's VM held its boot's
   * entry list for five hours, refused a resized entry, and re-read only on a list miss).
   */
  async list(): Promise<PeerReleaseList> {
    const held = this.#list;
    if (held !== null && this.#now() < held.refreshAt) return held.list;
    const read = this.#readList();
    if (held === null) return read;
    return this.#within(read, held.list);
  }

  /** `read`'s list, or `held` when it fails or does not settle within BRIDGE_READ_HOLD_MS. */
  #within(read: Promise<PeerReleaseList>, held: PeerReleaseList): Promise<PeerReleaseList> {
    return new Promise((resolve) => {
      const timer = this.#timers.setTimeout(() => resolve(held), BRIDGE_READ_HOLD_MS);
      read.then(
        (list) => {
          this.#timers.clearTimeout(timer);
          resolve(list);
        },
        () => {
          this.#timers.clearTimeout(timer);
          resolve(held);
        },
      );
    });
  }

  /**
   * The list read again now for a hello whose release the held copy does not name, unless it was read within
   * LIST_REREAD_MS. A copy read since the one `verified` (a refresh `list` started that ended meanwhile) is that copy.
   */
  async reread(verified?: PeerReleaseList): Promise<PeerReleaseList | null> {
    const held = this.#list;
    if (held !== null && verified !== undefined && held.list !== verified) return held.list;
    if (held !== null && this.#now() - held.at < LIST_REREAD_MS) return null;
    return this.#readList();
  }

  /** Reads the default list in the background (the boot's warm and each refresh), so a hello finds it. */
  refresh(): Promise<void> {
    const held = this.#list;
    if (held !== null && this.#now() < held.refreshAt) return Promise.resolve();
    return this.#readList().then(
      () => undefined,
      () => undefined,
    );
  }

  /**
   * One read at a time, shared until BRIDGE_READ_HOLD_MS after it started; past that the next caller reads again. What was
   * read takes the held list's place when it verifies under the release key, is current and is no older, or when the held one
   * no longer counts itself; one that does not verify is read again after LIST_REREAD_MS. A verification still checks the list it is given.
   */
  #readList(): Promise<PeerReleaseList> {
    const now = this.#now();
    const running = this.#listRead;
    if (running !== null && now < running.until) return running.read;
    const entry: { read: Promise<PeerReleaseList>; readonly until: number } = { read: Promise.resolve(null as never), until: now + BRIDGE_READ_HOLD_MS };
    this.#listRead = entry;
    entry.read = (async () => {
      try {
        const answer = await this.#background.lists(this.#which);
        const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
        const list: PeerReleaseList = {
          text: decoder.decode(answer.body),
          publicKey: this.#keys.release,
          freshness: { text: answer.freshness === null ? null : decoder.decode(answer.freshness), publicKey: this.#keys.freshness },
        };
        const read = await readReleaseListText(list.text, {
          now: BigInt(Math.floor(this.#now() / 1000)),
          publicKey: list.publicKey,
          requireSignature: true,
          ...(list.freshness === undefined ? {} : { freshness: list.freshness }),
        });
        const at = this.#now();
        const held = this.#list;
        if (held !== null && held.until > at && (!read.ok || Number(read.issuedAt) < held.issuedAt)) {
          // The held list verified, still counts, and this one is not a later one: it stays, and the next read comes sooner.
          // Its end stays too.
          this.#list = { ...held, at, refreshAt: at + LIST_REREAD_MS };
          return held.list;
        }
        this.#list = { list, at, refreshAt: at + (read.ok ? LISTS_REFRESH_MS : LIST_REREAD_MS), issuedAt: read.ok ? Number(read.issuedAt) : 0, until: read.ok ? Number(read.currentUntil) * 1000 : 0 };
        return list;
      } finally {
        if (this.#listRead === entry) this.#listRead = null;
      }
    })();
    return entry.read;
  }

  quoteVerifier(onCollateral?: (collateral: Collateral) => void): { readonly verifier: QuoteVerifier; readonly unavailable: () => boolean } {
    let unavailable = false;
    const verifier = collateralQuoteVerifier({
      collateral: async (quote) => {
        const key = quoteCollateralKey(quote);
        if (key === null) throw new Error("the quote carries no PCK chain to look its collateral up by");
        try {
          const collateral = collateralWithChain(await this.#collateralOf(key.fmspc, key.ca), key.chain);
          onCollateral?.(collateral);
          return collateral;
        } catch (error) {
          unavailable = true;
          throw error;
        }
      },
      nowSecs: () => Math.floor(this.#now() / 1000),
    });
    return { verifier, unavailable: () => unavailable };
  }

  #collateralOf(fmspc: string, ca: CollateralCa): Promise<Collateral> {
    const key = `${fmspc} ${ca}`;
    const held = this.#collateral.get(key);
    if (held !== undefined && held.until > this.#now()) return Promise.resolve(held.collateral);
    // One read per platform at a time, shared until BRIDGE_READ_HOLD_MS after it started (as `#readList`).
    const now = this.#now();
    const running = this.#collateralRead.get(key);
    if (running !== undefined && now < running.until) return running.read;
    const entry: { read: Promise<Collateral>; readonly until: number } = { read: Promise.resolve(null as never), until: now + BRIDGE_READ_HOLD_MS };
    this.#collateralRead.set(key, entry);
    entry.read = (async () => {
      try {
        const dto = await this.#background.collateral(fmspc, ca);
        const until = collateralNextUpdateMs(dto);
        const collateral = dto as unknown as Collateral;
        if (until !== null && until > this.#now()) this.#collateral.set(key, { collateral, until });
        return collateral;
      } finally {
        if (this.#collateralRead.get(key) === entry) this.#collateralRead.delete(key);
      }
    })();
    return entry.read;
  }
}

/** The list public keys of a stack VM's backend mode, or null when it has none (backend mode off), or the problem. */
export function peerListKeys(env: Readonly<Record<string, unknown>>): { readonly release: Uint8Array; readonly freshness: Uint8Array } | null | string {
  const release = env.LANE_RELEASE_PUBLIC_KEY;
  const freshness = env.LANE_RELEASE_FRESHNESS_PUBLIC_KEY;
  const absent = (value: unknown): boolean => value === undefined || value === null || value === "";
  if (absent(release) && absent(freshness)) return null;
  const key = (value: unknown): Uint8Array | null => (typeof value === "string" && /^[0-9a-f]{64}$/.test(value) ? lowerHexBytes(value) : null);
  const releaseKey = key(release);
  const freshnessKey = key(freshness);
  if (releaseKey === null || freshnessKey === null) return "LANE_RELEASE_PUBLIC_KEY and LANE_RELEASE_FRESHNESS_PUBLIC_KEY are both 64 lowercase hex characters (the environment's release and freshness public keys)";
  return { release: releaseKey, freshness: freshnessKey };
}
