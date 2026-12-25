import { RPM_WINDOW_MS, rpmWindowStart } from "./rpm-window.ts";
import { InvalidInput, isId, object, uint } from "./validate.ts";

/**
 * Pure, bounded, ratio-based guard against abuse of disconnects that still end free ($0 release
 * with delivered bytes above a floor) when Gray could not bill (`FREE_DISCONNECT_CLASSES`: `stack_peer`,
 * `model_api_stream`, `buffered_delivering`). Under Z26, active stack-peer disconnects settle produced
 * output (`client_left_partial`), while any stack-peer `$0` release after content (including pre-leave
 * content bursts, tail pauses, or zero-cost routes) carries `free_disconnect_class: "stack_peer"` and
 * counts toward this guard.
 *
 * Direct-route stalled upstreams (`!upstreamAlive`), genuine upstream failures (`egress_limit`,
 * `upstream_usage_exceeds_limit`), priming cancels before content, and Gray's own internal partial-settle
 * failures (`usage_evidence_invalid`, shard refusal, clamp failure) carry no `free_disconnect_class`
 * and are NEVER counted against the customer's key.
 *
 * Two classes count a client that left before it was sent anything (`UNANSWERED_DISCONNECT_CLASSES`): the
 * upstream had the request, nothing was charged, and no bytes were delivered, so the byte floor does not apply.
 * The gateway names them only for a client that left within the time Gray itself gives a silent upstream; one
 * that waited longer gave up on a route that hung. The release's reason stays what it was (`client_left` or
 * `client_left_unread`).
 *
 * Two scopes, one rule. A key is throttled when the same three thresholds hold in the rolling window
 * (`windowMs`) either for the key alone or for its whole workspace (A-28):
 *   1. `admitted >= minVolume` (admitted keyed requests),
 *   2. `freeDisconnects >= minCount` (qualifying `$0` releases, `freeDisconnectBytes`; billed `client_left_partial` and
 *      `client_left_complete` requests call `settle`, never `release`, so they never count), AND
 *   3. `freeDisconnects / admitted >= ratioBps / 10_000`.
 *
 * The workspace scope closes key rotation: with the key scope alone, a workspace that spreads its
 * free disconnects over many keys keeps each key under `minCount` and is never throttled. When the
 * workspace totals trip, only the keys with at least one qualifying free disconnect in the window
 * are throttled; a sibling key with none keeps working (the reason the workspace-wide GW-18 throttle
 * was removed in #1680). Workspace admitted volume counts every keyed request on the shard, so honest
 * traffic on other keys dilutes the workspace ratio exactly as it would if it ran on one key.
 *
 * Rolling 1-minute window counts live in `AccountShard` / `AccountRoot` DO memory (resetting on DO
 * eviction/restart). Durable storage (`RootMeta.keyDisconnectThrottled`) persists only active
 * **cooldown deadlines** (epoch ms), which are broadcast in `Snapshot.keyDisconnectThrottled` so
 * active cooldowns survive DO eviction/restart and propagate across POPs, isolates, and shards
 * without adding any new RPC methods or hot-path round trips.
 */

export interface FreeDisconnectConfig {
  readonly windowMs: number;
  readonly cooldownMs: number;
  readonly minBytes: number;
  readonly minVolume: number;
  readonly minCount: number;
  readonly ratioBps: number;
}

/** One UTC-minute bucket of per-key request and qualifying free-disconnect counts. */
export interface KeyDisconnectBucket {
  readonly minute: number;
  readonly admitted: number;
  readonly freeDisconnects: number;
}

/** Per-key rolling minute buckets reported by one shard on `ExchangeRequest`. */
export type KeyDisconnectReport = Readonly<Record<string, readonly KeyDisconnectBucket[]>>;

/** Release reason for an early client disconnect that ended unbilled ($0). */
export const FREE_DISCONNECT_REASON = "client_left_unread";

/**
 * Classes of a client that left before it was sent anything, while an upstream worked for it: at a stack relay's
 * vendor (`stack_peer_unanswered`) or a model API's provider (`model_api_unanswered`).
 */
export const UNANSWERED_DISCONNECT_CLASSES = ["stack_peer_unanswered", "model_api_unanswered"] as const;

/**
 * Closed set of unbillable disconnect classes counted by the per-key free-disconnect throttle (CASE-05 T1).
 * Stalled upstreams and Gray internal partial-settle failures never set this field.
 */
export const FREE_DISCONNECT_CLASSES = ["stack_peer", "model_api_stream", "buffered_delivering", ...UNANSWERED_DISCONNECT_CLASSES] as const;
export type FreeDisconnectClass = (typeof FREE_DISCONNECT_CLASSES)[number];

const FREE_DISCONNECT_CLASS_SET: ReadonlySet<string> = new Set(FREE_DISCONNECT_CLASSES);
const UNANSWERED_CLASS_SET: ReadonlySet<string> = new Set(UNANSWERED_DISCONNECT_CLASSES);
const UNANSWERED_REASONS: ReadonlySet<string> = new Set(["client_left", FREE_DISCONNECT_REASON]);

const MAX_TRACKED_KEYS = 512;
const MAX_REPORT_KEYS = 128;
const MAX_BUCKETS_PER_KEY = 64;
const MAX_BUCKET_COUNT = 1_000_000_000;
const MAX_THROTTLED_SNAPSHOT_KEYS = 512;

/**
 * Pure decision function: true iff `keyId`'s window totals satisfy minimum volume, minimum free-disconnect
 * count, and the configured basis-point ratio (`ratioBps / 10_000`).
 */
export function shouldThrottleFreeDisconnects(
  admitted: number,
  freeDisconnects: number,
  cfg: Pick<FreeDisconnectConfig, "minVolume" | "minCount" | "ratioBps">,
): boolean {
  if (admitted < cfg.minVolume || freeDisconnects < cfg.minCount) return false;
  return freeDisconnects * 10_000 >= admitted * cfg.ratioBps;
}

/**
 * Extracts the qualifying `free_disconnect_class` from a release `detail` scalar record, or null
 * when absent/unrecognized (so stalled upstreams and Gray internal settle failures are never counted).
 */
export function freeDisconnectClassOfDetail(
  detail: Readonly<Record<string, string | number | boolean | null>> | null,
): FreeDisconnectClass | null {
  if (detail === null) return null;
  const raw = detail.free_disconnect_class;
  if (typeof raw !== "string" || !FREE_DISCONNECT_CLASS_SET.has(raw)) return null;
  return raw as FreeDisconnectClass;
}

/** Extracts `bytes_delivered` from a release `detail` scalar record, returning 0 if absent or invalid. */
export function deliveredBytesOfDetail(detail: Readonly<Record<string, string | number | boolean | null>> | null): number {
  if (detail === null) return 0;
  const raw = detail.bytes_delivered;
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw <= 0) return 0;
  return Math.floor(raw);
}

/**
 * What a release counts with: its delivered bytes, held to the floor (`minBytes`), for a client that left an answer
 * under way; `null`, no floor, for one that left before it was sent anything; `undefined` when it does not count.
 */
export function freeDisconnectBytes(reason: string, detail: Readonly<Record<string, string | number | boolean | null>> | null): number | null | undefined {
  const cls = freeDisconnectClassOfDetail(detail);
  if (cls === null) return undefined;
  if (UNANSWERED_CLASS_SET.has(cls)) return UNANSWERED_REASONS.has(reason) ? null : undefined;
  return reason === FREE_DISCONNECT_REASON ? deliveredBytesOfDetail(detail) : undefined;
}

/** Validates `Snapshot.keyDisconnectThrottled`; returns `undefined` when absent or empty. */
export function parseKeyDisconnectThrottled(v: unknown, field: string): Readonly<Record<string, number>> | undefined {
  if (v === undefined || v === null) return undefined;
  const o = object(v, field);
  const keys = Object.keys(o);
  if (keys.length === 0) return undefined;
  if (keys.length > MAX_THROTTLED_SNAPSHOT_KEYS) {
    throw new InvalidInput(field, `must have at most ${MAX_THROTTLED_SNAPSHOT_KEYS} keys`);
  }
  const out: Record<string, number> = {};
  for (const keyId of keys) {
    if (!isId(keyId)) throw new InvalidInput(`${field}.${keyId}`, "is not a key id");
    out[keyId] = uint(o[keyId], `${field}.${keyId}`);
  }
  return out;
}

/** Validates one list of minute buckets at `field`, dropping empty buckets. */
function parseBuckets(rawList: unknown, field: string): KeyDisconnectBucket[] {
  if (!Array.isArray(rawList) || rawList.length > MAX_BUCKETS_PER_KEY) {
    throw new InvalidInput(field, `must be a list of at most ${MAX_BUCKETS_PER_KEY} buckets`);
  }
  const buckets: KeyDisconnectBucket[] = [];
  for (let i = 0; i < rawList.length; i++) {
    const b = object(rawList[i], `${field}[${i}]`);
    const minute = uint(b.minute, `${field}[${i}].minute`);
    const admitted = uint(b.admitted, `${field}[${i}].admitted`, MAX_BUCKET_COUNT);
    const freeDisconnects = uint(b.freeDisconnects, `${field}[${i}].freeDisconnects`, MAX_BUCKET_COUNT);
    if (admitted === 0 && freeDisconnects === 0) continue;
    buckets.push({ minute, admitted, freeDisconnects });
  }
  return buckets;
}

/** Validates `ExchangeRequest.workspaceDisconnects` (A-28); returns `undefined` when absent or empty. */
export function parseWorkspaceDisconnects(v: unknown, field: string): KeyDisconnectBucket[] | undefined {
  if (v === undefined || v === null) return undefined;
  const buckets = parseBuckets(v, field);
  return buckets.length > 0 ? buckets : undefined;
}

/** Validates `ExchangeRequest.keyDisconnects`; returns `undefined` when absent or empty. */
export function parseKeyDisconnects(v: unknown, field: string): KeyDisconnectReport | undefined {
  if (v === undefined || v === null) return undefined;
  const o = object(v, field);
  const keys = Object.keys(o);
  if (keys.length === 0) return undefined;
  if (keys.length > MAX_REPORT_KEYS) throw new InvalidInput(field, `must have at most ${MAX_REPORT_KEYS} keys`);
  const out: Record<string, KeyDisconnectBucket[]> = {};
  for (const keyId of keys) {
    if (!isId(keyId)) throw new InvalidInput(`${field}.${keyId}`, "is not a key id");
    const buckets = parseBuckets(o[keyId], `${field}.${keyId}`);
    if (buckets.length > 0) out[keyId] = buckets;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

interface MutableBucket {
  minute: number;
  admitted: number;
  freeDisconnects: number;
}

interface KeyWindow {
  buckets: MutableBucket[];
  lastSeenAt: number;
}

function cutoffMinute(now: number, windowMs: number): number {
  return rpmWindowStart(Math.max(0, now - windowMs + RPM_WINDOW_MS));
}

function pruneBuckets(buckets: MutableBucket[], minMinute: number): void {
  let keep = 0;
  for (let i = 0; i < buckets.length; i++) {
    const b = buckets[i]!;
    if (b.minute >= minMinute && (b.admitted > 0 || b.freeDisconnects > 0)) buckets[keep++] = b;
  }
  buckets.length = keep;
}

function sumBuckets(buckets: readonly { readonly minute: number; readonly admitted: number; readonly freeDisconnects: number }[], minMinute: number): { admitted: number; freeDisconnects: number } {
  let admitted = 0;
  let freeDisconnects = 0;
  for (const b of buckets) {
    if (b.minute < minMinute) continue;
    admitted += b.admitted;
    freeDisconnects += b.freeDisconnects;
  }
  return { admitted, freeDisconnects };
}

/**
 * Shard-local bounded per-key rolling-window tracker for `AccountShard`.
 * Tracks admitted requests and qualifying `$0` `client_left_unread` releases per key.
 */
export class ShardDisconnectTracker {
  private readonly windows = new Map<string, KeyWindow>();
  private readonly localThrottled = new Map<string, number>();
  /** Every keyed request on this shard (all keys of its workspace): never evicted, so its admitted volume is complete. */
  private readonly workspace: KeyWindow = { buckets: [], lastSeenAt: 0 };

  private getOrCreate(keyId: string, now: number, windowMs: number): KeyWindow {
    let w = this.windows.get(keyId);
    if (w) {
      w.lastSeenAt = now;
      return w;
    }
    if (this.windows.size >= MAX_TRACKED_KEYS) {
      this.evictOldest(now, windowMs);
    }
    w = { buckets: [], lastSeenAt: now };
    this.windows.set(keyId, w);
    return w;
  }

  private evictOldest(now: number, windowMs: number): void {
    const minMinute = cutoffMinute(now, windowMs);
    let oldestKey: string | null = null;
    let oldestAt = Number.POSITIVE_INFINITY;
    for (const [k, w] of this.windows) {
      pruneBuckets(w.buckets, minMinute);
      if (w.buckets.length === 0) {
        this.windows.delete(k);
        continue;
      }
      if (w.lastSeenAt < oldestAt) {
        oldestAt = w.lastSeenAt;
        oldestKey = k;
      }
    }
    if (this.windows.size >= MAX_TRACKED_KEYS && oldestKey !== null) {
      this.windows.delete(oldestKey);
    }
  }

  private bucketFor(w: KeyWindow, now: number, windowMs: number, bucketMinute: number = rpmWindowStart(now)): MutableBucket {
    const minMinute = cutoffMinute(now, windowMs);
    pruneBuckets(w.buckets, minMinute);
    const last = w.buckets.at(-1);
    if (last && last.minute === bucketMinute) return last;
    const found = w.buckets.find((b) => b.minute === bucketMinute);
    if (found) return found;
    const created: MutableBucket = { minute: bucketMinute, admitted: 0, freeDisconnects: 0 };
    if (last && last.minute > bucketMinute) {
      let at = w.buckets.length;
      while (at > 0 && w.buckets[at - 1]!.minute > bucketMinute) at--;
      w.buckets.splice(at, 0, created);
    } else {
      w.buckets.push(created);
    }
    if (w.buckets.length > MAX_BUCKETS_PER_KEY) w.buckets.shift();
    return created;
  }

  /** Records one admitted keyed request on this shard, for its key and for the workspace. */
  recordAdmit(keyId: string, now: number, windowMs: number): void {
    for (const w of [this.getOrCreate(keyId, now, windowMs), this.workspace]) {
      const b = this.bucketFor(w, now, windowMs);
      if (b.admitted < MAX_BUCKET_COUNT) b.admitted += 1;
    }
  }

  /**
   * Undoes one prior admit count when an open hold from this epoch is superseded or closed as a
   * duplicate by another attempt of the same request, so admission retries do not inflate volume.
   */
  unrecordAdmit(keyId: string, admittedAt: number, now: number, windowMs: number): void {
    if (!Number.isFinite(admittedAt) || admittedAt < 0) return;
    uncount(this.workspace, admittedAt, now, windowMs);
    const w = this.windows.get(keyId);
    if (!w) return;
    uncount(w, admittedAt, now, windowMs);
    if (w.buckets.length === 0) this.windows.delete(keyId);
  }

  /**
   * Records a `$0` hold release for `keyId` that counts (`freeDisconnectBytes`, whose answer `deliveredBytes` is).
   *
   * `admittedAt` is the hold's `issuedAt` timestamp when the hold was admitted in this shard epoch
   * (`located.kind === "open"`), or `null` when releasing a hold from an earlier epoch after a DO
   * restart (`located.kind === "inDoubt"`, where in-memory admit counts were cleared).
   *
   * Recording a same-epoch disconnect in its admission minute bucket (while still inside `windowMs`)
   * keeps the admission and disconnect paired in one bucket when a request straddles a UTC minute
   * boundary: `admitted` is never double-counted across buckets (which previously triggered premature
   * throttling below `minVolume` and diluted disconnect ratios above `minVolume`), and a cohort's
   * admits and disconnects age out of the rolling window together. Prior-epoch (`inDoubt`) holds and
   * streams older than `windowMs` have no active admit bucket, so they increment both `freeDisconnects`
   * and `admitted` in the current minute bucket.
   *
   * Returns `{ counted, tripped }` where `counted` is true iff `deliveredBytes` is null or `>= cfg.minBytes`
   * and `tripped` is true iff the single-shard fast path activated/extended a local cooldown.
   */
  recordFreeDisconnect(
    keyId: string,
    deliveredBytes: number | null,
    now: number,
    cfg: FreeDisconnectConfig,
    singleShard: boolean,
    admittedAt: number | null,
  ): { readonly counted: boolean; readonly tripped: boolean } {
    if (deliveredBytes !== null && deliveredBytes < cfg.minBytes) return { counted: false, tripped: false };
    const w = this.getOrCreate(keyId, now, cfg.windowMs);
    const minMinute = cutoffMinute(now, cfg.windowMs);
    const nowMinute = rpmWindowStart(now);
    const admitMinute = admittedAt !== null && Number.isFinite(admittedAt) && admittedAt >= 0 ? rpmWindowStart(admittedAt) : null;
    const sameEpochInWindow = admitMinute !== null && admitMinute >= minMinute;
    const targetMinute = sameEpochInWindow ? admitMinute : nowMinute;
    for (const scope of [w, this.workspace]) {
      const b = this.bucketFor(scope, now, cfg.windowMs, targetMinute);
      if (b.freeDisconnects < MAX_BUCKET_COUNT) b.freeDisconnects += 1;
      if (sameEpochInWindow) {
        // `recordAdmit` already counted this hold in `admitMinute`; guard only if `w` was evicted under MAX_TRACKED_KEYS.
        if (b.admitted < b.freeDisconnects) b.admitted = b.freeDisconnects;
      } else if (b.admitted < MAX_BUCKET_COUNT) {
        // Prior-epoch (`inDoubt`) release or stream admitted before `minMinute`: original admit is absent from the buckets.
        b.admitted += 1;
      }
    }
    let tripped = false;
    if (singleShard) {
      const until = now + cfg.cooldownMs;
      const own = sumBuckets(w.buckets, minMinute);
      if (shouldThrottleFreeDisconnects(own.admitted, own.freeDisconnects, cfg) && this.throttleLocally(keyId, until)) tripped = true;
      const all = sumBuckets(this.workspace.buckets, minMinute);
      if (shouldThrottleFreeDisconnects(all.admitted, all.freeDisconnects, cfg)) {
        // A-28: the workspace tripped; every key with a free disconnect in the window is throttled, siblings without one are not.
        for (const [k, kw] of this.windows) {
          if (sumBuckets(kw.buckets, minMinute).freeDisconnects > 0 && this.throttleLocally(k, until)) tripped = true;
        }
      }
    }
    return { counted: true, tripped };
  }

  /** Sets or extends `keyId`'s local cooldown to `until`; true when it changed. */
  private throttleLocally(keyId: string, until: number): boolean {
    if ((this.localThrottled.get(keyId) ?? 0) >= until) return false;
    this.localThrottled.set(keyId, until);
    return true;
  }

  /** Active local cooldown expiry (epoch ms) for `keyId`, or null when not throttled locally. */
  throttledUntil(keyId: string, now: number): number | null {
    const until = this.localThrottled.get(keyId);
    if (until === undefined) return null;
    if (until <= now) {
      this.localThrottled.delete(keyId);
      return null;
    }
    return until;
  }

  /**
   * Exports bounded per-key active rolling buckets for `ExchangeRequest.keyDisconnects`.
   * Returns `undefined` when no tracked keys have active buckets in the window (or when `onlyWithFree`
   * is true and no key has seen a qualifying free disconnect).
   */
  exportReport(now: number, windowMs: number, includeAllAdmitted: boolean): KeyDisconnectReport | undefined {
    const minMinute = cutoffMinute(now, windowMs);
    const entries: Array<[string, KeyDisconnectBucket[], number, boolean]> = [];
    for (const [keyId, w] of this.windows) {
      pruneBuckets(w.buckets, minMinute);
      if (w.buckets.length === 0) {
        this.windows.delete(keyId);
        continue;
      }
      const hasFree = w.buckets.some((b) => b.freeDisconnects > 0);
      if (!includeAllAdmitted && !hasFree) continue;
      entries.push([
        keyId,
        w.buckets.map((b) => ({ minute: b.minute, admitted: b.admitted, freeDisconnects: b.freeDisconnects })),
        w.lastSeenAt,
        hasFree,
      ]);
    }
    if (entries.length === 0) return undefined;
    // Prioritize keys with free disconnects, then most recently active, capped at MAX_REPORT_KEYS.
    entries.sort((a, b) => Number(b[3]) - Number(a[3]) || b[2] - a[2]);
    const out: Record<string, KeyDisconnectBucket[]> = {};
    for (const [keyId, buckets] of entries.slice(0, MAX_REPORT_KEYS)) out[keyId] = buckets;
    return out;
  }

  /**
   * The workspace's rolling buckets on this shard for `ExchangeRequest.workspaceDisconnects`, sent whenever the
   * per-key report would be (`includeAllAdmitted`, or a qualifying free disconnect in the window); else `undefined`.
   * Complete where the per-key report is not: it is never evicted or cut at MAX_REPORT_KEYS.
   */
  exportWorkspace(now: number, windowMs: number, includeAllAdmitted: boolean): KeyDisconnectBucket[] | undefined {
    pruneBuckets(this.workspace.buckets, cutoffMinute(now, windowMs));
    const buckets = this.workspace.buckets;
    if (buckets.length === 0) return undefined;
    if (!includeAllAdmitted && !buckets.some((b) => b.freeDisconnects > 0)) return undefined;
    return buckets.map((b) => ({ minute: b.minute, admitted: b.admitted, freeDisconnects: b.freeDisconnects }));
  }
}

/** Undoes one admit count in `w`'s bucket of `admittedAt`'s minute, never below its free disconnects. */
function uncount(w: KeyWindow, admittedAt: number, now: number, windowMs: number): void {
  const minMinute = cutoffMinute(now, windowMs);
  pruneBuckets(w.buckets, minMinute);
  const minute = rpmWindowStart(admittedAt);
  const b = w.buckets.find((entry) => entry.minute === minute);
  if (b && b.admitted > b.freeDisconnects) {
    b.admitted -= 1;
    if (b.admitted === 0 && b.freeDisconnects === 0) pruneBuckets(w.buckets, minMinute);
  }
}

/**
 * Workspace-wide per-key free-disconnect aggregator inside `AccountRoot`.
 * Stores each shard's latest bucket snapshot idempotently, sums across all shards and regions per key,
 * and persists active cooldown expiries in `RootMeta.keyDisconnectThrottled`.
 */
export class RootDisconnectAggregator {
  private readonly byShard = new Map<string, KeyDisconnectReport>();
  /** Each shard's workspace buckets (`ExchangeRequest.workspaceDisconnects`); a shard of older code sends none. */
  private readonly workspaceByShard = new Map<string, readonly KeyDisconnectBucket[]>();

  /**
   * Replaces `shardName`'s reported window buckets and evaluates every reported key across all shards, then the
   * workspace across all shards (A-28). Mutates `throttled` (persisted map of `keyId -> untilMs`) with any newly
   * triggered or extended cooldown, pruning expired entries. Returns true iff `throttled` changed (version bump +
   * broadcast needed).
   *
   * The workspace rule runs only when every shard with a per-key report also sent its workspace buckets: during a
   * rolling deploy a shard of older code sends none, its admitted volume would be missing from the sum, and the
   * ratio would read high. Skipping it then throttles less, never more.
   */
  merge(
    shardName: string,
    report: KeyDisconnectReport | undefined,
    throttled: Record<string, number>,
    now: number,
    cfg: FreeDisconnectConfig,
    workspace?: readonly KeyDisconnectBucket[],
  ): boolean {
    const minMinute = cutoffMinute(now, cfg.windowMs);
    let changed = false;

    for (const [k, until] of Object.entries(throttled)) {
      if (until <= now) {
        delete throttled[k];
        changed = true;
      }
    }

    const activeWorkspace = workspace?.filter((b) => b.minute >= minMinute && (b.admitted > 0 || b.freeDisconnects > 0)) ?? [];
    if (activeWorkspace.length > 0) this.workspaceByShard.set(shardName, activeWorkspace);
    else this.workspaceByShard.delete(shardName);

    if (report === undefined) {
      this.byShard.delete(shardName);
      return changed;
    }

    const cleaned: Record<string, KeyDisconnectBucket[]> = {};
    const touchedKeys: string[] = [];
    for (const [keyId, buckets] of Object.entries(report)) {
      const active = buckets.filter((b) => b.minute >= minMinute && (b.admitted > 0 || b.freeDisconnects > 0));
      if (active.length > 0) {
        cleaned[keyId] = active;
        if (active.some((b) => b.freeDisconnects > 0)) touchedKeys.push(keyId);
      }
    }
    if (Object.keys(cleaned).length > 0) this.byShard.set(shardName, cleaned);
    else this.byShard.delete(shardName);

    for (const keyId of touchedKeys) {
      let totalAdmitted = 0;
      let totalFree = 0;
      for (const shardReport of this.byShard.values()) {
        const buckets = shardReport[keyId];
        if (!buckets) continue;
        const s = sumBuckets(buckets, minMinute);
        totalAdmitted += s.admitted;
        totalFree += s.freeDisconnects;
      }
      if (shouldThrottleFreeDisconnects(totalAdmitted, totalFree, cfg)) {
        const nextUntil = now + cfg.cooldownMs;
        if ((throttled[keyId] ?? 0) < nextUntil) {
          throttled[keyId] = nextUntil;
          changed = true;
        }
      }
    }
    if (touchedKeys.length > 0 && this.workspaceTripped(minMinute, cfg)) {
      // A-28: throttle every key with a free disconnect in the window on any shard; siblings without one keep working.
      const nextUntil = now + cfg.cooldownMs;
      for (const shardReport of this.byShard.values()) {
        for (const [keyId, buckets] of Object.entries(shardReport)) {
          if (sumBuckets(buckets, minMinute).freeDisconnects === 0) continue;
          if ((throttled[keyId] ?? 0) >= nextUntil) continue;
          // `Snapshot.keyDisconnectThrottled` holds at most MAX_THROTTLED_SNAPSHOT_KEYS keys (`parseKeyDisconnectThrottled`).
          if (throttled[keyId] === undefined && Object.keys(throttled).length >= MAX_THROTTLED_SNAPSHOT_KEYS) continue;
          throttled[keyId] = nextUntil;
          changed = true;
        }
      }
    }
    return changed;
  }

  /** Whether the workspace's totals across all shards meet the thresholds; false when any reporting shard sent no workspace buckets. */
  private workspaceTripped(minMinute: number, cfg: FreeDisconnectConfig): boolean {
    for (const shard of this.byShard.keys()) {
      if (!this.workspaceByShard.has(shard)) return false;
    }
    let admitted = 0;
    let freeDisconnects = 0;
    for (const buckets of this.workspaceByShard.values()) {
      const s = sumBuckets(buckets, minMinute);
      admitted += s.admitted;
      freeDisconnects += s.freeDisconnects;
    }
    return shouldThrottleFreeDisconnects(admitted, freeDisconnects, cfg);
  }

  /** Returns active cooldowns (`until > now`) for `Snapshot.keyDisconnectThrottled`, or `undefined` if empty. */
  static activeThrottles(throttled: Readonly<Record<string, number>> | undefined, now: number): Readonly<Record<string, number>> | undefined {
    if (!throttled) return undefined;
    const out: Record<string, number> = {};
    for (const [k, until] of Object.entries(throttled)) {
      if (until > now) out[k] = until;
    }
    return Object.keys(out).length > 0 ? out : undefined;
  }
}
