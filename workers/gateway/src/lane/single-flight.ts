/**
 * Single-flight coordination safe across `workerd` request `IoContext`s under
 * `handle_cross_request_promise_resolution` (defect #9).
 *
 * In `workerd` with `compatibilityDate >= "2026-10-01"`, an isolate-global in-flight
 * promise started by Request A whose `IoContext` ends before settlement never runs
 * Request A's `.then`/`.finally` handlers; any later Request B awaiting that promise
 * receives an immediate rejection (`This promise was created by a request that has
 * since ended, so it can never settle`).
 *
 * Because the wrapper's own `.then(onFulfilled, onRejected)` runs BEFORE any
 * downstream `.catch` attached by a waiter, `entry.settled` is guaranteed to be
 * `true` on every normal application rejection and `false` if and only if the runtime
 * dropped the originating `IoContext`. A waiter seeing `!entry.settled` evicts the
 * dead latch and either joins a live replacement already started by a concurrent
 * waiter or starts one fresh execution in its own live `IoContext`.
 */

interface FlightEntry<T> {
  settled: boolean;
  promise: Promise<T>;
}

/** At most one in-flight call at a time; self-heals if the originating `IoContext` dies. */
export class SingleFlight<T> {
  #current: FlightEntry<T> | null = null;

  /** Whether a flight is currently recorded as in progress. */
  get active(): boolean {
    return this.#current !== null;
  }

  /**
   * Join the active flight if one is running, or start `fn()` synchronously in this
   * caller's context. Real errors from `fn()` propagate to all callers unchanged; a
   * dropped `IoContext` evicts the stale slot and runs `fn()` once in this caller's
   * live context.
   */
  run(fn: () => Promise<T>): Promise<T> {
    const existing = this.#current;
    if (existing !== null) return this.#join(existing, fn, true);
    return this.#start(fn);
  }

  /** Clear any recorded slot (used on explicit reset/teardown). */
  clear(): void {
    this.#current = null;
  }

  /**
   * Wait for any active flight to finish without starting a new one. Swallows errors and
   * evicts the recorded slot if the originating `IoContext` died before settlement.
   * Returns `true` when idle or settled normally, `false` if a dead `IoContext` slot was evicted.
   */
  async wait(): Promise<boolean> {
    const existing = this.#current;
    if (existing === null) return true;
    try {
      await existing.promise;
      return true;
    } catch {
      if (!existing.settled) {
        if (this.#current === existing) this.#current = null;
        return false;
      }
      return true;
    }
  }

  /**
   * Non-blocking probe for dead-`IoContext` eviction (used by `KeyedSingleFlight`).
   * If the active flight's originating `IoContext` was dropped by `workerd`, the runtime
   * rejects `existing.promise` on the next microtask with `existing.settled === false`;
   * we clear the stale slot and invoke `onEvicted()`. A live flight is left untouched.
   */
  probeDead(onEvicted: () => void): void {
    const existing = this.#current;
    if (existing === null) {
      onEvicted();
      return;
    }
    existing.promise.then(
      () => {
        if (this.#current === null) onEvicted();
      },
      () => {
        if (!existing.settled && this.#current === existing) {
          this.#current = null;
          onEvicted();
        } else if (this.#current === null) {
          onEvicted();
        }
      },
    );
  }

  #join(existing: FlightEntry<T>, fn: () => Promise<T>, allowRecover: boolean): Promise<T> {
    return existing.promise.catch((error: unknown) => {
      if (existing.settled || !allowRecover) throw error;
      if (this.#current === existing) this.#current = null;
      // If another concurrent waiter already started a fresh replacement while this
      // rejection was queued, join that replacement (without recursing again) rather
      // than starting a duplicate concurrent flight.
      const replacement = this.#current;
      if (replacement !== null && replacement !== existing) {
        return this.#join(replacement, fn, false);
      }
      return this.#start(fn);
    });
  }

  #start(fn: () => Promise<T>): Promise<T> {
    let raw: Promise<T>;
    try {
      raw = fn();
    } catch (error) {
      return Promise.reject(error);
    }
    const entry: FlightEntry<T> = { settled: false, promise: undefined as unknown as Promise<T> };
    entry.promise = raw.then(
      (value) => {
        entry.settled = true;
        if (this.#current === entry) this.#current = null;
        return value;
      },
      (error: unknown) => {
        entry.settled = true;
        if (this.#current === entry) this.#current = null;
        throw error;
      },
    );
    this.#current = entry;
    return entry.promise;
  }
}

/** Default upper bound on distinct keys retained by `KeyedSingleFlight` (bounds memory even if all runs die). */
export const DEFAULT_KEYED_SINGLE_FLIGHT_MAX_ENTRIES = 256;
/** Default age before another key's `run()` probes an active entry for a dead `IoContext` (avoids probing fresh live siblings). */
export const DEFAULT_KEYED_SINGLE_FLIGHT_STALE_MS = 60_000;
/** Maximum other stale keys opportunistically probed for dead `IoContext` per `KeyedSingleFlight.run()` call. */
const KEYED_SWEEP_BATCH = 8;

export interface KeyedSingleFlightOptions {
  /** Maximum distinct keys kept in the map at once (default `DEFAULT_KEYED_SINGLE_FLIGHT_MAX_ENTRIES`). */
  readonly maxEntries?: number;
  /** Minimum age in ms before another key probes an active entry for a dead `IoContext` (default `60_000`). */
  readonly staleAfterMs?: number;
  /** Clock in ms used for `staleAfterMs` (default `Date.now`). */
  readonly now?: () => number;
}

interface KeyedFlightSlot<T> {
  readonly flight: SingleFlight<T>;
  startedAtMs: number;
}

/**
 * Per-key `SingleFlight<T>` map that removes idle keys, opportunistically sweeps stale dead
 * `IoContext` entries left by abandoned last runs, and enforces a hard `maxEntries` cap.
 */
export class KeyedSingleFlight<K, T> {
  readonly #flights = new Map<K, KeyedFlightSlot<T>>();
  readonly #maxEntries: number;
  readonly #staleAfterMs: number;
  readonly #now: () => number;
  #sweepOffset = 0;

  constructor(options?: KeyedSingleFlightOptions) {
    const maxEntries = options?.maxEntries ?? DEFAULT_KEYED_SINGLE_FLIGHT_MAX_ENTRIES;
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new RangeError(`KeyedSingleFlight maxEntries must be a positive integer, got ${String(maxEntries)}`);
    }
    const staleAfterMs = options?.staleAfterMs ?? DEFAULT_KEYED_SINGLE_FLIGHT_STALE_MS;
    if (!Number.isFinite(staleAfterMs) || staleAfterMs < 0) {
      throw new RangeError(`KeyedSingleFlight staleAfterMs must be a non-negative finite number, got ${String(staleAfterMs)}`);
    }
    this.#maxEntries = maxEntries;
    this.#staleAfterMs = staleAfterMs;
    this.#now = options?.now ?? Date.now;
  }

  /** Number of keys currently tracked in the map. */
  get size(): number {
    return this.#flights.size;
  }

  run(key: K, fn: () => Promise<T>): Promise<T> {
    const nowMs = this.#now();
    this.#sweepOtherKeys(key, nowMs);
    let slot = this.#flights.get(key);
    if (slot === undefined) {
      this.#enforceCap();
      slot = { flight: new SingleFlight<T>(), startedAtMs: nowMs };
      this.#flights.set(key, slot);
    } else if (!slot.flight.active) {
      slot.startedAtMs = nowMs;
    }
    const owned = slot;
    return owned.flight.run(fn).finally(() => {
      if (!owned.flight.active && this.#flights.get(key) === owned) {
        this.#flights.delete(key);
      }
    });
  }

  delete(key: K): void {
    const slot = this.#flights.get(key);
    if (slot !== undefined) {
      slot.flight.clear();
      this.#flights.delete(key);
    }
  }

  #sweepOtherKeys(skipKey: K, nowMs: number): void {
    const total = this.#flights.size;
    if (total === 0) return;
    const start = this.#sweepOffset % total;
    let index = 0;
    let probed = 0;
    for (const [otherKey, otherSlot] of this.#flights) {
      if (otherKey === skipKey) {
        index += 1;
        continue;
      }
      if (!otherSlot.flight.active) {
        this.#flights.delete(otherKey);
        index += 1;
        continue;
      }
      if (index >= start && probed < KEYED_SWEEP_BATCH && nowMs - otherSlot.startedAtMs >= this.#staleAfterMs) {
        probed += 1;
        otherSlot.flight.probeDead(() => {
          if (!otherSlot.flight.active && this.#flights.get(otherKey) === otherSlot) {
            this.#flights.delete(otherKey);
          }
        });
      }
      index += 1;
    }
    this.#sweepOffset = probed === 0 ? 0 : (start + probed) % Math.max(1, this.#flights.size);
  }

  #enforceCap(): void {
    if (this.#flights.size < this.#maxEntries) return;
    // First drop any already-idle slots before evicting active/stale entries.
    for (const [existingKey, existingSlot] of this.#flights) {
      if (!existingSlot.flight.active) this.#flights.delete(existingKey);
    }
    while (this.#flights.size >= this.#maxEntries) {
      const oldest = this.#flights.entries().next();
      if (oldest.done) break;
      const [oldestKey, oldestSlot] = oldest.value;
      oldestSlot.flight.clear();
      this.#flights.delete(oldestKey);
    }
  }
}
