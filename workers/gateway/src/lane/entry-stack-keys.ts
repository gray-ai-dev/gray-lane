import { ENTRY_STACK_KEYS_TARGET, bridgeCall, entryStackKeysOf, entryStackKeysRequestDtoOf } from "@gray/lane-wire";
import { BridgeClient, type BridgeClientOptions } from "./remote/client.ts";

/** Default refresh cadence for registered relay stack VM bridge public keys (30 s). */
export const ENTRY_STACK_KEYS_REFRESH_MS = 30_000;
/** Minimum interval between mismatch-triggered forced refreshes (5 s), preventing unauthenticated bridge amplification. */
export const ENTRY_STACK_KEYS_MISMATCH_COOLDOWN_MS = 5_000;
/** Retry cadence while `lane-bridge` has not answered yet (5 s), avoiding request-amplification floods. */
const UNLOADED_RETRY_MS = 5_000;

export interface EntryStackKeysSource {
  stackKeys(): Promise<Map<string, readonly string[]>>;
}

/** `entry.stack_keys` over the bridge, signed with the entry lane's bridge key. */
export class EntryStackKeysClient extends BridgeClient implements EntryStackKeysSource {
  constructor(options: BridgeClientOptions) {
    super(options);
  }

  async stackKeys(): Promise<Map<string, readonly string[]>> {
    return entryStackKeysOf(await this.call("entry.stack_keys", bridgeCall("entry.stack_keys", ENTRY_STACK_KEYS_TARGET), entryStackKeysRequestDtoOf()));
  }
}

export interface EntryStackKeysCacheOptions {
  readonly source: EntryStackKeysSource;
  readonly now: () => number;
  readonly refreshMs?: number;
  readonly mismatchCooldownMs?: number;
  readonly log?: (line: Record<string, unknown>) => void;
}

/**
 * In-memory cache of `relay_id -> registered stack VM Ed25519 bridge public keys` (including rotation
 * handoff keys) polled from `lane-bridge` (`entry.stack_keys`).
 *
 * Returns `null` from `keysOf(relay)` until the first successful fetch (e.g. if `lane-bridge` is unreachable
 * at boot or predates `entry.stack_keys`), allowing co-signed attaches to fall back to the unsigned pool rather
 * than being falsely refused. Once loaded, transient bridge failures retain the last-known key map.
 */
export class EntryStackKeysCache {
  readonly #source: EntryStackKeysSource;
  readonly #now: () => number;
  readonly #refreshMs: number;
  readonly #mismatchCooldownMs: number;
  readonly #log: (line: Record<string, unknown>) => void;
  #keys: Map<string, readonly string[]> | null = null;
  #lastRefreshMs = Number.NEGATIVE_INFINITY;
  #lastMismatchRefreshMs = Number.NEGATIVE_INFINITY;
  #inflight: Promise<void> | null = null;

  constructor(options: EntryStackKeysCacheOptions) {
    this.#source = options.source;
    this.#now = options.now;
    this.#refreshMs = options.refreshMs ?? ENTRY_STACK_KEYS_REFRESH_MS;
    this.#mismatchCooldownMs = options.mismatchCooldownMs ?? ENTRY_STACK_KEYS_MISMATCH_COOLDOWN_MS;
    this.#log = options.log ?? (() => undefined);
  }

  /** Whether the key registry has loaded at least once from `lane-bridge`. */
  get loaded(): boolean {
    return this.#keys !== null;
  }

  /** Registered bridge public keys for `relay`, or `null` if the registry has not loaded yet. */
  keysOf(relay: string): readonly string[] | null {
    if (this.#keys === null) return null;
    return this.#keys.get(relay) ?? [];
  }

  /**
   * Forces one rate-limited refresh after a co-signature fails against the cached key map (e.g. a newly
   * provisioned relay or a key rotation within the normal 30 s refresh window). Bounded by
   * `mismatchCooldownMs` (default 5 s) so invalid co-signatures cannot amplify `lane-bridge` calls.
   * Returns true if a refresh ran (or joined an inflight refresh), false if skipped by cooldown.
   */
  async refreshOnMismatch(): Promise<boolean> {
    if (this.#inflight !== null) {
      await this.#inflight;
      return true;
    }
    const now = this.#now();
    if (now - this.#lastMismatchRefreshMs < this.#mismatchCooldownMs) return false;
    this.#lastMismatchRefreshMs = now;
    await this.refresh(true);
    return true;
  }

  /** Refreshes the key map when stale (or when `force` is true); never throws. */
  refresh(force = false): Promise<void> {
    if (this.#inflight !== null) return this.#inflight;
    const now = this.#now();
    const minInterval = this.#keys === null ? Math.min(this.#refreshMs, UNLOADED_RETRY_MS) : this.#refreshMs;
    if (!force && now - this.#lastRefreshMs < minInterval) return Promise.resolve();
    const run = (async () => {
      try {
        this.#keys = await this.#source.stackKeys();
        this.#lastRefreshMs = this.#now();
      } catch (error) {
        this.#lastRefreshMs = this.#now();
        this.#log({
          level: "warn",
          event: "lane_stack_keys_unavailable",
          loaded: this.#keys !== null,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    })();
    this.#inflight = run;
    void run.finally(() => {
      if (this.#inflight === run) this.#inflight = null;
    });
    return run;
  }
}
