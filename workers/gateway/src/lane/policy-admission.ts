/**
 * Concurrency admission for confidential-lane relay policy steps (`policyStep`).
 *
 * A lane entry runs on a single `workerd` V8 isolate (`deploy/tee/workerd/config.capnp`). Each
 * relay policy step executes synchronous WASM inside that isolate (up to 4 MiB / 82.94M fuel,
 * ~400 ms CPU on production hardware). Without admission control, a single customer key (including
 * via `POST /v1/messages/count_tokens`, which needs no billing balance hold) can hold 32+
 * concurrent policy steps, pushing `/livez` past the 5 s probe timeout and 60 s watchdog window
 * and degrading every tenant sharing the entry.
 *
 * Limits are sized from the Linux x86_64 `workerd` 300-probe `/livez` sweep in
 * `deploy/tee/IMPLEMENTATION_NOTES.md`:
 * - `c=4`: 300/300 `/livez` OK, max 1.46 s
 * - `c=8`: 300/300 `/livez` OK, max 3.19 s (< 5 s timeout)
 * - `c=16`: 166/300 `/livez` > 5 s timeouts (knee is between c=8 and c=16)
 *
 * Cross-request `workerd` safety (Defect #9):
 * - Queued waiters never store a `Promise` resolver across request `IoContext`s; each waiter polls
 *   its own FIFO queue ticket on its own `sleep` timer and `AbortSignal`, so no cross-request
 *   promise resolution or hang-detector cancellation can occur.
 * - Every active lease and queue ticket carries a finite expiry swept on entry, so even a
 *   hard-cancelled `IoContext` that skips `finally` cannot leak a slot or wedge the entry.
 */
import { ApiError } from "@gray/errors";

/** Default per-API-key cap on concurrent (active + queued) policy steps. */
export const LANE_POLICY_MAX_CONCURRENT_PER_KEY = 4;
/** Default per-entry cap on active policy steps (sized to the c=8 < 5 s `/livez` knee). */
export const LANE_POLICY_MAX_CONCURRENT_PER_ENTRY = 8;
/** Default per-entry short queue depth behind the active slots. */
export const LANE_POLICY_MAX_QUEUE_PER_ENTRY = 8;
/** Default maximum time a queued request waits for an entry policy slot before fast 429. */
export const LANE_POLICY_QUEUE_WAIT_MS = 1_500;
/** Request-local poll interval while waiting in the short queue (ms). */
export const LANE_POLICY_QUEUE_POLL_MS = 25;
/** Retry-After (seconds) when rejected by the per-key concurrency cap. */
export const LANE_POLICY_RETRY_AFTER_KEY_SECONDS = 1;
/** Retry-After (seconds) when rejected by the per-entry concurrency/queue cap or queue wait timeout. */
export const LANE_POLICY_RETRY_AFTER_ENTRY_SECONDS = 2;
/** Extra margin above a policy step's budget before an orphaned active lease is force-reaped. */
export const LANE_POLICY_LEASE_GRACE_MS = 10_000;

export interface PolicyAdmissionLimits {
  readonly maxPerKey: number;
  readonly maxPerEntry: number;
  readonly maxQueue: number;
  readonly queueWaitMs: number;
  readonly retryAfterKeySeconds: number;
  readonly retryAfterEntrySeconds: number;
}

export const DEFAULT_POLICY_ADMISSION_LIMITS: PolicyAdmissionLimits = Object.freeze({
  maxPerKey: LANE_POLICY_MAX_CONCURRENT_PER_KEY,
  maxPerEntry: LANE_POLICY_MAX_CONCURRENT_PER_ENTRY,
  maxQueue: LANE_POLICY_MAX_QUEUE_PER_ENTRY,
  queueWaitMs: LANE_POLICY_QUEUE_WAIT_MS,
  retryAfterKeySeconds: LANE_POLICY_RETRY_AFTER_KEY_SECONDS,
  retryAfterEntrySeconds: LANE_POLICY_RETRY_AFTER_ENTRY_SECONDS,
});

export interface PolicyAdmissionSnapshot {
  /** Active policy steps currently holding an entry execution slot. */
  readonly activeTotal: number;
  /** Requests currently waiting in the short entry queue. */
  readonly queuedTotal: number;
  /** Active + queued policy steps currently held by this caller's key. */
  readonly keyInFlight: number;
}

export type PolicyAdmissionDecision =
  | { readonly kind: "admit" }
  | { readonly kind: "queue" }
  | { readonly kind: "reject"; readonly scope: "key" | "entry"; readonly retryAfterSeconds: number };

/**
 * Pure, zero-I/O admission decision for one policy step.
 *
 * Enforces the per-key cap before checking entry queue space so a single key can never fill the
 * shared short queue and crowd out other customers.
 */
export function decidePolicyAdmission(
  state: PolicyAdmissionSnapshot,
  limits: PolicyAdmissionLimits = DEFAULT_POLICY_ADMISSION_LIMITS,
): PolicyAdmissionDecision {
  if (state.keyInFlight >= limits.maxPerKey) {
    return {
      kind: "reject",
      scope: "key",
      retryAfterSeconds: Math.max(1, Math.ceil(limits.retryAfterKeySeconds)),
    };
  }
  if (state.activeTotal < limits.maxPerEntry) {
    return { kind: "admit" };
  }
  if (state.queuedTotal < limits.maxQueue) {
    return { kind: "queue" };
  }
  return {
    kind: "reject",
    scope: "entry",
    retryAfterSeconds: Math.max(1, Math.ceil(limits.retryAfterEntrySeconds)),
  };
}

/** Canonical fast 429 response for a rejected policy-step admission (carries `Retry-After`). */
export function lanePolicyCapacityError(scope: "key" | "entry", retryAfterSeconds: number): ApiError {
  return new ApiError(429, "gateway_capacity")
    .withMeta("limit_source", scope === "key" ? "lane_policy_key_concurrency" : "lane_policy_entry_concurrency")
    .withRetryAfter(BigInt(Math.max(1, Math.ceil(retryAfterSeconds))));
}

export interface PolicyAdmissionAcquireInput {
  readonly keyId: string;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
  readonly signal?: AbortSignal;
  /** Hard TTL for the active lease in case the caller's `IoContext` is cancelled without running `finally`. */
  readonly leaseMs: number;
  /** Optional outer request deadline (ms); a queued waiter will not wait past it. */
  readonly deadlineMs?: number;
  /**
   * Yield one event-loop turn (`sleep(0)`) after taking an immediate active slot before running
   * synchronous WASM, so concurrent burst arrivals see the active slot and get fast 429s before
   * CPU burn starts. Defaults to `true`.
   */
  readonly yieldBeforeRun?: boolean;
}

export type PolicyAdmissionResult =
  | { readonly ok: true; readonly release: () => void }
  | { readonly ok: false; readonly aborted: true }
  | { readonly ok: false; readonly aborted: false; readonly scope: "key" | "entry"; readonly retryAfterSeconds: number };

interface ActiveLease {
  readonly keyId: string;
  expiresAt: number;
}

interface QueueTicket {
  readonly id: number;
  readonly keyId: string;
  readonly expiresAt: number;
}

function sleepWithAbort(sleep: (ms: number) => Promise<void>, ms: number, signal?: AbortSignal): Promise<void> {
  if (signal === undefined) return sleep(ms);
  if (signal.aborted) return Promise.resolve();
  return new Promise<void>((resolve, reject) => {
    let settled = false;
    const onAbort = (): void => {
      if (settled) return;
      settled = true;
      resolve();
    };
    signal.addEventListener("abort", onAbort, { once: true });
    sleep(ms).then(
      () => {
        if (settled) return;
        settled = true;
        signal.removeEventListener("abort", onAbort);
        resolve();
      },
      (err) => {
        if (settled) return;
        settled = true;
        signal.removeEventListener("abort", onAbort);
        reject(err);
      },
    );
  });
}

export class PolicyStepAdmission {
  readonly limits: PolicyAdmissionLimits;
  readonly #pollMs: number;
  readonly #active = new Map<number, ActiveLease>();
  readonly #queue: QueueTicket[] = [];
  #nextId = 1;

  constructor(
    limits: Partial<PolicyAdmissionLimits> = {},
    options: { readonly pollMs?: number } = {},
  ) {
    this.limits = Object.freeze({ ...DEFAULT_POLICY_ADMISSION_LIMITS, ...limits });
    this.#pollMs = Math.max(1, Math.floor(options.pollMs ?? LANE_POLICY_QUEUE_POLL_MS));
  }

  /** Derived view of active, queued, and (optional) per-key in-flight counts. */
  snapshot(keyId = "", nowMs?: number): PolicyAdmissionSnapshot {
    if (nowMs !== undefined) this.#sweep(nowMs);
    return {
      activeTotal: this.#active.size,
      queuedTotal: this.#queue.length,
      keyInFlight: keyId === "" ? 0 : this.#keyInFlight(keyId),
    };
  }

  async acquire(input: PolicyAdmissionAcquireInput): Promise<PolicyAdmissionResult> {
    if (input.signal?.aborted) return { ok: false, aborted: true };
    const startNow = input.now();
    this.#sweep(startNow);
    const keyId = input.keyId;
    const leaseMs = Math.max(1, Math.floor(input.leaseMs));
    const decision = decidePolicyAdmission(this.snapshot(keyId), this.limits);

    if (decision.kind === "reject") {
      return { ok: false, aborted: false, scope: decision.scope, retryAfterSeconds: decision.retryAfterSeconds };
    }

    if (decision.kind === "admit") {
      const id = this.#nextId++;
      const lease: ActiveLease = { keyId, expiresAt: startNow + leaseMs };
      this.#active.set(id, lease);
      const release = this.#makeReleaser(id, input.signal);
      if (input.yieldBeforeRun !== false) {
        try {
          await sleepWithAbort(input.sleep, 0, input.signal);
        } catch (err) {
          release();
          throw err;
        }
        if (input.signal?.aborted) {
          release();
          return { ok: false, aborted: true };
        }
        if (!this.#active.has(id)) {
          release();
          return {
            ok: false,
            aborted: false,
            scope: "entry",
            retryAfterSeconds: Math.max(1, Math.ceil(this.limits.retryAfterEntrySeconds)),
          };
        }
        const afterYield = input.now();
        lease.expiresAt = afterYield + leaseMs;
      }
      return { ok: true, release };
    }

    // decision.kind === "queue"
    const deadlineBound = input.deadlineMs ?? Number.POSITIVE_INFINITY;
    const waitUntil = Math.min(startNow + this.limits.queueWaitMs, deadlineBound);
    const maxWaitMs = waitUntil - startNow;
    if (maxWaitMs <= 0) {
      return {
        ok: false,
        aborted: false,
        scope: "entry",
        retryAfterSeconds: Math.max(1, Math.ceil(this.limits.retryAfterEntrySeconds)),
      };
    }

    const id = this.#nextId++;
    const ticket: QueueTicket = { id, keyId, expiresAt: waitUntil };
    this.#queue.push(ticket);
    const removeTicket = (): void => {
      const index = this.#queue.findIndex((entry) => entry.id === id);
      if (index !== -1) this.#queue.splice(index, 1);
    };
    const onQueueAbort = (): void => {
      removeTicket();
    };
    input.signal?.addEventListener("abort", onQueueAbort, { once: true });

    let prevNow = startNow;
    let virtualWaitedMs = 0;
    try {
      for (;;) {
        if (input.signal?.aborted) {
          removeTicket();
          return { ok: false, aborted: true };
        }
        const remainingByClock = waitUntil - prevNow;
        const remainingByVirtual = maxWaitMs - virtualWaitedMs;
        const remaining = Math.min(remainingByClock, remainingByVirtual);
        if (remaining <= 0) {
          removeTicket();
          return {
            ok: false,
            aborted: false,
            scope: "entry",
            retryAfterSeconds: Math.max(1, Math.ceil(this.limits.retryAfterEntrySeconds)),
          };
        }
        const stepMs = Math.min(this.#pollMs, remaining);
        await sleepWithAbort(input.sleep, stepMs, input.signal);
        if (input.signal?.aborted) {
          removeTicket();
          return { ok: false, aborted: true };
        }
        const t = input.now();
        virtualWaitedMs += Math.max(t - prevNow, stepMs);
        prevNow = t;
        this.#sweep(t);

        const idx = this.#queue.findIndex((entry) => entry.id === id);
        if (idx === -1) {
          return {
            ok: false,
            aborted: false,
            scope: "entry",
            retryAfterSeconds: Math.max(1, Math.ceil(this.limits.retryAfterEntrySeconds)),
          };
        }
        const freeSlots = this.limits.maxPerEntry - this.#active.size;
        if (freeSlots > 0 && idx < freeSlots) {
          this.#queue.splice(idx, 1);
          input.signal?.removeEventListener("abort", onQueueAbort);
          this.#active.set(id, { keyId, expiresAt: t + leaseMs });
          return { ok: true, release: this.#makeReleaser(id, input.signal) };
        }
        if (t >= waitUntil || virtualWaitedMs >= maxWaitMs) {
          removeTicket();
          return {
            ok: false,
            aborted: false,
            scope: "entry",
            retryAfterSeconds: Math.max(1, Math.ceil(this.limits.retryAfterEntrySeconds)),
          };
        }
      }
    } finally {
      input.signal?.removeEventListener("abort", onQueueAbort);
      // Only remove from queue if still queued (never remove an already-promoted active lease here).
      removeTicket();
    }
  }

  #makeReleaser(id: number, signal?: AbortSignal): () => void {
    let released = false;
    const release = (): void => {
      if (released) return;
      released = true;
      this.#active.delete(id);
      signal?.removeEventListener("abort", release);
    };
    signal?.addEventListener("abort", release, { once: true });
    return release;
  }

  #keyInFlight(keyId: string): number {
    let count = 0;
    for (const lease of this.#active.values()) {
      if (lease.keyId === keyId) count += 1;
    }
    for (const ticket of this.#queue) {
      if (ticket.keyId === keyId) count += 1;
    }
    return count;
  }

  #sweep(nowMs: number): void {
    for (const [id, lease] of this.#active) {
      if (lease.expiresAt <= nowMs) this.#active.delete(id);
    }
    let write = 0;
    for (let read = 0; read < this.#queue.length; read += 1) {
      const entry = this.#queue[read]!;
      if (entry.expiresAt > nowMs) {
        if (write !== read) this.#queue[write] = entry;
        write += 1;
      }
    }
    this.#queue.length = write;
  }
}
