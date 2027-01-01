import { parsePlain } from "@gray/json";

/**
 * What an entry's `GET /readyz` knows of its egress sidecar (docs/design/entry-replicas.md §13, readiness; audit row A-29,
 * 2026-12-15). Every vendor, peer and endpoint-route call of the entry leaves through egress, so an entry whose egress does
 * not answer serves nothing, whatever its routes and sessions say.
 *
 * The watch asks egress's `GET /v1/egress/health` (deploy/tee/egress README "Process health") at most once per
 * `everyMs`, each ask bounded by `timeoutMs`, one at a time. Any answer, whatever its status, means the process is up: an
 * egress of a release before it served the path in entry mode answers 400 `egress_route_refused`, and that is up too.
 * Egress is `down` only once `downAfter` asks in a row got no answer at all (a refused connection on its socket, or the
 * timeout), so one slow answer never takes the replica out of the load balancer.
 *
 * The timeout counts the time this isolate could have read an answer in. A large body's steps keep it busy for a second and
 * more, several in a row, and after one the late timers run before what came in is read: by the clock alone an egress that
 * answered at once would be down. So the time is counted in ticks, each of which the event loop has to come round for.
 *
 * A 200 also gives egress's own large-body slots (`large_body_inflight`, `large_body_max`) and its `egress_limit`
 * refusals so far: `largeBodiesFull` is true while every slot is held and the refusals grew within `windowMs`.
 */

/** The path egress serves its process counters on (deploy/tee/egress/egress_health.go `egressHealthPath`). */
export const EGRESS_HEALTH_URL = "http://egress/v1/egress/health";

/**
 * At most one ask per 2 s: the load balancer's monitors reach a replica several times per 10 s interval (three regions,
 * deploy/terraform-edge `lane_replica_check_regions`), and each `/readyz` reuses the last answer within this.
 */
export const EGRESS_PROBE_EVERY_MS = 2_000;

/**
 * 1 s per ask: a `/readyz` that has to ask waits for it, 1.5 s at most, and the monitor gives the whole check 3 s
 * (`lane_replica_monitor.timeout`), so the answer still comes inside the monitor's deadline.
 */
export const EGRESS_PROBE_TIMEOUT_MS = 1_000;

/** The timeout's ticks: a busy isolate's whole absence passes as one. */
export const EGRESS_PROBE_TICKS = 10;

/**
 * An ask still running after 20 s is joined no more, and the next check asks anew. A busy isolate draws an ask out to
 * about ten of its steps, which ends well before; past this, whatever ran the ask is gone and it would never settle.
 */
export const EGRESS_PROBE_LOST_MS = 20_000;

/** Two asks in a row without an answer: egress is down. One is a slow answer or a restart in progress. */
export const EGRESS_DOWN_AFTER_FAILURES = 2;

/**
 * Slots count as full only when a body was turned away within the last 10 s, one monitor interval
 * (`lane_replica_monitor.interval`): slots all in use with nobody refused cost no user anything, and a burst that ends
 * between two checks does not move the load balancer.
 */
export const SATURATED_REFUSAL_WINDOW_MS = 10_000;

/**
 * When a monotonic counter last grew, as seen by the samples given to it. The first sample only sets the baseline: what
 * the counter held before it may be hours old. A counter that went down (a restarted process) is a new baseline.
 */
export class RecentGrowth {
  #last: number | null = null;
  #grewAt: number | null = null;

  observe(total: number, nowMs: number): void {
    if (this.#last !== null && total > this.#last) this.#grewAt = nowMs;
    this.#last = total;
  }

  /** Whether the counter grew at most `windowMs` before `nowMs`. */
  within(nowMs: number, windowMs: number): boolean {
    return this.#grewAt !== null && nowMs - this.#grewAt <= windowMs;
  }
}

/** Every slot held now, and a body refused within the window: the slots turn bodies away. */
export function slotsSaturated(active: number, max: number, refusedRecently: boolean): boolean {
  return max > 0 && active >= max && refusedRecently;
}

interface EgressCounts {
  readonly largeBodyInflight: number;
  readonly largeBodyMax: number;
  readonly limitRefusals: number;
}

function countsOf(value: unknown): EgressCounts | null {
  if (value === null || typeof value !== "object") return null;
  const doc = value as Record<string, unknown>;
  const inflight = doc.large_body_inflight;
  const max = doc.large_body_max;
  const refusals = doc.egress_limit_refusals_total;
  if (typeof inflight !== "number" || typeof max !== "number" || typeof refusals !== "number") return null;
  return { largeBodyInflight: inflight, largeBodyMax: max, limitRefusals: refusals };
}

export interface EgressWatchDeps {
  /** The EGRESS binding's fetch. */
  readonly fetch: (url: string, init: RequestInit) => Promise<Response>;
  readonly clock: () => number;
  readonly everyMs: number;
  readonly timeoutMs: number;
  readonly downAfter: number;
  /** A test's own event loop. */
  readonly timers?: { readonly setTimeout: (run: () => void, ms: number) => unknown; readonly clearTimeout: (timer: never) => void };
}

export class EgressWatch {
  readonly #deps: EgressWatchDeps;
  #askedAt: number | null = null;
  #failures = 0;
  #counts: EgressCounts | null = null;
  #running: Promise<void> | null = null;
  readonly #refusals = new RecentGrowth();

  constructor(deps: EgressWatchDeps) {
    this.#deps = deps;
  }

  /**
   * Asks egress unless an ask ran within `everyMs` (or one is running: it joins it), and waits half as long again as
   * `timeoutMs` for it at most: an ask that a busy isolate draws out goes on, and the caller has what was known before.
   * `background` is the request's `waitUntil`: workerd ends a request's fetches and timers with the request, and an ask
   * that outlives the check which began it (the caller's wait is over, or the caller hung up) would never settle.
   * Never throws.
   */
  async check(background: (work: Promise<void>) => void): Promise<void> {
    const asking = this.#begin(background);
    if (asking === null) return;
    const { setTimeout: after, clearTimeout: clear } = this.#timers;
    let timer: unknown;
    try {
      await Promise.race([asking, new Promise<void>((resolve) => (timer = after(resolve, this.#deps.timeoutMs * 1.5)))]);
    } catch {
      // The ask itself never throws: workerd says so of one whose request has ended. The next check asks anew.
      if (this.#running === asking) this.#running = null;
    } finally {
      clear(timer as never);
    }
  }

  get #timers() {
    return this.#deps.timers ?? { setTimeout: (run: () => void, ms: number): unknown => setTimeout(run, ms), clearTimeout: (timer: never) => clearTimeout(timer) };
  }

  #begin(background: (work: Promise<void>) => void): Promise<void> | null {
    const now = this.#deps.clock();
    const since = this.#askedAt === null ? Number.POSITIVE_INFINITY : now - this.#askedAt;
    if (this.#running !== null && since < EGRESS_PROBE_LOST_MS) return this.#running;
    if (since < this.#deps.everyMs) return null;
    this.#askedAt = now;
    const asking: Promise<void> = this.#ask().finally(() => {
      if (this.#running === asking) this.#running = null;
    });
    this.#running = asking;
    background(asking);
    return asking;
  }

  async #ask(): Promise<void> {
    const controller = new AbortController();
    const { setTimeout: after, clearTimeout: clear } = this.#timers;
    let left = EGRESS_PROBE_TICKS;
    const tick = (): void => {
      left -= 1;
      if (left === 0) controller.abort();
      else timer = after(tick, this.#deps.timeoutMs / EGRESS_PROBE_TICKS);
    };
    let timer = after(tick, this.#deps.timeoutMs / EGRESS_PROBE_TICKS);
    try {
      const response = await this.#deps.fetch(EGRESS_HEALTH_URL, { method: "GET", signal: controller.signal });
      // An answer of any status: the process is up.
      this.#failures = 0;
      let counts: EgressCounts | null = null;
      if (response.status === 200) {
        try {
          counts = countsOf(parsePlain(await response.text()));
        } catch {
          counts = null;
        }
      } else {
        await response.body?.cancel();
      }
      this.#counts = counts;
      if (counts !== null) this.#refusals.observe(counts.limitRefusals, this.#deps.clock());
    } catch {
      this.#failures += 1;
      this.#counts = null;
    } finally {
      clear(timer as never);
    }
  }

  /** `downAfter` asks in a row got no answer. False before the first ask. */
  get down(): boolean {
    return this.#failures >= this.#deps.downAfter;
  }

  /** Egress's own large-body slots are all held and it refused a call within `windowMs`; false without counters. */
  largeBodiesFull(windowMs: number): boolean {
    const counts = this.#counts;
    if (counts === null) return false;
    return slotsSaturated(counts.largeBodyInflight, counts.largeBodyMax, this.#refusals.within(this.#deps.clock(), windowMs));
  }

  /** The last answer's slot counts, for the `/readyz` body (counts only); null without a 200 to read them from. */
  get slots(): { readonly active: number; readonly max: number } | null {
    return this.#counts === null ? null : { active: this.#counts.largeBodyInflight, max: this.#counts.largeBodyMax };
  }
}
