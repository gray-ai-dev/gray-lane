/**
 * Turns for the heavy steps of large requests at a lane: parsing a body, measuring, translating or composing it. They
 * take turns, and what came in for others is served between two of them.
 *
 * Before such a step a request takes a turn, and after one the isolate is left to others: for a part of the time the step
 * took (CLEAR_SHARE, CLEAR_MAX_MS), and for CLEAR_ROUNDS rounds of its event loop at the least. Whatever came in for others is
 * read and answered then, and a call to the bridge has time to come back. Small requests never wait here.
 *
 * Customers take turns, not requests: the one whose last turn is longest ago goes first, however many requests
 * each has. Of one customer's, the request that is furthest goes first: it gives its memory back soonest,
 * and the bodies behind it are not all parsed before the first of them is sent. A step may take several turns: a request that
 * has begun one goes before all that have not, whoever's they are, so it ends it as soon as it would have in one turn.
 *
 * A turn is not held. It is the right to start a step now, so a request that fails, is left by its client or is
 * dropped by workerd has nothing to give back. Each waiting request looks on its own timer, and nothing wakes another request's
 * promise, which workerd ties to the request that made it. The waiting ones hold bodies already, so the pool of bodies
 * bounds how many they are.
 */
import type { StreamTimers } from "../client.ts";
import { pauseMs } from "./pause.ts";

/** The least body whose steps take turns. */
export const HEAVY_BODY_BYTES = 1024 * 1024;
/** How often a waiting request looks: once in a round of the event loop. */
const LOOK_MS = 1;
/** Rounds of the event loop between two heavy steps, about a millisecond each. */
export const CLEAR_ROUNDS = 5;
/** Rounds more after which whoever looks goes: the one it left the turn to is gone. */
export const LEFT_ROUNDS = 3;
/** After a step the isolate is left to others for this part of the time the step took, and no longer than CLEAR_MAX_MS. */
export const CLEAR_SHARE = 0.25;
export const CLEAR_MAX_MS = 300;

/** The steps that take a turn, in the order a request comes to them. */
const STEPS = ["parse", "translate", "price", "tools", "compose"] as const;
export type HeavyStep = (typeof STEPS)[number];
export const HEAVY_STEPS: ReadonlySet<string> = new Set(STEPS);

interface Waiter {
  readonly owner: string;
  readonly step: number;
  /** It took a turn for this step already and has more of it to do. */
  readonly begun: boolean;
  /** The turn at which it last looked: one that is behind has not looked since, and may be gone. */
  lookedAt: number;
}

export class HeavyTurns {
  #turn = 0;
  readonly #waiting = new Set<Waiter>();
  /** Each waiting customer's last turn. */
  readonly #last = new Map<string, number>();
  /** Until when the last step leaves the isolate to others. */
  #clearUntil = -Infinity;
  readonly #now: () => number;

  constructor(now: () => number = Date.now) {
    this.#now = now;
  }

  /** How many turns were taken so far. */
  get taken(): number {
    return this.#turn;
  }

  get waiting(): number {
    return this.#waiting.size;
  }

  /** The customers whose last turn is kept. */
  get remembered(): number {
    return this.#last.size;
  }

  /** A step ended that kept the isolate for `busyMs`. */
  ended(busyMs: number): void {
    this.#clearUntil = this.#now() + Math.min(CLEAR_MAX_MS, busyMs * CLEAR_SHARE);
  }

  /** Whether the last step's time for others is still running. A clock that went back does not hold anyone longer. */
  get #clearing(): boolean {
    const left = this.#clearUntil - this.#now();
    return left > 0 && left <= CLEAR_MAX_MS;
  }

  /** True when it is the turn of `owner`'s request for `step`; false once `signal` is aborted: its client left, or its time is up. */
  async take(owner: string, step: HeavyStep, timers?: Pick<StreamTimers, "setTimeout" | "clearTimeout">, signal?: AbortSignal, begun = false): Promise<boolean> {
    const waiter: Waiter = { owner, step: STEPS.indexOf(step), begun, lookedAt: this.#turn };
    this.#waiting.add(waiter);
    try {
      for (let rounds = 0; ; rounds += 1) {
        if (!(await pauseMs(timers, LOOK_MS, signal))) return false;
        // Back in, should it have been taken for gone.
        this.#waiting.add(waiter);
        if (waiter.lookedAt !== this.#turn) {
          waiter.lookedAt = this.#turn;
          rounds = -1;
          continue;
        }
        if (this.#clearing) {
          rounds = Math.min(rounds, CLEAR_ROUNDS - 2);
          continue;
        }
        if (rounds >= CLEAR_ROUNDS + LEFT_ROUNDS || (rounds >= CLEAR_ROUNDS - 1 && !this.#anotherFirst(waiter))) break;
      }
      this.#turn += 1;
      this.#last.set(owner, this.#turn);
      return true;
    } finally {
      this.#waiting.delete(waiter);
      this.#forgetTheGone();
    }
  }

  /**
   * A request workerd dropped never runs its `finally`. Who waits looks several times between two turns, so one that has not
   * looked since the turn before the last is gone; a customer's last turn is kept while one of its requests waits.
   */
  #forgetTheGone(): void {
    const owners = new Set<string>();
    for (const waiter of this.#waiting) {
      if (waiter.lookedAt < this.#turn - 1) this.#waiting.delete(waiter);
      else owners.add(waiter.owner);
    }
    if (this.#waiting.size === 0) this.#last.clear();
    else for (const [owner, turn] of this.#last) if (!owners.has(owner) && turn < this.#turn - 1) this.#last.delete(owner);
  }

  #anotherFirst(waiter: Waiter): boolean {
    const own = this.#last.get(waiter.owner) ?? 0;
    for (const other of this.#waiting) {
      if (other.lookedAt !== this.#turn) continue;
      if (other.begun !== waiter.begun) {
        if (other.begun) return true;
        continue;
      }
      if (other.owner === waiter.owner ? other.step > waiter.step : (this.#last.get(other.owner) ?? 0) < own) return true;
    }
    return false;
  }
}
