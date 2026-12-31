/**
 * The line of an entry's large bodies: a request whose stated length
 * is above 4 MiB and finds no place, or no room for its bytes, waits here before a byte of it is read, and holds nothing
 * while it waits. Its client would otherwise be refused at once for a place that is free a second later.
 *
 * First come, first served. Only a limit of a customer's own does not hold up the others behind it. A request behind
 * another of the same customer always waits for that one.
 *
 * A client that resets its connection is out of the line at once. A body without a stated length is not in this line (body.ts
 * `readBody`).
 *
 * Each waiting request looks again on its own timer (LARGE_BODY_LOOK_MS) and nothing wakes another request's promise, which
 * workerd ties to the request that made it. The line itself is plain state, one for an isolate (`AnswerPool.line`).
 */
import type { ApiError } from "@gray/errors";
import type { StreamTimers } from "../client.ts";
import { pauseMs } from "./pause.ts";

/** The longest a request waits for its place. */
export const LARGE_BODY_WAIT_MS = 10_000;
/** How often a waiting request looks whether it is its turn. */
export const LARGE_BODY_LOOK_MS = 100;
/** The most of one customer's requests that wait at once, and of all. */
export const LARGE_BODY_LINE_OWNER_MAX = 4;
export const LARGE_BODY_LINE_MAX = 16;

/** What keeps a large body from starting: the isolate's places or bytes, or the customer's own part of them. */
export type LargeBodyBlock = "isolate_full" | "json_pool_full" | "workspace_reading" | "workspace_json_full";

export interface LargeBodyWaiter {
  readonly owner: string;
  /** What keeps this request from starting now, a limit of its customer's own first; null when nothing does. */
  readonly blocked: () => LargeBodyBlock | null;
}

const ofOwner = (block: LargeBodyBlock): boolean => block === "workspace_reading" || block === "workspace_json_full";

export class LargeBodyLine {
  readonly #waiting: LargeBodyWaiter[] = [];

  get length(): number {
    return this.#waiting.length;
  }

  /**
   * Why it is not `waiter`'s turn, or null when it may start now. One that is not in the line stands behind all of it.
   * Whoever stands before it and could start, or waits for the isolate's own places or bytes, goes first.
   */
  notYet(waiter: LargeBodyWaiter): LargeBodyBlock | null {
    for (const before of this.#waiting) {
      if (before === waiter) break;
      const block = before.blocked();
      if (block === null || !ofOwner(block)) return waiter.blocked() ?? block ?? "isolate_full";
      if (before.owner === waiter.owner) return block;
    }
    return waiter.blocked();
  }

  /** Takes the last place in the line; false when the line, or the customer's part of it, is full. */
  join(waiter: LargeBodyWaiter): boolean {
    if (this.#waiting.length >= LARGE_BODY_LINE_MAX) return false;
    if (this.#waiting.filter((other) => other.owner === waiter.owner).length >= LARGE_BODY_LINE_OWNER_MAX) return false;
    this.#waiting.push(waiter);
    return true;
  }

  leave(waiter: LargeBodyWaiter): void {
    const at = this.#waiting.indexOf(waiter);
    if (at >= 0) this.#waiting.splice(at, 1);
  }
}

/** How a wait ended: with a place, without one after LARGE_BODY_WAIT_MS, or by the client leaving. */
export type LargeBodyWaitEnd = "placed" | "timed_out" | "client_left";

export interface LargeBodyWait {
  readonly now: () => number;
  readonly timers?: Pick<StreamTimers, "setTimeout" | "clearTimeout">;
  /** Aborted when the client's connection is reset. */
  readonly signal: AbortSignal;
  /** Hears each wait's end, for the log: how long it was and what kept the request when it came. */
  readonly onWaited?: (end: LargeBodyWaitEnd, waitedMs: number, block: LargeBodyBlock) => void;
}

/**
 * Starts a request at once when it is its turn, else puts it in the line until it is. `start` takes what the request needs,
 * in the same step in which it was found free. `refuse` is its answer when it does not get it; `mayWait` false (more bytes
 * than the limits ever allow) refuses at once.
 */
export async function placeLargeBody(
  line: LargeBodyLine,
  waiter: LargeBodyWaiter,
  wait: LargeBodyWait,
  steps: { readonly mayWait: boolean; readonly start: () => ApiError | null; readonly refuse: (block: LargeBodyBlock) => ApiError; readonly left: () => ApiError },
): Promise<ApiError | null> {
  const first = line.notYet(waiter);
  if (first === null) return steps.start();
  if (!steps.mayWait || !line.join(waiter)) return steps.refuse(first);
  const since = wait.now();
  const waited = (): number => Math.max(0, wait.now() - since);
  try {
    for (;;) {
      const left = LARGE_BODY_WAIT_MS - waited();
      const here = await pauseMs(wait.timers, Math.max(1, Math.min(LARGE_BODY_LOOK_MS, left)), wait.signal);
      if (!here) {
        wait.onWaited?.("client_left", waited(), first);
        return steps.left();
      }
      const block = line.notYet(waiter);
      if (block === null) {
        wait.onWaited?.("placed", waited(), first);
        return steps.start();
      }
      if (waited() >= LARGE_BODY_WAIT_MS) {
        wait.onWaited?.("timed_out", waited(), first);
        return steps.refuse(block);
      }
    }
  } finally {
    line.leave(waiter);
  }
}
