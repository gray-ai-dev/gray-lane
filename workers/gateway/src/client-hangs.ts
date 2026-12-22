import { sessionSeed } from "@gray/routing";
import { LRUCache } from "lru-cache";

/** The route and workspace pairs, and the sessions, a memory holds; past it the one used longest ago goes. */
const HANG_ENTRIES_MAX = 4096;

/**
 * An isolate's streamed attempts whose upstream sent nothing but keep-alives until the client gave up
 * (inference/attempt.ts `endLeft`; ruled 2026-12-22). Two things follow from one:
 *
 * - The attempt counts against its route as a timeout (`counts`), at most once per rank key and customer workspace in a
 *   window. The client decides when it leaves, so within an isolate one workspace alone never adds up to the failures
 *   that open a route's circuit for everyone.
 * - The session it belonged to goes to its other routes first until the window ends (`avoid`, `avoided`): its next turn
 *   would otherwise go back to the route that just hung.
 *
 * Per isolate and bounded, as its session store is; an isolate that starts empty has seen none.
 */
export class HangMemory {
  private readonly counted: LRUCache<string, number>;
  private readonly sessions: LRUCache<string, Map<string, number>>;

  constructor(max = HANG_ENTRIES_MAX) {
    this.counted = new LRUCache({ max });
    this.sessions = new LRUCache({ max });
  }

  /** Whether a hang at `rankKey` of a request of `workspaceId` at `nowMs` counts against the route; one that does starts the pair's window. */
  counts(rankKey: string, workspaceId: string, nowMs: number, windowMs: number): boolean {
    const pair = `${workspaceId}\u0000${rankKey}`;
    const last = this.counted.get(pair);
    if (last !== undefined && nowMs - last < windowMs) return false;
    this.counted.set(pair, nowMs);
    return true;
  }

  /** The session of `key` puts `endpointId` after its other routes until `untilMs`. */
  avoid(workspaceId: string, key: string, endpointId: string, untilMs: number): void {
    const session = sessionOf(workspaceId, key);
    const held = this.sessions.get(session) ?? new Map<string, number>();
    held.set(endpointId, untilMs);
    this.sessions.set(session, held);
  }

  /** The endpoints the session of `key` puts last at `nowMs`. */
  avoided(workspaceId: string, key: string, nowMs: number): ReadonlySet<string> {
    const out = new Set<string>();
    for (const [endpointId, untilMs] of this.sessions.get(sessionOf(workspaceId, key)) ?? []) if (nowMs < untilMs) out.add(endpointId);
    return out;
  }
}

function sessionOf(workspaceId: string, key: string): string {
  return `${workspaceId}\u0000${sessionSeed(key)}`;
}

/** `ids` with those in `last` after the others, each part in its own order. */
export function putLast(ids: readonly string[], last: ReadonlySet<string>): string[] {
  return last.size === 0 ? [...ids] : [...ids.filter((id) => !last.has(id)), ...ids.filter((id) => last.has(id))];
}

let isolateMemory: HangMemory | null = null;

/** The isolate's `HangMemory`. */
export function isolateHangs(): HangMemory {
  isolateMemory ??= new HangMemory();
  return isolateMemory;
}
