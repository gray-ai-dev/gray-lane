/**
 * What answers whose vendor-run tools cost more than their hold left uncharged (`usage_clamped_to_hold`,
 * inference/settle.ts `noteClampedToHold`), by workspace and UTC day, as this isolate saw it. On an entry the memory is
 * the replica's.
 *
 * A tool the vendor runs (web search, web fetch, code execution, remote MCP servers) adds input nothing in the request
 * bounds: a web fetch's `max_content_tokens` is approximate and limits text alone, not a PDF. The hold allows an average
 * page per use, or what the fetch states if that is more (@gray/protocol `SERVER_TOOL_INPUT_TOKENS_PER_USE`), and an
 * answer past it is charged the hold, so a customer who picks large documents pays for a fraction of them and the
 * supplier carries the rest. A workspace may leave SERVER_TOOL_GAP_DAY_MICROUSD uncharged a day; from then on its
 * requests with any such tool hold the model's window, as every other request whose input nothing bounds does. Nothing is
 * refused for it but by a balance that does not cover that hold, and what the hold does not use goes back.
 *
 * In memory on purpose: a restart or another replica starts the day again, which costs at most the day's amount once
 * more, and no admission waits on a read for it.
 */

/** Per workspace, day and replica: one US dollar, the uncharged part of a few 125,000-token documents. */
export const SERVER_TOOL_GAP_DAY_MICROUSD = 1_000_000n;
/** Workspaces kept; a full map forgets those of earlier days first, then the oldest. */
const TRACKED_MAX = 4096;
const DAY_MS = 86_400_000;

export class ServerToolGaps {
  readonly #days = new Map<string, { readonly day: number; readonly microusd: bigint }>();
  readonly #max: number;

  constructor(max: number = TRACKED_MAX) {
    this.#max = max;
  }

  /** An answer of `workspace` at `nowMs` left `microusd` uncharged. */
  add(workspace: string, microusd: bigint, nowMs: number): void {
    const day = Math.floor(nowMs / DAY_MS);
    const kept = this.#days.get(workspace);
    this.#days.delete(workspace);
    if (this.#days.size >= this.#max) this.#evict(day);
    this.#days.set(workspace, { day, microusd: (kept?.day === day ? kept.microusd : 0n) + microusd });
  }

  /** Whether `workspace` has left the day's amount uncharged. */
  spent(workspace: string, nowMs: number): boolean {
    const kept = this.#days.get(workspace);
    return kept !== undefined && kept.day === Math.floor(nowMs / DAY_MS) && kept.microusd >= SERVER_TOOL_GAP_DAY_MICROUSD;
  }

  /** Workspaces tracked (tests). */
  get size(): number {
    return this.#days.size;
  }

  #evict(day: number): void {
    for (const [workspace, kept] of this.#days) if (kept.day !== day) this.#days.delete(workspace);
    while (this.#days.size >= this.#max) {
      const oldest = this.#days.keys().next().value;
      if (oldest === undefined) break;
      this.#days.delete(oldest);
    }
  }
}

let isolateGaps: ServerToolGaps | null = null;

/** The isolate's gaps, one per isolate as its unfunded marks are. */
export function isolateServerToolGaps(): ServerToolGaps {
  isolateGaps ??= new ServerToolGaps();
  return isolateGaps;
}
