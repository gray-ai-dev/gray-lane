/**
 * Workspaces whose last admission an account shard refused for balance (`insufficient`), as this isolate saw it. On an
 * entry, the long-lived process that serves the confidential lane, the memory is the replica's.
 *
 * A mark changes only the order of a request's steps: while its workspace is marked, a request claims no new recovery
 * probe (one the ranker leased itself still goes back, `withoutNewProbes`) and asks no endpoint permit before its own
 * admission (inference/ranking.ts, apis/admit.ts), so a flood from an empty
 * workspace cannot take the half-open route's one probe or the head's permit from paying requests and give them back
 * only after its 402. The admission is still asked every time, and the account shard is still the only one that may
 * answer 402: a stale mark can make a request a little slower, never refused. A mark lasts `UNFUNDED_TTL_MS` after the
 * latest refusal, and an admitted request of the workspace clears it at once.
 *
 * A private pool's request neither marks nor reads a mark: its refusal can be the pool's commitment, not the balance.
 */
import type { ProbeLeases } from "./plan-order.ts";

/** How long a shard's balance refusal marks its workspace. */
export const UNFUNDED_TTL_MS = 5_000;
/** Workspaces kept; a full map forgets expired marks first, then the oldest. */
const UNFUNDED_MAX_TRACKED = 4096;

export class UnfundedWorkspaces {
  /** When each workspace's mark ends. */
  readonly #until = new Map<string, number>();

  /** An account shard refused `workspace`'s admission for balance at `nowMs`. */
  refused(workspace: string, nowMs: number): void {
    this.#until.delete(workspace);
    if (this.#until.size >= UNFUNDED_MAX_TRACKED) this.#evict(nowMs);
    this.#until.set(workspace, nowMs + UNFUNDED_TTL_MS);
  }

  /** A request of `workspace` was admitted: its mark ends. */
  admitted(workspace: string): void {
    this.#until.delete(workspace);
  }

  /** Whether `workspace` holds a live mark: its requests take no probe and ask no permit before admission. */
  marked(workspace: string, nowMs: number): boolean {
    const until = this.#until.get(workspace);
    if (until === undefined) return false;
    if (nowMs < until) return true;
    this.#until.delete(workspace);
    return false;
  }

  /** Workspaces tracked (tests). */
  get size(): number {
    return this.#until.size;
  }

  #evict(nowMs: number): void {
    for (const [workspace, until] of this.#until) if (nowMs >= until) this.#until.delete(workspace);
    while (this.#until.size >= UNFUNDED_MAX_TRACKED) {
      const oldest = this.#until.keys().next().value;
      if (oldest === undefined) break;
      this.#until.delete(oldest);
    }
  }
}

let isolateMarks: UnfundedWorkspaces | null = null;

/** The isolate's marks, one per isolate as its session store and declines are. */
export function isolateUnfunded(): UnfundedWorkspaces {
  isolateMarks ??= new UnfundedWorkspaces();
  return isolateMarks;
}

/**
 * A marked workspace's leases (`UnfundedWorkspaces.marked`), and a ModelTrace fingerprint probe's, which is no recovery
 * probe (inference/ranking.ts): the plan claims no new recovery probe, and gives back every
 * lease it holds through the real leases. When every candidate is open the ranker leases the due probe itself while it
 * ranks, before the plan is ordered; that lease must still go back on the request's 402, or the isolate's next request
 * for the model finds every route in recovery (first-pass review of 2026-12-14).
 */
export function withoutNewProbes(leases: ProbeLeases): ProbeLeases {
  return { ...leases, claimRecovery: async () => false };
}
