import type { LiveBalance } from "./protocol.ts";
import { rootNet } from "./net.ts";

/**
 * Closed workspaces whose account root is below zero (#2048 follow-up; d053e2dd 2026-12-12 00:19:21Z): one owner
 * for the jobs' reconciliation (closed_workspace_debt) and the console's Ops read of held funds. Held debt is
 * `rootNet` below zero, the workspace closure's own function, never "balance below zero".
 */

/** At most this many roots are read in one pass; the rest are counted as unread and logged (a hard ceiling). */
export const CLOSED_DEBT_MAX_ROOTS = 50;
/** The longest one root read may take. */
export const CLOSED_DEBT_PER_CALL_MS = 5_000;

/** A closed workspace whose root is below zero. Micro-USD, positive. */
export interface ClosedWorkspaceDebt {
  readonly workspace: string;
  readonly closedMs: number | null;
  readonly amount: number;
  readonly beforeFundsCheck: boolean;
}

/** A workspace that may owe (CLOSED_WORKSPACE_DEBT_CANDIDATES_SQL). */
export interface DebtCandidate {
  readonly workspace: string;
  readonly closedMs: number | null;
  /** Closed before the closure's funds check took effect. */
  readonly beforeFundsCheck: boolean;
}

/**
 * Of `candidates`, those whose root is below zero (`rootNet`, the closure's own), and how many were not read: a root
 * that cannot be read, or whose live read did not hear from every shard it asked (its balance is not known; the
 * console answers such a read 503 too), or past `maxRoots` or the deadline.
 */
export async function closedWorkspaceDebts(
  candidates: readonly DebtCandidate[],
  liveBalance: (workspace: string) => Promise<LiveBalance>,
  log: (event: Record<string, unknown>) => void,
  limits: { readonly maxRoots: number; readonly deadlineMs: number; readonly now: () => number },
): Promise<{ readonly debts: ClosedWorkspaceDebt[]; readonly unread: number; readonly lastRead: string | null; readonly read: readonly string[] }> {
  const out: ClosedWorkspaceDebt[] = [];
  let lastRead: string | null = null;
  const read: string[] = [];
  let unread = Math.max(0, candidates.length - limits.maxRoots);
  const reading = candidates.slice(0, limits.maxRoots);
  for (const [i, c] of reading.entries()) {
    if (limits.now() >= limits.deadlineMs) {
      unread += reading.length - i;
      break;
    }
    lastRead = c.workspace;
    let balance: LiveBalance;
    try {
      balance = await liveBalance(c.workspace);
    } catch (error) {
      log({ level: "warn", event: "closed_workspace_root_unread", workspace: c.workspace, message: String(error) });
      unread++;
      continue;
    }
    if (balance.live.answered < balance.live.asked) {
      log({ level: "warn", event: "closed_workspace_root_unread", workspace: c.workspace, message: "not every shard answered" });
      unread++;
      continue;
    }
    read.push(c.workspace);
    const net = rootNet(balance);
    if (net < 0) out.push({ workspace: c.workspace, closedMs: c.closedMs, amount: -net, beforeFundsCheck: c.beforeFundsCheck });
  }
  return { debts: out, unread, lastRead, read };
}
