import type { LiveBalance } from "./protocol.ts";

/**
 * What a root's balance leaves its customer: the balance less the charges already settled that its debt does not
 * cover yet, and the debt (spend in flight still counts as the customer's). Negative is what the workspace owes. One
 * owner for a workspace closure's funds check (console/src/control/workspace-funds.ts) and the jobs' sweep of closed
 * workspaces' debt.
 */
export function rootNet(root: Pick<LiveBalance, "balance" | "debt" | "live">): number {
  const queued = Math.max(0, root.live.settled - root.debt);
  return root.balance - queued - root.debt;
}
