import type { LiveBalance } from "./protocol.ts";

/** What the funds rule reads from a root's live balance (AccountRoot `liveBalance`). */
export type FundsRead = Pick<LiveBalance, "balance" | "debt" | "chargebackDebt"> & { readonly live: Pick<LiveBalance["live"], "settled" | "inFlight"> };

/** A root's funds as the customer sees them; every reader of a root's balance takes them from `rootFunds`. */
export interface RootFunds {
  /** Overdraft no balance covered yet: part of `live.settled` (settled is spend used plus overdraft). */
  readonly overdraftDebt: number;
  /** Unpaid card chargeback debt: money taken back after the balance had none left to give, never part of `settled`. */
  readonly chargebackDebt: number;
  /** Settled charges the balance still has to pay: settled less the overdraft, which `debt` already counts. */
  readonly queued: number;
  /** balance - queued - debt; negative is what the workspace owes. Spend in flight still counts as the customer's. */
  readonly net: number;
  /** What the customer can still spend: net less the holds in flight, and 0 when that is negative. */
  readonly available: number;
  /** Admission is closed while any debt is unpaid. */
  readonly frozen: boolean;
}

/**
 * The one owner of a root's net, available and spendable funds, from its balance, what the shards settled and hold,
 * and its two debts. `debt` is overdraft plus chargeback debt (root.ts `debt()`); only the overdraft is inside
 * `settled`, so only the overdraft is taken off the settled charges. Taking all of `debt` off them cancelled a
 * chargeback against spend already settled: $100 paid, $100 spent, $100 charged back read as net 0.
 *
 * With settled at least the overdraft: net = balance - settled - chargebackDebt. A root of an earlier release has no
 * `chargebackDebt`: its whole debt reads as overdraft, as before.
 */
export function rootFunds(root: FundsRead): RootFunds {
  const debt = root.debt;
  const chargebackDebt = Math.min(debt, Math.max(0, root.chargebackDebt ?? 0));
  const overdraftDebt = debt - chargebackDebt;
  const queued = Math.max(0, root.live.settled - overdraftDebt);
  const net = root.balance - queued - debt;
  const available = Math.max(0, net - root.live.inFlight);
  return { overdraftDebt, chargebackDebt, queued, net, available, frozen: debt > 0 };
}

/**
 * What a root's balance leaves its customer (`rootFunds` net). Negative is what the workspace owes. One owner for a
 * workspace closure's funds check (console/src/control/workspace-funds.ts) and the jobs' sweep of closed workspaces'
 * debt.
 */
export function rootNet(root: FundsRead): number {
  return rootFunds(root).net;
}
