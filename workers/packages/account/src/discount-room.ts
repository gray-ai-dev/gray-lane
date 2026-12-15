/**
 * What debt mode's discount (docs/holds-debt-mode.md 3.5) may have out at a workspace's shards, all of them together.
 *
 * `exposure` counts every paid top-up the workspace ever had and never shrinks as the money is spent, so on its own it let
 * a workspace with $1 left of $1,000 paid hold $999 of discount and run that much past its balance in one burst. The
 * room is therefore also bounded by what is left of the balance, times ACCOUNT_DISCOUNT_BALANCE_PERCENT, and by
 * ACCOUNT_DISCOUNT_CAP_MICROUSD for any one workspace:
 *
 *   min(exposure, left * percent / 100, cap),  left = max(0, balance - settled - chargebackDebt)
 *
 * `settled` is what the shards last reported settled (spend used plus overdraft), and chargeback debt is money taken
 * back that the balance still owes. A shard settles without calling the root, so `settled` can lag by at most the spend
 * allowance the shards hold; the cap bounds the room whatever the lag.
 */
export interface DiscountRoomInput {
  readonly exposure: number;
  readonly balance: number;
  readonly settled: number;
  readonly chargebackDebt: number;
  /** ACCOUNT_DISCOUNT_BALANCE_PERCENT. */
  readonly percent: number;
  /** ACCOUNT_DISCOUNT_CAP_MICROUSD. */
  readonly cap: number;
}

export function discountRoom(i: DiscountRoomInput): number {
  const left = Math.max(0, i.balance - i.settled - i.chargebackDebt);
  const byBalance = Math.floor((left * i.percent) / 100);
  return Math.max(0, Math.min(i.exposure, byBalance, i.cap));
}
