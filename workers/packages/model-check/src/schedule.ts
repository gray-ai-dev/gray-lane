/**
 * When a binding's next active-probe round runs, whatever the method (moved from @gray/modeltrace, whose rounds it paced
 * first: crates/gray-gateway/src/modeltrace.rs `recheck_at`, `recheck_served`, `next_round_due`;
 * docs/model-authenticity-workflow.md, "Traffic-paced rounds", decided by the user 2026-11-03, by money): its probes are
 * meant to cost a share of what its provider earns on it (MODELTRACE_TRAFFIC_SHARE_BPS, 1% unless set: a round once per
 * hundred times its cost earned, on average), so each round draws a threshold of earnings and a floor, and the next
 * round is due at whichever comes first, never within MIN_INTERVAL_MS of the round. Each method's rounds are paced on
 * their own (the console's `control_model_check_probes`, one row per method). Its verdict holds nothing back (decided
 * 2026-10-29).
 */

/**
 * `DEFAULT_INTERVAL_MS`: the default of MODELTRACE_ROUND_INTERVAL_MS, the longest wait between two rounds of a binding
 * (decided 2026-11-02, the floor since 2026-11-03): one hour. Six minutes from 2026-10-29 cost about $12 a day for a
 * Claude Sonnet 4.6 binding and $42 for Fable 5.
 */
export const DEFAULT_INTERVAL_MS = 3_600_000;
/** `MIN_INTERVAL_MS`: the shortest wait between two rounds of a binding, and the setting's least: six minutes. */
export const MIN_INTERVAL_MS = 360_000;
/** `MAX_INTERVAL_MS`: the longest interval the setting takes, six hours, below a record's `EVIDENCE_TTL_MS`. */
export const MAX_INTERVAL_MS = 21_600_000;
/**
 * `DEFAULT_TRAFFIC_SHARE_BPS`: the default of MODELTRACE_TRAFFIC_SHARE_BPS, the share of what a provider earns on a
 * binding its probes are meant to cost, in basis points: 1%. For example, a model whose one check costs $0.30 is checked
 * once per $30 its provider earns on it.
 */
export const DEFAULT_TRAFFIC_SHARE_BPS = 100;
/** `MAX_TRAFFIC_SHARE_BPS`: the most the setting takes, all of what the provider earns. */
export const MAX_TRAFFIC_SHARE_BPS = 10_000;
/** `EVIDENCE_TTL_MS`: how long a positive standing stands after its evidence, twelve hours; Checking after it (assessment.ts `standingAt`). */
export const EVIDENCE_TTL_MS = 43_200_000;
/**
 * `DAY_MS`: the period a binding's spend is counted over for the cost record, a UTC day. Nothing caps it (decided
 * 2026-10-29), and active probing draws on no provider's check budget.
 */
export const DAY_MS = 86_400_000;

/** The largest draw below 1: an Exp(1) draw from it is about 36.7, never infinite. */
const TOP = 1 - Number.EPSILON / 2;

/**
 * `recheck_at`: the floor of the next round of a binding whose round ran at `checkedAtMs`: a wait drawn uniformly
 * between half of `intervalMs` (MODELTRACE_ROUND_INTERVAL_MS), never under `MIN_INTERVAL_MS`, and all of it, whole
 * milliseconds, by `draw`, uniform in [0, 1) (a draw outside it is held to it). On average three quarters of the
 * interval, so a binding without traffic has about 32 rounds a day at the default hour, and the floor's time cannot be
 * told from the last round. One multiplication of the draw, rounded down: the same in every language. At most 2^53 - 1,
 * the largest number a record carries.
 */
export function recheckAt(checkedAtMs: number, intervalMs: number, draw: number): number {
  const low = Math.max(Math.floor(intervalMs / 2), MIN_INTERVAL_MS);
  const span = Math.max(intervalMs, low) - low;
  const d = draw > 0 ? Math.min(draw, 1) : 0;
  const wait = low + Math.min(span, Math.floor(d * (span + 1)));
  return Math.min(checkedAtMs + wait, Number.MAX_SAFE_INTEGER);
}

/**
 * An Exp(1) draw from `draw`, uniform in [0, 1) (held to it): -ln(1 - draw), counted in whole billionths, so that what
 * it multiplies is integer arithmetic, the same in every language; `ln` itself may differ in its last bit between
 * machines, which moves a billionth only for a draw within about 1e-7 of one.
 */
function expBillionths(draw: number): bigint {
  const d = draw > 0 ? Math.min(draw, TOP) : 0;
  return BigInt(Math.floor(-Math.log1p(-d) * 1e9));
}

/**
 * `recheck_served`: what the provider must have earned on a binding for its next round to be due, in micro-USD (decided
 * 2026-11-03, by money): `servedMicrousd`, its earnings there when the round started, plus the round's cost
 * (`roundMicrousd`, the record's `round_microusd`) over the share (`shareBps`, MODELTRACE_TRAFFIC_SHARE_BPS, in basis
 * points) times an Exp(1) draw from `draw`, uniform in [0, 1), rounded down: on average a round follows 1/share times
 * its cost in earnings, and when it comes cannot be told from the traffic. Null brings no round forward, the floor
 * alone: earnings that were not read, a cost too large to count (null) or nothing (0: a round that sent no call), a
 * share of 0. At most 2^53 - 1.
 */
export function recheckServed(servedMicrousd: number | null, roundMicrousd: number | null, shareBps: number, draw: number): number | null {
  if (servedMicrousd === null || roundMicrousd === null || roundMicrousd === 0 || !(shareBps > 0)) return null;
  const gap = (BigInt(roundMicrousd) * 10_000n * expBillionths(draw)) / (BigInt(shareBps) * 1_000_000_000n);
  const threshold = BigInt(servedMicrousd) + gap;
  return threshold > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(threshold);
}

/** `spend_day`: the UTC day of `nowMs`, the day a binding's spend counts in. */
export function spendDay(nowMs: number): number {
  return Math.floor(nowMs / DAY_MS);
}

/** `spent_today`: what a binding spent on `today`, the stored spend when it was counted in `today`, else nothing. */
export function spentToday(day: number | null, spentMicrousd: number | null, today: number): number {
  return day === today ? (spentMicrousd ?? 0) : 0;
}

/**
 * `LatestRound`: a binding's latest round of a method under the endpoint's current state, as `nextRoundDue` reads it:
 * when its round ran, the floor it drew, and what the provider had earned on the binding at the round and the threshold
 * it drew, in micro-USD (null on a record written before 2026-11-03, and when the round drew none).
 */
export interface LatestRound {
  readonly checked_at_ms: number;
  readonly recheck_at_ms: number;
  readonly served_microusd: number | null;
  readonly recheck_served_microusd: number | null;
}

/**
 * `traffic_due`: whether what the provider earned on the binding, `served` (null: not read), reached the threshold its
 * latest round drew, and grew since the round: earnings that have not grown or have gone down bring nothing forward,
 * nor does a round without a threshold.
 */
export function trafficDue(latest: LatestRound, served: number | null): boolean {
  const { served_microusd: atRound, recheck_served_microusd: threshold } = latest;
  return atRound !== null && threshold !== null && served !== null && served > atRound && served >= threshold;
}

/**
 * `next_round_due`: whether a binding's next round is due at `nowMs`, what the provider earned on it read as `served`
 * (null: not read, or the traffic trigger off): right away without a record under the endpoint's current state (null);
 * else once `MIN_INTERVAL_MS` passed since its round and either its floor came (`recheckAt`) or the earnings reached the
 * threshold (`trafficDue`). Never while the record is dated after now: a record is never replaced by an older one, so a
 * round then would spend for nothing.
 */
export function nextRoundDue(latest: LatestRound | null, served: number | null, nowMs: number): boolean {
  return latest === null || (nowMs >= latest.checked_at_ms + MIN_INTERVAL_MS && (latest.recheck_at_ms <= nowMs || trafficDue(latest, served)));
}
