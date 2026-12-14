import { attemptTtftHolds, type AttemptTtftMs } from "@gray/perf-metrics";
import type { AttemptFailure } from "@gray/routing";

// A leaf module: the lane bundle checks measures through the package's top-level entry without
// loading circuit.ts.

/**
 * An attempt's measures as its shard carries them (the server's `Observation` beside its outcome): its latency (from
 * its start to its end), its time to first token (streams only; null when unmeasured), the output tokens the committed
 * answer's output speed counts (docs/live-speed.md "Output tokens and reasoning": 0 for a failure, a free answer, and
 * an answer whose speed cannot be told from it, such as image or audio output or reasoning before its first content),
 * and a failure's kind (`AttemptFailure`; null for a success).
 */
export type OutcomeMeasure = readonly [latencyMs: number, ttftMs: AttemptTtftMs | null, outputTokens: number, failure: AttemptFailure | null, inSession?: 0 | 1];

/**
 * Whether `m` is an attempt's measures (`OutcomeMeasure`): what the root takes from a report or a probe's result, and a
 * shard from a release. The fifth member (r17, docs/utility-routing.md "The long record"): 1 when the attempt's route was
 * its session's established provider on the gateway instance that sent it; the shard consumes it for the long record and
 * never sends it on to the root, so a root of an earlier release only ever meets four members.
 */
export function validMeasure(m: unknown): m is OutcomeMeasure {
  if (!measureLayoutHolds(m)) return false;
  const [latency, ttft] = m as readonly [number, number | null];
  return ttft === null || attemptTtftHolds(ttft, latency);
}

/**
 * Whether `m` has a measure's layout: four members or five, each a count, a failure kind or a flag of its kind. Not a
 * measure yet: its time to first token may be past its latency (`validMeasure` refuses that). Only the root's check of a
 * whole report reads this alone, as before: a report it refused would be sent again unchanged, so one bad measure from
 * a shard of an earlier release must not cost the report. The circuit then refuses that one observation (`record`).
 */
export function measureLayoutHolds(m: unknown): boolean {
  if (!Array.isArray(m) || (m.length !== 4 && m.length !== 5)) return false;
  const [latency, ttft, tokens, failure, inSession] = m as unknown[];
  const count = (v: unknown) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
  return count(latency) && (ttft === null || count(ttft)) && count(tokens) && (failure === null || (typeof failure === "string" && ATTEMPT_FAILURES.includes(failure as AttemptFailure))) && (m.length === 4 || inSession === 0 || inSession === 1);
}

const ATTEMPT_FAILURES: readonly string[] = ["timeout", "rate_limited", "transport", "rejected", "protocol"];
