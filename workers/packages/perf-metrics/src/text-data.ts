/**
 * The plain shapes of streamed text (`@gray/perf-metrics/text-data`): what attempts add up to, the decayed history, the
 * decay rules and the figures, and the two helpers that count an outcome or tell an empty increment. Nothing here makes
 * a fact value: the figures' measured decode speed is a `DecodeTokensPerSecond` only `text.ts` makes (through mint.ts).
 * Pure: a module that only reads or carries these shapes imports this subpath, never the aggregation (`./text`).
 */
import type { DecodeTokensPerSecond } from "./facts.ts";
import type { Buckets } from "./statistics.ts";
import type { CountedOutcome } from "./types.ts";

/** What attempts add up to: successes, counted failures, the throughput samples' tokens, decode ms and count, TTFT counts. */
export interface TextSums {
  readonly s: number;
  readonly f: number;
  readonly tokens: number;
  readonly decodeMs: number;
  readonly n: number;
  readonly ttft: Buckets;
}

/** The decayed sums, each group with its own clock (null before its first merge), and the samples ever merged. */
export interface TextHistory {
  readonly avail: Readonly<{ s: number; f: number; at: number | null }>;
  readonly tps: Readonly<{ tokens: number; decodeMs: number; n: number; at: number | null }>;
  readonly ttft: Readonly<{ buckets: Buckets; at: number | null }>;
  readonly ttftCount: number;
  readonly tpsCount: number;
}

/** Each group's half-life and floor. */
export interface TextDecay {
  readonly halfLifeAvailMs: number;
  readonly floorAvail: number;
  readonly halfLifeTpsMs: number;
  readonly floorTps: number;
  /**
   * The throughput group's half-life below its floor, once it has counted `floorTps` samples in all
   * (`decayFactorBelowFloor`); absent: no decay at or below the floor.
   */
  readonly floorHalfLifeTpsMs?: number;
  /** With `floorHalfLifeTpsMs`, the least weight decay below the floor leaves the group (its weight, if less). */
  readonly floorMinTps?: number;
  /**
   * Maximum gap (ms) since `tps.at` before an incoming throughput increment drops the stale totals and starts fresh
   * (`g = 0`, cumulative `tpsCount` unchanged); absent: never resets on gap.
   */
  readonly staleResetTpsMs?: number;
  readonly halfLifeTtftMs: number;
  readonly floorTtft: number;
  /**
   * The TTFT group's half-life below its floor, once it has counted `floorTtft` samples in all
   * (`decayFactorBelowFloor`); absent: no decay at or below the floor.
   */
  readonly floorHalfLifeTtftMs?: number;
  /** With `floorHalfLifeTtftMs`, the least weight decay below the floor leaves the group (its weight, if less). */
  readonly floorMinTtft?: number;
  /**
   * Maximum gap (ms) since `ttft.at` before an incoming TTFT increment drops the stale histogram and starts fresh
   * (`g = 0`, cumulative `ttftCount` unchanged); absent: never resets on gap.
   */
  readonly staleResetTtftMs?: number;
}

/**
 * The figures: the sums, the TTFT p50, p90 and p99 (weighted nearest rank, null without a TTFT), the samples (of a
 * history: every one ever merged), tokens a second over decode time, and the share of successes. Unrounded.
 */
export interface TextFigures {
  readonly s: number;
  readonly f: number;
  readonly tokens: number;
  readonly decodeMs: number;
  readonly ttftP50: number | null;
  readonly ttftP90: number | null;
  readonly ttftP99: number | null;
  readonly ttftCount: number;
  readonly tpsCount: number;
  readonly decodeTokensPerSecond: DecodeTokensPerSecond | null;
  readonly successFraction: number | null;
}

/**
 * `sums` with one more `outcome`: a success in `s`, a failure in `f`, an ignored one not at all (`sums` itself). The
 * other members, and their order, are those of `sums`.
 */
export function countOutcome(sums: TextSums, outcome: CountedOutcome): TextSums {
  if (outcome === "success") return { ...sums, s: sums.s + 1 };
  if (outcome === "failure") return { ...sums, f: sums.f + 1 };
  return sums;
}

/** Whether `sums` adds nothing: no outcome, no throughput sample, no TTFT (tokens and decode ms alone are no sample). */
export function textSumsEmpty(sums: TextSums): boolean {
  return sums.s === 0 && sums.f === 0 && sums.n === 0 && sums.ttft.length === 0;
}
