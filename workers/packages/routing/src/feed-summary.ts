/**
 * The feed adapter: how a ranker keeps a root's record that the feed brought (`Ranker.applyFeed`, r17 "The feed"). The
 * formula's part (`ScoringSummary`) is made once per record taken, its measured decode speed from the record's decode
 * totals (@gray/perf-metrics/decode-totals); the totals stay beside it for the transport read (`Ranker.routeSummary`),
 * which gives the record back member by member, never worked back from the speed.
 *
 * Only the Ranker imports this module, and only this module imports decode-totals (scripts/import-boundaries.config.mjs).
 * Tests may import it to build what the formula reads from a summary they write.
 */
import { decodeRate } from "@gray/perf-metrics/decode-totals";
import { summaryEstimateOf, ttftBySizeSummaryCopy } from "./record.ts";
import type { RecordSummary, ScoringSummary } from "./utility-types.ts";

/** A fed record as a ranker holds it: what the formula reads, and the decode totals it was made from. */
export interface FedRecord {
  readonly scoring: ScoringSummary;
  readonly tokens: number;
  readonly decodeMs: number;
}

/**
 * `summary` (a feed answer's record, checked by `recordSummaryValid`) as a ranker holds it: each member read by name
 * into new objects, the estimate copied when it is one (`summaryEstimateOf`), the measured speed made from the totals.
 * The scoring part and its estimate are frozen, so a caller that holds them cannot change what the ranker scores, and
 * nothing of `summary` is shared: a later change to the answer reaches neither.
 */
export function fedRecord(summary: RecordSummary): FedRecord {
  const { est } = summaryEstimateOf(summary.est);
  const { ttftBySize } = ttftBySizeSummaryCopy(summary.ttftBySize);
  const count = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
  const ttftAt = count(summary.ttftAt) ? summary.ttftAt : undefined;
  const tpsAt = count(summary.tpsAt) ? summary.tpsAt : undefined;
  const ttftWarming = summary.ttftWarming === true ? true : undefined;
  const tpsWarming = summary.tpsWarming === true ? true : undefined;
  const loadRatio =
    typeof summary.loadRatio === "number" && Number.isFinite(summary.loadRatio) && summary.loadRatio >= 0 && summary.loadRatio <= 1
      ? summary.loadRatio
      : undefined;
  const scoring: ScoringSummary = {
    s: summary.s,
    f: summary.f,
    ttftP50: summary.ttftP50,
    ttftP90: summary.ttftP90,
    ttftP99: summary.ttftP99,
    ttftCount: summary.ttftCount,
    tpsCount: summary.tpsCount,
    at: summary.at,
    ...(est === undefined ? {} : { est: Object.freeze(est) }),
    ...(ttftAt === undefined ? {} : { ttftAt }),
    ...(tpsAt === undefined ? {} : { tpsAt }),
    ...(ttftWarming === undefined ? {} : { ttftWarming }),
    ...(tpsWarming === undefined ? {} : { tpsWarming }),
    ...(ttftBySize === undefined ? {} : { ttftBySize }),
    ...(loadRatio === undefined ? {} : { loadRatio }),
    measuredTps: decodeRate({ tokens: summary.tokens, decodeMs: summary.decodeMs }),
  };
  return { scoring: Object.freeze(scoring), tokens: summary.tokens, decodeMs: summary.decodeMs };
}

/** The summary `held` was made from, in `RecordSummary`'s order of members: its totals as they came, the rest copied. */
export function fedSummary(held: FedRecord): RecordSummary {
  const { scoring: s } = held;
  const { ttftBySize } = ttftBySizeSummaryCopy(s.ttftBySize);
  return {
    s: s.s,
    f: s.f,
    tokens: held.tokens,
    decodeMs: held.decodeMs,
    ttftP50: s.ttftP50,
    ttftP90: s.ttftP90,
    ttftP99: s.ttftP99,
    ttftCount: s.ttftCount,
    tpsCount: s.tpsCount,
    at: s.at,
    ...(s.est === undefined ? {} : { est: { ...s.est } }),
    ...(s.ttftAt === undefined ? {} : { ttftAt: s.ttftAt }),
    ...(s.tpsAt === undefined ? {} : { tpsAt: s.tpsAt }),
    ...(s.ttftWarming === undefined ? {} : { ttftWarming: s.ttftWarming }),
    ...(s.tpsWarming === undefined ? {} : { tpsWarming: s.tpsWarming }),
    ...(ttftBySize === undefined ? {} : { ttftBySize }),
    ...(s.loadRatio === undefined ? {} : { loadRatio: s.loadRatio }),
  };
}

/** What the formula reads of `summary`, as a ranker would hold it fed (tests and simulations build routes with this). */
export function scoringOf(summary: RecordSummary): ScoringSummary {
  return fedRecord(summary).scoring;
}
