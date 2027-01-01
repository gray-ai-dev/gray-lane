/**
 * The long record of a route (docs/utility-routing.md "The long record"): one attempt's increments, the merge with time
 * decay and its floor, and the summary the gateways read. Pure: the caller passes the times. The arithmetic is
 * @gray/perf-metrics's streamed-text series (`streamedText`), whose sums and history are the delta's and the record's
 * shapes; this file reads an attempt's outcome and measure for it and keeps the record's own members (`v`, `params`).
 * The conformance area `route-record`, which the archived Rust server's route_record.rs wrote, holds these functions to
 * its results, and test/record-exact.test.ts holds them to the bit (docs "Numeric conventions").
 *
 * The record is kept as JSON in row 4 of its endpoint root; `recordFromJson` reads it back, and refuses another `v` or a
 * bad shape.
 */
import { availabilityOutcome, BUFFERED, countOutcome, decayFactor, estimateWindow, isBufferedPoint, textSumsEmpty, TTFT_STATES, type BufferedFigures, type BufferedPoint } from "@gray/perf-metrics";
import * as streamedText from "@gray/perf-metrics/text";
import { TPS_FLOOR_HALF_LIFE_MS, TPS_FLOOR_MIN_WEIGHT, TTFT_FLOOR_HALF_LIFE_MS, TTFT_FLOOR_MIN_WEIGHT, type RecordDelta, type RecordEstimation, type RecordParams, type RecordSummary, type LongRecord, type ScoringSummary, type SummaryEstimate } from "./utility-types.ts";

export { bucketValue, ttftBucket } from "@gray/perf-metrics";
import type { AttemptTtftMs } from "@gray/perf-metrics";

/** An attempt's measure as a release carries it: latency, TTFT (null: unmeasured), output tokens, failure, in a session. */
export type AttemptMeasure = readonly [latencyMs: number, ttftMs: AttemptTtftMs | null, outputTokens: number, failure: string | null, inSession?: 0 | 1];

/** The least and the greatest bucket a stored row can hold (32-bit whole numbers; the zero bucket is the least). */
const ZERO_BUCKET = -2147483648;
const INT32_MAX = 2147483647;

export function emptyRecord(): LongRecord {
  const { avail, tps, ttft, ttftCount, tpsCount } = streamedText.emptyDecayed();
  return { v: 1, params: 0, avail, tps, ttft, ttftCount, tpsCount };
}

export function emptyDelta(): RecordDelta {
  return streamedText.empty();
}

/** Whether `delta` adds nothing. */
export function deltaEmpty(delta: RecordDelta): boolean {
  return textSumsEmpty(delta);
}

/**
 * One attempt's increments added to `delta`: `success` as the circuit reads the outcome (null: not counted), the
 * measure if any, the root's `maxRateTps`. A new delta; `delta` is left as it is.
 *
 * Every attempt counts the same whatever sent it: a retry, a recovery probe or trial, a ModelTrace request. (The gateway
 * gives a model check's attempt, and one of a request that chose its own routes, a measure without a time to first token
 * or output tokens, so it reaches only availability here: gateway settle-pure.ts `speedSampled`.) Availability
 * is @gray/perf-metrics `availabilityOutcome`, the rule the performance rollup reads too: not counted adds nothing, a
 * success adds to `s`, a failure to `f`, but a `rate_limited` one only when its measure says it was in session (`inSession`
 * 1). The failure's kind is its measure's; without a measure (a gateway before ranking samples) it is `reason`, the
 * release's supplier failure, and the attempt was in no session: an unmeasured rate limit adds nothing, any other failure
 * counts. A success with a TTFT (a streamed answer) adds one to its bucket, and with output tokens and decode time
 * (`latency − ttft > 0`) a throughput sample whose decode time is at least the tokens at `maxRateTps`. Without a measure
 * only availability. A null TTFT alone says nothing of the modality or of a client that buffered: such a success counts
 * in availability only.
 */
export function addAttempt(delta: RecordDelta, success: boolean | null, measure: AttemptMeasure | undefined, maxRateTps: number, reason?: string | null): RecordDelta {
  const outcome = availabilityOutcome(success, measure === undefined ? reason : measure[3], measure?.[4] === 1);
  if (outcome !== "success") return countOutcome(delta, outcome);
  if (measure === undefined || measure[1] === null) return countOutcome(delta, "success");
  return streamedText.add(delta, { kind: "streamedText", outcome: "success", measure: { durationMs: measure[0], ttftMs: measure[1], outputTokens: measure[2], maxRateTps } });
}

/**
 * `delta` merged into `record` at root time `atMs` under `params` (decay, floor, then add). A new record; `record` is
 * left as it is.
 *
 * Each group the delta has something for (availability `s` or `f`, throughput `n`, TTFT a bucket) is decayed over the
 * time since its own last merge by its own half-life, never below its floor in that decay (throughput and TTFT groups
 * that have counted their floor of samples also decay below their floor, by `TPS_FLOOR_HALF_LIFE_MS` and
 * `TTFT_FLOOR_HALF_LIFE_MS`), then the delta is added and its `at`
 * becomes the later of its own and `atMs` (a root clock that went back never moves it back, so a later merge never
 * carries an earlier `at` and the collector orders a root's summaries by it); the other groups, their `at` too, are left
 * as they are. The cumulative counts grow by the delta's samples and the record takes `params.version`. An empty delta
 * changes nothing: the record itself comes back, its `params` too. A bucket whose weight decays to 0 (underflow) leaves
 * the record.
 */
export function mergeDelta(record: LongRecord, delta: RecordDelta, atMs: number, params: RecordParams): LongRecord {
  if (deltaEmpty(delta)) return record;
  const { avail, tps, ttft, ttftCount, tpsCount } = streamedText.mergeDecayed(record, delta, atMs, {
    ...params,
    floorHalfLifeTpsMs: TPS_FLOOR_HALF_LIFE_MS,
    floorMinTps: TPS_FLOOR_MIN_WEIGHT,
    floorHalfLifeTtftMs: TTFT_FLOOR_HALF_LIFE_MS,
    floorMinTtft: TTFT_FLOOR_MIN_WEIGHT,
  });
  return { v: 1, params: params.version, avail, tps, ttft, ttftCount, tpsCount, ...(record.est === undefined ? {} : { est: record.est }) };
}

/** The figures of a window that publishes nothing yet: too few points. */
const NOT_YET: BufferedFigures = { ttftState: "too_few", ttftP50Ms: null, ttftP90Ms: null, ttftP99Ms: null, tps: null };

/**
 * `points` (a batch of buffered successes, oldest first, each checked by @gray/perf-metrics `isBufferedPoint`, their
 * stamps clamped by the caller) merged into `record`'s window at root time `atMs` (docs "The buffered estimate"): the
 * window keeps the latest `BUFFERED.window` points by stamp, a point already held before an incoming one of the same
 * stamp, the batch in its order; `n` grows by the batch's points, `at` becomes the later of its own and `atMs`. The
 * figures stay as they are: the caller refits (`reviseEstimate`) on its own cadence. A record without an estimate starts
 * one at revision 0, nothing published. No points: the record itself. A new record; `record` is left as it is.
 */
export function addEstimation(record: LongRecord, points: readonly BufferedPoint[], atMs: number): LongRecord {
  if (points.length === 0) return record;
  const held: RecordEstimation = record.est ?? { n: 0, rev: 0, at: atMs, points: [], ...NOT_YET };
  const window = mergeWindow(held.points, points);
  return { ...record, est: { ...held, n: held.n + points.length, at: Math.max(held.at, atMs), points: window } };
}

/** The latest `BUFFERED.window` of `held` and `incoming` (both oldest first), merged by stamp, `held` first on a tie. */
function mergeWindow(held: readonly BufferedPoint[], incoming: readonly BufferedPoint[]): BufferedPoint[] {
  const merged: BufferedPoint[] = [];
  let i = 0;
  let j = 0;
  while (i < held.length || j < incoming.length) {
    if (j === incoming.length || (i < held.length && held[i]![0] <= incoming[j]![0])) merged.push(held[i++]!);
    else merged.push(incoming[j++]!);
  }
  return merged.length > BUFFERED.window ? merged.slice(merged.length - BUFFERED.window) : merged;
}

/**
 * `record` with its estimate's figures as its window gives them now under `params` (@gray/perf-metrics `estimateWindow`:
 * the TTFT half-life and floor and the rate cap of the root). When the state or a figure differs from what the record
 * holds, the next revision: a publication, a change of any figure and a withdrawal (a tail's or a rate's alone too) each
 * get one of their own, whatever moved them, so the collector and the replicas order two summaries of the same merge time
 * by it. Otherwise `record` itself.
 */
export function reviseEstimate(record: LongRecord, params: Pick<RecordParams, "halfLifeTtftMs" | "floorTtft" | "maxRateTps">): LongRecord {
  const est = record.est;
  if (est === undefined) return record;
  const f = estimateWindow(est.points, { halfLifeTtftMs: params.halfLifeTtftMs, floorTtft: params.floorTtft, maxRateTps: params.maxRateTps });
  if (f.ttftState === est.ttftState && f.ttftP50Ms === est.ttftP50Ms && f.ttftP90Ms === est.ttftP90Ms && f.ttftP99Ms === est.ttftP99Ms && f.tps === est.tps) return record;
  return { ...record, est: { ...est, rev: est.rev + 1, ttftState: f.ttftState, ttftP50Ms: f.ttftP50Ms, ttftP90Ms: f.ttftP90Ms, ttftP99Ms: f.ttftP99Ms, tps: f.tps } };
}

/**
 * The estimate the summary carries, read from the record: the points ever accepted, the revision, the state and the
 * figures it holds; none: undefined. The window stays at the root.
 */
export function estimateSummary(record: LongRecord): SummaryEstimate | undefined {
  const est = record.est;
  if (est === undefined) return undefined;
  return { n: est.n, rev: est.rev, ttftState: est.ttftState, ttftP50Ms: est.ttftP50Ms, ttftP90Ms: est.ttftP90Ms, ttftP99Ms: est.ttftP99Ms, tps: est.tps };
}

/**
 * Whether the figures `est` holds say what the summary carries may say (`EstimateState`): each figure null or a finite
 * number above 0; available percentiles in order (p50 ≤ p90 ≤ p99); and, with a state, the pair both present exactly
 * when published, and a p99 only beside a published pair. The lane wire carries no state: its figures are judged alone.
 */
export function estimateFiguresValid(est: { readonly ttftState?: unknown; readonly ttftP50Ms: unknown; readonly ttftP90Ms: unknown; readonly ttftP99Ms: unknown; readonly tps: unknown }): boolean {
  const { ttftState: state, ttftP50Ms: p50, ttftP90Ms: p90, ttftP99Ms: p99, tps } = est;
  if (!isFigure(p50) || !isFigure(p90) || !isFigure(p99) || !isFigure(tps)) return false;
  if (p50 !== null && p90 !== null && p50 > p90) return false;
  if (p99 !== null && ((p90 !== null && p90 > p99) || (p50 !== null && p50 > p99))) return false;
  if (state === undefined) return true;
  if (!(TTFT_STATES as readonly unknown[]).includes(state)) return false;
  const pair = p50 !== null && p90 !== null;
  if (state === "published") return pair;
  return p50 === null && p90 === null && p99 === null;
}

/** The latest of `record`'s groups' last merges, the estimate's among them; null before any. */
function updatedAtOf(record: LongRecord): number | null {
  const ats = [record.avail.at, record.tps.at, record.ttft.at, record.est?.at ?? null].filter((at): at is number => at !== null);
  return ats.length === 0 ? null : Math.max(...ats);
}

/**
 * How long a route that keeps answering may go without a throughput sample before its summary stops carrying the speed
 * it holds (docs/utility-routing.md "Effective metrics"): one day. An answer that reasons before its first content gives
 * none (docs/live-speed.md "Output speed"), and the record decays its throughput group only when a sample arrives, at the
 * floor's weight at least, so a route whose answers all reason first would otherwise keep its last speed as its own.
 */
export const STALE_TPS_MS = 86_400_000;

/**
 * Whether `record`'s throughput group is stale: its last sample more than `STALE_TPS_MS` before its latest answer, the
 * later of its availability's and its TTFT's last merges. An idle record (nothing merged since its sample) is not.
 */
function tpsStale(record: LongRecord): boolean {
  const sampled = record.tps.at;
  if (sampled === null) return false;
  const answered = Math.max(record.avail.at ?? sampled, record.ttft.at ?? sampled);
  return answered - sampled > STALE_TPS_MS;
}

/**
 * The record as the root pushes it (the transport shape). Each TTFT quantile p (0.5, 0.9, 0.99) from the decayed
 * buckets: `target = p × total`, the first bucket in ascending order whose running sum is at least the target answers
 * its value (`bucketValue`); no buckets: none. `at` is the latest of the groups' last merges, the estimate's among them.
 * A stale throughput group (`tpsStale`) reads 0 tokens over 0 ms, which every reader takes as no measured speed; its
 * sample count stays. These ten members, and the buffered estimate the record holds once it has one
 * (`estimateSummary`): the figures' others stay in this process.
 */
export function summaryOf(record: LongRecord): RecordSummary {
  const figures = streamedText.decayedFigures(record);
  const est = estimateSummary(record);
  const stale = tpsStale(record);
  return {
    s: figures.s,
    f: figures.f,
    tokens: stale ? 0 : figures.tokens,
    decodeMs: stale ? 0 : figures.decodeMs,
    ttftP50: figures.ttftP50,
    ttftP90: figures.ttftP90,
    ttftP99: figures.ttftP99,
    ttftCount: figures.ttftCount,
    tpsCount: figures.tpsCount,
    at: updatedAtOf(record),
    ...(est === undefined ? {} : { est }),
  };
}

/**
 * The record as the formula reads it (`ScoringSummary`): `summaryOf`'s counts, quantiles, time and estimate from the
 * same figures, and in place of the decode totals the measured decode speed those figures hold (@gray/perf-metrics
 * `streamedText`), none while the throughput group is stale (`tpsStale`). A new object; nothing of `record` is shared but
 * the estimate's numbers.
 */
export function scoringSummaryOf(record: LongRecord): ScoringSummary {
  const figures = streamedText.decayedFigures(record);
  const est = estimateSummary(record);
  return {
    s: figures.s,
    f: figures.f,
    ttftP50: figures.ttftP50,
    ttftP90: figures.ttftP90,
    ttftP99: figures.ttftP99,
    ttftCount: figures.ttftCount,
    tpsCount: figures.tpsCount,
    at: updatedAtOf(record),
    ...(est === undefined ? {} : { est }),
    measuredTps: tpsStale(record) ? null : figures.decodeTokensPerSecond,
  };
}

/**
 * `summary` as the formula reads it at `nowMs` (docs "Decay", *Read-time decay*, 2026-12-22): its availability counts
 * decayed over the time since its last merge by the factor a merge at `nowMs` would apply (@gray/perf-metrics
 * `decayFactor`, the same half-life and floor), so a failed route that gets no traffic drifts back to the prior by itself.
 * Nothing decayed is stored: the root, the feed and the ranker keep the record as merged, and a caller applies this once,
 * to what the ranker holds (gateway routes.ts `utilityRoutesOf`). A time before the last merge decays nothing.
 *
 * The time is the summary's `at`, the latest of its groups' merges. Every latency sample comes with a success, so that is
 * the availability group's own merge; were another group's later, the counts would fade slower, never faster.
 */
export function idleDecayed(summary: ScoringSummary, nowMs: number, params: Pick<RecordParams, "halfLifeAvailMs" | "floorAvail">): ScoringSummary {
  const g = decayFactor(summary.s + summary.f, summary.at, nowMs, params.halfLifeAvailMs, params.floorAvail);
  return g === 1 ? summary : { ...summary, s: summary.s * g, f: summary.f * g };
}

/**
 * Whether `value` is a summary's buffered estimate (`SummaryEstimate`, r26): `n` and `rev` whole numbers up to 2^53 − 1
 * and figures a summary may carry (`estimateFiguresValid`: each null or a finite number above 0, the available
 * percentiles in order, and with a state the combinations it allows; no state on the lane wire). A reader takes a
 * summary whose estimate is not one without it.
 */
export function summaryEstimateValid(value: unknown): value is SummaryEstimate {
  if (value === null || typeof value !== "object") return false;
  const e = value as Record<string, unknown>;
  const count = (v: unknown) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
  return count(e.n) && count(e.rev) && estimateFiguresValid({ ttftState: e.ttftState, ttftP50Ms: e.ttftP50Ms, ttftP90Ms: e.ttftP90Ms, ttftP99Ms: e.ttftP99Ms, tps: e.tps });
}

/** A summary's estimate copied member by member when it is one (`summaryEstimateValid`), else nothing. */
export function summaryEstimateOf(value: unknown): { readonly est?: SummaryEstimate } {
  if (!summaryEstimateValid(value)) return {};
  const { n, rev, ttftState, ttftP50Ms, ttftP90Ms, ttftP99Ms, tps } = value;
  return { est: { n, rev, ...(ttftState === undefined ? {} : { ttftState }), ttftP50Ms, ttftP90Ms, ttftP99Ms, tps } };
}

const isObject = (v: unknown): v is Readonly<Record<string, unknown>> => typeof v === "object" && v !== null && !Array.isArray(v);
/** A count, time or version: a whole number from 0 to 2^53 − 1. */
const isCount = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const isTime = (v: unknown): v is number | null => v === null || isCount(v);
const isAmount = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v) && v >= 0;

/**
 * A record read back from its JSON (row 4 of its root), or null for one this build cannot read: another `v`, a member
 * missing (each group's `at` too, null before its first merge) or of the wrong kind, a negative number, a count, time or
 * version past 2^53 − 1, a bucket that is not a 32-bit whole number, a weight that is not positive, or buckets not
 * strictly ascending. A member it does not know is passed over. A buffered estimate that is not one
 * (`estimationFromJson`, an earlier release's among them) is dropped alone: the record reads without it, and its reader
 * can tell from the stored `est` it had one (the endpoint root starts a new one then, review r26 finding 3).
 */
export function recordFromJson(value: unknown): LongRecord | null {
  if (!isObject(value) || value.v !== 1 || !isCount(value.params) || !isCount(value.ttftCount) || !isCount(value.tpsCount)) return null;
  const { avail, tps, ttft } = value;
  if (!isObject(avail) || !isAmount(avail.s) || !isAmount(avail.f) || !isTime(avail.at)) return null;
  if (!isObject(tps) || !isAmount(tps.tokens) || !isAmount(tps.decodeMs) || !isAmount(tps.n) || !isTime(tps.at)) return null;
  if (!isObject(ttft) || !Array.isArray(ttft.buckets) || !isTime(ttft.at)) return null;
  const buckets: (readonly [number, number])[] = [];
  for (const entry of ttft.buckets as unknown[]) {
    if (!Array.isArray(entry) || entry.length !== 2) return null;
    const [bucket, weight] = entry as unknown[];
    if (typeof bucket !== "number" || !Number.isInteger(bucket) || bucket < ZERO_BUCKET || bucket > INT32_MAX) return null;
    if (typeof weight !== "number" || !Number.isFinite(weight) || weight <= 0) return null;
    const last = buckets[buckets.length - 1];
    if (last !== undefined && bucket <= last[0]) return null;
    buckets.push([bucket, weight]);
  }
  const est = value.est === undefined ? null : estimationFromJson(value.est);
  return {
    v: 1,
    params: value.params,
    avail: { s: avail.s, f: avail.f, at: avail.at },
    tps: { tokens: tps.tokens, decodeMs: tps.decodeMs, n: tps.n, at: tps.at },
    ttft: { buckets, at: ttft.at },
    ttftCount: value.ttftCount,
    tpsCount: value.tpsCount,
    ...(est === null ? {} : { est }),
  };
}

/** A published figure: null, or a finite number above 0. */
const isFigure = (v: unknown): v is number | null => v === null || (typeof v === "number" && Number.isFinite(v) && v > 0);

/**
 * A record's buffered estimate read back (`LongRecord.est`), or null for one this build cannot read: `n`, `rev` and `at`
 * whole numbers up to 2^53 − 1; a window of exactly `min(n, BUFFERED.window)` points, each one @gray/perf-metrics
 * `isBufferedPoint` takes, their stamps never going back and none after `at`; and figures a summary may carry
 * (`estimateFiguresValid`, with the state). An estimate of an earlier release (r24's sums) is not one.
 */
function estimationFromJson(value: unknown): RecordEstimation | null {
  if (!isObject(value) || !isCount(value.n) || !isCount(value.rev) || !isCount(value.at) || !Array.isArray(value.points)) return null;
  const { n, rev, at } = value;
  const raw = value.points as unknown[];
  if (raw.length !== Math.min(n, BUFFERED.window)) return null;
  const points: BufferedPoint[] = [];
  for (const entry of raw) {
    if (!isBufferedPoint(entry) || entry[0] > at) return null;
    const last = points[points.length - 1];
    if (last !== undefined && entry[0] < last[0]) return null;
    points.push([entry[0], entry[1], entry[2], entry[3], entry[4]]);
  }
  const figures = { ttftState: value.ttftState, ttftP50Ms: value.ttftP50Ms, ttftP90Ms: value.ttftP90Ms, ttftP99Ms: value.ttftP99Ms, tps: value.tps };
  if (figures.ttftState === undefined || !estimateFiguresValid(figures)) return null;
  return { n, rev, at, points, ...(figures as BufferedFigures) };
}
