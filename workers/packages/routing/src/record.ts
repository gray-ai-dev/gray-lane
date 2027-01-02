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
import { availabilityOutcome, bucketQuantile, bucketWeight, BUFFERED, countOutcome, decayFactor, decayFactorBelowFloor, estimateWindow, isBufferedPoint, later, mergedBuckets, textSumsEmpty, ttftBucket, TTFT_STATES, withBucket, type BufferedFigures, type BufferedPoint } from "@gray/perf-metrics";
import * as streamedText from "@gray/perf-metrics/text";
import { DEFAULT_ADAPTIVE_ROUTING, TTFT_SIZE_BUCKETS, ttftSizeBucketOf, type TtftSizeBucket } from "./adaptive.ts";
import { TPS_FLOOR_HALF_LIFE_MS, TPS_FLOOR_MIN_WEIGHT, TTFT_FLOOR_HALF_LIFE_MS, TTFT_FLOOR_MIN_WEIGHT, type LongRecord, type RecordDelta, type RecordEstimation, type RecordParams, type RecordSummary, type ScoringSummary, type StartRules, type SummaryEstimate, type TtftBucketRecord, type TtftBucketSummary, type TtftBySizeDelta, type TtftBySizeRecord, type TtftBySizeSummary, type UtilityRoute } from "./utility-types.ts";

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
  if (!textSumsEmpty(delta)) return false;
  if (delta.ttftBySize === undefined) return true;
  for (const key of TTFT_SIZE_BUCKETS) {
    const b = delta.ttftBySize[key];
    if (b !== undefined && b.length > 0) return false;
  }
  return true;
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
 * in availability only. When `requestBytes` is provided alongside a streamed TTFT sample, the sample also increments the
 * corresponding prompt-size TTFT bucket (`small` / `medium` / `large`); omitted `requestBytes` leaves `ttftBySize` absent.
 */
export function addAttempt(
  delta: RecordDelta,
  success: boolean | null,
  measure: AttemptMeasure | undefined,
  maxRateTps: number,
  reason?: string | null,
  requestBytes?: number,
): RecordDelta {
  const outcome = availabilityOutcome(success, measure === undefined ? reason : measure[3], measure?.[4] === 1);
  if (outcome !== "success") {
    const next = countOutcome(delta, outcome);
    return delta.ttftBySize === undefined ? next : { ...next, ttftBySize: delta.ttftBySize };
  }
  if (measure === undefined || measure[1] === null) {
    const next = countOutcome(delta, "success");
    return delta.ttftBySize === undefined ? next : { ...next, ttftBySize: delta.ttftBySize };
  }
  const base = streamedText.add(delta, { kind: "streamedText", outcome: "success", measure: { durationMs: measure[0], ttftMs: measure[1], outputTokens: measure[2], maxRateTps } });
  if (requestBytes === undefined || !Number.isFinite(requestBytes) || requestBytes < 0) {
    return delta.ttftBySize === undefined ? base : { ...base, ttftBySize: delta.ttftBySize };
  }
  const sizeKey = ttftSizeBucketOf(requestBytes);
  const existing = delta.ttftBySize?.[sizeKey] ?? [];
  const nextBucket = withBucket(existing, ttftBucket(measure[1]));
  const nextBySize: TtftBySizeDelta = { ...(delta.ttftBySize ?? {}), [sizeKey]: nextBucket };
  return { ...base, ttftBySize: nextBySize };
}

function mergeTtftBySize(
  prior: TtftBySizeRecord | undefined,
  inc: TtftBySizeDelta | undefined,
  atMs: number,
  params: RecordParams,
): TtftBySizeRecord | undefined {
  if (prior === undefined && inc === undefined) return undefined;
  const out: Partial<Record<TtftSizeBucket, TtftBucketRecord>> = {};
  let any = false;
  for (const key of TTFT_SIZE_BUCKETS) {
    const p = prior?.[key];
    const d = inc?.[key];
    if (d === undefined || d.length === 0) {
      if (p !== undefined) {
        out[key] = p;
        any = true;
      }
      continue;
    }
    const base: TtftBucketRecord = p ?? { buckets: [], at: null, count: 0 };
    const staleGap = base.at !== null && atMs - base.at > STALE_TTFT_MS;
    const weight = bucketWeight(base.buckets);
    const g = staleGap
      ? 0
      : base.count >= params.floorTtft
        ? decayFactorBelowFloor(weight, base.at, atMs, params.halfLifeTtftMs, params.floorTtft, TTFT_FLOOR_HALF_LIFE_MS, TTFT_FLOOR_MIN_WEIGHT)
        : decayFactor(weight, base.at, atMs, params.halfLifeTtftMs, params.floorTtft);
    let added = 0;
    for (const [, c] of d) added += c;
    out[key] = {
      buckets: mergedBuckets(base.buckets, g, d),
      at: later(base.at, atMs),
      count: base.count + added,
    };
    any = true;
  }
  return any ? out : undefined;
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
    staleResetTpsMs: STALE_TPS_MS,
    floorHalfLifeTtftMs: TTFT_FLOOR_HALF_LIFE_MS,
    floorMinTtft: TTFT_FLOOR_MIN_WEIGHT,
    staleResetTtftMs: STALE_TTFT_MS,
  });
  const ttftBySize = mergeTtftBySize(record.ttftBySize, delta.ttftBySize, atMs, params);
  return {
    v: 1,
    params: params.version,
    avail,
    tps,
    ttft,
    ttftCount,
    tpsCount,
    ...(record.est === undefined ? {} : { est: record.est }),
    ...(ttftBySize === undefined ? {} : { ttftBySize }),
  };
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
 * none (docs/live-speed.md "Output speed"), and when a new sample arrives after a gap past `STALE_TPS_MS` the stale
 * totals are reset (`mergeDelta`) rather than carrying a zombie floor weight forward.
 */
export const STALE_TPS_MS = 86_400_000;

/**
 * How long a route may go without a streamed TTFT sample before its TTFT histogram is considered stale (symmetric with
 * `STALE_TPS_MS`): one day. When a new TTFT sample arrives after a gap past `STALE_TTFT_MS`, `mergeDelta` drops the
 * stale histogram instead of retaining a zombie floor weight; while no new sample has arrived, `expireStaleMetrics`
 * expires stale TTFT/TPS/est at read time only when at least one active peer on the same model and protocol holds fresh
 * data, avoiding collapsing all-stale or single-route models to hardcoded `fixed` defaults.
 */
export const STALE_TTFT_MS = 86_400_000;

/**
 * Minimum effective sample weight required before a previously warm route (`count >= STALE_RESET_MIN_WEIGHT`, e.g.
 * after a > 24 h stale reset drops the old histogram or throughput totals) publishes its own TTFT percentiles or decode
 * speed again: 4 (`TTFT_FLOOR_MIN_WEIGHT + 1` / `TPS_FLOOR_MIN_WEIGHT + 1`). While effective weight is below this
 * threshold, the summary withholds TTFT/TPS so a single outlier sample after idle cannot dictate the route's metrics
 * and the route uses the neutral `start` prior until 4 fresh samples accumulate. Routes with sample gaps <= 24 h stay
 * at weight >= 4 because below-floor decay retains at least 3 samples before adding the new sample.
 */
export const STALE_RESET_MIN_WEIGHT = 4;

/** Floating-point slack for comparing decayed weight against `STALE_RESET_MIN_WEIGHT` (e.g. `(3 / w) * w + 1`). */
const MIN_FRESH_WEIGHT_EPS = 1e-9;

/**
 * Whether `record`'s throughput group stopped receiving samples while the route kept streaming answers (e.g. every
 * streamed answer reasons before its first content): `ttft.at` more than `STALE_TPS_MS` past `tps.at`.
 */
function tpsStaleByStream(record: LongRecord): boolean {
  const sampled = record.tps.at;
  const streamed = record.ttft.at;
  return sampled !== null && streamed !== null && streamed - sampled > STALE_TPS_MS;
}

/** Whether every bucket weight in `buckets` is an exact integer (true while un-decayed after a stale reset). */
function isIntegerBuckets(buckets: readonly (readonly [number, number])[]): boolean {
  for (const [, w] of buckets) if (!Number.isInteger(w)) return false;
  return true;
}

/**
 * Whether `record`'s TTFT histogram is in post-reset warmup (`count >= STALE_RESET_MIN_WEIGHT`, positive total weight
 * below `STALE_RESET_MIN_WEIGHT`, and exact integer bucket weights — true after a `> STALE_TTFT_MS` stale reset drops
 * old buckets and 1–3 fresh samples arrive while below-floor decay holds `weight <= TTFT_FLOOR_MIN_WEIGHT`, false for
 * synthetic `floor = 0` decay).
 */
function ttftWarmingUp(record: LongRecord): boolean {
  if (record.ttftCount < STALE_RESET_MIN_WEIGHT) return false;
  const w = bucketWeight(record.ttft.buckets);
  return w > 0 && w < STALE_RESET_MIN_WEIGHT - MIN_FRESH_WEIGHT_EPS && isIntegerBuckets(record.ttft.buckets);
}

/** Whether `record`'s TPS totals are in post-reset warmup (symmetric with `ttftWarmingUp`). */
function tpsWarmingUp(record: LongRecord): boolean {
  const n = record.tps.n;
  return record.tpsCount >= STALE_RESET_MIN_WEIGHT && n > 0 && n < STALE_RESET_MIN_WEIGHT - MIN_FRESH_WEIGHT_EPS && Number.isInteger(n);
}

/**
 * Last TTFT merge time to tag on the summary when non-TTFT availability updates (`avail.at`, e.g. model checks,
 * buffered calls, failures) have outrun `ttft.at` by more than `STALE_TTFT_MS`. Absent otherwise.
 */
function staleTtftAtOf(record: LongRecord): number | undefined {
  const sampled = record.ttft.at;
  const answered = record.avail.at;
  return sampled !== null && answered !== null && answered - sampled > STALE_TTFT_MS ? sampled : undefined;
}

/**
 * Last throughput merge time to tag on the summary when non-TTFT availability updates (`avail.at`) have outrun `tps.at`
 * by more than `STALE_TPS_MS` (without streamed TTFT already marking `tpsStaleByStream`). Absent otherwise.
 */
function staleTpsAtOf(record: LongRecord): number | undefined {
  const sampled = record.tps.at;
  const answered = record.avail.at;
  return sampled !== null && answered !== null && answered - sampled > STALE_TPS_MS ? sampled : undefined;
}

/**
 * The record as the root pushes it (the transport shape). Each TTFT quantile p (0.5, 0.9, 0.99) from the decayed
 * buckets: `target = p × total`, the first bucket in ascending order whose running sum is at least the target answers
 * its value (`bucketValue`); no buckets: none. `at` is the latest of the groups' last merges, the estimate's among them.
 * A throughput group stale against streamed answers (`tpsStaleByStream`) reads 0 tokens over 0 ms while its cumulative
 * count stays. When non-TTFT availability updates outrun `ttft.at` or `tps.at` past 24 h, the values stay in the
 * summary with `ttftAt` / `tpsAt` tagged; when a stale-reset group has accumulated 1–3 fresh samples, `ttftWarming` /
 * `tpsWarming` is tagged. `expireStaleMetrics` expires tagged metrics only when an active fresh peer exists on the same
 * model and protocol so all-stale and single-route models never collapse to hardcoded `fixed` defaults.
 */
/** Builds optional per-prompt-size TTFT summary entries from `record.ttftBySize`, omitted when absent. */
function ttftBySizeSummaryOf(record: LongRecord): TtftBySizeSummary | undefined {
  const bySize = record.ttftBySize;
  if (bySize === undefined) return undefined;
  const out: Partial<Record<TtftSizeBucket, TtftBucketSummary>> = {};
  let any = false;
  for (const key of TTFT_SIZE_BUCKETS) {
    const b = bySize[key];
    if (b === undefined) continue;
    const staleAt = b.at !== null && record.avail.at !== null && record.avail.at - b.at > STALE_TTFT_MS ? b.at : undefined;
    const w = bucketWeight(b.buckets);
    const warming =
      staleAt === undefined && b.count >= STALE_RESET_MIN_WEIGHT && w > 0 && w < STALE_RESET_MIN_WEIGHT - MIN_FRESH_WEIGHT_EPS && isIntegerBuckets(b.buckets)
        ? (true as const)
        : undefined;
    out[key] = {
      p50: bucketQuantile(b.buckets, 0.5),
      p90: bucketQuantile(b.buckets, 0.9),
      p99: bucketQuantile(b.buckets, 0.99),
      count: b.count,
      ...(staleAt === undefined ? {} : { at: staleAt }),
      ...(warming === undefined ? {} : { warming }),
    };
    any = true;
  }
  return any ? out : undefined;
}

export function summaryOf(record: LongRecord): RecordSummary {
  const figures = streamedText.decayedFigures(record);
  const est = estimateSummary(record);
  const hideTps = tpsStaleByStream(record);
  const ttftAt = staleTtftAtOf(record);
  const tpsAt = hideTps ? undefined : staleTpsAtOf(record);
  const ttftWarming = ttftAt === undefined && ttftWarmingUp(record) ? true : undefined;
  const tpsWarming = !hideTps && tpsAt === undefined && tpsWarmingUp(record) ? true : undefined;
  const ttftBySize = ttftBySizeSummaryOf(record);
  return {
    s: figures.s,
    f: figures.f,
    tokens: hideTps ? 0 : figures.tokens,
    decodeMs: hideTps ? 0 : figures.decodeMs,
    ttftP50: figures.ttftP50,
    ttftP90: figures.ttftP90,
    ttftP99: figures.ttftP99,
    ttftCount: figures.ttftCount,
    tpsCount: figures.tpsCount,
    at: updatedAtOf(record),
    ...(est === undefined ? {} : { est }),
    ...(ttftAt === undefined ? {} : { ttftAt }),
    ...(tpsAt === undefined ? {} : { tpsAt }),
    ...(ttftWarming === undefined ? {} : { ttftWarming }),
    ...(tpsWarming === undefined ? {} : { tpsWarming }),
    ...(ttftBySize === undefined ? {} : { ttftBySize }),
  };
}

/**
 * The record as the formula reads it (`ScoringSummary`): `summaryOf`'s counts, quantiles, time, staleness/warmup tags
 * and estimate from the same figures, and in place of the decode totals the measured decode speed those figures hold
 * (@gray/perf-metrics `streamedText`), none while `tpsStaleByStream`. A new object; nothing of `record` is shared but
 * the estimate's numbers.
 */
export function scoringSummaryOf(record: LongRecord): ScoringSummary {
  const figures = streamedText.decayedFigures(record);
  const est = estimateSummary(record);
  const hideTps = tpsStaleByStream(record);
  const ttftAt = staleTtftAtOf(record);
  const tpsAt = hideTps ? undefined : staleTpsAtOf(record);
  const ttftWarming = ttftAt === undefined && ttftWarmingUp(record) ? true : undefined;
  const tpsWarming = !hideTps && tpsAt === undefined && tpsWarmingUp(record) ? true : undefined;
  const ttftBySize = ttftBySizeSummaryOf(record);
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
    ...(ttftAt === undefined ? {} : { ttftAt }),
    ...(tpsAt === undefined ? {} : { tpsAt }),
    ...(ttftWarming === undefined ? {} : { ttftWarming }),
    ...(tpsWarming === undefined ? {} : { tpsWarming }),
    ...(ttftBySize === undefined ? {} : { ttftBySize }),
    measuredTps: hideTps ? null : figures.decodeTokensPerSecond,
  };
}

/**
 * `summary` as the formula reads it at `nowMs` (docs "Decay", *Read-time decay*, 2026-12-22): its availability counts
 * decayed over the time since its last merge by the factor a merge at `nowMs` would apply (@gray/perf-metrics
 * `decayFactor`, the same half-life and floor), so a failed route that gets no traffic drifts back to the prior by itself.
 * Nothing decayed is stored: the root, the feed and the ranker keep the record as merged, and a caller applies this once,
 * to what the ranker holds (gateway routes.ts `utilityRoutesOf`), followed by `expireStaleMetrics` across the model's
 * population. A time before the last merge decays nothing.
 *
 * The time is the summary's `at`, the latest of its groups' merges. Every latency sample comes with a success, so that is
 * the availability group's own merge; were another group's later, the counts would fade slower, never faster.
 */
export function idleDecayed(summary: ScoringSummary, nowMs: number, params: Pick<RecordParams, "halfLifeAvailMs" | "floorAvail">): ScoringSummary {
  const g = decayFactor(summary.s + summary.f, summary.at, nowMs, params.halfLifeAvailMs, params.floorAvail);
  return g === 1 ? summary : { ...summary, s: summary.s * g, f: summary.f * g };
}

/** Effective last TTFT sample time of `summary` (`ttftAt` when availability outran TTFT, else `at`). */
function ttftObservedAt(summary: ScoringSummary): number | null {
  return summary.ttftAt !== undefined ? summary.ttftAt : summary.at;
}

/** Effective last throughput sample time of `summary` (`tpsAt` when availability outran TPS, else `at`). */
function tpsObservedAt(summary: ScoringSummary): number | null {
  return summary.tpsAt !== undefined ? summary.tpsAt : summary.at;
}

/** Whether `summary`'s TTFT is more than `STALE_TTFT_MS` old at `nowMs`. */
function summaryTtftStaleAt(summary: ScoringSummary, nowMs: number): boolean {
  const at = ttftObservedAt(summary);
  return at !== null && Math.max(0, nowMs - at) > STALE_TTFT_MS;
}

/** Whether `summary`'s throughput is more than `STALE_TPS_MS` old at `nowMs`. */
function summaryTpsStaleAt(summary: ScoringSummary, nowMs: number): boolean {
  const at = tpsObservedAt(summary);
  return at !== null && Math.max(0, nowMs - at) > STALE_TPS_MS;
}

/** Whether `summary`'s buffered estimate is more than `STALE_TTFT_MS` old at `nowMs`. */
function summaryEstStaleAt(summary: ScoringSummary, nowMs: number): boolean {
  return summary.at !== null && Math.max(0, nowMs - summary.at) > STALE_TTFT_MS;
}

interface PeerStart {
  readonly p50: number | null;
  readonly p90: number | null;
  readonly p99: number | null;
  readonly tps: number | null;
}

interface FreshVotes {
  readonly p50: Map<string, number>;
  readonly p90: Map<string, number>;
  readonly p99: Map<string, number>;
  readonly tps: Map<string, number>;
}

/** An operator's best fresh vote (lowest for latency, highest for throughput), matching `utility.ts` `vote`. */
function recordVote(votes: Map<string, number>, operator: string, value: number, lowest: boolean): void {
  const best = votes.get(operator);
  if (best === undefined || (lowest && value < best) || (!lowest && value > best)) votes.set(operator, value);
}

/** Quantile `q` of `votes` sorted best-first, matching `utility.ts` `quantile`. */
function recordQuantile(votes: Map<string, number>, q: number, lowest: boolean): number | null {
  const values = [...votes.values()];
  if (values.length === 0) return null;
  values.sort((a, b) => (lowest ? a - b : b - a));
  return values[Math.min(Math.floor(q * values.length), values.length - 1)]!;
}

/**
 * Expires stale (> 24 h) or post-reset warming TTFT percentiles, measured decode speed and buffered estimates on
 * `routes` and `population` at `nowMs`, strictly gated per metric and per protocol on:
 * 1. At least one closed-circuit peer route in `population` holding fresh, non-warming qualifying own data
 *    (`startValues` voter) for that metric, AND
 * 2. The route's stale/warming value being worse than the fresh peers' effective `start` baseline (slower latency:
 *    `ttft > start / discount`; lower speed: `tps < start * discount`).
 *
 * Stale slow telemetry causes permanent lockout (the route is never drawn and can never refresh), so expiring it back
 * to the active peers' neutral `start` lets it re-enter the draw window. Stale fast telemetry can never lock a route
 * out — it gets drawn, and if the route actually slowed down, the `g = 0` stale reset on the first fresh sample
 * replaces the old histogram immediately — whereas expiring a fast idle route down to a busy slow peer's `start`
 * would falsely reject customer `max_ttft_ms` / `min_tps` constraints and drop its share to 0. All-stale and
 * single-route models have no fresh peers and keep their historical measurements rather than collapsing to `fixed`.
 */
export function expireStaleMetrics(
  routes: readonly UtilityRoute[],
  population: readonly UtilityRoute[],
  nowMs: number,
  rules: Pick<StartRules, "threshold" | "thresholdP99" | "quantile" | "discount">,
  bucketMinSamples: number = DEFAULT_ADAPTIVE_ROUTING.ttftBucketMinSamples,
): { readonly routes: readonly UtilityRoute[]; readonly population: readonly UtilityRoute[] } {
  const votesByProtocol = new Map<string, FreshVotes>();
  // Per-(protocol, sizeBucket) fresh peer votes so each prompt-size TTFT bucket is compared strictly against
  // peers' same bucket (never against overall TTFT, which mixes fast small-prompt latencies with large prompts).
  const bucketVotesByProtocol = new Map<string, Map<TtftSizeBucket, Pick<FreshVotes, "p50" | "p90" | "p99">>>();
  const bucketP99Min = Math.max(bucketMinSamples, rules.thresholdP99);
  for (const route of population) {
    if (route.open || route.summary === null) continue;
    const s = route.summary;
    const ttftFresh = s.ttftWarming !== true && !summaryTtftStaleAt(s, nowMs);
    const tpsFresh = s.tpsWarming !== true && !summaryTpsStaleAt(s, nowMs);
    const hasTtft = ttftFresh && s.ttftCount >= rules.threshold && s.ttftP50 !== null && s.ttftP90 !== null;
    const hasTtftP99 = ttftFresh && s.ttftCount >= rules.thresholdP99 && s.ttftP99 !== null;
    const hasTps = tpsFresh && s.tpsCount >= rules.threshold && s.measuredTps !== null;
    if (hasTtft || hasTtftP99 || hasTps) {
      let entry = votesByProtocol.get(route.protocol);
      if (entry === undefined) {
        entry = { p50: new Map(), p90: new Map(), p99: new Map(), tps: new Map() };
        votesByProtocol.set(route.protocol, entry);
      }
      if (hasTtft) {
        recordVote(entry.p50, route.operator, s.ttftP50, true);
        recordVote(entry.p90, route.operator, s.ttftP90, true);
      }
      if (hasTtftP99) recordVote(entry.p99, route.operator, s.ttftP99, true);
      if (hasTps) recordVote(entry.tps, route.operator, s.measuredTps, false);
    }
    if (s.ttftBySize !== undefined) {
      for (const sizeKey of TTFT_SIZE_BUCKETS) {
        const b = s.ttftBySize[sizeKey];
        if (b === undefined) continue;
        const bAt = b.at !== undefined ? b.at : s.at;
        const bFresh = b.warming !== true && !(bAt !== null && Math.max(0, nowMs - bAt) > STALE_TTFT_MS);
        const hasBHead = bFresh && b.count >= bucketMinSamples && b.p50 !== null && b.p90 !== null;
        const hasBP99 = bFresh && b.count >= bucketP99Min && b.p99 !== null;
        if (!hasBHead && !hasBP99) continue;
        let protoMap = bucketVotesByProtocol.get(route.protocol);
        if (protoMap === undefined) {
          protoMap = new Map();
          bucketVotesByProtocol.set(route.protocol, protoMap);
        }
        let bv = protoMap.get(sizeKey);
        if (bv === undefined) {
          bv = { p50: new Map(), p90: new Map(), p99: new Map() };
          protoMap.set(sizeKey, bv);
        }
        if (hasBHead) {
          recordVote(bv.p50, route.operator, b.p50, true);
          recordVote(bv.p90, route.operator, b.p90, true);
        }
        if (hasBP99) recordVote(bv.p99, route.operator, b.p99, true);
      }
    }
  }
  if (votesByProtocol.size === 0 && bucketVotesByProtocol.size === 0) return { routes, population };

  const startByProtocol = new Map<string, PeerStart>();
  for (const [protocol, v] of votesByProtocol) {
    const rawP50 = recordQuantile(v.p50, rules.quantile, true);
    const rawP90 = recordQuantile(v.p90, rules.quantile, true);
    const rawP99 = recordQuantile(v.p99, rules.quantile, true);
    const rawTps = recordQuantile(v.tps, rules.quantile, false);
    const hasHead = rawP50 !== null && rawP90 !== null;
    startByProtocol.set(protocol, {
      p50: hasHead ? rawP50 / rules.discount : null,
      p90: hasHead ? rawP90 / rules.discount : null,
      p99: rawP99 !== null ? rawP99 / rules.discount : null,
      tps: rawTps !== null ? rawTps * rules.discount : null,
    });
  }

  const bucketStartByProtocol = new Map<string, Map<TtftSizeBucket, PeerStart>>();
  for (const [protocol, protoMap] of bucketVotesByProtocol) {
    const out = new Map<TtftSizeBucket, PeerStart>();
    for (const [sizeKey, bv] of protoMap) {
      const rawP50 = recordQuantile(bv.p50, rules.quantile, true);
      const rawP90 = recordQuantile(bv.p90, rules.quantile, true);
      const rawP99 = recordQuantile(bv.p99, rules.quantile, true);
      const hasHead = rawP50 !== null && rawP90 !== null;
      out.set(sizeKey, {
        p50: hasHead ? rawP50 / rules.discount : null,
        p90: hasHead ? rawP90 / rules.discount : null,
        p99: rawP99 !== null ? rawP99 / rules.discount : null,
        tps: null,
      });
    }
    bucketStartByProtocol.set(protocol, out);
  }

  const headWorse = (p50: number | null, p90: number | null, peers: PeerStart): boolean =>
    peers.p50 !== null && peers.p90 !== null && ((p50 !== null && p50 > peers.p50) || (p90 !== null && p90 > peers.p90));
  const tailWorse = (p99: number | null, peers: PeerStart): boolean => peers.p99 !== null && p99 !== null && p99 > peers.p99;
  const tpsWorse = (tps: number | null, peers: PeerStart): boolean => peers.tps !== null && tps !== null && tps < peers.tps;

  const expireRoute = (route: UtilityRoute): UtilityRoute => {
    const s = route.summary;
    if (s === null) return route;
    const peers = startByProtocol.get(route.protocol);
    const bucketPeersMap = bucketStartByProtocol.get(route.protocol);
    if (peers === undefined && bucketPeersMap === undefined) return route;
    const staleTtft = s.ttftWarming === true || summaryTtftStaleAt(s, nowMs);
    const staleTps = s.tpsWarming === true || summaryTpsStaleAt(s, nowMs);
    const staleEst = s.est !== undefined && summaryEstStaleAt(s, nowMs);
    const dropTtftHead = peers !== undefined && staleTtft && headWorse(s.ttftP50, s.ttftP90, peers);
    const dropTtftP99 = peers !== undefined && staleTtft && tailWorse(s.ttftP99, peers);
    const dropTps = peers !== undefined && staleTps && tpsWorse(s.measuredTps, peers);
    const dropEstTtftHead = peers !== undefined && staleEst && headWorse(s.est!.ttftP50Ms, s.est!.ttftP90Ms, peers);
    const dropEstTtftP99 = peers !== undefined && staleEst && tailWorse(s.est!.ttftP99Ms, peers);
    const dropEstTps = peers !== undefined && staleEst && tpsWorse(s.est!.tps, peers);

    let nextBySize = s.ttftBySize;
    let bySizeChanged = false;
    if (s.ttftBySize !== undefined && bucketPeersMap !== undefined) {
      const updated: Partial<Record<TtftSizeBucket, TtftBucketSummary>> = {};
      for (const sizeKey of TTFT_SIZE_BUCKETS) {
        const b = s.ttftBySize[sizeKey];
        if (b === undefined) continue;
        const bucketPeers = bucketPeersMap.get(sizeKey);
        const bAt = b.at !== undefined ? b.at : s.at;
        const bStale = b.warming === true || (bAt !== null && Math.max(0, nowMs - bAt) > STALE_TTFT_MS);
        const dropBHead = bucketPeers !== undefined && bStale && headWorse(b.p50, b.p90, bucketPeers);
        const dropBP99 = bucketPeers !== undefined && bStale && tailWorse(b.p99, bucketPeers);
        if (dropBHead || dropBP99) {
          bySizeChanged = true;
          updated[sizeKey] = {
            ...b,
            ...(dropBHead ? { p50: null, p90: null } : {}),
            ...(dropBP99 ? { p99: null } : {}),
          };
        } else {
          updated[sizeKey] = b;
        }
      }
      if (bySizeChanged) nextBySize = updated;
    }

    if (!dropTtftHead && !dropTtftP99 && !dropTps && !dropEstTtftHead && !dropEstTtftP99 && !dropEstTps && !bySizeChanged) return route;

    let nextEst = s.est;
    if (dropEstTtftHead || dropEstTtftP99 || dropEstTps) {
      const e = s.est!;
      const ttftP50Ms = dropEstTtftHead ? null : e.ttftP50Ms;
      const ttftP90Ms = dropEstTtftHead ? null : e.ttftP90Ms;
      const ttftP99Ms = dropEstTtftP99 ? null : e.ttftP99Ms;
      const tps = dropEstTps ? null : e.tps;
      if (ttftP50Ms === null && ttftP90Ms === null && ttftP99Ms === null && tps === null) {
        nextEst = undefined;
      } else {
        // When clearing a published head while keeping another figure, drop ttftState so the estimate remains valid stateless.
        const keepState = !dropEstTtftHead && e.ttftState !== undefined;
        nextEst = { n: e.n, rev: e.rev, ...(keepState ? { ttftState: e.ttftState } : {}), ttftP50Ms, ttftP90Ms, ttftP99Ms, tps };
      }
    }

    const base = nextEst === undefined && s.est !== undefined ? (({ est: _est, ...rest }) => rest)(s) : s;
    const summary: ScoringSummary = {
      ...base,
      ...(dropTtftHead ? { ttftP50: null, ttftP90: null } : {}),
      ...(dropTtftP99 ? { ttftP99: null } : {}),
      ...(dropTps ? { measuredTps: null } : {}),
      ...(nextEst !== undefined && nextEst !== s.est ? { est: nextEst } : {}),
      ...(bySizeChanged ? { ttftBySize: nextBySize } : {}),
    };
    return { ...route, summary };
  };

  return { routes: routes.map(expireRoute), population: population.map(expireRoute) };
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
  const ttftBySize = value.ttftBySize === undefined ? null : ttftBySizeFromJson(value.ttftBySize);
  return {
    v: 1,
    params: value.params,
    avail: { s: avail.s, f: avail.f, at: avail.at },
    tps: { tokens: tps.tokens, decodeMs: tps.decodeMs, n: tps.n, at: tps.at },
    ttft: { buckets, at: ttft.at },
    ttftCount: value.ttftCount,
    tpsCount: value.tpsCount,
    ...(est === null ? {} : { est }),
    ...(ttftBySize === null ? {} : { ttftBySize }),
  };
}

function ttftBySizeFromJson(value: unknown): TtftBySizeRecord | null {
  if (!isObject(value)) return null;
  const out: Partial<Record<TtftSizeBucket, TtftBucketRecord>> = {};
  let any = false;
  for (const key of TTFT_SIZE_BUCKETS) {
    const raw = value[key];
    if (raw === undefined) continue;
    if (!isObject(raw) || !Array.isArray(raw.buckets) || !isTime(raw.at) || !isCount(raw.count)) return null;
    const buckets: (readonly [number, number])[] = [];
    for (const entry of raw.buckets as unknown[]) {
      if (!Array.isArray(entry) || entry.length !== 2) return null;
      const [bucket, weight] = entry as unknown[];
      if (typeof bucket !== "number" || !Number.isInteger(bucket) || bucket < ZERO_BUCKET || bucket > INT32_MAX) return null;
      if (typeof weight !== "number" || !Number.isFinite(weight) || weight <= 0) return null;
      const last = buckets[buckets.length - 1];
      if (last !== undefined && bucket <= last[0]) return null;
      buckets.push([bucket, weight]);
    }
    out[key] = { buckets, at: raw.at, count: raw.count };
    any = true;
  }
  return any ? out : null;
}

/** Validates and copies a summary's `ttftBySize` member by member; returns `{}` when absent or invalid. */
export function ttftBySizeSummaryValid(value: unknown): value is TtftBySizeSummary {
  if (!isObject(value)) return false;
  const ms = (v: unknown) => v === null || (typeof v === "number" && Number.isFinite(v) && v >= 0);
  for (const key of Object.keys(value)) {
    if (!(TTFT_SIZE_BUCKETS as readonly string[]).includes(key)) return false;
    const raw = value[key];
    if (!isObject(raw)) return false;
    if (!ms(raw.p50) || !ms(raw.p90) || !ms(raw.p99) || !isCount(raw.count)) return false;
    if (raw.at !== undefined && !isCount(raw.at)) return false;
    if (raw.warming !== undefined && raw.warming !== true) return false;
  }
  return true;
}

/** Copies a valid `ttftBySize` summary cleanly, returning `{}` when absent or invalid. */
export function ttftBySizeSummaryCopy(value: unknown): { readonly ttftBySize?: TtftBySizeSummary } {
  if (!ttftBySizeSummaryValid(value)) return {};
  const out: Partial<Record<TtftSizeBucket, TtftBucketSummary>> = {};
  let any = false;
  for (const key of TTFT_SIZE_BUCKETS) {
    const b = value[key];
    if (b === undefined) continue;
    out[key] = Object.freeze({
      p50: b.p50,
      p90: b.p90,
      p99: b.p99,
      count: b.count,
      ...(b.at === undefined ? {} : { at: b.at }),
      ...(b.warming === true ? { warming: true as const } : {}),
    });
    any = true;
  }
  return any ? { ttftBySize: Object.freeze(out) } : {};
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
