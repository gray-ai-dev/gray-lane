/**
 * The routing estimate on a buffered text call (r29, docs/live-speed.md "The estimate on the record"): the route's
 * estimated TTFT p50 and output rate as routing had them when the request was ranked, quantized once as the call
 * records them (`recordedEstimate`), added up in whole numbers with a count each (`bufferedEstimates`: ms, and tenths
 * of tok/s), their means rounded once after pooling; and the figure a page shows of a metric, measured or estimated
 * (`selectFigure`). Whole numbers only, so sums regroup exactly over routes, slots and hours, in SQL as here.
 */
import type { DecodeTokensPerSecond } from "./facts.ts";
import { periodFigures } from "./period.ts";
import type { Hour, Period, Points } from "./types.ts";

/** An estimate as a call records it: TTFT p50 in whole ms (at least 1), the rate in tok/s to one decimal (at least 0.1); each absent where routing had none. */
export interface RecordedEstimate {
  readonly ttftP50Ms?: number;
  readonly outputTps?: number;
}

const positive = (v: number | null): v is number => v !== null && Number.isFinite(v) && v > 0;

/**
 * A positive finite `v` rounded half up to `digits` decimals as its shortest decimal form reads (`String(v)`, the form
 * a feed writes and a number format rounds): 2.55 is 2.6, 3.3499999999999996 is 3.3, 0.25 is 0.3. A value so large or
 * small that its shortest form has an exponent is rounded on its value; no figure a record takes is one.
 */
function roundDecimal(v: number, digits: number): number {
  const text = String(v);
  if (!/^\d+(\.\d+)?$/.test(text)) return Number(v.toFixed(digits));
  const [whole, fraction = ""] = text.split(".") as [string, string?];
  const kept = BigInt(whole + fraction.slice(0, digits).padEnd(digits, "0"));
  const up = fraction.length > digits && fraction.charCodeAt(digits) >= 53; // the next digit is 5 or more
  return Number(kept + (up ? 1n : 0n)) / 10 ** digits;
}

/**
 * The estimate a call records of routing's figures (unrounded, null where it has none): the TTFT rounded half up to a
 * whole millisecond and the rate to one decimal, each no lower than its least step, so a figure routing had never
 * records as none. A figure that is no positive finite number is none. Rounded as the figure's decimal reads
 * (`roundDecimal`), never on its binary value: `3.3499999999999996 × 10` is exactly 33.5 in binary and would round to
 * 3.4, a tenth above the figure, and 2.55 is stored just under its half step and would round to 2.5, a tenth under
 * what a page's number format shows for it (reviews r2 and final).
 */
export function recordedEstimate(ttftP50Ms: number | null, tps: number | null): RecordedEstimate {
  return {
    ...(positive(ttftP50Ms) ? { ttftP50Ms: Math.max(1, roundDecimal(ttftP50Ms, 0)) } : {}),
    ...(positive(tps) ? { outputTps: Math.max(0.1, roundDecimal(tps, 1)) } : {}),
  };
}

/**
 * Buffered calls' recorded estimates added up: the TTFTs in ms and the rates in tenths of tok/s, each with its calls.
 * BigInts, so pooled sums stay exact however large they grow, through the division (review r1 finding 7).
 */
export interface EstimateSums {
  readonly kind: "bufferedText";
  readonly ttftMs: bigint;
  readonly ttftN: bigint;
  readonly tpsTenths: bigint;
  readonly tpsN: bigint;
}

/** A mean of recorded estimates (null without one) and the calls behind it. */
export interface EstimateFigure {
  readonly value: number | null;
  readonly samples: number;
}

export interface EstimateFigures {
  readonly ttftP50Ms: EstimateFigure;
  readonly outputTps: EstimateFigure;
}

/** `ms` if it is a recorded TTFT, else a RangeError. */
function recordedTtft(ms: number): number {
  if (!(Number.isSafeInteger(ms) && ms >= 1)) throw new RangeError(`a recorded TTFT is a whole number of ms of at least 1: ${ms}`);
  return ms;
}

/** `tps` in tenths if it is a recorded rate, else a RangeError. */
function recordedTenths(tps: number): number {
  const tenths = Math.round(tps * 10);
  if (!(Number.isSafeInteger(tenths) && tenths >= 1 && tenths / 10 === tps)) throw new RangeError(`a recorded rate is a number of tok/s to one decimal of at least 0.1: ${tps}`);
  return tenths;
}

/**
 * `sum / n` rounded half up to a whole number (n > 0, both at least 0), in BigInts: exact, no fraction and no rounding of
 * a double in between; the mean, no larger than the largest figure added, as a number.
 */
const roundedMean = (sum: bigint, n: bigint): number => Number((2n * sum + n) / (2n * n));

function estimateFigures(sums: EstimateSums): EstimateFigures {
  return {
    ttftP50Ms: { value: sums.ttftN > 0n ? roundedMean(sums.ttftMs, sums.ttftN) : null, samples: Number(sums.ttftN) },
    outputTps: { value: sums.tpsN > 0n ? roundedMean(sums.tpsTenths, sums.tpsN) / 10 : null, samples: Number(sums.tpsN) },
  };
}

const emptyEstimates = (): EstimateSums => ({ kind: "bufferedText", ttftMs: 0n, ttftN: 0n, tpsTenths: 0n, tpsN: 0n });

const plusEstimates = (earlier: EstimateSums, later: EstimateSums): EstimateSums => ({
  kind: "bufferedText",
  ttftMs: earlier.ttftMs + later.ttftMs,
  ttftN: earlier.ttftN + later.ttftN,
  tpsTenths: earlier.tpsTenths + later.tpsTenths,
  tpsN: earlier.tpsN + later.tpsN,
});

/**
 * The recorded estimates of buffered calls: a timed success (one that counts in buffered text's `calls`) adds each
 * figure it carries, anything else nothing (the very sums back). `plus` adds disjoint sums, `period` folds whole hours
 * as the series do (period.ts), and the figures are each mean over its own calls, rounded once: whole ms, one decimal.
 * A figure not recorded at capture's precision (`recordedEstimate`) is a RangeError.
 */
export const bufferedEstimates = Object.freeze({
  kind: "bufferedText" as const,
  empty: emptyEstimates,
  add(sums: EstimateSums, point: Points["bufferedText"]): EstimateSums {
    if (sums.kind !== "bufferedText" || point.kind !== "bufferedText") throw new RangeError(`estimates of ${String(point.kind)} in the bufferedText series`);
    const estimate = point.outcome === "success" ? point.measure?.estimate : undefined;
    if (estimate === undefined || (estimate.ttftP50Ms === undefined && estimate.outputTps === undefined)) return sums;
    const ttft = estimate.ttftP50Ms === undefined ? null : BigInt(recordedTtft(estimate.ttftP50Ms));
    const tenths = estimate.outputTps === undefined ? null : BigInt(recordedTenths(estimate.outputTps));
    return {
      kind: "bufferedText",
      ttftMs: sums.ttftMs + (ttft ?? 0n),
      ttftN: sums.ttftN + (ttft === null ? 0n : 1n),
      tpsTenths: sums.tpsTenths + (tenths ?? 0n),
      tpsN: sums.tpsN + (tenths === null ? 0n : 1n),
    };
  },
  plus: plusEstimates,
  figures: estimateFigures,
  period: (hours: readonly Hour<"bufferedText", EstimateSums>[], asOfMs: number, span: Period): EstimateFigures =>
    periodFigures({ kind: "bufferedText", empty: emptyEstimates, plus: plusEstimates, figures: estimateFigures }, hours, asOfMs, span),
});

/** Where a shown figure comes from. */
export type FigureSource = "measured" | "estimated";

/**
 * A figure a page shows with where it came from: the measured one (of type `V`: a fact type where the metric has one),
 * a mean of recorded estimates (a plain number), or none (with the measured samples). The value and its source are one
 * branch, so a source never stands beside another branch's value.
 */
export type SelectedFigure<V extends number> =
  | { readonly value: V; readonly samples: number; readonly source: "measured" }
  | { readonly value: number; readonly samples: number; readonly source: "estimated" }
  | { readonly value: null; readonly samples: number; readonly source: null };

/**
 * The one rule both selections follow: the measured figure where its own samples reach `minSamples` (and at least one),
 * else the recorded estimate where the calls that carry it reach it, else a gap with the measured count. The value comes
 * from the argument it was chosen from.
 */
function choose<V extends number>(measured: { readonly value: V | null; readonly samples: number }, estimated: EstimateFigure, minSamples: number): SelectedFigure<V> {
  const reaches = (samples: number): boolean => samples > 0 && samples >= minSamples;
  if (measured.value !== null && reaches(measured.samples)) return { value: measured.value, samples: measured.samples, source: "measured" };
  if (estimated.value !== null && reaches(estimated.samples)) return { value: estimated.value, samples: estimated.samples, source: "estimated" };
  return { value: null, samples: measured.samples, source: null };
}

/**
 * The figure a page shows of one metric (TTFT or output rate) over pooled sums: the measured one where its own samples
 * reach `minSamples`, else the recorded estimate where the buffered calls that carry it reach it, else a gap with the
 * measured count. Each metric is chosen on its own. An output rate is chosen by `selectSpeed`, which keeps its source
 * in its type.
 */
export function selectFigure(measured: EstimateFigure, estimated: EstimateFigure, minSamples: number): SelectedFigure<number> {
  return choose(measured, estimated, minSamples);
}

/** A route's measured decode speed (a `streamedText` figure, at the precision shown or not) and the samples behind it. */
export interface MeasuredSpeed {
  readonly value: DecodeTokensPerSecond | null;
  readonly samples: number;
}

/**
 * An output rate as a page shows it, with where it came from: the measured decode speed, a mean of recorded estimates,
 * or none (with the measured samples). Only the measured branch holds a `DecodeTokensPerSecond`.
 */
export type SelectedSpeed = SelectedFigure<DecodeTokensPerSecond>;

/**
 * `selectFigure` for the output rate, its source kept in the type: the measured speed where its own samples reach
 * `minSamples`, else the recorded estimate where the calls that carry it reach it, else none with the measured count.
 * The value comes from the argument it was chosen from, so a measured answer is the measured speed itself. Chosen apart
 * from the TTFT: the TTFT's samples never make a speed shown.
 */
export function selectSpeed(measured: MeasuredSpeed, estimated: EstimateFigure, minSamples: number): SelectedSpeed {
  return choose(measured, estimated, minSamples);
}
