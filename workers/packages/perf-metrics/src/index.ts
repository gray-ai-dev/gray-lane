/**
 * @gray/perf-metrics: the performance figures of a route from its observations (docs/utility-routing.md "The long
 * record"). A leaf package: numbers and caller-supplied times in, figures out; no I/O, no clock, no dependency. The
 * caller owns transport, storage, protocol detection, billing, routing policy and scheduling.
 *
 * A series (`Series`) adds observations into plain sums, adds disjoint sums, reads figures from them, folds whole hours
 * into a fixed period (`period`, `hourStartMs`), and merges plain increments into a history that decays by group with
 * a floor. Streamed text (`streamedText`) is the long record's arithmetic; the measured-duration series
 * (`bufferedText`, ...) and the outcome counts of the categories whose durations keep none (`outcomes`) are library
 * only: nothing in production feeds them yet.
 *
 * The buffered estimate (`estimateWindow`) fits a route's TTFT percentiles and decode rate to its latest buffered points
 * by quantile regression and says which figures the data support (r26, docs/utility-routing.md "The buffered estimate").
 * A buffered call records that estimate as routing had it (`recordedEstimate`), and its hours add it up in whole numbers
 * (`bufferedEstimates`); a page shows a metric measured or estimated by one rule (`selectFigure`, r29), and an output
 * rate by the same rule with its source (`selectSpeed`).
 *
 * Subpaths: `./estimates`, `./facts`, `./buffered`, `./period`, `./types`, `./text-data` and `./display` are pure
 * (routing's scoring and the Console's performance figures read them). `./text` is the streamed-text aggregation, whose
 * figures hold the measured decode speed: only the aggregating readers import it, by name, and this root does not pass
 * it on. `./mint` and `./decode-totals` make fact values, for the producers scripts/import-boundaries.config.mjs names.
 */
export type { BufferedTextFigures, Category, CountedOutcome, DecayRule, DurationFigure, Hour, PerformancePoint, Period, Points, Series } from "./types.ts";
export { bucketQuantile, bucketValue, bucketWeight, decayFactor, decayFactorBelowFloor, later, mergedBuckets, ttftBucket, withBucket, type Buckets } from "./statistics.ts";
export { hourStartMs } from "./period.ts";
export { countOutcome, textSumsEmpty, type TextDecay, type TextFigures, type TextHistory, type TextSums } from "./text-data.ts";
export { shownDecodeRate } from "./display.ts";
export { audio, bufferedText, embeddings, image, rerank, video, type DurationHistory, type DurationSums, type OutcomeHistory, type OutcomeSums } from "./latency.ts";
export { availabilityOutcome, outcomes, type OutcomeCategory, type OutcomeCounts, type OutcomeCountHistory, type OutcomeFigures, type OutcomeSeries } from "./outcomes.ts";
export { bufferedEstimates, recordedEstimate, selectFigure, selectSpeed, type EstimateFigure, type EstimateFigures, type EstimateSums, type FigureSource, type MeasuredSpeed, type RecordedEstimate, type SelectedFigure, type SelectedSpeed } from "./estimates.ts";
export { BUFFERED, TTFT_STATES, estimateWindow, isBufferedPoint, type BufferedFigures, type BufferedParams, type BufferedPoint } from "./buffered.ts";
export type { AttemptTtftMs, DecodeTokensPerSecond, RequestTtftMs } from "./facts.ts";
export { attemptTtftHolds, ttftMsHolds } from "./fact-rules.ts";
