/**
 * The buffered window estimate: a route's TTFT percentiles and decode rate from the total times of its latest buffered
 * text answers. The caller keeps the latest `BUFFERED.window` points and refits them whole; nothing here keeps state,
 * so a restored window gives the same figures to the bit.
 *
 * Model: `Y ≈ a + b·E + d·o` with `E = u + κ·c` (effective input), `Y = max(y, o × 1000 / R)` and the bounds `a ≥ 0`,
 * `b ≥ 0`, `d ≥ dMin = 1000 / R`; every output token is in the decode term. Each percentile τ is the weighted pinball
 * (linear quantile) fit of the window, an exact optimum of a small linear programme with a checked dual certificate
 * (`fitQuantile`), read at the window's weighted mean input with output 0: a prediction at the route's typical input,
 * not a percentile of its requests. Where the optimum is not unique (an edge or face of equal loss) the fit is the
 * vertex the walk reaches; the walk is deterministic, so the same window gives it again. `estimateWindow` decides which
 * figures the data support. Pure: no I/O, no clock.
 */
import { isTime } from "./period.ts";

/** One buffered success: its time (Unix ms), uncached input, cache-read input and output tokens, its latency in ms. */
export type BufferedPoint = readonly [atMs: number, u: number, c: number, o: number, yMs: number];

/** The record parameters a fit takes: the TTFT half-life in ms, the total-weight floor, the rate cap in tokens a second. */
export interface BufferedParams {
  readonly halfLifeTtftMs: number;
  readonly floorTtft: number;
  readonly maxRateTps: number;
}

/** The states of a window's p50/p90 pair, as `BufferedFigures.ttftState` says them: the one list its readers check against. */
export const TTFT_STATES = ["published", "too_few", "cannot_separate"] as const;

/**
 * What a window supports. `ttftState` describes the p50/p90 pair: `too_few` (under `publishMin` points or `effectiveMin`
 * effective ones), `cannot_separate` (enough points, no reliable pair) or `published`. `ttftP99Ms` is null unless the
 * pair is published and the tail is supported; `tps` is null unless the median slope is.
 */
export interface BufferedFigures {
  readonly ttftState: (typeof TTFT_STATES)[number];
  readonly ttftP50Ms: number | null;
  readonly ttftP90Ms: number | null;
  readonly ttftP99Ms: number | null;
  readonly tps: number | null;
}

/**
 * The window estimate's constants; the thresholds are provisional (r26 replay). The window and the points for any
 * figure; the effective points (`(Σw)² / Σw²`) for any figure and for the tail; the quantiles and the least spread in
 * tokens of the output; the largest correlation of input and output; the largest share of the rate cap a published
 * rate may be; the output quantile and the largest share of the p50 its decode time may be (the anchor); the least p50
 * in ms; the steps a percentile's fit may take; the cache-read weight κ; the largest token count and latency a point
 * may carry.
 *
 * The steps bound a refit's work: every pivot of the walk and every pass of its certificate is one, and each is one
 * pass over the at most `window` rows (a pivot's line search also sorts its breakpoints' steps). A refit fits at most
 * three percentiles, so at most `3 × pivots` steps; a percentile whose fit runs out of them is withheld.
 */
export const BUFFERED = Object.freeze({
  window: 500,
  publishMin: 200,
  effectiveMin: 50,
  tailEffectiveMin: 200,
  spreadLow: 0.1,
  spreadHigh: 0.9,
  outputSpreadMin: 32,
  corrMax: 0.95,
  rateShareMax: 0.99,
  anchorQuantile: 0.15,
  anchorRatioMax: 0.5,
  ttftMinMs: 1,
  pivots: 64,
  cacheWeight: 0.25,
  maxTokens: 10_000_000,
  maxLatencyMs: 86_400_000,
} as const);

/**
 * Whether `value` is a point a window takes: a five-element array of a time (`isTime`), `u`, `c` and `o` whole numbers
 * from 0 to `maxTokens` with `o ≥ 1`, and a whole latency from 1 to `maxLatencyMs`.
 */
export function isBufferedPoint(value: unknown): value is BufferedPoint {
  if (!Array.isArray(value) || value.length !== 5) return false;
  const [at, u, c, o, y] = value as readonly unknown[];
  return typeof at === "number" && isTime(at) && count(u, BUFFERED.maxTokens) && count(c, BUFFERED.maxTokens) && count(o, BUFFERED.maxTokens) && o >= 1 && count(y, BUFFERED.maxLatencyMs) && y >= 1;
}

/** Whether `x` is a safe whole number from 0 to `max`. */
function count(x: unknown, max: number): x is number {
  return typeof x === "number" && Number.isSafeInteger(x) && x >= 0 && x <= max;
}

const WITHHELD = { ttftP50Ms: null, ttftP90Ms: null, ttftP99Ms: null } as const;

/**
 * The figures of `points` (oldest first, at most `window`) under `params`. Weights `2^(−(t − tᵢ)/H)` from the newest
 * stamp, the half-life stretched when they sum under `min(m, floorTtft)` (`weightsOf`). Then, in this order:
 *
 * 1. `m < publishMin` or `nEff < effectiveMin`: `too_few`, nothing.
 * 2. `Q90(o) − Q10(o) < outputSpreadMin` (weighted), or `|corr(E, o)| > corrMax` (0 for a constant input, which also
 *    holds `b = 0`): `cannot_separate`, nothing.
 * 3. The median fit uncertified or `d₅₀ < dMin / rateShareMax`: `cannot_separate`, nothing. Else `tps = 1000 / d₅₀`.
 * 4. The head, `T50 = a₅₀ + b₅₀·Ē`: `T50 ≥ ttftMinMs`, `d₅₀ × Q15(o) ≤ anchorRatioMax × T50` and a certified
 *    `T90 ≥ T50`; else `cannot_separate` with the rate.
 * 5. The tail: `m = window`, `nEff ≥ tailEffectiveMin` and a certified `T99 ≥ T90`; else `ttftP99Ms` null.
 *
 * A reading under the one below it by no more than its tolerance is snapped up to it. Nothing throws on data; a
 * RangeError for a point `isBufferedPoint` refuses, stamps that go back, more than `window` points, a half-life or rate
 * cap that is not finite and positive, or a floor that is not finite and at least 0.
 */
export function estimateWindow(points: readonly BufferedPoint[], params: BufferedParams): BufferedFigures {
  const { halfLifeTtftMs, floorTtft, maxRateTps } = params;
  if (!(Number.isFinite(halfLifeTtftMs) && halfLifeTtftMs > 0)) throw new RangeError(`a TTFT half-life is finite and positive: ${halfLifeTtftMs}`);
  if (!(Number.isFinite(floorTtft) && floorTtft >= 0)) throw new RangeError(`a TTFT floor is finite and at least 0: ${floorTtft}`);
  if (!(Number.isFinite(maxRateTps) && maxRateTps > 0)) throw new RangeError(`a rate cap is finite and positive: ${maxRateTps}`);
  if (points.length > BUFFERED.window) throw new RangeError(`a window holds at most ${BUFFERED.window} points: ${points.length}`);
  for (let k = 0; k < points.length; k++) {
    const point = points[k];
    if (!isBufferedPoint(point)) throw new RangeError(`a buffered point is a time and four whole numbers, o and y at least 1: point ${k}`);
    if (k > 0 && point[0] < points[k - 1]![0]) throw new RangeError(`a window's stamps do not go back: ${points[k - 1]![0]}, then ${point[0]}`);
  }
  const m = points.length;
  if (m < BUFFERED.publishMin) return { ttftState: "too_few", ...WITHHELD, tps: null };
  const w = weightsOf(points, halfLifeTtftMs, floorTtft);
  let sw = 0;
  let sw2 = 0;
  for (let k = 0; k < m; k++) {
    sw += w[k]!;
    sw2 += w[k]! * w[k]!;
  }
  const nEff = (sw * sw) / sw2;
  if (!(nEff >= BUFFERED.effectiveMin)) return { ttftState: "too_few", ...WITHHELD, tps: null };
  const withheld: BufferedFigures = { ttftState: "cannot_separate", ...WITHHELD, tps: null };

  const dMin = 1000 / maxRateTps;
  const e = new Float64Array(m);
  const o = new Float64Array(m);
  for (let k = 0; k < m; k++) {
    const [, u, c, out] = points[k]!;
    e[k] = u + BUFFERED.cacheWeight * c;
    o[k] = out;
  }
  const byOutput = Int32Array.from({ length: m }, (_, k) => k).sort((p, q) => o[p]! - o[q]! || p - q);
  const outputQuantile = (p: number) => weightedQuantile(o, w, byOutput, sw, p);
  if (!(outputQuantile(BUFFERED.spreadHigh) - outputQuantile(BUFFERED.spreadLow) >= BUFFERED.outputSpreadMin)) return withheld;

  let se = 0;
  let so = 0;
  for (let k = 0; k < m; k++) {
    se += w[k]! * e[k]!;
    so += w[k]! * o[k]!;
  }
  const eMean = se / sw;
  const oMean = so / sw;
  let first = -1;
  let constant = true;
  for (let k = 0; k < m && constant; k++) {
    if (!(w[k]! > 0)) continue;
    if (first < 0) first = k;
    else constant = e[k] === e[first];
  }
  if (!constant) {
    let vee = 0;
    let voo = 0;
    let veo = 0;
    for (let k = 0; k < m; k++) {
      const de = e[k]! - eMean;
      const dout = o[k]! - oMean;
      vee += w[k]! * de * de;
      voo += w[k]! * dout * dout;
      veo += w[k]! * de * dout;
    }
    if (!(Math.abs(veo / Math.sqrt(vee * voo)) <= BUFFERED.corrMax)) return withheld;
  }

  const rows: FitRow[] = [];
  for (let k = 0; k < m; k++) {
    if (w[k]! > 0) rows.push([e[k]!, o[k]!, Math.max(points[k]![4], (o[k]! * 1000) / maxRateTps), w[k]!]);
  }
  const problem = problemOf(rows, dMin);
  const median = walk(problem, 0.5, BUFFERED.pivots);
  if (!median.ok || !(median.d >= dMin / BUFFERED.rateShareMax)) return withheld;
  const tps = 1000 / median.d;
  const p50 = median.a + median.b * eMean;
  if (!(p50 >= BUFFERED.ttftMinMs) || !(median.d * outputQuantile(BUFFERED.anchorQuantile) <= BUFFERED.anchorRatioMax * p50)) return { ...withheld, tps };
  const p90 = readingAbove(walk(problem, 0.9, BUFFERED.pivots), eMean, p50);
  if (p90 === null) return { ...withheld, tps };
  const tail = m === BUFFERED.window && nEff >= BUFFERED.tailEffectiveMin;
  const p99 = tail ? readingAbove(walk(problem, 0.99, BUFFERED.pivots), eMean, p90) : null;
  return { ttftState: "published", ttftP50Ms: p50, ttftP90Ms: p90, ttftP99Ms: p99, tps };
}

/** `fit`'s reading at `eMean` when it is certified, finite and at least `below`, snapped up to `below` within its tolerance; else null. */
function readingAbove(fit: QuantileFit, eMean: number, below: number): number | null {
  if (!fit.ok) return null;
  const t = fit.a + fit.b * eMean;
  if (!Number.isFinite(t)) return null;
  if (t >= below) return t;
  return below - t <= tolerance(below, t) ? below : null;
}

/** Bisections of the floor's stretch. */
const FLOOR_STEPS = 60;

/**
 * The weights of `points`, whose stamps ascend: `2^(−s·(t − tᵢ)/H)` from the newest stamp `t`, with `s = 1` unless they
 * sum under `F = min(m, floor)`; then the largest `s` in [0, 1] whose weights still sum to at least F, by `FLOOR_STEPS`
 * bisections (the half-life stretched to `H / s`). A floor of at least m gives every point weight 1 (`s = 0`). The newest
 * point weighs 1; a weight can underflow to 0.
 */
function weightsOf(points: readonly BufferedPoint[], halfLifeMs: number, floor: number): Float64Array {
  const m = points.length;
  const w = new Float64Array(m);
  const t = points[m - 1]![0];
  const fill = (s: number): number => {
    let sum = 0;
    for (let k = 0; k < m; k++) {
      w[k] = 2 ** (-(s * (t - points[k]![0])) / halfLifeMs);
      sum += w[k]!;
    }
    return sum;
  };
  if (floor >= m) return w.fill(1);
  if (fill(1) >= floor) return w;
  let lo = 0;
  let hi = 1;
  for (let i = 0; i < FLOOR_STEPS; i++) {
    const mid = (lo + hi) / 2;
    if (fill(mid) >= floor) lo = mid;
    else hi = mid;
  }
  fill(lo);
  return w;
}

/**
 * The weighted quantile `p` of `values`: the first value in `order` (ascending, ties by place) whose running weight
 * reaches `p × total` (less 1e−12 of the total for rounding). An exact minimiser of the weighted pinball loss.
 */
function weightedQuantile(values: Float64Array, w: Float64Array, order: Int32Array, total: number, p: number): number {
  const target = p * total - 1e-12 * total;
  let acc = 0;
  for (const k of order) {
    acc += w[k]!;
    if (acc >= target) return values[k]!;
  }
  return values[order[order.length - 1]!]!;
}

// ---------------------------------------------------------------------------------------------------------------------
// The fit: min Σ wᵢ·ρτ(Yᵢ − a − b·Eᵢ − d·oᵢ), ρτ(r) = max(τr, (τ − 1)r), over a, b ≥ 0, d ≥ dMin.

/** One observation of a fit: effective input, output tokens, the response in ms and its weight. */
export type FitRow = readonly [e: number, o: number, y: number, w: number];

/** A certified optimum (unscaled, a bound coordinate exactly on its bound) with its loss and the steps it took, or why there is none. */
export type QuantileFit =
  | { readonly ok: true; readonly a: number; readonly b: number; readonly d: number; readonly loss: number; readonly pivots: number }
  | { readonly ok: false; readonly reason: "budget" | "singular" | "unbounded" | "uncertified"; readonly pivots: number };

/** Column scales: the walk runs on `θ' = (a, b·SE, d·SO)` over `x' = (1, E/SE, o/SO)`. */
const SE = 1e4;
const SO = 1e3;
/** A vertex is singular when its determinant is within this share of the product of its rows' norms, and of its columns'. */
const SINGULAR = 1e-12;
/** A coordinate within this of its bound (scaled, times 1 + the bound) is on it. */
const FEASIBLE = 1e-9;
/** An edge descends when its slope is under −DESCENT times its weighted rate. */
const DESCENT = 1e-11;
/** The loss and its lower bound agree within the residual tolerances plus this share of the loss. */
const GAP = 1e-8;
/** The passes a certificate's Newton search may take at one vertex. */
const WITNESS = 16;

/** A residual within this of 0 is a tie: 1e−7 ms plus 32 units of roundoff of the larger of the response and the prediction. */
function tolerance(y: number, prediction: number): number {
  return 1e-7 + 32 * Number.EPSILON * Math.max(Math.abs(y), Math.abs(prediction));
}

/** The rows of a fit, identical rows combined (weights summed in order, at the first one's place), scaled. */
interface Problem {
  readonly n: number;
  readonly x1: Float64Array;
  readonly x2: Float64Array;
  readonly y: Float64Array;
  readonly w: Float64Array;
  /** `y − o·dMin`: the response over the lower bounds, the dual objective's coefficients. */
  readonly over: Float64Array;
  readonly dMin: number;
  /** The scaled lower bounds `(0, 0, dMin·SO)`. */
  readonly lower: readonly [number, number, number];
  /** Every input is the same: `b` is held at 0 (its bound stays in the basis) and drops out of the certificate. */
  readonly bFixed: boolean;
}

function problemOf(rows: readonly FitRow[], dMin: number): Problem {
  const places = new Map<number, number[]>();
  const e: number[] = [];
  const o: number[] = [];
  const y: number[] = [];
  const w: number[] = [];
  for (const [ei, oi, yi, wi] of rows) {
    const same = places.get(yi);
    const k = same?.find((j) => e[j] === ei && o[j] === oi);
    if (k !== undefined) {
      w[k] = w[k]! + wi;
      continue;
    }
    if (same === undefined) places.set(yi, [e.length]);
    else same.push(e.length);
    e.push(ei);
    o.push(oi);
    y.push(yi);
    w.push(wi);
  }
  const n = e.length;
  const lower = [0, 0, dMin * SO] as const;
  const [x1, x2, over] = [new Float64Array(n), new Float64Array(n), new Float64Array(n)];
  for (let k = 0; k < n; k++) {
    x1[k] = e[k]! / SE;
    x2[k] = o[k]! / SO;
    over[k] = y[k]! - x2[k]! * lower[2];
  }
  return { n, x1, x2, y: Float64Array.from(y), w: Float64Array.from(w), over, dMin, lower, bFixed: e.every((v) => v === e[0]) };
}

/**
 * The weighted τ-quantile fit of `rows` under `d ≥ dMin`, cold from the lower bounds, in at most `maxPivots` steps; a
 * constant input holds `b = 0`. Identical rows are combined. A RangeError for τ outside (0, 1), a `dMin` that is not
 * finite and positive, a budget that is not a whole number, or a row that is not four finite numbers with `E ≥ 0`,
 * `o > 0`, `Y ≥ 0` and a weight in (0, 1] (the certificate's bound needs them; a window's weights are in (0, 1], and
 * far larger ones can overflow its sums).
 */
export function fitQuantile(rows: readonly FitRow[], tau: number, dMin: number, maxPivots: number = BUFFERED.pivots): QuantileFit {
  if (!(tau > 0 && tau < 1)) throw new RangeError(`a quantile is in (0, 1): ${tau}`);
  if (!(Number.isFinite(dMin) && dMin > 0)) throw new RangeError(`a least slope is finite and positive: ${dMin}`);
  if (!(Number.isSafeInteger(maxPivots) && maxPivots >= 0)) throw new RangeError(`a pivot budget is a whole number: ${maxPivots}`);
  rows.forEach((row, k) => {
    if (!(row.length === 4 && row.every(Number.isFinite) && row[0] >= 0 && row[1] > 0 && row[2] >= 0 && row[3] > 0 && row[3] <= 1)) throw new RangeError(`a fit row is four finite numbers, E and Y at least 0, o positive, w in (0, 1]: row ${k}`);
  });
  return walk(problemOf(rows, dMin), tau, maxPivots);
}

/** Row `c` of a basis: an observation's plane `(1, x1, x2)` for `c ≥ 0`, else the bound of coordinate `−1 − c`. */
function rowOf(P: Problem, c: number): readonly [number, number, number] {
  if (c >= 0) return [1, P.x1[c]!, P.x2[c]!];
  return [c === -1 ? 1 : 0, c === -2 ? 1 : 0, c === -3 ? 1 : 0];
}

interface Vertex {
  /** The basis inverse: column c is the edge that moves row c of the basis alone. */
  readonly inv: readonly (readonly [number, number, number])[];
  readonly theta: readonly [number, number, number];
}

/** The vertex of basis `K`: `θ = adj(M)·rhs / det(M)` (exact on exact data), refined once; null when singular or not finite. */
function vertexOf(P: Problem, K: readonly number[]): Vertex | null {
  const [[a, b, c], [d, e, f], [g, h, i]] = [rowOf(P, K[0]!), rowOf(P, K[1]!), rowOf(P, K[2]!)];
  const A = e * i - f * h;
  const B = -(d * i - f * g);
  const C = d * h - e * g;
  const det = a * A + b * B + c * C;
  const norm = (x: number, y: number, z: number) => Math.sqrt(x * x + y * y + z * z);
  if (!(Math.abs(det) > SINGULAR * Math.min(norm(a, b, c) * norm(d, e, f) * norm(g, h, i), norm(a, d, g) * norm(b, e, h) * norm(c, f, i)))) return null;
  const adj = [
    [A, -(b * i - c * h), b * f - c * e],
    [B, a * i - c * g, -(a * f - c * d)],
    [C, -(a * h - b * g), a * e - b * d],
  ] as const;
  const [r0, r1, r2] = K.map((k) => (k >= 0 ? P.y[k]! : P.lower[-1 - k]!)) as [number, number, number];
  const solve = (row: readonly [number, number, number]) => (row[0] * r0 + row[1] * r1 + row[2] * r2) / det;
  const theta: [number, number, number] = [solve(adj[0]), solve(adj[1]), solve(adj[2])];
  const inv = adj.map((row) => [row[0] / det, row[1] / det, row[2] / det] as [number, number, number]);
  const res = [r0 - (a * theta[0] + b * theta[1] + c * theta[2]), r1 - (d * theta[0] + e * theta[1] + f * theta[2]), r2 - (g * theta[0] + h * theta[1] + i * theta[2])] as const;
  for (let j = 0; j < 3; j++) theta[j] = theta[j]! + inv[j]![0]! * res[0] + inv[j]![1]! * res[1] + inv[j]![2]! * res[2];
  if (!theta.every(Number.isFinite) || !inv.every((row) => row.every(Number.isFinite))) return null;
  return { inv, theta };
}

/**
 * The vertex walk (the r26 replay's, cold): from the basis of the three lower bounds, take the steepest descending
 * edge (slope over the edge's length; ties to the first coordinate, then +), walk it to the breakpoint where the slope
 * turns non-negative or to the first bound it meets (`lineSearch`), and swap that row or bound into the basis. Rows
 * within their tolerance of the plane count as ties, charged by the side the edge moves them to, so every pivot lowers
 * the loss. When no edge descends it certifies the vertex (`certify`). A degenerate vertex (more ties than the basis
 * holds) can stop the walk without being optimal; then it tries the vertex's other bases (`basesAt`) in order, a step
 * each, until one has a descending edge, and goes on from there. When no basis is left to try, it certifies the bases
 * it tried that had no descending edge, each by its own dual, in the order tried; none holds, no fit.
 *
 * The walk computes each basis at most once: it does not take an edge into a basis it has visited (it stops where it
 * is instead), and the enumeration skips them. At a degenerate vertex rounding can make an edge descend nominally, and
 * such edges took three bases round in a loop. Each turn of the walk takes a basis it has not visited or ends, there are
 * finitely many bases and each enumeration is finite, so the walk ends without a budget too. Each pivot, each basis tried
 * and each pass of a certificate is a step of the budget; when it is spent there is no fit.
 */
function walk(P: Problem, tau: number, maxPivots: number): QuantileFit {
  const { n, x1, x2, w, bFixed } = P;
  const K = [-1, -2, -3];
  const S = scratchOf(n);
  const { r, eps } = S;
  let pivots = 0;
  let V = vertexOf(P, K);
  if (V === null) return { ok: false, reason: "singular", pivots };
  let others: Iterator<readonly number[]> | null = null;
  const seen = new Set([keyOf(K)]);
  /** The bases tried from an enumeration that had no descending edge, each with its vertex. */
  const kept: (readonly [basis: readonly number[], theta: readonly [number, number, number]])[] = [];
  for (;;) {
    residuals(P, V.theta, r, eps);
    const inv = V.inv;
    const Dp = [0, 0, 0];
    const Dm = [0, 0, 0];
    const Aw = [0, 0, 0];
    const [i0, i1, i2] = [inv[0]!, inv[1]!, inv[2]!];
    const [k0, k1, k2] = [K[0]!, K[1]!, K[2]!];
    for (let k = 0; k < n; k++) {
      if (k === k0 || k === k1 || k === k2) continue;
      const rk = r[k]!;
      const wk = w[k]!;
      const xa = x1[k]!;
      const xb = x2[k]!;
      for (let c = 0; c < 3; c++) {
        const a = i0[c]! + i1[c]! * xa + i2[c]! * xb;
        if (a === 0) continue;
        Aw[c]! += wk * Math.abs(a);
        if (rk > eps[k]!) {
          Dp[c]! -= tau * wk * a;
          Dm[c]! += tau * wk * a;
        } else if (rk < -eps[k]!) {
          Dp[c]! += (1 - tau) * wk * a;
          Dm[c]! -= (1 - tau) * wk * a;
        } else if (a > 0) {
          Dp[c]! += (1 - tau) * wk * a;
          Dm[c]! += tau * wk * a;
        } else {
          Dp[c]! -= tau * wk * a;
          Dm[c]! -= (1 - tau) * wk * a;
        }
      }
    }
    let best: { c: number; s: number; D: number; score: number } | null = null;
    for (let c = 0; c < 3; c++) {
      if (bFixed && K[c] === -2) continue;
      const dc0 = inv[0]![c]!;
      const dc1 = inv[1]![c]!;
      const dc2 = inv[2]![c]!;
      const length = Math.sqrt(dc0 * dc0 + dc1 * dc1 + dc2 * dc2);
      const own = K[c]! >= 0 ? w[K[c]!]! : 0;
      const edges: [number, number, number][] = K[c]! >= 0 ? [[1, Dp[c]! + (1 - tau) * own, Aw[c]! + own], [-1, Dm[c]! + tau * own, Aw[c]! + own]] : [[1, Dp[c]!, Aw[c]!]];
      for (const [s, D, A] of edges) {
        if (!(D < -DESCENT * A)) continue;
        const score = D / length;
        if (best === null || score < best.score) best = { c, s, D, score };
      }
    }
    if (best !== null) {
      if (pivots >= maxPivots) return { ok: false, reason: "budget", pivots };
      const dir = [inv[0]![best.c]! * best.s, inv[1]![best.c]! * best.s, inv[2]![best.c]! * best.s] as const;
      const step = lineSearch(P, V.theta, dir, best.D, S, K);
      if (step === null) return { ok: false, reason: "unbounded", pivots };
      const next = [...K];
      next[best.c] = step.next;
      if (!seen.has(keyOf(next))) {
        others = null;
        K[best.c] = step.next;
        seen.add(keyOf(K));
        pivots++;
        V = vertexOf(P, K);
        if (V === null) return { ok: false, reason: "singular", pivots };
        continue;
      }
    }
    if (others === null) {
      const fit = certify(P, tau, K, V.theta, pivots, maxPivots, WITNESS);
      if (fit.ok || fit.reason === "budget") return fit;
      pivots = fit.pivots;
      others = basesAt(P, V.theta, r, eps, seen);
    } else kept.push([[...K], V.theta]);
    for (;;) {
      const next = others.next();
      if (next.done) {
        for (const [basis, theta] of kept) {
          const fit = certify(P, tau, basis, theta, pivots, maxPivots, 0);
          if (fit.ok || fit.reason === "budget") return fit;
          pivots = fit.pivots;
        }
        return { ok: false, reason: "uncertified", pivots };
      }
      if (pivots >= maxPivots) return { ok: false, reason: "budget", pivots };
      pivots++;
      seen.add(keyOf(next.value));
      const vertex = vertexOf(P, next.value);
      if (vertex === null || !vertex.theta.every((t, j) => t - P.lower[j]! >= -FEASIBLE * (1 + Math.abs(P.lower[j]!)))) continue;
      K.splice(0, 3, ...next.value);
      V = vertex;
      break;
    }
  }
}

/** A basis's key: its rows and bounds in ascending order. */
function keyOf(K: readonly number[]): string {
  return [...K].sort((p, q) => p - q).join();
}

/** The residuals `Y − x·θ` of every row into `r`, and each one's tie tolerance into `eps`. */
function residuals(P: Problem, theta: readonly number[], r: Float64Array, eps: Float64Array): void {
  const [t0, t1, t2] = theta as readonly [number, number, number];
  for (let k = 0; k < P.n; k++) {
    const prediction = t0 + t1 * P.x1[k]! + t2 * P.x2[k]!;
    r[k] = P.y[k]! - prediction;
    eps[k] = tolerance(P.y[k]!, prediction);
  }
}

/** Arrays a walk reuses: the residuals, their tolerances, and a line search's breakpoints (step, rate, row). */
interface Scratch {
  readonly r: Float64Array;
  readonly eps: Float64Array;
  readonly steps: Float64Array;
  readonly rates: Float64Array;
  readonly rows: Int32Array;
}

function scratchOf(n: number): Scratch {
  return { r: new Float64Array(n), eps: new Float64Array(n), steps: new Float64Array(n), rates: new Float64Array(n), rows: new Int32Array(n) };
}

/**
 * From `θ` along `dir`, whose slope starts at `slope` (ties charged), with the residuals in `S`: the step to the row
 * where the slope turns non-negative (rows off the plane met in order of step, then place; each adds its weighted
 * rate), or to the first coordinate bound it meets before that; that row or bound (`−1 − j`) as `next`. Rows and
 * bounds in `held` (the basis) stay put. Null when it meets neither.
 */
function lineSearch(P: Problem, theta: readonly number[], dir: readonly number[], slope: number, S: Scratch, held: readonly number[]): { readonly t: number; readonly next: number } | null {
  let tMax = Number.POSITIVE_INFINITY;
  let jMax = -1;
  for (let j = 0; j < 3; j++) {
    if (held.includes(-1 - j) || !(dir[j]! < 0)) continue;
    const tj = (theta[j]! - P.lower[j]!) / -dir[j]!;
    if (tj < tMax) {
      tMax = tj;
      jMax = j;
    }
  }
  const { r, eps, steps, rates, rows } = S;
  const h0 = held[0] ?? -1;
  const h1 = held[1] ?? -1;
  const h2 = held[2] ?? -1;
  const d0 = dir[0]!;
  const d1 = dir[1]!;
  const d2 = dir[2]!;
  let count = 0;
  for (let k = 0; k < P.n; k++) {
    if (k === h0 || k === h1 || k === h2) continue;
    const rk = r[k]!;
    if (Math.abs(rk) <= eps[k]!) continue;
    const a = d0 + d1 * P.x1[k]! + d2 * P.x2[k]!;
    if (a === 0 || rk > 0 !== a > 0) continue;
    const t = rk / a;
    if (t >= tMax) continue;
    steps[count] = t;
    rates[count] = P.w[k]! * Math.abs(a);
    rows[count] = k;
    count++;
  }
  // The least step by which the slope has turned non-negative, by bisection over the steps sorted (a numeric sort, so
  // n log n); then, past the breakpoints before it, the one at it where the slope turns, by place.
  const sorted = steps.slice(0, count).sort();
  const turned = (t: number): boolean => {
    let s = slope;
    for (let i = 0; i < count; i++) s += steps[i]! <= t ? rates[i]! : 0;
    return s >= 0;
  };
  let lo = 0;
  let hi = count;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (turned(sorted[mid]!)) hi = mid;
    else lo = mid + 1;
  }
  for (; lo < count; lo++) {
    const t = sorted[lo]!;
    let s = slope;
    for (let i = 0; i < count; i++) if (steps[i]! < t) s += rates[i]!;
    for (let i = 0; i < count; i++) if (steps[i] === t && (s += rates[i]!) >= 0) return { t, next: rows[i]! };
  }
  return jMax < 0 ? null : { t: tMax, next: -1 - jMax };
}

/**
 * The other bases of the vertex `θ`, whose residuals are `r`: every three of the constraints active there (the rows
 * within their tolerance by place, then the bounds within `FEASIBLE`; a held b in each) not yet in `seen`, in order.
 * Their edges include every direction a descent from θ can start along.
 */
function* basesAt(P: Problem, theta: readonly number[], r: Float64Array, eps: Float64Array, seen: ReadonlySet<string>): Generator<readonly number[]> {
  const near = (j: number) => FEASIBLE * (1 + Math.abs(P.lower[j]!));
  const active: number[] = [];
  for (let k = 0; k < P.n; k++) if (Math.abs(r[k]!) <= eps[k]!) active.push(k);
  for (let j = 0; j < 3; j++) if (!(P.bFixed && j === 1) && theta[j]! - P.lower[j]! <= near(j)) active.push(-1 - j);
  const size = P.bFixed ? 2 : 3;
  function* choose(from: number, chosen: number[]): Generator<number[]> {
    if (chosen.length === size) yield P.bFixed ? [chosen[0]!, -2, chosen[1]!] : chosen;
    else for (let i = from; i < active.length; i++) yield* choose(i + 1, [...chosen, active[i]!]);
  }
  for (const B of choose(0, [])) if (!seen.has(keyOf(B))) yield B;
}

/**
 * Whether the vertex `θ` of basis `K` is optimal, after `used` steps of a budget of `maxPivots`. θ goes on its bounds
 * first (a bound in the basis exactly; a coordinate under its bound by no more than `FEASIBLE`, scaled and times 1 + the
 * bound, up to it; further under, no fit), so the loss P and all that follows are those of the fit returned. A row off
 * the plane by more than its tolerance, a basis row too, takes `zᵢ = τwᵢ` (above) or `(τ − 1)wᵢ` (below); the rows on
 * it take values in their box from a witness. Any such z bounds the optimum from below, and so does 0 (weak duality;
 * the rows and θ are nonnegative, and the optimum's loss is at most P):
 *
 *   P* ≥ Σzᵢ(Yᵢ − oᵢ·dMin) − Σⱼ max(0, vⱼ)·Uⱼ,   v = Xᵀz,   Uⱼ = (P / (1 − τ) + ΣwᵢYᵢ) / Σwᵢxᵢⱼ ≥ θ*ⱼ.
 *
 * The fit is certified when P is within `Σwᵢεᵢ + GAP × max(1, P)` of the larger bound. A coordinate within `FEASIBLE` of
 * its bound adds a witness column `eⱼ` with box `[0, Σwᵢxᵢⱼ]`, its multiplier; a held b drops out. The witness is first
 * the basis's own dual (the other ties at the middle of their box), solved and refined once: exact where no other row
 * ties. Where others do, Newton's method on the dual of the least-distance problem (ζ in the boxes nearest their
 * middles with `Σζᵢ·colᵢ = −v` of the rows off the plane; `ζ(λ) = clip(mid + s·col·λ)`), steps halved until the dual
 * rises, for at most `passes` passes (0: the basis's own dual alone). Each pass is a step of the budget.
 */
function certify(P: Problem, tau: number, K: readonly number[], theta: readonly [number, number, number], used: number, maxPivots: number, passes: number): QuantileFit {
  const { n, x1, x2, y, w, over, lower, bFixed } = P;
  let pivots = used;
  const fail = (reason: "budget" | "uncertified"): QuantileFit => ({ ok: false, reason, pivots });
  const free = bFixed ? [0, 2] : [0, 1, 2];
  const p = free.length;
  const th: [number, number, number] = [theta[0], theta[1], theta[2]];
  const units: number[] = [];
  for (let j = 0; j < 3; j++) {
    const gap = th[j]! - lower[j]!;
    const near = FEASIBLE * (1 + Math.abs(lower[j]!));
    if (K.includes(-1 - j) || (gap < 0 && gap >= -near)) th[j] = lower[j]!;
    else if (!(gap >= 0)) return fail("uncertified");
    if (th[j]! - lower[j]! <= near && free.includes(j)) units.push(free.indexOf(j));
  }
  if (pivots >= maxPivots) return fail("budget");
  pivots++;
  const xOf = (k: number, q: number): number => (free[q] === 0 ? 1 : free[q] === 1 ? x1[k]! : x2[k]!);
  const v = new Float64Array(p);
  const mass = new Float64Array(p);
  const ties: number[] = [];
  let loss = 0;
  let slack = 0;
  let reach = 0;
  let dual = 0;
  for (let k = 0; k < n; k++) {
    const prediction = th[0] + th[1] * x1[k]! + th[2] * x2[k]!;
    const rk = y[k]! - prediction;
    const eps = tolerance(y[k]!, prediction);
    loss += w[k]! * (rk >= 0 ? tau * rk : (tau - 1) * rk);
    slack += w[k]! * eps;
    reach += w[k]! * y[k]!;
    for (let q = 0; q < p; q++) mass[q]! += w[k]! * xOf(k, q);
    if (Math.abs(rk) <= eps) {
      ties.push(k);
      continue;
    }
    const zk = rk > 0 ? tau * w[k]! : (tau - 1) * w[k]!;
    dual += zk * over[k]!;
    for (let q = 0; q < p; q++) v[q]! += zk * xOf(k, q);
  }
  const certified = (): QuantileFit => ({ ok: true, a: th[0], b: th[1] / SE, d: th[2] === lower[2] ? P.dMin : th[2] / SO, loss, pivots });
  if (!Number.isFinite(loss)) return fail("uncertified");
  const allowed = slack + GAP * Math.max(1, loss);
  if (loss <= allowed) return certified();
  reach += loss / (1 - tau);
  const m = ties.length + units.length;
  const col = new Float64Array(m * p);
  const lo = new Float64Array(m);
  const hi = new Float64Array(m);
  const scale = new Float64Array(m);
  ties.forEach((k, i) => {
    for (let q = 0; q < p; q++) col[i * p + q] = xOf(k, q);
    [lo[i], hi[i], scale[i]] = [(tau - 1) * w[k]!, tau * w[k]!, w[k]!];
  });
  units.forEach((q, u) => {
    col[(ties.length + u) * p + q] = 1;
    [hi[ties.length + u], scale[ties.length + u]] = [mass[q]!, mass[q]!];
  });
  const zeta = Float64Array.from(lo, (l, i) => (l + hi[i]!) / 2);
  /** Whether `zeta`, in the boxes, certifies the fit. */
  const holds = (): boolean => {
    const vt = Float64Array.from(v);
    let bound = dual;
    for (let i = 0; i < ties.length; i++) {
      bound += zeta[i]! * over[ties[i]!]!;
      for (let q = 0; q < p; q++) vt[q]! += zeta[i]! * col[i * p + q]!;
    }
    for (let q = 0; q < p; q++) if (vt[q]! > 0) bound -= (vt[q]! * reach) / mass[q]!;
    return loss - Math.max(0, bound) <= allowed;
  };

  const basis = K.map((c) => (c >= 0 ? ties.indexOf(c) : units.includes(free.indexOf(-1 - c)) ? ties.length + units.indexOf(free.indexOf(-1 - c)) : -1)).filter((i) => i >= 0);
  const toBasis = basis.length === p ? inverse(basis.map((i) => Array.from(col.subarray(i * p, i * p + p)))) : null;
  if (toBasis !== null) {
    if (pivots >= maxPivots) return fail("budget");
    pivots++;
    for (let round = 0; round < 2; round++) {
      const rest = Float64Array.from(v, (x) => -x);
      for (let i = 0; i < m; i++) for (let q = 0; q < p; q++) rest[q]! -= zeta[i]! * col[i * p + q]!;
      basis.forEach((i, c) => (zeta[i] = zeta[i]! + toBasis.reduce((acc, row, q) => acc + row[c]! * rest[q]!, 0)));
    }
    for (const i of basis) zeta[i] = Math.min(hi[i]!, Math.max(lo[i]!, zeta[i]!));
    if (holds()) return certified();
  }
  if (m <= p || passes === 0) return fail("uncertified");

  let ridge = 0;
  for (let i = 0; i < m * p; i++) ridge += (scale[Math.floor(i / p)]! * col[i]! * col[i]!) / p;
  /** The least-distance dual's value, gradient and curvature at λ (ζ(λ) into `zeta`), and whether ζ certifies the fit. */
  const evaluate = (lambda: Float64Array) => {
    pivots++;
    const G = Float64Array.from(v, (x) => -x);
    const H = new Float64Array(p * p);
    let value = 0;
    for (let q = 0; q < p; q++) value -= lambda[q]! * v[q]!;
    for (let i = 0; i < m; i++) {
      let t = 0;
      for (let q = 0; q < p; q++) t += col[i * p + q]! * lambda[q]!;
      const mid = (lo[i]! + hi[i]!) / 2;
      const raw = mid + scale[i]! * t;
      const z = (zeta[i] = Math.min(hi[i]!, Math.max(lo[i]!, raw)));
      value += ((z - mid) * (z - mid)) / (2 * scale[i]!) - t * z;
      for (let q = 0; q < p; q++) {
        G[q]! -= z * col[i * p + q]!;
        if (raw > lo[i]! && raw < hi[i]!) for (let r = 0; r < p; r++) H[q * p + r]! += scale[i]! * col[i * p + q]! * col[i * p + r]!;
      }
    }
    return { value, G, H, ok: holds() };
  };
  if (pivots >= maxPivots) return fail("budget");
  let lambda = new Float64Array(p);
  let at = evaluate(lambda);
  for (let left = passes - 1; !at.ok; ) {
    const inv = inverse(Array.from({ length: p }, (_, q) => Array.from({ length: p }, (_, r) => at.H[q * p + r]! + (q === r ? 1e-12 * ridge : 0))));
    if (inv === null) return fail("uncertified");
    const delta = inv.map((row) => row.reduce((acc, x, r) => acc + x * at.G[r]!, 0));
    const rise = delta.reduce((acc, x, q) => acc + x * at.G[q]!, 0);
    if (!(rise > 0)) return fail("uncertified");
    for (let step = 1; ; step /= 2) {
      if (left-- <= 0) return fail("uncertified");
      if (pivots >= maxPivots) return fail("budget");
      const next = Float64Array.from(lambda, (x, q) => x + step * delta[q]!);
      const there = evaluate(next);
      if (there.ok || there.value >= at.value + 1e-4 * step * rise) {
        [lambda, at] = [next, there];
        break;
      }
    }
  }
  return certified();
}

/** The inverse of a small square matrix by Gauss–Jordan with partial pivoting; null when a pivot is within 1e−13 of its size. */
function inverse(M: readonly (readonly number[])[]): number[][] | null {
  const p = M.length;
  const A = M.map((row, i) => [...row, ...Array.from({ length: p }, (_, j) => (i === j ? 1 : 0))]);
  let size = 0;
  for (const row of M) for (const v of row) size = Math.max(size, Math.abs(v));
  for (let c = 0; c < p; c++) {
    let pivot = c;
    for (let r = c + 1; r < p; r++) if (Math.abs(A[r]![c]!) > Math.abs(A[pivot]![c]!)) pivot = r;
    if (!(Math.abs(A[pivot]![c]!) > 1e-13 * size)) return null;
    [A[c], A[pivot]] = [A[pivot]!, A[c]!];
    const row = A[c]!;
    const head = row[c]!;
    for (let k = 0; k < 2 * p; k++) row[k] = row[k]! / head;
    for (let r = 0; r < p; r++) {
      if (r === c) continue;
      const factor = A[r]![c]!;
      if (factor === 0) continue;
      for (let k = 0; k < 2 * p; k++) A[r]![k] = A[r]![k]! - factor * row[k]!;
    }
  }
  return A.map((row) => row.slice(p));
}
