/**
 * The binomial arithmetic count-based methods share (ModelTrace's sample series first; ported from @gray/modeltrace
 * mixing.ts, crates/gray-gateway/src/mixing.rs): the upper tail, the one-sided Clopper-Pearson upper bound and the
 * suspicion threshold.
 */

/** `tail`: P(X ≥ k) for X ~ Binomial(n, p), summed in log space. */
export function tail(n: number, k: number, p: number): number {
  if (k === 0) return 1;
  if (k > n || p <= 0) return 0;
  if (p >= 1) return 1;
  const lnFact = [0];
  let s = 0;
  for (let i = 1; i <= n; i += 1) {
    s += Math.log(i);
    lnFact.push(s);
  }
  let sum = 0;
  for (let i = k; i <= n; i += 1) {
    sum += Math.exp(lnFact[n]! - lnFact[i]! - lnFact[n - i]! + i * Math.log(p) + (n - i) * Math.log(1 - p));
  }
  return Math.min(sum, 1);
}

/** `upper_bound`: one-sided 95% Clopper-Pearson upper bound of a rate seen k times in n. */
export function upperBound(k: number, n: number): number {
  if (k >= n) return 1;
  // P(X ≤ k) falls as p rises; find where it is 5%.
  let lo = k / n;
  let hi = 1;
  for (let i = 0; i < 60; i += 1) {
    const mid = (lo + hi) / 2;
    if (1 - tail(n, k + 1, mid) > 0.05) lo = mid;
    else hi = mid;
  }
  return hi;
}

/** `threshold`: the fewest unlike answers of n that a genuine route shows with probability below `alpha`. */
export function threshold(n: number, genuineUpper: number, alpha = 0.01): number | null {
  for (let k = 1; k <= n; k += 1) if (tail(n, k, genuineUpper) < alpha) return k;
  return null;
}
