import { releaseWithRetry, settleWithRetry, type ReleaseInput, type ReleaseResult, type RetryTimers, type RetryTiming, type SettleInput, type ShardLocator } from "@gray/account";

/**
 * A withheld answer's hold, resolved after its client was answered (docs/request-path-availability.md M8): a settlement the
 * shard did not confirm within its budget (B_post, ACCOUNT_ADMIT_BUDGET_MS) withholds the answer at once, 503
 * billing_finalize_failed, and the hold is decided here, in the request's `waitUntil`, where the client no longer waits
 * for it. The settlement may still be queued at a stalled shard and land later; whatever lands, the client is not charged
 * in the end: a charge for a request whose record says its answer was withheld is refunded by gray-jobs through the
 * workspace's account root (docs/cloudflare-native/jobs.md 2.5).
 *
 * The steps: a release with the same token, on its own background timing (`withheldTiming`) so a 2-3x bridge slowdown
 * does not turn a background cleanup into `settle_in_doubt`. A release that closes the hold means nothing was charged,
 * and a settlement still on its way is then refused (LG001). When the shard reports how the hold had already ended via
 * `released.prior`, we resolve immediately without a second `settleWithRetry` RPC (`charged` -> late charge for
 * gray-jobs to refund; `released` with this reason -> `released`; `released` with another reason or `free` -> `closed`).
 * Only when `released.prior` is absent (expired, unknown to the shard, or an older shard without `prior`) do we ask
 * `settleWithRetry` with the remaining budget to learn how it ended. Neither can charge: the release found the hold
 * closed (or unknown, or expired, or its allowance gone), and the shard settles an open hold only.
 */

/** Per-attempt timeout for background hold release / withheld resolution (2x measured staging account.release p99 = 2,366 ms -> 5,000 ms). */
export const WITHHELD_ATTEMPT_MS = 5_000;
/** Total retry budget for background hold release / withheld resolution (3 attempts inside Cloudflare's 30 s waitUntil minus 7 s content reserve). */
export const WITHHELD_BUDGET_MS = 15_000;

/** Background timing for `resolveWithheld`, decoupled from tight foreground admission/settle budgets. */
export function withheldTiming(base: RetryTiming): RetryTiming {
  return {
    ...base,
    attemptMs: Math.max(base.attemptMs, WITHHELD_ATTEMPT_MS),
    budgetMs: Math.max(base.budgetMs, WITHHELD_BUDGET_MS),
  };
}

/**
 * Releases a hold on foreground timing `fg`, handing any remaining `withheldTiming(fg)` retries to `background` when
 * `fg` ends `unavailable` and `withheld` is true. Registers `background` synchronously so `waitUntil` owns the
 * follow-up even after the foreground caller moves on. Never rejects.
 */
export function releaseWithBackgroundFallback(o: {
  readonly locate: ShardLocator;
  readonly input: ReleaseInput;
  readonly fg: RetryTiming;
  readonly withheld: boolean;
  readonly background: (work: Promise<unknown>) => void;
  readonly onFinal?: (result: ReleaseResult) => void;
}): Promise<void> {
  const clock = o.fg.clock ?? Date.now;
  const startedAt = clock();
  const first = releaseWithRetry(o.locate, o.input, o.fg);
  const full = first
    .then(async (r) => {
      if (r.ok || r.code !== "unavailable" || !o.withheld) {
        o.onFinal?.(r);
        return;
      }
      const bg = withheldTiming(o.fg);
      const leftMs = bg.budgetMs - Math.max(0, clock() - startedAt);
      const final = leftMs > 0 ? await releaseWithRetry(o.locate, o.input, { ...bg, budgetMs: leftMs }) : r;
      o.onFinal?.(final);
    })
    .catch(() => {});
  o.background(full);
  return first.then(() => {}).catch(() => {});
}

export type WithheldEnd =
  /** The release closed the hold (or replayed this release): nothing was charged. */
  | { readonly kind: "released" }
  /** The hold had closed without a charge (released earlier for another reason, free, expired, unknown to the shard, decided under another hold): nothing charged here. */
  | { readonly kind: "closed"; readonly code: string }
  /** A settlement that the shard took after the budget ran out had charged: gray-jobs refunds it (`answer_withheld`). `amount` is null when learned from `released.prior` without a second settle RPC. */
  | { readonly kind: "charged"; readonly amount: number | null; readonly chargeSeq: number | null }
  /** Neither the release nor the settlement answered: the hold is left to the shard (it expires an uncharged hold by itself). */
  | { readonly kind: "unresolved"; readonly release: string };

/** Releases the withheld answer's hold, short-circuiting on `released.prior` before any fallback settle read-back: `WithheldEnd`. Never rejects. */
export async function resolveWithheld(locate: ShardLocator, input: SettleInput, release: Omit<ReleaseInput, "token">, timing: RetryTiming): Promise<WithheldEnd> {
  try {
    const clock = timing.clock ?? Date.now;
    const startedAt = clock();
    const released = await releaseWithRetry(locate, { ...release, token: input.token }, timing);
    if (!released.ok) return { kind: "unresolved", release: released.code };
    if (released.released) return { kind: "released" };
    if (released.prior !== undefined) {
      if (released.prior.outcome === "charged") return { kind: "charged", amount: null, chargeSeq: null };
      if (released.prior.outcome === "released" && released.prior.reason === release.reason) return { kind: "released" };
      if (released.prior.outcome === "released") return { kind: "closed", code: released.prior.reason ?? "prior_released" };
      return { kind: "closed", code: "prior_free" };
    }
    const leftMs = timing.budgetMs - Math.max(0, clock() - startedAt);
    if (leftMs <= 0) return { kind: "unresolved", release: "not_released" };
    const again = await settleWithRetry(locate, input, { ...timing, budgetMs: leftMs });
    if (again.ok) return { kind: "charged", amount: again.amount, chargeSeq: again.chargeSeq };
    if (again.code !== "unavailable") return { kind: "closed", code: again.code };
    return { kind: "unresolved", release: "not_released" };
  } catch {
    return { kind: "unresolved", release: "error" };
  }
}

/**
 * What a resolution changes in the request's record: released (by this release, or closed without the charge) with its
 * reason; null when the request stays unsettled (a late charge, which gray-jobs refunds, or no answer).
 */
export function withheldBilling(end: WithheldEnd): { readonly billing: "released"; readonly releaseReason: string } | null {
  if (end.kind === "released") return { billing: "released", releaseReason: "billing_finalize_failed:unavailable" };
  if (end.kind === "closed") return { billing: "released", releaseReason: `billing_finalize_failed:${end.code}` };
  return null;
}

/**
 * Says how a resolution ended: `withheld_hold_resolved` (a late charge as a warning: gray-jobs refunds it), or the
 * `settle_in_doubt` alert when neither the release nor the settlement answered (the hold is left to the shard). `lane`:
 * the line is the confidential entry's, whose container log is readable outside the VM
 * (deploy/tee/IMPLEMENTATION_NOTES.md §9, "public_logs"), so it names the shard's region and index, never its workspace.
 */
export function logWithheld(end: WithheldEnd, requestId: string, shard: unknown, lane = false): void {
  const fields = end.kind === "charged" ? { amount: end.amount } : end.kind === "closed" ? { code: end.code } : end.kind === "unresolved" ? { release: end.release } : {};
  const where = lane ? shardPlace(shard) : { shard };
  if (end.kind === "unresolved") console.error(JSON.stringify({ level: "alert", event: "settle_in_doubt", request_id: requestId, ...where, ...fields }));
  else console.log(JSON.stringify({ level: end.kind === "charged" ? "warn" : "info", event: "withheld_hold_resolved", request_id: requestId, ...where, outcome: end.kind, ...fields }));
}

/** A shard address's region and index, without its workspace. */
function shardPlace(shard: unknown): { readonly shard_region?: unknown; readonly shard_index?: unknown } {
  if (shard === null || typeof shard !== "object") return {};
  const { region, index } = shard as { readonly region?: unknown; readonly index?: unknown };
  return { shard_region: typeof region === "string" ? region : null, shard_index: typeof index === "number" ? index : null };
}

/**
 * Resolves with true once `p` settled, or with false at `deadline` (on `clock`, its timer on `timers`): how a request's
 * record waits for its withheld hold's resolution, never past the time its record still has to go out.
 */
export function settledBy(p: Promise<unknown>, deadline: number, clock: () => number, timers: Pick<RetryTimers, "setTimeout" | "clearTimeout">): Promise<boolean> {
  const left = deadline - clock();
  if (left <= 0) return Promise.resolve(false);
  return new Promise<boolean>((resolve) => {
    const timer = timers.setTimeout(() => resolve(false), left);
    p.then(
      () => {
        timers.clearTimeout(timer);
        resolve(true);
      },
      () => {
        timers.clearTimeout(timer);
        resolve(true);
      },
    );
  });
}
