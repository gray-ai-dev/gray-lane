/**
 * Pure stack pacing refusal classification and wire constants shared between the stack VM entry
 * (`stack.ts`, `backend.ts`), Go egress (`deploy/tee/egress/stack_pacing.go`), and Lean 4
 * (`specs/lean/GraySpecs/PacingVerdict.lean`).
 *
 * Kept dependency-free so `scripts/check-lean.mjs` can import and execute it directly against Lean 4
 * decision tables without workspace installs.
 */

/** Cooling refusal subtypes emitted by egress on `stack_account_cooling` refusals (`feedRefused.cooling_kind`). */
export const STACK_COOLING_KINDS = ["pacing", "rate_limit", "hold", "other"] as const;
export type StackCoolingKind = (typeof STACK_COOLING_KINDS)[number];

/** Egress Unix-socket path for the all-active-accounts pacing status check (`stackPacingStatusPath` in stack_pacing.go). */
export const STACK_PACING_STATUS_PATH = "/v1/stack/pacing/status";
/** Maximum time (ms) a stack VM waits for egress's `/v1/stack/pacing/status` check before failing closed to null. */
export const STACK_PACING_STATUS_TIMEOUT_MS = 1_000;
/** Maximum account ids accepted by egress's `POST /v1/stack/pacing/status` (`stackPacingStatusMaxAccounts` in stack_pacing.go). */
export const STACK_PACING_STATUS_MAX_ACCOUNTS = 256;

/** Structural view of one egress feed attempt needed by `pacingRetryAfterMsFromFeed`. */
export interface PacingFeedAttemptShape {
  readonly accepted: unknown | null;
  readonly refused: {
    readonly code: string;
    readonly coolingKind?: StackCoolingKind;
    readonly retryAfterMs?: number;
  } | null;
}

/**
 * Feed-side fail-closed guard on a closed call's egress feed: returns the minimum `retry_after_ms` (>= 1) iff
 * `attempts` is non-empty and EVERY attempt was refused before acceptance with `code === "stack_account_cooling"`,
 * `coolingKind === "pacing" | "rate_limit"`, and `retryAfterMs >= 1`. Any dialed attempt, hold, auth/config refusal,
 * or missing `retryAfterMs` returns `null` (fail closed to 502).
 *
 * Note: `BackendRun.#declineRetryAfterMs` pairs this guard with the all-active-accounts check
 * (`POST /v1/stack/pacing/status`) so a container with a broken account chooser cannot suppress decline-rest
 * by repeatedly picking one paced account while another active account for `(vendor, model)` is free.
 */
export function pacingRetryAfterMsFromFeed(attempts: readonly PacingFeedAttemptShape[]): number | null {
  if (attempts.length === 0) return null;
  let minMs: number | null = null;
  for (const attempt of attempts) {
    if (attempt.accepted !== null || attempt.refused === null) return null;
    if (attempt.refused.code !== "stack_account_cooling") return null;
    const kind = attempt.refused.coolingKind;
    const waitMs = attempt.refused.retryAfterMs;
    if ((kind !== "pacing" && kind !== "rate_limit") || waitMs === undefined || !Number.isSafeInteger(waitMs) || waitMs < 1) {
      return null;
    }
    minMs = minMs === null ? waitMs : Math.min(minMs, waitMs);
  }
  return minMs;
}

/**
 * Egress's all-active-accounts verdict on a route's pool (`POST /v1/stack/pacing/status`, `evaluatePacingStatusBatch`):
 * `wait`, every account blocked by pacing or rate-limit cooling, the earliest opens in `ms`; `held`, every account held
 * (a hold ends when a test of the model passes or its credential is replaced, never by waiting).
 */
export type StackPoolVerdict = { readonly kind: "wait"; readonly ms: number } | { readonly kind: "held" };

/**
 * Feed-side guard for a `held` verdict: the relay's calls egress saw for the request, if any, were all refused before
 * acceptance as held (`stack_account_cooling`, `coolingKind` `hold`). A relay that asked egress nothing (it read the
 * holds from `/cooling` and declined) passes. Any dialed call, or any other refusal, does not: then the decline may
 * have another cause than the holds, and the entry is told nothing of them.
 */
export function heldFeed(attempts: readonly PacingFeedAttemptShape[]): boolean {
  return attempts.every((attempt) => attempt.accepted === null && attempt.refused !== null && attempt.refused.code === "stack_account_cooling" && attempt.refused.coolingKind === "hold");
}
