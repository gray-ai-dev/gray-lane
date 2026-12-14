/**
 * Debt mode's terms for one request (docs/holds-debt-mode.md 3.4): whether the
 * gateway sends the account an expected cost H below the bound M, and if so the output quantile q that H is sized with.
 * The only place the gateway decides it. Pure: the caller reads the switch, the workspace list, the breaker reading and
 * the request's kind, and this function decides.
 *
 * H goes out only when all five hold (`DEBT_TERMS_INPUTS`, proved over the whole table in
 * specs/lean/GraySpecs/DebtTerms.lean): the switch is `auto`, the workspace is listed, the breaker reading is fresh, the
 * breaker is closed, and the request is text generation with a known window and maximum output. Any other case holds M,
 * as every request is held today.
 *
 * Funded-only is not decided here: the account root grants discount only up to the workspace's exposure (paid non-card
 * mints), so a workspace that never paid holds M at the shard whatever the gateway sends (docs/holds-debt-mode.md 3.5).
 *
 * The warm prefix P is 0: no region's dispatch latency L is measured (docs/holds-debt-mode.md 3.2), so H is below M on
 * the output only, and the input is held as the bound holds it (`Expectation.inputTokens` unset).
 */
import { OUTPUT_QUANTILE_SEED } from "./output-seed.ts";

/** The five conditions, in the order a refusal names the first that fails. */
export const DEBT_TERMS_INPUTS = ["switchOn", "listed", "text", "fresh", "closed"] as const;

/** Why a request is held for its worst case: the first of the five conditions that fails. */
export const DEBT_WORST_CASE_REASONS = ["switch_off", "not_listed", "not_text", "breaker_stale", "breaker_open"] as const;
export type DebtWorstCaseReason = (typeof DEBT_WORST_CASE_REASONS)[number];

/** Gray's own answer lengths for one client and model, as the breaker view carries them (@gray/snapshot `LearnedLength`). */
export interface LearnedOutput {
  readonly client: string;
  readonly model: string;
  /** Answers of every paying workspace but the one with the most. */
  readonly others: number;
  /** Their 99.9th percentile in output tokens; null when it falls among answers a limit Gray wrote cut short. */
  readonly p999: number | null;
}

export interface DebtTermsInput {
  /** DEBT_MODE is `auto`. */
  readonly switchOn: boolean;
  /** DEBT_MODE_WORKSPACES lists the request's workspace. */
  readonly listed: boolean;
  /** Text generation whose model states its window and maximum output. */
  readonly text: boolean;
  /** The breaker was read, at most DEBT_MODE_STALE_MS ago (@gray/snapshot `debtBreakerRead`). */
  readonly fresh: boolean;
  /** The reading says the breaker is closed. */
  readonly closed: boolean;
  /** The client app (@gray/client-apps id), null when none is recognised. */
  readonly client: string | null;
  readonly model: string;
  /** The view's learned lengths; null before the jobs' first statistics pass. */
  readonly learned: readonly LearnedOutput[] | null;
}

/** Where q came from: Gray's own answers, the seed, or neither (the output is then held at its cap). */
export type OutputQuantileSource = "learned" | "seed" | "none";

export type DebtTerms =
  | { readonly mode: "expected"; readonly outputQuantile: bigint | undefined; readonly quantileSource: OutputQuantileSource }
  | { readonly mode: "worst_case"; readonly reason: DebtWorstCaseReason };

/**
 * q for a client and model (docs/holds-debt-mode.md 3.3): Gray's own p999 once that client and model have at least as
 * many answers, the largest workspace left out, as the client's seed; otherwise the seed's. A learned null p999 holds the
 * output at its cap, and so does a client with no seed: it has no threshold its own answers could reach.
 */
export function outputQuantile(client: string | null, model: string, learned: readonly LearnedOutput[] | null): { readonly q: bigint | undefined; readonly source: OutputQuantileSource } {
  const seed = client === null ? undefined : OUTPUT_QUANTILE_SEED[client];
  if (seed === undefined) return { q: undefined, source: "none" };
  const own = learned?.find((l) => l.client === client && l.model === model);
  if (own !== undefined && own.others >= seed.samples) return own.p999 === null ? { q: undefined, source: "learned" } : { q: BigInt(own.p999), source: "learned" };
  return { q: BigInt(seed.p999), source: "seed" };
}

/** The request's debt terms: H's q when all five conditions hold, else the first that fails. */
export function debtTerms(input: DebtTermsInput): DebtTerms {
  if (!input.switchOn) return { mode: "worst_case", reason: "switch_off" };
  if (!input.listed) return { mode: "worst_case", reason: "not_listed" };
  if (!input.text) return { mode: "worst_case", reason: "not_text" };
  if (!input.fresh) return { mode: "worst_case", reason: "breaker_stale" };
  if (!input.closed) return { mode: "worst_case", reason: "breaker_open" };
  const { q, source } = outputQuantile(input.client, input.model, input.learned);
  return { mode: "expected", outputQuantile: q, quantileSource: source };
}
