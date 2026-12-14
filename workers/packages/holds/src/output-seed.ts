/**
 * Measured inputs of debt-mode holds (docs/holds-debt-mode.md 3.2, 3.3), moved here as data from the retired server's
 * `crates/gray-gateway/src/output_quantiles.json` (ARCHIVE). Each value is a measurement with its source and sample
 * count, not a tunable. Gray's own traffic replaces a client's p999 for a model, higher or lower, once that client and
 * model have at least as many answers in 30 days as the client's seed, every paying workspace weighing the same
 * (`outputQuantile` in debt-terms.ts; the owner's decision of 2026-10-16). Adding a client is the owner's decision and is
 * made here.
 */

export interface OutputSeed {
  /** The 99.9th percentile of an answer's billed output tokens. */
  readonly p999: number;
  readonly samples: number;
  readonly source: string;
}

/** By client id as @gray/client-apps names it (`claude-code`, not `claude-code-compatible`). */
export const OUTPUT_QUANTILE_SEED: Readonly<Record<string, OutputSeed>> = {
  "claude-code": {
    p999: 24_460,
    samples: 482_805,
    source:
      "Measured: one heavy user's 482,805 Claude Code requests of 2026-09-03 to 2026-10-15, all models together (mostly Opus), the 99.9th " +
      "percentile of each request's billed output tokens; 0.0998% are longer (the design session's sim_final_out.json, key cc, which is not " +
      "in the repository; docs/holds-debt-mode.md 3.3).",
  },
  codex: {
    p999: 8_653,
    samples: 88_288,
    source:
      "Measured: the same user's 88,288 Codex responses over the same days, the 99.9th percentile of each response's billed output tokens; " +
      "p90 1,350, p99 4,872 (sim_final_out.json, key cx; docs/holds-debt-mode.md 3.3).",
  },
};
