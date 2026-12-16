/**
 * The sampling controls Gray's model listings name for a generation API (`GET /v1/models` `supported_parameters`), and
 * the one rule for which of them a model takes. Zero-dependency: the gateway's listings, gray-jobs' snapshot writer and
 * the console's Playground (frontend) read the same rule.
 */
export const SAMPLING_PARAMETERS = ["temperature", "top_p", "stop"] as const;
export type SamplingParameter = (typeof SAMPLING_PARAMETERS)[number];

/**
 * The sampling controls a model takes, from the reference catalog's `supported_parameters`: the ones it lists, in
 * SAMPLING_PARAMETERS' order. A vendor that deprecates one (Claude 5.5's temperature and top_p) drops it from that
 * list. Null when the catalog lists no parameters for the model: nothing is known, and the listings keep every one.
 */
export function samplingOf(supportedParameters: readonly string[] | null | undefined): readonly SamplingParameter[] | null {
  if (supportedParameters == null || supportedParameters.length === 0) return null;
  return SAMPLING_PARAMETERS.filter((p) => supportedParameters.includes(p));
}

/** Whether a model with these sampling facts (`samplingOf`, null: unknown) takes `parameter`. */
export function takesSampling(sampling: readonly string[] | null | undefined, parameter: SamplingParameter): boolean {
  return sampling == null || sampling.includes(parameter);
}

/**
 * The reasoning effort levels Gray's model listings and Playground publish (`GET /v1/models`
 * `supported_reasoning_levels`), in ascending intensity order. Zero-dependency so the gateway,
 * gray-jobs, gray-console and frontend share one canonical order and closed vocabulary.
 */
export const REASONING_EFFORT_LEVELS = ["none", "minimal", "low", "medium", "high", "xhigh", "max"] as const;
export type ReasoningEffortLevel = (typeof REASONING_EFFORT_LEVELS)[number];

/**
 * The reasoning effort levels a model supports, from the reference catalog's `reasoning.supported_efforts`,
 * deduplicated and ordered by {@link REASONING_EFFORT_LEVELS}. Null when the model states no effort levels.
 */
export function reasoningLevelsOf(
  reasoning: { readonly supported_efforts?: readonly unknown[] | null } | null | undefined,
): readonly ReasoningEffortLevel[] | null {
  const raw = reasoning?.supported_efforts;
  if (!Array.isArray(raw) || raw.length === 0) return null;
  const present = new Set<string>();
  for (const item of raw) {
    if (typeof item === "string") present.add(item.trim().toLowerCase());
  }
  const ordered = REASONING_EFFORT_LEVELS.filter((level) => present.has(level));
  return ordered.length === 0 ? null : ordered;
}
