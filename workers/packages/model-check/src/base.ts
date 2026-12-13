import type { Assessment, Diagnostics, Json } from "./types.ts";

/** Internal detail, branded so that no code path serializes it by accident in place of a public shape. */
export function diagnostics(data: Json): Diagnostics {
  return { __brand: "model_check_diagnostics", data };
}

const NO_FRESHNESS: Assessment["freshness"] = { observedAtMs: null, active: null, passive: null };

/** The assessment of a route whose model the method does not check. */
export const NOT_COVERED: Assessment = Object.freeze({ v: 1, status: "not_covered", signals: null, freshness: NO_FRESHNESS, probe: { hint: "none" as const }, diagnostics: diagnostics(null) });

/** The assessment of a covered route without evidence enough to say anything. */
export const INSUFFICIENT: Assessment = Object.freeze({ v: 1, status: "insufficient", signals: null, freshness: NO_FRESHNESS, probe: { hint: "none" as const }, diagnostics: diagnostics(null) });

/** `x` held to [0, 1]. */
export const clamp01 = (x: number): number => (x <= 0 ? 0 : x >= 1 ? 1 : x);
