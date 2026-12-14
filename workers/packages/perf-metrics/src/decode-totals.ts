/**
 * A measured decode speed from decode totals (`@gray/perf-metrics/decode-totals`): for the one reader that holds a
 * route's totals without the history they came from, routing's feed adapter (routing/src/feed-summary.ts), which turns
 * a fed record into what the formula reads once per record. Everyone else reads a speed as a `streamedText` figure.
 * Importing this module is limited to that adapter (scripts/import-boundaries.config.mjs); tests may import it.
 */
import type { DecodeTokensPerSecond } from "./facts.ts";
import { decodeTokensPerSecond } from "./mint.ts";

/**
 * The tokens a speed counts over the time after their first content (never a whole latency): the same formula as the
 * `streamedText` figures (`tokens × 1000 / decodeMs`, multiplied first), null without decode time.
 */
export function decodeRate(totals: { readonly tokens: number; readonly decodeMs: number }): DecodeTokensPerSecond | null {
  return decodeTokensPerSecond(totals.tokens, totals.decodeMs);
}
