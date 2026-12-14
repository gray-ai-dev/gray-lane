/**
 * The private constructors of the fact types (facts.ts). Importing this module is limited to the producers named in
 * scripts/import-boundaries.config.mjs; tests may import it to build fixtures.
 */
import type { AttemptTtftMs, DecodeTokensPerSecond, RequestTtftMs } from "./facts.ts";

export function requestTtftMs(ms: number): RequestTtftMs {
  return ms as RequestTtftMs;
}

export function attemptTtftMs(ms: number): AttemptTtftMs {
  return ms as AttemptTtftMs;
}

/** Tokens a second over decode time: `tokens × 1000 / decodeMs` (multiplied first), null without decode time. */
export function decodeTokensPerSecond(tokens: number, decodeMs: number): DecodeTokensPerSecond | null {
  return decodeMs > 0 ? (((tokens * 1000) / decodeMs) as DecodeTokensPerSecond) : null;
}

/** A measured decode speed to one decimal: the same fact at the precision a page shows. Takes only a measured speed. */
export function decodeTokensPerSecondToTenth(speed: DecodeTokensPerSecond): DecodeTokensPerSecond {
  return (Math.round(speed * 10) / 10) as DecodeTokensPerSecond;
}
