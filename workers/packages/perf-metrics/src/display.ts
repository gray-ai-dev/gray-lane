/**
 * A measured decode speed as a page shows it (`@gray/perf-metrics/display`). Pure: it takes only a measured speed, so
 * the page's precision never turns another number into one.
 */
import type { DecodeTokensPerSecond } from "./facts.ts";
import { decodeTokensPerSecondToTenth } from "./mint.ts";

/** A measured decode speed at the precision pages show (one decimal). It stays the measured speed: only its digits change. */
export function shownDecodeRate(speed: DecodeTokensPerSecond | null): DecodeTokensPerSecond | null {
  return speed === null ? null : decodeTokensPerSecondToTenth(speed);
}
