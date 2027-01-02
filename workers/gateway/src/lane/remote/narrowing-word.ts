/**
 * What an entry makes of the bridge's word on narrowed holds (docs/holds-raise.md section 6). Pure.
 *
 * The switch is on the bridge, and its command serves a new bridge version. For a while both versions may answer, by turns.
 * So one answer without the word keeps an entry from narrowing for `NARROWING_QUIET_MS`, whatever other answers say
 * meanwhile. Until then a request is held for its whole candidate set, which is always enough.
 */

/** How long one answer without the word keeps an entry from narrowing. */
export const NARROWING_QUIET_MS = 180_000;

/** By the process's clock, when an answer last came with the word, and when one last came without it. */
export interface NarrowingHeard {
  readonly withAtMs: number;
  readonly withoutAtMs: number;
}

/**
 * An answer came. The first one of a process, and the first after `NARROWING_QUIET_MS` without any, count as one without
 * the word whatever they say: nobody heard whether it was taken back before them.
 */
export function hearNarrowing(heard: NarrowingHeard | null, said: boolean, nowMs: number): NarrowingHeard {
  const unbroken = heard !== null && nowMs - Math.max(heard.withAtMs, heard.withoutAtMs) < NARROWING_QUIET_MS;
  return { withAtMs: said ? nowMs : (heard?.withAtMs ?? -Infinity), withoutAtMs: said && unbroken ? heard.withoutAtMs : nowMs };
}

/**
 * Whether holds may be narrowed at `nowMs`: the word came, no answer came without it for `NARROWING_QUIET_MS`, and it is
 * not older than that itself, so an entry that hears nothing stops too. A clock that went back reads as off.
 */
export function mayNarrow(heard: NarrowingHeard | null, nowMs: number): boolean {
  if (heard === null || nowMs < heard.withAtMs) return false;
  return nowMs - heard.withoutAtMs >= NARROWING_QUIET_MS && nowMs - heard.withAtMs < NARROWING_QUIET_MS;
}
