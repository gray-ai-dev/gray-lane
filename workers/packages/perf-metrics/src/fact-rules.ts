/**
 * What a stored or transmitted number must satisfy before a decoder reads it back as a time to first token (facts.ts).
 * Every decoder applies these two, so a queue row, a stack VM's row, a release and a ranking sample agree on which
 * measurements exist. They are plain predicates: they make no fact value.
 */

/** Whether `value` can be a time to first token at all: a whole number of milliseconds, 0 or more. */
export function ttftMsHolds(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/** Whether `ttftMs` can be the time to first token of an attempt that took `durationMs`: one (`ttftMsHolds`), and no longer than the attempt. */
export function attemptTtftHolds(ttftMs: unknown, durationMs: number): ttftMs is number {
  return ttftMsHolds(ttftMs) && ttftMs <= durationMs;
}
