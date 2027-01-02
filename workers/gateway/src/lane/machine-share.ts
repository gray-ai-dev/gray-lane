/**
 * What one entry may do of what its machine may do in all. A machine can hold several entries (LANE_ENTRY_SETS, a literal
 * of the measured compose): each is a process of its own and counts for itself, so a limit on what reaches a supplier, the
 * bridge or the machine's guest agent is divided among them. On a machine with one entry, and on a Worker, every share is
 * the whole.
 */
const ENTRY_SETS_MAX = 3;

let sets = 1;

/** Reads LANE_ENTRY_SETS: 1 without it; a value the entrypoint would not write is a configuration problem. */
export function entrySetsOf(env: Readonly<Record<string, unknown>>): { readonly sets: number; readonly problem: string | null } {
  const value = env.LANE_ENTRY_SETS;
  if (value === undefined || value === null || value === "") return { sets: 1, problem: null };
  if (typeof value !== "string" || !/^[1-9]$/.test(value) || Number(value) < 2 || Number(value) > ENTRY_SETS_MAX) {
    return { sets: 1, problem: `LANE_ENTRY_SETS is the entries of one machine, 2 to ${ENTRY_SETS_MAX}` };
  }
  return { sets: Number(value), problem: null };
}

/** Said once, as the isolate boots, before it takes a request. */
export function setEntrySets(count: number): void {
  sets = count;
}

/** This entry's part of a count, rounded down, and never under `least`. */
export function machineShare(limit: number, least = 1): number {
  return Math.max(least, Math.floor(limit / sets));
}

/** This entry's part of a rate. */
export function machineRate(perSecond: number): number {
  return perSecond / sets;
}
