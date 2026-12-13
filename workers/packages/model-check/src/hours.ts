/**
 * A route's history by UTC hour: each hour's checks folded into a row (`addCheck`), and the rows read back as the cells
 * of a strip (`hourSummaries`). A quiet hour after an answered check carries its standing for as long as the check
 * stands (`standsForMs`, the longest wait between two rounds); an unanswered round ends the carry.
 */
import type { Finding, HourSummary, HourSums, RoundVerdict, Source, Status } from "./types.ts";

export const HOUR_MS = 3_600_000;

/** The start of the UTC hour of `ms` (a non-negative safe integer, Unix ms). */
export function hourStartMs(ms: number): number {
  return ms - (ms % HOUR_MS);
}

const SEVERITY: Readonly<Record<Finding, number>> = { consistent: 0, mixed: 1, not_model: 2 };
const isFinding = (s: Status | null): s is Finding => s === "consistent" || s === "mixed" || s === "not_model";
const worstOf = (a: Finding | null, b: Finding | null): Finding | null => (a === null ? b : b === null ? a : SEVERITY[b] > SEVERITY[a] ? b : a);

const LETTER: Readonly<Record<RoundVerdict, string>> = { passed: "p", mixed: "m", not_model: "s" };
const VERDICT: Readonly<Record<string, RoundVerdict>> = { p: "passed", m: "mixed", s: "not_model" };

/** An hour with nothing in it. */
export function emptyHour(hourMs: number): HourSums {
  return { hourMs, worst: null, endStatus: null, lastAtMs: hourMs, carryUntilMs: null, activeChecks: 0, passiveChecks: 0, rounds: "" };
}

/** A check of the hour. */
export interface HourCheck {
  readonly atMs: number;
  readonly source: Source;
  /** The route's status before the check. */
  readonly beforeStanding: Status | null;
  /** Its status after the check. */
  readonly afterStanding: Status;
  /** The answered round's verdict; null for a round that got no answer. */
  readonly roundVerdict: RoundVerdict | null;
  /** How long the check's standing carries into quiet hours. */
  readonly standsForMs: number;
}

/**
 * `hour` (null: none yet, of the check's hour) with a check added. An answered check counts, adds its round's letter,
 * puts the standing the hour entered with and the one after into `worst` and sets the hour's end and carry. An
 * unanswered one only ends the carry. The store writes a route's checks in the order they happened (a round older than
 * the route's last is refused); a check dated before the hour's last one, added here all the same, never moves the
 * hour's last time or carry: an earlier unanswered round leaves the hour as it is, and an earlier answered one counts,
 * adds to `worst` and leaves the hour's end no better than its own standing after it (an earlier `not_model` never
 * leaves the hour ending `consistent`).
 */
export function addCheck(hour: HourSums | null, check: HourCheck): HourSums {
  const h = hour ?? emptyHour(hourStartMs(check.atMs));
  const latest = hour === null || check.atMs >= h.lastAtMs;
  if (check.roundVerdict === null) return latest ? { ...h, lastAtMs: check.atMs, carryUntilMs: null } : h;
  const after = isFinding(check.afterStanding) ? check.afterStanding : null;
  const before = isFinding(check.beforeStanding) ? check.beforeStanding : null;
  return {
    ...h,
    worst: worstOf(worstOf(h.worst, before), after),
    endStatus: latest || h.endStatus === null ? after : worstOf(h.endStatus, after),
    lastAtMs: latest ? check.atMs : h.lastAtMs,
    carryUntilMs: latest ? check.atMs + check.standsForMs : h.carryUntilMs,
    activeChecks: h.activeChecks + (check.source === "active" ? 1 : 0),
    passiveChecks: h.passiveChecks + (check.source === "passive" ? 1 : 0),
    rounds: h.rounds + LETTER[check.roundVerdict],
  };
}

/** A stored `rounds` text as verdicts; a letter that is none is skipped. */
export function decodeRounds(rounds: string): RoundVerdict[] {
  return [...rounds].flatMap((c) => (VERDICT[c] === undefined ? [] : [VERDICT[c]!]));
}

/**
 * The strip of `hours` completed UTC hours before `asOfMs` (an hour's start), oldest first, from the hour rows of the
 * window (`rows`) and the latest row before it (`predecessor`); with `includeHeld`, the hour in progress last, held
 * (its checks are shown once it has ended).
 */
export function hourSummaries(rows: readonly HourSums[], predecessor: HourSums | null, asOfMs: number, hours: number, includeHeld: boolean): HourSummary[] {
  const startMs = asOfMs - hours * HOUR_MS;
  const byHour = new Map(rows.filter((r) => r.hourMs >= startMs && r.hourMs < asOfMs).map((r) => [r.hourMs, r]));
  let prev = predecessor !== null && predecessor.hourMs < startMs ? predecessor : null;
  const out: HourSummary[] = [];
  for (let h = startMs; h < asOfMs; h += HOUR_MS) {
    const row = byHour.get(h);
    if (row !== undefined && row.activeChecks + row.passiveChecks > 0) {
      out.push({ hour_ms: h, evidence: "observed", status: row.worst, end: row.endStatus, rounds: decodeRounds(row.rounds), live: false, held: false });
      prev = row;
      continue;
    }
    if (prev !== null && prev.carryUntilMs !== null && prev.carryUntilMs > h && prev.endStatus !== null) {
      out.push({ hour_ms: h, evidence: "carried", status: prev.endStatus, end: prev.endStatus, rounds: [], live: false, held: false });
    } else {
      out.push({ hour_ms: h, evidence: "none", status: null, end: null, rounds: [], live: false, held: false });
    }
    // An unanswered round in the hour ends the carry for the hours after it.
    if (row !== undefined) prev = row;
  }
  if (includeHeld) out.push({ hour_ms: asOfMs, evidence: "held", status: null, end: null, rounds: [], live: true, held: true });
  return out;
}
