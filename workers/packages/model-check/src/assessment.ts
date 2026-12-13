/**
 * A route's assessment: as stored (`isAssessment`, `routeAssessment`), across a binding that changed
 * (`projectAssessmentForEpoch`), as time passes (`standingAt`), at the closed-hour rule (`closedHourAssessment`), and as
 * the only shape public and provider APIs serialize (`publicAssessment`).
 */
import { parsePlain } from "@gray/json";
import { diagnostics, INSUFFICIENT, NOT_COVERED } from "./base.ts";
import { HOUR_MS, hourStartMs } from "./hours.ts";
import { EVIDENCE_TTL_MS } from "./schedule.ts";
import { STATUSES, type Assessment, type Json, type MethodAuthority, type PublicAssessment, type Status } from "./types.ts";

export { INSUFFICIENT, NOT_COVERED } from "./base.ts";

const STATUS_SET: ReadonlySet<unknown> = new Set<Status>(STATUSES);
const isCount = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
const isUnitOrNull = (n: unknown): boolean => n === null || (typeof n === "number" && n >= 0 && n <= 1);

function isSeen(x: unknown): boolean {
  if (x === null) return true;
  if (typeof x !== "object") return false;
  const s = x as Record<string, unknown>;
  return isCount(s.observedAtMs) && isCount(s.samples);
}

/** Whether `x` (stored JSON, read back) is an assessment. */
export function isAssessment(x: unknown): x is Assessment {
  if (typeof x !== "object" || x === null) return false;
  const a = x as Record<string, unknown>;
  if (a.v !== 1 || !STATUS_SET.has(a.status)) return false;
  if (a.signals !== null) {
    if (typeof a.signals !== "object") return false;
    const s = a.signals as Record<string, unknown>;
    if (!isUnitOrNull(s.genuineShare) || !isUnitOrNull(s.confidence)) return false;
  }
  if (typeof a.freshness !== "object" || a.freshness === null) return false;
  const f = a.freshness as Record<string, unknown>;
  if (!(f.observedAtMs === null || isCount(f.observedAtMs)) || !isSeen(f.active) || !isSeen(f.passive)) return false;
  if (typeof a.probe !== "object" || a.probe === null) return false;
  const hint = (a.probe as Record<string, unknown>).hint;
  if (hint !== "none" && hint !== "confirm") return false;
  if (typeof a.diagnostics !== "object" || a.diagnostics === null || (a.diagnostics as Record<string, unknown>).__brand !== "model_check_diagnostics") return false;
  return true;
}

/** A stored assessment as a covered route reads it: `not_covered` when the model is not covered, `insufficient` without one. */
export function routeAssessment(stored: Assessment | null, covered: boolean): Assessment {
  if (!covered) return NOT_COVERED;
  return stored ?? INSUFFICIENT;
}

const RANK: Readonly<Record<Status, number>> = { not_covered: 0, insufficient: 1, consistent: 2, mixed: 3, not_model: 4 };

/** The worse of two assessments (`not_model` > `mixed` > `consistent` > `insufficient` > `not_covered`); `a` on a tie. */
export function worse(a: Assessment, b: Assessment): Assessment {
  return RANK[b.status] > RANK[a.status] ? b : a;
}

/** A binding's epoch: its credential generation and configuration fingerprint. Evidence of another epoch is of another binding. */
export function epochOf(generation: number, fingerprint: string): string {
  return `${generation}:${fingerprint}`;
}

/** One method's record in a fused assessment's diagnostics (`fuse`): the status it stood at, its authority and when it was observed. */
export interface MethodRecord {
  readonly status: Status;
  readonly authority: MethodAuthority;
  readonly observedAtMs: number | null;
}

const isPlainObject = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);

/** One method's record as `readMethodSummaries` reads it, with the record as stored. */
interface MethodSummary extends MethodRecord {
  readonly entry: Record<string, unknown>;
}

/**
 * The method records a fused assessment's diagnostics keep (`fuse`), by method name, read by one rule for every reader
 * (`methodRecords`, a rotation's projection `carriedAdverse`, and `slimAssessment` through `methodRecords`), so a
 * rotated route projects alike from the whole assessment and from the slim one gray-jobs keeps (review R4 F2): a
 * status this release knows, a `verdict` or `screen` authority, and an observation time that is a count or none (a
 * missing `observed_at_ms` reads as null, as an explicit null does). A record that does not read is left out. Null for
 * none (null), or one that keeps no `methods` record (a method's own assessment).
 */
function readMethodSummaries(a: Assessment | null): Map<string, MethodSummary> | null {
  const data: unknown = a?.diagnostics.data;
  if (!isPlainObject(data) || !isPlainObject(data.methods)) return null;
  const out = new Map<string, MethodSummary>();
  for (const [method, entry] of Object.entries(data.methods)) {
    if (!isPlainObject(entry)) continue;
    const { status, authority } = entry;
    const at = entry.observed_at_ms ?? null;
    if (!STATUS_SET.has(status) || (authority !== "verdict" && authority !== "screen") || !(at === null || isCount(at))) continue;
    out.set(method, { status: status as Status, authority, observedAtMs: at, entry });
  }
  return out;
}

/**
 * The method records a fused assessment's diagnostics keep (`fuse`), by method name (`readMethodSummaries`); a record
 * that does not read is left out. Null for none (null), or one that keeps no `methods` record (a method's own assessment).
 */
export function methodRecords(a: Assessment | null): Map<string, MethodRecord> | null {
  const summaries = readMethodSummaries(a);
  if (summaries === null) return null;
  return new Map([...summaries].map(([method, { status, authority, observedAtMs }]) => [method, { status, authority, observedAtMs }]));
}

const adverse = (s: unknown): boolean => s === "not_model" || s === "mixed";

/**
 * An adverse fused assessment as it stands across a binding that changed: only its adverse `verdict` method records
 * (`methods` of its diagnostics) carry; a positive or screen method's record is the old binding's and is left out. It
 * is observed when those records say (the latest of their times; none when none of them has one, never a time the
 * assessment took from a positive method's later round, review R3 B6), with no samples counted (they were the old
 * binding's, the positive methods' among them) and no confirmation asked (review R3 F3). Null when it keeps no method
 * records or none of them is an adverse verdict: it is then carried as it is.
 */
function carriedAdverse(a: Assessment): Assessment | null {
  const summaries = readMethodSummaries(a);
  if (summaries === null) return null;
  const data = a.diagnostics.data as Record<string, Json>;
  const methods: Record<string, Json> = {};
  let found = false;
  let observedAtMs: number | null = null;
  for (const [method, { status, authority, observedAtMs: at, entry }] of summaries) {
    if (authority !== "verdict" || !adverse(status)) continue;
    found = true;
    methods[method] = entry as Json;
    if (at !== null && (observedAtMs === null || at > observedAtMs)) observedAtMs = at;
  }
  if (!found) return null;
  return {
    ...a,
    freshness: { observedAtMs, active: null, passive: null },
    probe: { hint: "none" },
    diagnostics: diagnostics({ ...data, methods }),
  };
}

/**
 * The assessment a route stands at now, from one stored under `storedEpoch` (null: none stored) while the binding is at
 * `currentEpoch`. Not covered: `not_covered`. None: `insufficient`. The same epoch: as stored. Another epoch (the
 * binding rotated or was edited before a new answered round): an adverse finding stands (it is carried until evidence
 * clears it) with only its adverse verdict methods' records, observed when they observed it (`carriedAdverse`: a
 * positive method's later round is the old binding's and no longer counts); a positive one is not the new binding's
 * and reads `insufficient`.
 */
export function projectAssessmentForEpoch(assessment: Assessment | null, storedEpoch: string | null, currentEpoch: string, covered: boolean): Assessment {
  if (!covered) return NOT_COVERED;
  if (assessment === null) return INSUFFICIENT;
  if (storedEpoch === currentEpoch) return assessment;
  if (!adverse(assessment.status)) return INSUFFICIENT;
  return carriedAdverse(assessment) ?? assessment;
}

/**
 * An assessment as it reads at `asOfMs`. A positive one (`consistent`) stands EVIDENCE_TTL_MS, twelve hours, from when
 * its evidence was observed, and reads `insufficient` (Checking) after it, or without an observation time: a route whose
 * rounds stopped answering, or that was last answered long ago, is never shown healthy on old evidence (review Part 2,
 * finding 1). An adverse one (`not_model`, `mixed`) is carried until evidence clears it, never by time; `insufficient`
 * and `not_covered` read as they are.
 */
export function standingAt(a: Assessment, asOfMs: number): Assessment {
  if (a.status !== "consistent") return a;
  const at = a.freshness.observedAtMs;
  return at !== null && asOfMs - at <= EVIDENCE_TTL_MS ? a : INSUFFICIENT;
}

/**
 * The first UTC hour's start at which `a`, read by the closed-hour rule, no longer stands as it does at `asOfMs`
 * because of time alone (`standingAt`): for a positive standing, the first hour's start past its evidence's twelve
 * hours; null for any other, or one that already reads `insufficient` at `asOfMs`.
 */
export function standingExpiresAt(a: Assessment, asOfMs: number): number | null {
  if (standingAt(a, asOfMs).status !== "consistent") return null;
  return hourStartMs(a.freshness.observedAtMs! + EVIDENCE_TTL_MS) + HOUR_MS;
}

/**
 * The public shape of an assessment: its status and the UTC hour its evidence was observed in. An explicit allowlist
 * built field by field: signals, the probe hint and diagnostics never leave through it.
 */
export function publicAssessment(a: Assessment): PublicAssessment {
  const observed = a.freshness.observedAtMs;
  return { status: a.status, observed_hour_ms: observed === null ? null : hourStartMs(observed) };
}

/** A stored route's assessment columns (`control_model_check_routes`), its assessments parsed (null: none or unreadable). */
export interface StoredRoute {
  readonly generation: number;
  readonly configFingerprint: string;
  readonly observedAtMs: number;
  readonly assessment: Assessment | null;
  readonly closedHourMs: number | null;
  readonly closedAssessment: Assessment | null;
}

/** A stored assessment's JSON text read back, or null when it is not one. */
export function parseAssessment(text: string | null | undefined): Assessment | null {
  if (text === null || text === undefined) return null;
  try {
    const value = parsePlain(text);
    return isAssessment(value) ? value : null;
  } catch {
    return null;
  }
}

/**
 * The unified closed-hour reader rule: what a route stands at for every non-operator reader at `asOfMs` (the start of
 * the current UTC hour), so no reader sees evidence of the hour in progress. A route written in a completed hour reads
 * its assessment; one written in the hour in progress reads the assessment it stood at before that hour began
 * (`closedAssessment`); either across a binding that changed since (`projectAssessmentForEpoch`), and as it reads at
 * `asOfMs` (`standingAt`: a positive standing older than twelve hours reads `insufficient`). A closed hour dated after
 * `asOfMs` is corrupt and reads `insufficient` (`future` says so, for the caller's warning).
 */
export function closedHourAssessment(row: StoredRoute | null, currentEpoch: string, covered: boolean, asOfMs: number): { readonly assessment: Assessment; readonly future: boolean } {
  if (!covered) return { assessment: NOT_COVERED, future: false };
  if (row === null) return { assessment: INSUFFICIENT, future: false };
  if (row.closedHourMs !== null && row.closedHourMs > asOfMs) return { assessment: INSUFFICIENT, future: true };
  const raw = row.observedAtMs < asOfMs ? row.assessment : row.closedAssessment;
  return { assessment: standingAt(projectAssessmentForEpoch(raw, epochOf(row.generation, row.configFingerprint), currentEpoch, covered), asOfMs), future: false };
}

/**
 * An assessment with only what the public shape and the closed-hour rule read (its status, its freshness, and its
 * method records' status, authority and observation time, which a rotation's projection reads): what a process that
 * serves public reads keeps (gray-jobs' catalog), so nothing internal is held where it is not needed and every reader
 * projects a rotated route alike.
 */
export function slimAssessment(a: Assessment): Assessment {
  const records = methodRecords(a);
  const methods: Record<string, Json> | null = records === null ? null : {};
  for (const [method, r] of records ?? []) methods![method] = { status: r.status, authority: r.authority, observed_at_ms: r.observedAtMs };
  return { v: 1, status: a.status, signals: null, freshness: a.freshness, probe: { hint: "none" }, diagnostics: diagnostics(methods === null ? null : { methods }) };
}
