/**
 * A route's standing from its methods' (`fuse`). Each method keeps its own state and assessment; the route stands at
 * the worst finding of its `verdict` methods (`not_model` > `mixed` > `consistent`), so a method only ever clears its
 * own finding: another method's `consistent` never clears a `mixed` one. A `screen` method never moves the route's
 * status; what it says is kept beside the others in the route's diagnostics, which operators read and no public or
 * provider API serializes (`publicAssessment`).
 */
import { diagnostics } from "./base.ts";
import type { Assessment, Finding, Json, MethodAuthority } from "./types.ts";

/** One method's assessment of a route, as `fuse` weighs it. */
export interface MethodEntry {
  readonly method: string;
  readonly authority: MethodAuthority;
  readonly assessment: Assessment;
}

const SEVERITY: Readonly<Record<Finding, number>> = { consistent: 0, mixed: 1, not_model: 2 };
const isFinding = (s: Assessment["status"]): s is Finding => s === "consistent" || s === "mixed" || s === "not_model";

type Seen = NonNullable<Assessment["freshness"]["active"]>;

/** The latest of the entries' evidence of one source, its samples summed; null when none has any. */
function seen(of: readonly (Seen | null)[]): Seen | null {
  const present = of.filter((s): s is Seen => s !== null);
  if (present.length === 0) return null;
  return { observedAtMs: Math.max(...present.map((s) => s.observedAtMs)), samples: present.reduce((n, s) => n + s.samples, 0) };
}

/** The later of two observation times; null is earlier than any. */
const later = (a: number | null, b: number | null): boolean => (a ?? Number.NEGATIVE_INFINITY) > (b ?? Number.NEGATIVE_INFINITY);

/**
 * The route's assessment from its methods' (`entries`), `covered` when some method checks its model. Status: the worst
 * finding of the `verdict` entries; without one, `insufficient` when covered (or a verdict entry says so), else
 * `not_covered`. Signals: the deciding entry's (on a tie, the one observed last), none without a finding. Freshness:
 * the latest observation and the samples of every verdict entry. Probe hint: `confirm` when a verdict entry asks for
 * one. Diagnostics: every entry's status, authority, observation time and own diagnostics, by method name. With one
 * verdict method, status, signals, freshness and hint are that method's own.
 */
export function fuse(entries: readonly MethodEntry[], covered: boolean): Assessment {
  const sorted = [...entries].sort((a, b) => (a.method < b.method ? -1 : a.method > b.method ? 1 : 0));
  const verdicts = sorted.filter((e) => e.authority === "verdict");
  let decider: MethodEntry | null = null;
  for (const e of verdicts) {
    const status = e.assessment.status;
    if (!isFinding(status)) continue;
    if (decider === null) {
      decider = e;
      continue;
    }
    const worst = decider.assessment.status as Finding;
    if (SEVERITY[status] > SEVERITY[worst] || (SEVERITY[status] === SEVERITY[worst] && later(e.assessment.freshness.observedAtMs, decider.assessment.freshness.observedAtMs))) decider = e;
  }
  const status: Assessment["status"] = decider !== null ? decider.assessment.status : covered || verdicts.some((e) => e.assessment.status === "insufficient") ? "insufficient" : "not_covered";
  let observedAtMs: number | null = null;
  for (const e of verdicts) if (later(e.assessment.freshness.observedAtMs, observedAtMs)) observedAtMs = e.assessment.freshness.observedAtMs;
  const methods: Record<string, Json> = {};
  for (const e of sorted) {
    methods[e.method] = { status: e.assessment.status, authority: e.authority, observed_at_ms: e.assessment.freshness.observedAtMs, diagnostics: e.assessment.diagnostics.data };
  }
  return {
    v: 1,
    status,
    signals: decider === null ? null : decider.assessment.signals,
    freshness: {
      observedAtMs,
      active: seen(verdicts.map((e) => e.assessment.freshness.active)),
      passive: seen(verdicts.map((e) => e.assessment.freshness.passive)),
    },
    probe: { hint: verdicts.some((e) => e.assessment.probe.hint === "confirm") ? "confirm" : "none" },
    diagnostics: diagnostics({ methods }),
  };
}
