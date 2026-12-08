import type { ProbeLease } from "./circuit.ts";

/**
 * Universal `relay_declined` exemption and 15-minute pacing saturation state machines for confidential-lane
 * relay routes (single canonical pure-functional owner, proved in `specs/lean/GraySpecs/DeclineRest.lean`).
 *
 * `relay_declined` is the error type for requests a relay chooses not to serve; a decline never marks a route
 * failed, rested, suppressed, or unavailable on any route regardless of `accepted_clients`. Any stale pre-deploy
 * decline-rest slots persisted before rollout are neutralized automatically so no route remains rested.
 * Pacing-caused declines (`relay_pacing_declined`) continue feeding the 15-minute rolling saturation monitor
 * (`PacingSaturationWindow`).
 */

export const DECLINE_MODES = ["stream", "buffered"] as const;
export type DeclineMode = (typeof DECLINE_MODES)[number];

/** Consecutive non-pacing `relay_declined` outcomes with zero dialed calls required to enter mode decline-rest. */
export const DECLINE_REST_MIN_STREAK = 5;
/** Minimum elapsed span (ms) from streak start to triggering decline so a single burst does not trip decline-rest. */
export const DECLINE_REST_MIN_SPAN_MS = 60_000;
/** Backoff steps (ms) for per-mode all-declined rest: 5 min -> 15 min -> 60 min (capped at 60 min). */
export const DECLINE_REST_BACKOFF_MS = [300_000, 900_000, 3_600_000] as const;
/** Maximum backoff and Retry-After bound (ms) for per-mode all-declined rest (60 min). */
export const DECLINE_REST_MAX_BACKOFF_MS = DECLINE_REST_BACKOFF_MS[DECLINE_REST_BACKOFF_MS.length - 1]!;

/** Backoff step at or above which an asymmetric mode rest alerts ops while the opposite mode serves (step 2 = 15m). */
export const DECLINE_ASYMMETRIC_MIN_STEP = 2;
/** Window (ms) in which the opposite mode must have dialed traffic to count as actively serving for asymmetry alerts. */
export const DECLINE_ASYMMETRIC_SERVED_WINDOW_MS = DECLINE_REST_MAX_BACKOFF_MS;

/** Rolling 1-minute bucket width (ms) for the 15-minute relay pacing saturation monitor. */
export const PACING_SATURATION_BUCKET_MS = 60_000;
/** Number of 1-minute buckets in the rolling pacing saturation window (15 minutes). */
export const PACING_SATURATION_BUCKETS = 15;
/** Minimum elapsed span (ms) between earliest and latest pacing decline in the window (14 minutes) to suppress 1-minute bursts. */
export const PACING_SATURATION_MIN_SPAN_MS = 14 * PACING_SATURATION_BUCKET_MS;
/** Minimum total relay outcomes (dialed + declined + pacing-declined) in the 15-minute window before alerting. */
export const PACING_SATURATION_MIN_SAMPLES = 20;

export type DeclineSignal = "declined" | "dialed" | "neutral";

/** Per-mode durable state stored inside `RootDurable.declineSlots`. */
export interface DeclineSlotDurable {
  /** Consecutive `relay_declined` outcomes with zero dialed calls since `streakStartMs`; absent: 0. */
  readonly streak?: number;
  /** Root-clock ms when the current consecutive `relay_declined` streak started; absent: none. */
  readonly streakStartMs?: number;
  /**
   * Applied backoff steps in `0..DECLINE_REST_BACKOFF_MS.length`:
   * 0 = untripped; 1 = 5m rest applied; 2 = 15m rest applied; 3 = 60m rest applied (capped).
   */
  readonly backoffStep?: number;
  /** Rest end (Unix ms), kept past expiry until a single recovery probe clears or re-arms it; absent: not resting. */
  readonly restUntil?: number;
  /** Single probe lease currently testing this mode after `restUntil` expired; absent: none. */
  readonly probe?: ProbeLease | null;
  /**
   * Deprecated pre-deploy field (`asymmetricAlertedUntil`) retained only so `EndpointRootCore` can read and
   * neutralize persisted pre-deploy decline slots during rolling deploy (issue #1662); never written by new code.
   */
  readonly asymmetricAlertedUntil?: number;
  /**
   * Deprecated pre-deploy B2 flag retained only for reading/neutralizing persisted pre-deploy slots during rolling
   * deploy (issue #1662); `relay_declined` is universally exempt on all routes regardless of `accepted_clients`.
   */
  readonly admitted?: true;
}

/** Per-mode decline-rest slots stored on `RootDurable`. */
export interface DeclineSlotsDurable {
  readonly stream?: DeclineSlotDurable;
  readonly buffered?: DeclineSlotDurable;
}

/** Per-mode rest deadlines advertised on `RootView`. */
export interface DeclineRestByMode {
  readonly stream?: number;
  readonly buffered?: number;
}

/** Legacy root-level fields from builds before per-mode decline-rest (migrated into `stream`). */
export interface LegacyDeclineFields {
  readonly declineStreak?: number;
  readonly declineStreakStartMs?: number;
  readonly declineBackoffStep?: number;
  readonly declineRestUntil?: number;
  readonly declineProbe?: ProbeLease | null;
}

/** Alert emitted when one mode has escalated to backoff step >= 2 while the opposite mode actively serves. */
export interface DeclineAsymmetricAlert {
  readonly failingMode: DeclineMode;
  readonly servingMode: DeclineMode;
  readonly backoffStep: number;
  readonly restUntilMs: number;
}

/** Alert emitted when >50% of relay attempts over a sustained 15-minute window end in `relay_pacing_declined`. */
export interface PacingSaturationAlert {
  readonly pacingDeclines: number;
  readonly totalAttempts: number;
  readonly windowSpanMs: number;
}

/** Maps an optional request streaming flag onto its decline-rest mode (omitted defaults to `stream`). */
export function declineModeOf(stream: boolean | undefined): DeclineMode {
  return stream === false ? "buffered" : "stream";
}

export function oppositeDeclineMode(mode: DeclineMode): DeclineMode {
  return mode === "stream" ? "buffered" : "stream";
}

/**
 * Duration (ms) of the backoff applied when a mode is at `step` prior to escalation:
 * step 0 -> 5m (300_000), step 1 -> 15m (900_000), step >= 2 -> 60m (3_600_000).
 */
export function declineBackoffMs(step: number): number {
  const index = Math.max(0, Math.min(Math.trunc(step), DECLINE_REST_BACKOFF_MS.length - 1));
  return DECLINE_REST_BACKOFF_MS[index]!;
}

/** Next `backoffStep` recorded after applying `declineBackoffMs(step)`, capped at `DECLINE_REST_BACKOFF_MS.length` (3). */
export function nextDeclineBackoffStep(step: number): number {
  return Math.min(Math.max(0, Math.trunc(step)) + 1, DECLINE_REST_BACKOFF_MS.length);
}

/**
 * Probe id for a per-mode decline-rest probe:
 * - `stream`: `<version>.d<n>` (preserves existing stream probe id format)
 * - `buffered`: `<version>.db<n>`
 */
export function makeDeclineProbeId(version: number, nextProbe: number, mode: DeclineMode): string {
  return mode === "buffered" ? `${version}.db${nextProbe}` : `${version}.d${nextProbe}`;
}

/** Extracts the decline-rest mode encoded in a decline-rest probe id, or null for circuit-breaker probes/trials. */
export function parseDeclineProbeMode(probeId: string): DeclineMode | null {
  if (/^\d+\.db\d+$/.test(probeId)) return "buffered";
  if (/^\d+\.d(?:s)?\d+$/.test(probeId)) return "stream";
  return null;
}

/**
 * Effective decline-rest deadline (Unix ms) for `mode` on `view`: always `0`.
 * `relay_declined` is universally exempt from decline-rest on all routes, so even a stale pre-deploy
 * `RootView` read from shard disk never refuses traffic with `relay_decline_rest`.
 */
export function declineRestUntilFor(
  _view: { readonly declineRestUntil?: number; readonly declineRestByMode?: DeclineRestByMode } | null,
  _mode: DeclineMode,
): number {
  return 0;
}

/** True when a mode slot holds no active streak, backoff, rest, or probe lease. */
export function isDeclineSlotEmpty(slot: DeclineSlotDurable | undefined): boolean {
  if (slot === undefined) return true;
  return (
    (slot.restUntil ?? 0) === 0 &&
    (slot.streak ?? 0) === 0 &&
    slot.streakStartMs === undefined &&
    (slot.backoffStep ?? 0) === 0 &&
    slot.probe == null &&
    (slot.asymmetricAlertedUntil ?? 0) === 0
  );
}

/** Reads per-mode slots from a `RootDurable` row, migrating legacy root-level fields onto `stream` when absent. */
export function readDeclineSlots(root: LegacyDeclineFields & { readonly declineSlots?: DeclineSlotsDurable }): DeclineSlotsDurable {
  if (root.declineSlots !== undefined) return root.declineSlots;
  const legacyStream: DeclineSlotDurable = {
    ...(root.declineStreak !== undefined ? { streak: root.declineStreak } : {}),
    ...(root.declineStreakStartMs !== undefined ? { streakStartMs: root.declineStreakStartMs } : {}),
    ...(root.declineBackoffStep !== undefined ? { backoffStep: root.declineBackoffStep } : {}),
    ...(root.declineRestUntil !== undefined ? { restUntil: root.declineRestUntil } : {}),
    ...(root.declineProbe !== undefined ? { probe: root.declineProbe } : {}),
  };
  return isDeclineSlotEmpty(legacyStream) ? {} : { stream: legacyStream };
}

/** Builds the compact `DeclineSlotsDurable` object (or undefined when both slots are empty). */
export function compactDeclineSlots(stream: DeclineSlotDurable | undefined, buffered: DeclineSlotDurable | undefined): DeclineSlotsDurable | undefined {
  const s = isDeclineSlotEmpty(stream) ? undefined : stream;
  const b = isDeclineSlotEmpty(buffered) ? undefined : buffered;
  if (s === undefined && b === undefined) return undefined;
  return { ...(s === undefined ? {} : { stream: s }), ...(b === undefined ? {} : { buffered: b }) };
}

/** Builds the `RootView` projection: always empty because `relay_declined` never rests any route. */
export function projectDeclineRestView(_slots: DeclineSlotsDurable): { readonly declineRestUntil?: number; readonly declineRestByMode?: DeclineRestByMode } {
  return {};
}

/** Per-mode decline-rest state projected into `RootHealth` and `ops/route-health`. */
export interface DeclineSlotHealth {
  readonly untilMs: number | null;
  readonly step: number;
  readonly streak: number;
}

/** Route-level decline-rest health across both modes plus exemption flag (always `true`). */
export interface DeclineRestHealth {
  readonly exempt: boolean;
  readonly stream: DeclineSlotHealth;
  readonly buffered: DeclineSlotHealth;
}

/** Builds a compact per-mode decline-rest health summary: always idle under universal exemption. */
export function declineSlotHealthOf(_slot: DeclineSlotDurable | undefined): DeclineSlotHealth {
  return { untilMs: null, step: 0, streak: 0 };
}

/** Builds route-level decline-rest health for `RootHealth` and `ops/route-health` (universally exempt). */
export function declineRestHealthOf(_slots: DeclineSlotsDurable): DeclineRestHealth {
  return {
    exempt: true,
    stream: { untilMs: null, step: 0, streak: 0 },
    buffered: { untilMs: null, step: 0, streak: 0 },
  };
}

export interface SlotStepResult {
  readonly slot: DeclineSlotDurable | undefined;
  readonly changed: boolean;
  readonly viewChanged: boolean;
}

/** Clears a mode slot (idempotent no-op when already empty; signals `viewChanged` if a pre-deploy rest was active). */
export function clearDeclineSlot(slot: DeclineSlotDurable | undefined): SlotStepResult {
  if (isDeclineSlotEmpty(slot)) return { slot: undefined, changed: false, viewChanged: false };
  return { slot: undefined, changed: true, viewChanged: (slot?.restUntil ?? 0) > 0 };
}

/** Result of clearing any persisted pre-deploy decline-rest slots (`clearDeclineSlots`). */
export interface ClearDeclineSlotsResult {
  readonly slots: DeclineSlotsDurable;
  readonly changed: boolean;
  readonly viewChanged: boolean;
}

/** Neutralizes any persisted pre-deploy decline-rest slots across both modes (rolling-deploy safety). */
export function clearDeclineSlots(slots: DeclineSlotsDurable): ClearDeclineSlotsResult {
  const stream = clearDeclineSlot(slots.stream);
  const buffered = clearDeclineSlot(slots.buffered);
  return {
    slots: {},
    changed: stream.changed || buffered.changed,
    viewChanged: stream.viewChanged || buffered.viewChanged,
  };
}

/** Input to the pure decline-rest probe claim decision (`decideDeclineProbeClaim`). */
export interface DeclineProbeClaimDecisionInput {
  readonly slot: DeclineSlotDurable | undefined;
  readonly now: number;
  readonly sameExistingClaim: boolean;
  readonly circuitQuarantinedUntil: number | null;
}

/** Pure outcome of evaluating a decline-rest probe claim before falling back to circuit-breaker probes. */
export type DeclineProbeClaimDecision =
  | { readonly kind: "not_resting" }
  | { readonly kind: "idempotent"; readonly probeId: string; readonly leaseUntil: number }
  | { readonly kind: "refuse"; readonly reason: "cooling" | "probe_in_flight"; readonly retryAt: number }
  | { readonly kind: "grant" };

/**
 * Pure decision for decline-rest probe claims (`EndpointRootCore.claimProbe`):
 * always returns `not_resting` so decline-rest never blocks, cools, or leases recovery probes on any route.
 */
export function decideDeclineProbeClaim(_input: DeclineProbeClaimDecisionInput): DeclineProbeClaimDecision {
  return { kind: "not_resting" };
}

/**
 * Pure decline recording step: universally exempt on all routes. Never increments streaks or arms `restUntil`,
 * and clears any stale pre-deploy slot state if present.
 */
export function recordSlotDeclines(
  slot: DeclineSlotDurable | undefined,
  _count: number,
  _spanMs: number,
  _now: number,
): SlotStepResult {
  return clearDeclineSlot(slot);
}

/**
 * Pure decline probe settlement step: universally exempt on all routes. Never re-arms or escalates backoff,
 * and clears any stale pre-deploy slot/probe lease if present.
 */
export function settleDeclineProbeSlot(
  slot: DeclineSlotDurable | undefined,
  _probeId: string,
  _signal: DeclineSignal,
  _now: number,
): SlotStepResult {
  return clearDeclineSlot(slot);
}

/**
 * Pure asymmetric-mode detector: always returns `null` because `relay_declined` never rests any mode or
 * emits `endpoint_decline_mode_asymmetric` on any route.
 */
export function asymmetricDeclineMode(
  _slots: DeclineSlotsDurable,
  _lastDialedAt: Readonly<Record<DeclineMode, number | null>>,
  _now: number,
): DeclineAsymmetricAlert | null {
  return null;
}

/**
 * Pure integer saturation predicate (`> 50%`, zero floating-point drift):
 * true iff total relay outcomes >= 20, earliest-to-latest pacing span >= 14 min, and `2 * pacing > total`.
 */
export function evaluatePacingSaturation(pacingDeclines: number, totalAttempts: number, pacingSpanMs: number): boolean {
  return (
    totalAttempts >= PACING_SATURATION_MIN_SAMPLES &&
    pacingSpanMs >= PACING_SATURATION_MIN_SPAN_MS &&
    pacingDeclines * 2 > totalAttempts
  );
}

/** Compact JSON-safe bucket persisted in `RootDurable.pacingBuckets` during active pacing episodes. */
export interface PacingBucketDurable {
  readonly minute: number;
  readonly pacing: number;
  readonly total: number;
  readonly firstPacingAtMs?: number;
  readonly lastPacingAtMs?: number;
}

interface PacingBucket {
  minute: number;
  pacing: number;
  total: number;
  firstPacingAtMs: number;
  lastPacingAtMs: number;
}

/**
 * Fixed-size 15-slot 1-minute ring buffer tracking sustained `relay_pacing_declined` share.
 *
 * Persistence invariant: `EndpointRootCore` persists `snapshot(now)` on `RootDurable.pacingBuckets`
 * only while pacing declines are active (zero SQLite writes on healthy traffic), and restores it on
 * same-build DO wakes so low-volume sustained saturation (e.g. 20 requests over 15 minutes across
 * ~10s DO idle evictions) still fires reliably. Another build drops it via `restoreOtherBuild`.
 */
export class PacingSaturationWindow {
  private readonly buckets: PacingBucket[];

  constructor() {
    this.buckets = Array.from({ length: PACING_SATURATION_BUCKETS }, () => ({
      minute: Number.NEGATIVE_INFINITY,
      pacing: 0,
      total: 0,
      firstPacingAtMs: Number.POSITIVE_INFINITY,
      lastPacingAtMs: Number.NEGATIVE_INFINITY,
    }));
  }

  clear(): void {
    for (let i = 0; i < PACING_SATURATION_BUCKETS; i += 1) {
      const b = this.buckets[i]!;
      b.minute = Number.NEGATIVE_INFINITY;
      b.pacing = 0;
      b.total = 0;
      b.firstPacingAtMs = Number.POSITIVE_INFINITY;
      b.lastPacingAtMs = Number.NEGATIVE_INFINITY;
    }
  }

  restore(buckets: readonly PacingBucketDurable[] | undefined, now: number): void {
    this.clear();
    if (!Array.isArray(buckets) || buckets.length === 0 || !Number.isFinite(now)) return;
    const minute = Math.floor(now / PACING_SATURATION_BUCKET_MS);
    const minMinute = minute - PACING_SATURATION_BUCKETS;
    for (const raw of buckets) {
      if (
        raw === null ||
        typeof raw !== "object" ||
        !Number.isSafeInteger(raw.minute) ||
        !Number.isSafeInteger(raw.pacing) ||
        !Number.isSafeInteger(raw.total) ||
        raw.total <= 0 ||
        raw.pacing < 0 ||
        raw.pacing > raw.total ||
        raw.minute <= minMinute ||
        raw.minute > minute
      ) {
        continue;
      }
      const slotIdx = ((raw.minute % PACING_SATURATION_BUCKETS) + PACING_SATURATION_BUCKETS) % PACING_SATURATION_BUCKETS;
      const slot = this.buckets[slotIdx]!;
      const hasPacingTs = raw.pacing > 0 && Number.isFinite(raw.firstPacingAtMs) && Number.isFinite(raw.lastPacingAtMs);
      slot.minute = raw.minute;
      slot.pacing = raw.pacing;
      slot.total = raw.total;
      slot.firstPacingAtMs = hasPacingTs ? raw.firstPacingAtMs! : Number.POSITIVE_INFINITY;
      slot.lastPacingAtMs = hasPacingTs ? raw.lastPacingAtMs! : Number.NEGATIVE_INFINITY;
    }
  }

  snapshot(now: number): readonly PacingBucketDurable[] {
    if (!Number.isFinite(now)) return [];
    const minute = Math.floor(now / PACING_SATURATION_BUCKET_MS);
    const minMinute = minute - PACING_SATURATION_BUCKETS;
    const out: PacingBucketDurable[] = [];
    for (let i = 0; i < PACING_SATURATION_BUCKETS; i += 1) {
      const b = this.buckets[i]!;
      if (b.minute <= minMinute || b.minute > minute || b.total <= 0) continue;
      const hasPacingTs = b.pacing > 0 && Number.isFinite(b.firstPacingAtMs) && Number.isFinite(b.lastPacingAtMs);
      out.push({
        minute: b.minute,
        pacing: b.pacing,
        total: b.total,
        ...(hasPacingTs ? { firstPacingAtMs: b.firstPacingAtMs, lastPacingAtMs: b.lastPacingAtMs } : {}),
      });
    }
    out.sort((a, b) => a.minute - b.minute);
    return out;
  }

  record(now: number, pacingDeclines: number, totalAttempts: number): PacingSaturationAlert | null {
    if (!Number.isFinite(now) || totalAttempts <= 0 || pacingDeclines < 0) return null;
    const pacing = Math.min(Math.trunc(pacingDeclines), Math.trunc(totalAttempts));
    const total = Math.trunc(totalAttempts);
    const minute = Math.floor(now / PACING_SATURATION_BUCKET_MS);
    const slotIdx = ((minute % PACING_SATURATION_BUCKETS) + PACING_SATURATION_BUCKETS) % PACING_SATURATION_BUCKETS;
    const slot = this.buckets[slotIdx]!;
    if (slot.minute !== minute) {
      slot.minute = minute;
      slot.pacing = pacing;
      slot.total = total;
      slot.firstPacingAtMs = pacing > 0 ? now : Number.POSITIVE_INFINITY;
      slot.lastPacingAtMs = pacing > 0 ? now : Number.NEGATIVE_INFINITY;
    } else {
      slot.pacing += pacing;
      slot.total += total;
      if (pacing > 0) {
        if (now < slot.firstPacingAtMs) slot.firstPacingAtMs = now;
        if (now > slot.lastPacingAtMs) slot.lastPacingAtMs = now;
      }
    }
    if (pacing === 0) return null;
    const minMinute = minute - PACING_SATURATION_BUCKETS;
    let sumPacing = 0;
    let sumTotal = 0;
    let earliestPacing = Number.POSITIVE_INFINITY;
    let latestPacing = Number.NEGATIVE_INFINITY;
    for (let i = 0; i < PACING_SATURATION_BUCKETS; i += 1) {
      const b = this.buckets[i]!;
      if (b.minute <= minMinute || b.minute > minute || b.total <= 0) continue;
      sumPacing += b.pacing;
      sumTotal += b.total;
      if (b.pacing > 0) {
        if (b.firstPacingAtMs < earliestPacing) earliestPacing = b.firstPacingAtMs;
        if (b.lastPacingAtMs > latestPacing) latestPacing = b.lastPacingAtMs;
      }
    }
    const spanMs = earliestPacing <= latestPacing ? latestPacing - earliestPacing : 0;
    if (!evaluatePacingSaturation(sumPacing, sumTotal, spanMs)) return null;
    return { pacingDeclines: sumPacing, totalAttempts: sumTotal, windowSpanMs: spanMs };
  }
}
