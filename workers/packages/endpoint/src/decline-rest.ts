import type { ProbeLease } from "./circuit.ts";

/**
 * Per-mode all-declined rest and 15-minute pacing saturation state machines for confidential-lane
 * relay routes (single canonical pure-functional owner, proved in `specs/lean/GraySpecs/DeclineRest.lean`).
 *
 * A relay can decline one request mode while serving the other (e.g., declining every buffered
 * request while serving streamed requests). Streamed and buffered traffic therefore hold
 * independent decline streaks, backoff steps, rest windows, and recovery probe leases:
 * - buffered declines never rest streamed traffic;
 * - streamed successes never reset a buffered decline streak;
 * - pacing-caused declines (`relay_pacing_declined`) are excluded from decline-rest and instead
 *   feed the 15-minute rolling saturation monitor (`PacingSaturationWindow`).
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
   * Rest deadline (`restUntil`) for which `endpoint_decline_mode_asymmetric` was already emitted.
   * Persisted so the alert fires at most once per `(failingMode, restUntil)` escalation episode even
   * across DO evictions, and re-arms automatically if a failed probe escalates to a newer `restUntil`.
   */
  readonly asymmetricAlertedUntil?: number;
  /**
   * True when this slot's decline streak/rest originated from requests that passed the route's
   * `accepted_clients` check (`clientAdmitted: true`, B2). On an exempt route (`declineRestExempt: true`),
   * only admitted-client slots survive config sync, hold recovery probe leases, or emit asymmetric alerts.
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
 * Effective decline-rest deadline (Unix ms, or 0 when not resting) for `mode` on `view`.
 * Modern roots publish `declineRestByMode`; legacy roots publish only `declineRestUntil` (which applies to all modes).
 */
export function declineRestUntilFor(
  view: { readonly declineRestUntil?: number; readonly declineRestByMode?: DeclineRestByMode } | null,
  mode: DeclineMode,
): number {
  if (view === null) return 0;
  if (view.declineRestByMode !== undefined) return view.declineRestByMode[mode] ?? 0;
  return view.declineRestUntil ?? 0;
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

/** Builds the `RootView` projection: `declineRestByMode` when any mode rests, plus legacy `declineRestUntil` for `stream`. */
export function projectDeclineRestView(slots: DeclineSlotsDurable): { readonly declineRestUntil?: number; readonly declineRestByMode?: DeclineRestByMode } {
  const streamUntil = slots.stream?.restUntil ?? 0;
  const bufferedUntil = slots.buffered?.restUntil ?? 0;
  if (streamUntil <= 0 && bufferedUntil <= 0) return {};
  const declineRestByMode: DeclineRestByMode = {
    ...(streamUntil > 0 ? { stream: streamUntil } : {}),
    ...(bufferedUntil > 0 ? { buffered: bufferedUntil } : {}),
  };
  return {
    ...(streamUntil > 0 ? { declineRestUntil: streamUntil } : {}),
    declineRestByMode,
  };
}

/** Per-mode decline-rest state projected into `RootHealth` and `ops/route-health`. */
export interface DeclineSlotHealth {
  readonly untilMs: number | null;
  readonly step: number;
  readonly streak: number;
}

/** Route-level decline-rest health across both modes plus whether client-policy exemption is active. */
export interface DeclineRestHealth {
  readonly exempt: boolean;
  readonly stream: DeclineSlotHealth;
  readonly buffered: DeclineSlotHealth;
}

/** Builds a compact per-mode decline-rest health summary from durable slot state. */
export function declineSlotHealthOf(slot: DeclineSlotDurable | undefined): DeclineSlotHealth {
  const until = slot?.restUntil ?? 0;
  return {
    untilMs: until > 0 ? until : null,
    step: slot?.backoffStep ?? 0,
    streak: slot?.streak ?? 0,
  };
}

/** Builds route-level decline-rest health for `RootHealth` and `ops/route-health`. */
export function declineRestHealthOf(slots: DeclineSlotsDurable, exempt: boolean): DeclineRestHealth {
  return {
    exempt,
    stream: declineSlotHealthOf(slots.stream),
    buffered: declineSlotHealthOf(slots.buffered),
  };
}

export interface SlotStepResult {
  readonly slot: DeclineSlotDurable | undefined;
  readonly changed: boolean;
  readonly viewChanged: boolean;
}

/** Resets a mode slot after any dialed vendor response in that mode. */
export function clearDeclineSlot(slot: DeclineSlotDurable | undefined): SlotStepResult {
  if (isDeclineSlotEmpty(slot)) return { slot: undefined, changed: false, viewChanged: false };
  return { slot: undefined, changed: true, viewChanged: (slot?.restUntil ?? 0) > 0 };
}

/** Result of updating `declineRestExempt` configuration against persisted mode slots (`applyDeclineRestExemptConfig`). */
export interface DeclineRestExemptTransition {
  readonly exempt: boolean;
  readonly slots: DeclineSlotsDurable;
  readonly changed: boolean;
  readonly viewChanged: boolean;
}

/** Input to the pure decline-rest probe claim decision (`decideDeclineProbeClaim`). */
export interface DeclineProbeClaimDecisionInput {
  readonly slot: DeclineSlotDurable | undefined;
  readonly now: number;
  readonly exempt: boolean;
  readonly clientAdmitted: boolean;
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
 * Pure configuration transition for `declineRestExempt`:
 * - When `nextExempt === true`: preserves any active `admitted: true` slot (so periodic `configure()` calls
 *   never wipe an active admitted-client rest), while clearing any non-admitted pre-policy slots immediately
 *   and flagging `viewChanged` if a cleared slot held `restUntil > 0`.
 * - When `nextExempt === false`: clears `exempt`, keeps existing slots untouched.
 * - When `nextExempt === undefined`: no-op.
 */
export function applyDeclineRestExemptConfig(
  slots: DeclineSlotsDurable,
  wasExempt: boolean,
  nextExempt: boolean | undefined,
): DeclineRestExemptTransition {
  if (nextExempt === undefined) return { exempt: wasExempt, slots, changed: false, viewChanged: false };
  if (!nextExempt) {
    return { exempt: false, slots, changed: wasExempt, viewChanged: false };
  }
  const keepStream = !isDeclineSlotEmpty(slots.stream) && slots.stream?.admitted === true ? slots.stream : undefined;
  const keepBuffered = !isDeclineSlotEmpty(slots.buffered) && slots.buffered?.admitted === true ? slots.buffered : undefined;
  const streamCleared = !isDeclineSlotEmpty(slots.stream) && keepStream === undefined;
  const bufferedCleared = !isDeclineSlotEmpty(slots.buffered) && keepBuffered === undefined;
  const viewChanged =
    (streamCleared && (slots.stream?.restUntil ?? 0) > 0) ||
    (bufferedCleared && (slots.buffered?.restUntil ?? 0) > 0);
  const changed = !wasExempt || streamCleared || bufferedCleared;
  const nextSlots: DeclineSlotsDurable = {
    ...(keepStream === undefined ? {} : { stream: keepStream }),
    ...(keepBuffered === undefined ? {} : { buffered: keepBuffered }),
  };
  return { exempt: true, slots: nextSlots, changed, viewChanged };
}

/**
 * Pure decision for decline-rest probe claims (`EndpointRootCore.claimProbe`):
 * - Non-resting slots, or stale non-admitted slots on an exempt route, return `not_resting`.
 * - Active admitted-client rests on an exempt route refuse unchecked (`!clientAdmitted`) callers
 *   with `cooling` (`retryAt: slot.restUntil <= now`, zero shard cache poison) so only admitted
 *   requests consume recovery probe leases.
 */
export function decideDeclineProbeClaim(input: DeclineProbeClaimDecisionInput): DeclineProbeClaimDecision {
  const { slot, now, exempt, clientAdmitted, sameExistingClaim, circuitQuarantinedUntil } = input;
  const restUntil = slot?.restUntil ?? 0;
  if (restUntil <= 0) return { kind: "not_resting" };
  if (exempt && slot?.admitted !== true) return { kind: "not_resting" };
  if (slot!.probe != null && sameExistingClaim && now <= slot!.probe.leaseUntil) {
    return { kind: "idempotent", probeId: slot!.probe.id, leaseUntil: slot!.probe.leaseUntil };
  }
  if (now < restUntil) {
    return { kind: "refuse", reason: "cooling", retryAt: Math.max(restUntil, circuitQuarantinedUntil ?? restUntil) };
  }
  if (circuitQuarantinedUntil !== null && now < circuitQuarantinedUntil) {
    return { kind: "refuse", reason: "cooling", retryAt: circuitQuarantinedUntil };
  }
  if (slot!.probe != null && now <= slot!.probe.leaseUntil) {
    return { kind: "refuse", reason: "probe_in_flight", retryAt: slot!.probe.leaseUntil };
  }
  if (exempt && !clientAdmitted) {
    return { kind: "refuse", reason: "cooling", retryAt: restUntil };
  }
  return { kind: "grant" };
}

/**
 * Extends a mode's consecutive `relay_declined` streak while not resting. Trips decline-rest
 * once `nextStreak >= DECLINE_REST_MIN_STREAK && now - startMs >= DECLINE_REST_MIN_SPAN_MS`.
 *
 * B2 exemption rule: when `exempt === true` (route declares non-empty `accepted_clients`) and
 * `clientAdmitted === false` (request was not checked against `accepted_clients`, e.g. pre-filter
 * lane entry), the decline is ignored without modifying or clearing any existing slot state.
 * When `clientAdmitted === true` (or `exempt === false`), declines count normally and stamp
 * `admitted: true` whenever `clientAdmitted` is set.
 */
export function recordSlotDeclines(
  slot: DeclineSlotDurable | undefined,
  count: number,
  spanMs: number,
  now: number,
  exempt = false,
  clientAdmitted = false,
): SlotStepResult {
  if (exempt && !clientAdmitted) return { slot, changed: false, viewChanged: false };
  if (count <= 0 || (slot?.restUntil ?? 0) > 0) return { slot, changed: false, viewChanged: false };
  const prevStreak = slot?.streak ?? 0;
  const startMs = prevStreak === 0 || slot?.streakStartMs === undefined ? Math.max(0, now - Math.max(0, spanMs)) : slot.streakStartMs;
  const nextStreak = prevStreak + count;
  const admitted = clientAdmitted || slot?.admitted === true;
  if (nextStreak >= DECLINE_REST_MIN_STREAK && now - startMs >= DECLINE_REST_MIN_SPAN_MS) {
    const step = slot?.backoffStep ?? 0;
    const backoffMs = declineBackoffMs(step);
    const nextStep = nextDeclineBackoffStep(step);
    return {
      slot: {
        streak: nextStreak,
        streakStartMs: startMs,
        backoffStep: nextStep,
        restUntil: now + backoffMs,
        probe: null,
        ...(admitted ? { admitted: true as const } : {}),
      },
      changed: true,
      viewChanged: true,
    };
  }
  return {
    slot: {
      ...(slot ?? {}),
      streak: nextStreak,
      streakStartMs: startMs,
      ...(admitted ? { admitted: true as const } : {}),
    },
    changed: true,
    viewChanged: false,
  };
}

/**
 * Settles a decline-rest recovery probe outcome for one mode slot.
 *
 * B2 exemption rule: when `exempt === true` and `clientAdmitted === false`, a `declined` probe never
 * re-arms or escalates backoff (releases the lease on an `admitted` slot, or clears a stale non-admitted
 * slot). An admitted probe (`clientAdmitted === true`) on an exempt route escalates normally (`5m -> 15m -> 60m`).
 */
export function settleDeclineProbeSlot(
  slot: DeclineSlotDurable | undefined,
  probeId: string,
  signal: DeclineSignal,
  now: number,
  exempt = false,
  clientAdmitted = false,
): SlotStepResult {
  const matched = slot?.probe != null && slot.probe.id === probeId;
  if (signal === "neutral") {
    if (!matched) return { slot, changed: false, viewChanged: false };
    return { slot: { ...slot!, probe: null }, changed: true, viewChanged: false };
  }
  if (signal === "declined") {
    if (!matched) return { slot, changed: false, viewChanged: false };
    if (exempt && !clientAdmitted) {
      if (slot!.admitted === true) {
        return { slot: { ...slot!, probe: null }, changed: true, viewChanged: false };
      }
      return clearDeclineSlot(slot);
    }
    const step = slot?.backoffStep ?? 0;
    const backoffMs = declineBackoffMs(step);
    const nextStep = nextDeclineBackoffStep(step);
    const admitted = clientAdmitted || slot?.admitted === true;
    return {
      slot: {
        ...slot!,
        backoffStep: nextStep,
        restUntil: now + backoffMs,
        probe: null,
        ...(admitted ? { admitted: true as const } : {}),
      },
      changed: true,
      viewChanged: true,
    };
  }
  return clearDeclineSlot(slot);
}

/**
 * Pure asymmetric-mode detector: fires when one mode is actively resting (`restUntilMs > now`) at
 * backoff step >= 2 (`15m` or `60m`) and has not yet alerted for this `restUntilMs` episode, while
 * the opposite mode is not resting, has no active decline streak, and dialed traffic within
 * `DECLINE_ASYMMETRIC_SERVED_WINDOW_MS`.
 *
 * When `exempt === true`, only a failing slot created by admitted-client declines (`failing.admitted === true`)
 * can raise an asymmetric alert; non-admitted slots on exempt routes never alert.
 *
 * Once `restUntilMs <= now` (expired rest with no further traffic on the failing mode), or once
 * `asymmetricAlertedUntil === restUntilMs`, returns `null` so the alert never repeats every 30 min.
 */
export function asymmetricDeclineMode(
  slots: DeclineSlotsDurable,
  lastDialedAt: Readonly<Record<DeclineMode, number | null>>,
  now: number,
  exempt = false,
): DeclineAsymmetricAlert | null {
  for (const failingMode of DECLINE_MODES) {
    const failing = slots[failingMode];
    if (exempt && failing?.admitted !== true) continue;
    const restUntilMs = failing?.restUntil ?? 0;
    const backoffStep = failing?.backoffStep ?? 0;
    if (restUntilMs <= now || backoffStep < DECLINE_ASYMMETRIC_MIN_STEP) continue;
    if (failing?.asymmetricAlertedUntil === restUntilMs) continue;
    const servingMode = oppositeDeclineMode(failingMode);
    const serving = slots[servingMode];
    if ((serving?.restUntil ?? 0) > 0 || (serving?.streak ?? 0) > 0) continue;
    const servedAt = lastDialedAt[servingMode];
    if (servedAt !== null && now >= servedAt && now - servedAt <= DECLINE_ASYMMETRIC_SERVED_WINDOW_MS) {
      return { failingMode, servingMode, backoffStep, restUntilMs };
    }
  }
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
