import { emitStructuredLog } from "@gray/config/wide-log";
import type { StreamTimers } from "../client.ts";
import type { LargeBodyRefusal } from "./body-limits.ts";
import { laneSafeLog } from "./hooks.ts";

/** Warn threshold for bridge pre-work time before first upstream dial on a confidential lane request. */
export const LANE_BRIDGE_PRE_WORK_WARN_MS = 2_000;

/**
 * Sleeps for `ms` on the injected request timers when present (or platform `setTimeout`), waking early with `false` if
 * `signal` aborts. Shared by video-store and continuation retry loops so fake-clock tests stay deterministic.
 */
export function pauseMs(timers: Pick<StreamTimers, "setTimeout" | "clearTimeout"> | undefined, ms: number, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) return Promise.resolve(false);
  if (ms <= 0) return Promise.resolve(true);
  return new Promise<boolean>((resolve) => {
    let handle: unknown = null;
    const onAbort = (): void => {
      if (handle !== null) {
        if (timers !== undefined) timers.clearTimeout(handle);
        else clearTimeout(handle as ReturnType<typeof setTimeout>);
      }
      resolve(false);
    };
    const done = (): void => {
      signal?.removeEventListener("abort", onAbort);
      resolve(true);
    };
    if (signal !== undefined) signal.addEventListener("abort", onAbort, { once: true });
    handle = timers !== undefined ? timers.setTimeout(done, ms) : setTimeout(done, ms);
  });
}

/** Emits one structured, content-free warning line through `laneSafeLog` via the single shared `console.warn` emitter. */
export function emitLaneSafeWarn(event: Record<string, unknown>): void {
  emitStructuredLog(laneSafeLog(event), { stream: "warn" });
}

/**
 * Emits one structured `large_body_concurrency_rejected` warning with zero raw body or secret fields. `reason` names the
 * limit that refused (`isolate_full`, `workspace_reading`; body-limits.ts `largeBodyGate`), so a read can tell a full
 * isolate from one workspace at its cap; both answer the client the same 503.
 */
export function warnLargeBodyConcurrencyRejected(retryAfterS: number, requestId?: string, reason?: LargeBodyRefusal): void {
  emitLaneSafeWarn({
    level: "warn",
    event: "large_body_concurrency_rejected",
    ...(requestId === undefined ? {} : { request_id: requestId }),
    ...(reason === undefined ? {} : { reason }),
    stage: "body",
    code: "gateway_capacity",
    status: 503,
    retry_after_s: retryAfterS,
  });
}

/**
 * Emits one structured, content-free `json_body_memory_rejected` warning: the bytes of JSON bodies a stack VM holds at once
 * had no room for this one, which its entry is told as 503 `peer_overloaded`. Full slots say
 * `large_body_concurrency_rejected` instead, so a read of the log can tell the two limits apart.
 */
export function warnJsonPoolFull(retryAfterS: number, requestId?: string): void {
  emitLaneSafeWarn({
    level: "warn",
    event: "json_body_memory_rejected",
    ...(requestId === undefined ? {} : { request_id: requestId }),
    reason: "json_pool_full",
    stage: "body",
    code: "gateway_capacity",
    status: 429,
    retry_after_s: retryAfterS,
  });
}

/**
 * Emits one structured, content-free `warn` line when a confidential lane request spends more than
 * {@link LANE_BRIDGE_PRE_WORK_WARN_MS} in Gray bridge pre-work before its first upstream dial (or pre-phase refusal),
 * including endpoint permit acquisition (`acquire_ms`) and relay scheduler pick (`pick_ms`) times.
 */
export function warnSlowBridgePreWork(
  requestId: string,
  preMs: number,
  stage: string,
  timing?: { readonly acquireMs?: number; readonly pickMs?: number },
): boolean {
  const rounded = Math.round(preMs);
  if (rounded <= LANE_BRIDGE_PRE_WORK_WARN_MS) return false;
  const acquireMs = Math.round(Math.max(0, timing?.acquireMs ?? 0));
  const pickMs = Math.round(Math.max(0, timing?.pickMs ?? 0));
  emitLaneSafeWarn({
    level: "warn",
    event: "lane_bridge_pre_work_slow",
    request_id: requestId,
    stage,
    pre_ms: rounded,
    acquire_ms: acquireMs,
    pick_ms: pickMs,
    threshold_ms: LANE_BRIDGE_PRE_WORK_WARN_MS,
  });
  return true;
}
