import { emitStructuredLog } from "@gray/config/wide-log";
import type { BodyScanTrapStage } from "@gray/json";
import type { JsonBodyRefusal, LargeBodyRefusal } from "./body-limits.ts";
import type { LargeBodyBlock, LargeBodyWaitEnd } from "./large-body-line.ts";
import { laneSafeLog } from "./hooks.ts";
import type { SlowBridgeCall } from "./remote/client.ts";

/** Warn threshold for bridge pre-work time before first upstream dial on a confidential lane request. */
export const LANE_BRIDGE_PRE_WORK_WARN_MS = 2_000;

export { pauseMs } from "./pause.ts";

/** One line for a slow call to the bridge that a request waited for (remote/client.ts `SlowBridgeCall`). */
export function warnSlowBridgeCall(call: SlowBridgeCall): void {
  emitLaneSafeWarn({
    level: "warn",
    event: "lane_bridge_call_slow",
    ...(call.requestId === undefined ? {} : { request_id: call.requestId }),
    bridge_op: call.op,
    ...(call.code === undefined ? {} : { code: call.code }),
    took_ms: Math.round(call.tookMs),
    own_ms: Math.round(call.ownMs),
    ...(call.took === undefined ? {} : { bridge_ms: call.took.bridgeMs, bridge_work_ms: call.took.workMs }),
  });
}

/** Emits one structured, content-free warning line through `laneSafeLog` via the single shared `console.warn` emitter. */
export function emitLaneSafeWarn(event: Record<string, unknown>): void {
  emitStructuredLog(laneSafeLog(event), { stream: "warn" });
}

/**
 * Emits one structured, content-free error line when the fused WASM JSON body scanner traps.
 * Carries only the fixed event name, lifecycle stage (`init` | `push` | `finish`), and optional
 * opaque `request_id` — never error text or customer body content.
 */
export function logBodyScanTrapped(stage: BodyScanTrapStage, requestId?: string): void {
  emitStructuredLog(
    laneSafeLog({
      level: "error",
      event: "lane_body_scan_trapped",
      stage,
      ...(requestId === undefined ? {} : { request_id: requestId }),
    }),
    { stream: "error" },
  );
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
 * One `large_body_waited` line for a large body that waited for its place (large-body-line.ts): how long, how it ended
 * (`placed`, `timed_out`, `client_left`) and the limit it met when it came. A refusal after it has its own line too.
 */
export function noteLargeBodyWaited(requestId: string, end: LargeBodyWaitEnd, waitedMs: number, block: LargeBodyBlock): void {
  emitLaneSafeWarn({ level: end === "placed" ? "info" : "warn", event: "large_body_waited", request_id: requestId, reason: block, wait_end: end, waited_ms: Math.round(waitedMs), stage: "body" });
}

/**
 * Emits one structured `json_body_memory_rejected` warning with zero raw body or secret fields: a JSON body found no room
 * in the memory held for them. `reason` names the limit (`JsonBodyRefusal`). The client is answered 429 `gateway_capacity`
 * when room comes back by itself, and 413 `request_body_limit` for a body above its own bound (`limit_source:
 * gateway_memory` for both). A stack VM answers its entry 503 `peer_overloaded` instead, and the entry tries another route.
 */
export function warnJsonBodyRejected(retryAfterS: number, requestId: string | undefined, reason: JsonBodyRefusal): void {
  const line = { level: "warn", event: "json_body_memory_rejected", ...(requestId === undefined ? {} : { request_id: requestId }), reason, stage: "body" } as const;
  emitLaneSafeWarn(reason === "json_parsed_body_limit" ? { ...line, code: "request_body_limit", status: 413 } : { ...line, code: "gateway_capacity", status: 429, retry_after_s: retryAfterS });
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
