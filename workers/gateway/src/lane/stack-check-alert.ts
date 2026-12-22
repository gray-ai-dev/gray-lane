import { alertResayDue } from "@gray/config/alert-resay";
import { emitStructuredLog } from "@gray/config/wide-log";
import type { LaneAlerts } from "./remote/alerts.ts";

/**
 * The relay stack VM's alert for Gray's own S18 check failing on a relay's call (`lane_stack_check_failed:<relay>`,
 * egress's `check_failed`): said at the first failure, said again every ALERT_RESAY_MS while failures go on
 * (`alertResayDue`), and resolved by the next call whose check passed (egress accepted an attempt). The relay is named by
 * its opaque id only. Kept in this isolate: a stack VM serves one relay, and a restart forgets an open alert, which
 * gray-alerts closes after its retention as it does any key it stops hearing.
 */

/** When the open alert was first said and last said; both null while none is open. */
export interface StackCheckAlert {
  readonly alertedMs: number | null;
  readonly saidMs: number | null;
}

export const STACK_CHECK_ALERT_QUIET: StackCheckAlert = Object.freeze({ alertedMs: null, saidMs: null });

/** What one call says of the check: it failed on Gray's side, it passed (an attempt was accepted), or neither. */
export type StackCheckSeen = "failed" | "passed" | "none";

/** The line a call makes the alert say: the alert, its resolve line, or nothing. */
export type StackCheckSay = "alert" | "resolved" | null;

/** The pure step: the alert's state after a call that saw `seen` at `nowMs`, and the line it says. */
export function stackCheckAlertStep(state: StackCheckAlert, seen: StackCheckSeen, nowMs: number): { readonly state: StackCheckAlert; readonly say: StackCheckSay } {
  if (seen === "failed") {
    if (state.alertedMs === null) return { state: { alertedMs: nowMs, saidMs: nowMs }, say: "alert" };
    if (alertResayDue(state.alertedMs, state.saidMs, nowMs)) return { state: { alertedMs: state.alertedMs, saidMs: nowMs }, say: "alert" };
    return { state, say: null };
  }
  if (seen === "passed" && state.alertedMs !== null) return { state: STACK_CHECK_ALERT_QUIET, say: "resolved" };
  return { state, say: null };
}

/** The alert's state by relay in this isolate. */
const alerts = new Map<string, StackCheckAlert>();

/** The alert key of a relay (its opaque id; `lane` on a VM that names none). */
export function stackCheckAlertKey(relayId: string | null): string {
  return `lane_stack_check_failed:${relayId ?? "lane"}`;
}

/** Steps the relay's alert for one call, writes the line it says and hands it to `send`, the VM's way to the alert router. */
export function noteStackCheck(relayId: string | null, seen: StackCheckSeen, nowMs: number, send?: LaneAlerts): StackCheckSay {
  const key = relayId ?? "lane";
  const { state, say } = stackCheckAlertStep(alerts.get(key) ?? STACK_CHECK_ALERT_QUIET, seen, nowMs);
  if (state.alertedMs === null) alerts.delete(key);
  else alerts.set(key, state);
  if (say === "alert") {
    const line = { level: "alert", event: "lane_stack_check_failed", alert_key: stackCheckAlertKey(relayId), relay_id: relayId, alerted_ms: state.alertedMs } as const;
    emitStructuredLog(line, { stream: "error" });
    send?.(line);
  } else if (say === "resolved") {
    const line = { level: "info", event: "lane_stack_check_failed_resolved", alert_key: stackCheckAlertKey(relayId), relay_id: relayId } as const;
    emitStructuredLog(line, { stream: "log" });
    send?.(line);
  }
  return say;
}

/** Forgets every relay's alert (tests that run several VMs in one isolate). */
export function resetStackCheckAlerts(): void {
  alerts.clear();
}
