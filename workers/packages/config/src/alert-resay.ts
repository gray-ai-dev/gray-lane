/**
 * When an alert that still holds is said again (`@gray/config/alert-resay`, re-exported by the package root).
 *
 * A leaf module with no imports, so a Worker that needs only this (the lane entry's stack-check alert) reads it without
 * the package root, whose settings tables the lane bundle must not carry (public-source.sh exports every file a bundle
 * reads: gateway/test/lane/bundle-inputs.test.ts).
 *
 * Pure code, erasable TypeScript only: loaded by workerd, vitest and Node (deploy checks).
 */

/**
 * How long an alert that still holds goes between two of its lines, for a cause that waits for its resolve line
 * (gray-alerts catalog.ts `resolvedBy`). gray-alerts closes an open key it heard nothing of for ALERT_KEY_RETENTION_MS
 * (`alert_key_closed_unresolved`, a day at least), whether or not its cause ended: on 2026-12-11 (production) an endpoint
 * whose maintenance jobs still failed had its key closed 7 days after its one line. A producer that keeps saying it
 * every ALERT_RESAY_MS while it holds (`alertResayDue`) keeps the key open until its resolve line, or opens it again
 * (and pages) should gray-alerts have closed it. Under the shortest retention with room for the producer's own period.
 */
export const ALERT_RESAY_MS = 6 * 3_600_000;

/**
 * Whether an alert that still holds is due to be said again at `nowMs`: ALERT_RESAY_MS after it was last said (`saidMs`,
 * or `alertedMs` when the producer kept no time of its last line). One never said (`alertedMs` null) is not.
 */
export function alertResayDue(alertedMs: number | null, saidMs: number | null, nowMs: number): boolean {
  if (alertedMs === null) return false;
  return nowMs - (saidMs ?? alertedMs) >= ALERT_RESAY_MS;
}
