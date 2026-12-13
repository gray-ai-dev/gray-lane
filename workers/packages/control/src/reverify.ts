import { isProtocol, type Protocol } from "@gray/protocol";

/**
 * Signals asking background maintenance to re-verify a direct-API route ahead of its daily schedule:
 * - `permanent_refusal`: an upstream deterministic model-gone refusal (`route_fault` with a counted failure)
 *   or billing/quota/account refusal (`credential` with a counted failure, or a non-rate rest: `credit`,
 *   `quota`, `auth`, `restricted`);
 * - `circuit_open`: a sustained circuit-breaker `open` transition in `EndpointRootDO` (three consecutive
 *   first-call failures, or at least five recent first calls failing at least 60%).
 *
 * - `probe_due`: a circuit's recovery probe has been due with no request carrying it for ENDPOINT_PROBE_CEILING_SECONDS
 *   (`EndpointRootDO`): maintenance sends one model check to the route, which the root admits as the probe. Unlike the
 *   two above, it is sent for confidential-lane stack routes too, and it re-verifies nothing: it is the circuit's probe.
 *
 * A single transient 5xx, timeout, transport error or rate limit never produces any kind.
 */
export const REVERIFY_SIGNAL_KINDS = ["permanent_refusal", "circuit_open", "probe_due"] as const;
export type ReverifySignalKind = (typeof REVERIFY_SIGNAL_KINDS)[number];

/** Maximum signals accepted in one `ConsoleBackground.requestReverify` / `MaintenanceDO.triggerReverify` call. */
export const REVERIFY_BATCH_MAX = 128;

/** One direct-API binding to re-verify on demand (`ConsoleBackground.requestReverify`). */
export interface ReverifySignalInput {
  readonly endpointId: string;
  readonly generation: number;
  readonly fingerprint: string;
  readonly model: string;
  readonly protocol: Protocol;
  readonly kind: ReverifySignalKind;
  readonly observedMs: number;
}

/** Answer of `ConsoleBackground.requestReverify` / `MaintenanceDO.triggerReverify`. */
export interface ReverifySignalResult {
  readonly triggered: number;
  readonly deduped: number;
}

/**
 * Signal sent by `EndpointRootDO` to `ConfigDO.routeFailureSignal` when a route's circuit opens or a
 * non-rate failure rest (`credit`, `quota`, `auth`, `restricted`) is filed. `ConfigDO` resolves
 * `capacityKey` against its snapshot and forwards direct-API routes to `ConsoleBackground.requestReverify`.
 */
export interface RouteFailureSignalInput {
  readonly capacityKey: string;
  readonly kind: ReverifySignalKind;
  readonly observedMs: number;
}

/** Answer of `ConfigDO.routeFailureSignal`. */
export interface RouteFailureSignalResult {
  readonly forwarded: boolean;
}

export function isReverifySignalKind(value: unknown): value is ReverifySignalKind {
  return typeof value === "string" && (REVERIFY_SIGNAL_KINDS as readonly string[]).includes(value);
}

export function validReverifySignalInput(value: unknown): value is ReverifySignalInput {
  if (value === null || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.endpointId === "string" &&
    v.endpointId.length > 0 &&
    v.endpointId.length <= 256 &&
    typeof v.generation === "number" &&
    Number.isSafeInteger(v.generation) &&
    v.generation >= 0 &&
    typeof v.fingerprint === "string" &&
    v.fingerprint.length > 0 &&
    v.fingerprint.length <= 256 &&
    typeof v.model === "string" &&
    v.model.length > 0 &&
    v.model.length <= 256 &&
    typeof v.protocol === "string" &&
    isProtocol(v.protocol) &&
    isReverifySignalKind(v.kind) &&
    typeof v.observedMs === "number" &&
    Number.isSafeInteger(v.observedMs) &&
    v.observedMs >= 0
  );
}

export function validRouteFailureSignalInput(value: unknown): value is RouteFailureSignalInput {
  if (value === null || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.capacityKey === "string" &&
    v.capacityKey.length > 0 &&
    v.capacityKey.length <= 512 &&
    isReverifySignalKind(v.kind) &&
    typeof v.observedMs === "number" &&
    Number.isSafeInteger(v.observedMs) &&
    v.observedMs >= 0
  );
}
