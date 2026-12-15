import { MAINTENANCE_RETRY_AFTER_SECONDS, MaintenanceSwitch } from "@gray/config/maintenance";
import { ApiError, shapeOf, type Origins } from "@gray/errors";
import { withDetailedCode } from "./detailed-code.ts";

/**
 * The gateway's maintenance answer (GRAY_MAINTENANCE, @gray/config maintenance-mode.ts; docs/cloudflare-native/cutover.md 2.1):
 * while it is on, every request but the operator probe gets 503 `service_maintenance` with `retry-after`, in the shape
 * of the API the client called, so that the SDKs wait and retry instead of hanging on a host that answers nothing.
 */

/** The isolate's switch: a malformed value is logged once per isolate, not once per request. */
export const maintenanceMode = new MaintenanceSwitch("gateway");

/** 503 `service_maintenance` with `retry-after`: the gateway's own answer, and the entry's to the bridge's maintenance refusal. */
export function maintenanceError(): ApiError {
  return new ApiError(503, "service_maintenance").withRetryAfter(BigInt(MAINTENANCE_RETRY_AFTER_SECONDS));
}

export function maintenanceAnswer(method: string, path: string, origins: Origins, requestId: string): Response {
  const error = maintenanceError();
  const rendered = error.render({ shape: shapeOf(path), origins, requestId });
  // To a HEAD without its body, as every answer of this Worker's routes to one.
  return withDetailedCode(new Response(method === "HEAD" ? null : rendered.body, { status: rendered.status, headers: rendered.headers }), error.code);
}
