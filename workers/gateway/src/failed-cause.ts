/** Why a request of the Workers gateway was answered 5xx, beside the invocation log, which has the status alone. */
export interface RequestFailedCauseLog {
  readonly level: "warn";
  readonly event: "gateway_request_failed";
  readonly request_id: string;
  readonly status: number;
  readonly code: string | null;
  /** What the supplier answered on the last attempt; null: it answered nothing, or none was asked. */
  readonly upstream_status: number | null;
  readonly endpoint_id: string | null;
}
/** What it reads of a request's record (sinks.ts `RequestRecord`); this file imports nothing, for the deploy's judge is tested with it. */
export interface FailedRequest {
  readonly requestId: string;
  readonly status: number;
  readonly errorCode: string | null;
  readonly attempts: readonly { readonly endpointId: string; readonly status: number | null }[];
}

/** That line, or null for a request that was not answered 5xx. No workspace, model, supplier or text. */
export function requestFailedCause(r: FailedRequest): RequestFailedCauseLog | null {
  if (r.status < 500) return null;
  const last = r.attempts.at(-1);
  return { level: "warn", event: "gateway_request_failed", request_id: r.requestId, status: r.status, code: r.errorCode, upstream_status: last?.status ?? null, endpoint_id: last?.endpointId ?? null };
}
