/**
 * The HTTP statuses each error category is sent with: the one table /app/docs#errors and docs/api-errors.md render,
 * and scripts/ratchet-error-categories.mjs holds to every `new ApiError(status, code)` of the Workers (every
 * (category, status) the code emits is a row here, every row and example is emitted, and `retry` is what
 * `ApiError.shouldRetry()` sends as `x-should-retry`).
 */
import type { ErrorCategory } from "./category.ts";
import { detailedCodesOf, publicCode } from "./public-map.ts";

/** A response header an error of a row may carry besides `x-request-id` and `x-should-retry`, which every error carries. */
export type StatusHeader = "retry-after" | "x-gray-key-limit-reset";

export interface StatusRow {
  readonly status: number;
  /** Codes sent with this status in this category, the most common first. */
  readonly codes: readonly string[];
  /** Whether repeating the same request can succeed (`x-should-retry`). */
  readonly retry: boolean;
  /** Codes of the row that say `x-should-retry: false` although the row retries. */
  readonly noRetry?: readonly string[];
  /** Codes of the row that say `x-should-retry: true` although the row does not retry. */
  readonly retries?: readonly string[];
  readonly headers?: readonly StatusHeader[];
}

/**
 * Codes no repeat of the same request can pass, whatever their status: a spend limit, a duplicate, a request larger than
 * the gateway's memory for one, and a stored routing default the gateway cannot read, a 503 since the request is not at
 * fault, though only an admin saving the default again lifts it (product lead, 2026-10-23, release 4 decision 12).
 */
const NOT_RETRYABLE: ReadonlySet<string> = new Set(["key_spend_limit", "request_already_admitted", "gateway_memory_insufficient", "routing_default_invalid"]);

/** A code whose repeat can pass although its status says no: once the video is created, its key answers with the job. */
const RETRYABLE: ReadonlySet<string> = new Set(["video_still_creating"]);

/**
 * Whether repeating the same request can succeed (`x-should-retry`) when the gateway says nothing else (`ApiError.noRetry`):
 * rate limits, a body that timed out and gateway or provider failures yes, everything the caller must change no.
 */
export function retryable(status: number, code: string): boolean {
  if (NOT_RETRYABLE.has(code)) return false;
  if (RETRYABLE.has(code)) return true;
  return status === 408 || status === 429 || (status >= 500 && status <= 599);
}

/** What each header says, for the docs. */
export const STATUS_HEADERS: Readonly<Record<StatusHeader | "x-request-id" | "x-should-retry", string>> = {
  "x-request-id": "Every error: the request's id, also in the body. Quote it to support.",
  "x-should-retry": "Every error: true when repeating the same request can succeed.",
  "retry-after": "Seconds to wait before the retry, when Gray or the provider knows them.",
  "x-gray-key-limit-reset": "Unix seconds when the key's spend period ends; absent for a lifetime limit.",
};

export const ERROR_STATUS_TABLE: Readonly<Record<ErrorCategory, readonly StatusRow[]>> = {
  authentication: [
    { status: 401, codes: ["invalid_api_key", "missing_api_key", "api_key_revoked", "api_key_expired"], retry: false },
    { status: 403, codes: ["model_scope_denied", "api_key_owner_viewer", "card_keys_frozen"], retry: false },
  ],
  budget_exhausted: [{ status: 402, codes: ["insufficient_allocated_budget", "account_in_debt"], retry: false }],
  key_limit: [{ status: 429, codes: ["key_spend_limit"], retry: false, headers: ["retry-after", "x-gray-key-limit-reset"] }],
  rate_limited: [
    { status: 429, codes: ["key_rate_limit", "upstream_rate_limited", "gateway_capacity"], retry: true, headers: ["retry-after"] },
    { status: 503, codes: ["gateway_capacity"], retry: true, headers: ["retry-after"] },
  ],
  no_verified_route: [
    { status: 400, codes: ["unsupported_capability"], retry: false },
    { status: 409, codes: ["continuation_endpoint_unavailable"], retry: false },
    { status: 503, codes: ["no_available_provider", "provider_at_capacity", "supplier_quote_unavailable", "attested_upstream_unavailable", "all_endpoints_in_recovery", "private_pool_unavailable"], retry: true, headers: ["retry-after"] },
  ],
  routing_excluded: [{ status: 400, codes: ["routing_filter_excluded_all", "routing_max_price_excluded_all", "client_not_accepted"], retry: false }],
  region_unavailable: [{ status: 503, codes: ["region_unavailable"], retry: true }],
  invalid_request: [
    { status: 400, codes: ["invalid_request_field", "invalid_json", "request_exceeds_cost_ceiling", "context_length_exceeded"], retry: false },
    { status: 403, codes: ["lane_entry_required", "relay_policy_refused"], retry: false },
    { status: 404, codes: ["model_not_found", "video_not_found"], retry: false },
    { status: 405, codes: ["unsupported_protocol"], retry: false },
    { status: 409, codes: ["request_already_admitted", "video_not_ready"], retry: false, retries: ["video_still_creating"], headers: ["retry-after"] },
    { status: 410, codes: ["served_at_lane"], retry: false },
    { status: 413, codes: ["request_body_limit"], retry: false },
    { status: 415, codes: ["unsupported_content_encoding"], retry: false },
    { status: 422, codes: ["request_refused_by_routes", "context_length_exceeded"], retry: false },
  ],
  upstream_error: [
    { status: 409, codes: ["video_failed"], retry: false },
    { status: 502, codes: ["upstream_error", "upstream_unavailable", "invalid_upstream_response", "lane_relay_failed"], retry: true, headers: ["retry-after"] },
    { status: 503, codes: ["upstream_model_unavailable", "count_tokens_unavailable"], retry: true, headers: ["retry-after"] },
  ],
  upstream_timeout: [{ status: 502, codes: ["upstream_body_incomplete"], retry: true }],
  cancelled: [
    { status: 400, codes: ["request_body_incomplete"], retry: false },
    { status: 408, codes: ["request_body_timeout"], retry: true },
    { status: 499, codes: ["client_cancelled"], retry: false },
  ],
  internal: [
    { status: 409, codes: ["video_content_withheld"], retry: false },
    { status: 500, codes: ["internal_error"], retry: true },
    { status: 502, codes: ["invalid_native_mapping", "billing_usage_invalid", "entry_forward_invalid"], retry: true, headers: ["retry-after"] },
    { status: 503, codes: ["billing_finalize_failed", "billing_admission_unavailable", "service_maintenance"], retry: true, noRetry: ["routing_default_invalid"], headers: ["retry-after"] },
  ],
};

/** The table as docs/api-errors.md carries it (scripts/ratchet-error-categories.mjs --write). */
/**
 * A row as a customer reads it: its example codes under their public names (public-map.ts), once each. `noRetry` names
 * the public codes whose every detailed code says `x-should-retry: false`; `someNoRetry` those where only some do, so the
 * header, not the code, says whether a repeat can pass. `someRetry` names the public codes of a row that does not retry
 * where some detailed code does.
 */
export function publicRow(row: StatusRow): { codes: string[]; noRetry: string[]; someNoRetry: string[]; someRetry: string[] } {
  const codes = [...new Set(row.codes.map(publicCode))];
  const named = [...new Set((row.noRetry ?? []).map(publicCode))];
  const all = (code: string) => detailedCodesOf(code).every((member) => (row.noRetry ?? []).includes(member));
  return { codes, noRetry: named.filter(all), someNoRetry: named.filter((code) => !all(code)), someRetry: [...new Set((row.retries ?? []).map(publicCode))] };
}

/** The retry cell of a row in docs/api-errors.md. */
function retryCell(row: StatusRow): string {
  const { noRetry, someNoRetry, someRetry } = publicRow(row);
  const list = (codes: string[]) => codes.map((c) => `\`${c}\``).join(", ");
  if (!row.retry) return someRetry.length ? `no, but some ${list(someRetry)} say \`x-should-retry: true\`` : "no";
  const parts = [noRetry.length ? `not ${list(noRetry)}` : "", someNoRetry.length ? `some ${list(someNoRetry)} say \`x-should-retry: false\`` : ""];
  return parts.some(Boolean) ? `yes, but ${parts.filter(Boolean).join("; ")}` : "yes";
}

export function renderStatusTable(): string {
  const rows = ["| Category | Status | Retry | Headers | Codes, for example |", "| --- | --- | --- | --- | --- |"];
  for (const [category, entries] of Object.entries(ERROR_STATUS_TABLE)) {
    for (const row of entries) {
      const headers = (row.headers ?? []).map((h) => `\`${h}\``).join(", ") || "none";
      rows.push(`| \`${category}\` | ${row.status} | ${retryCell(row)} | ${headers} | ${publicRow(row).codes.map((c) => `\`${c}\``).join(", ")} |`);
    }
  }
  return rows.join("\n");
}
