/**
 * The public error codes (Brief 11, ruled 2026-12-14): a closed set, one code per case a client acts on. Every
 * site keeps writing its detailed code (`ApiError.code`), which Gray records, counts and branches on; what a customer
 * receives in `error.code` (and Google's `reason`, and a stream's error event) is `publicCode(code)`. HTTP status, category,
 * `x-should-retry`, `retry-after` and the message are computed from the detailed code as before, so only the code string
 * changes. The error-categories ratchet fails a customer-reachable code with no entry here, an entry whose target is not
 * in `PUBLIC_ERROR_CODE_SET`, and a member whose category differs from its target's.
 */
export const PUBLIC_ERROR_CODE_SET = [
  "account_in_debt",
  "api_key_expired",
  "api_key_forbidden",
  "api_key_revoked",
  "attested_upstream_unavailable",
  "client_cancelled",
  "client_not_accepted",
  "context_length_exceeded",
  "continuation_endpoint_conflict",
  "continuation_endpoint_unavailable",
  "count_tokens_unavailable",
  "gateway_capacity",
  "insufficient_allocated_budget",
  "internal_error",
  "invalid_api_key",
  "invalid_json",
  "invalid_request_field",
  "key_rate_limit",
  "key_spend_limit",
  "lane_entry_required",
  "lane_relay_failed",
  "model_not_found",
  "model_scope_denied",
  "no_available_provider",
  "not_found",
  "private_pool_unavailable",
  "provider_at_capacity",
  "region_unavailable",
  "relay_policy_refused",
  "request_already_admitted",
  "request_body_incomplete",
  "request_body_limit",
  "request_body_timeout",
  "request_exceeds_cost_ceiling",
  "request_refused_by_routes",
  "routing_filter_excluded_all",
  "routing_invalid",
  "routing_max_price_excluded_all",
  "routing_mode_required",
  "routing_reference_price_unavailable",
  "served_at_lane",
  "service_maintenance",
  "service_unavailable",
  "supplier_quote_unavailable",
  "unsupported_capability",
  "unsupported_content_encoding",
  "unsupported_parameter",
  "unsupported_protocol",
  "upstream_body_incomplete",
  "upstream_error",
  "upstream_model_unavailable",
  "upstream_rate_limited",
  "upstream_unavailable",
  "verifiable_routes_at_lane",
  "verifiable_routes_unavailable",
  "video_failed",
  "video_not_ready",
  "wrong_api_for_model",
] as const;

export type PublicErrorCodeName = (typeof PUBLIC_ERROR_CODE_SET)[number];

/** Each detailed code that is not itself public, by the public code a customer receives for it. */
const FOLDED: Readonly<Partial<Record<PublicErrorCodeName, readonly string[]>>> = {
  api_key_forbidden: ["api_key_owner_viewer", "card_keys_frozen"],
  internal_error: ["api_unreachable", "billing_review_failed", "billing_unit_price_missing", "billing_usage_invalid", "client_read_timeout", "entry_forward_invalid", "image_usage_unsplit", "invalid_native_mapping", "invalid_provider_credential", "tool_call_id_rewrite_incomplete", "translation_client_response_invalid", "translation_client_stream_invalid", "translation_tool_call_mismatch", "unit_price_missing", "video_content_withheld", "video_job_unrecorded"],
  invalid_api_key: ["api_key_disabled", "malformed_authorization_header", "missing_api_key"],
  invalid_request_field: ["api_forward_invalid", "audio_output_limit", "count_tokens_request_rejected", "duplicate_form_field", "embedding_batch_too_large", "gateway_memory_insufficient", "input_reference_too_large", "invalid_content_encoding", "invalid_continuation_reference", "invalid_form_field", "invalid_generation_config", "invalid_idempotency_key", "invalid_input_reference", "invalid_limit", "invalid_models", "invalid_multipart", "invalid_order", "invalid_protocol_request", "invalid_seconds", "invalid_size", "invalid_stream_options", "invalid_variant", "lane_duplicate_key", "multipart_form_required", "noncanonical_size", "prompt_required", "prompt_too_long", "query_credentials_unsupported", "seconds_required", "too_many_documents", "too_many_form_fields", "too_many_inputs", "translation_invalid_request", "unsupported_encoding_format", "unsupported_request_value", "unsupported_variant"],
  key_rate_limit: ["free_disconnect_throttled", "model_group_concurrency_limited", "model_group_rate_limited", "workspace_concurrency_limited", "workspace_rate_limited"],
  model_not_found: ["model_at_lane"],
  no_available_provider: ["all_endpoints_in_recovery"],
  not_found: ["continuation_not_found", "video_not_found"],
  provider_at_capacity: ["provider_capacity_or_quote_unavailable"],
  request_already_admitted: ["request_still_running", "video_still_creating"],
  request_exceeds_cost_ceiling: ["output_limit_exceeds_reservation", "request_exceeds_reservation", "reservation_cannot_cover_output"],
  request_refused_by_routes: ["provider_request_forbidden", "provider_request_rejected"],
  routing_invalid: ["routing_ambiguous", "routing_unknown_provider"],
  service_unavailable: ["auth_snapshot_expired", "billing_admission_unavailable", "billing_finalize_failed", "continuation_lookup_unavailable", "provider_recovery_cooldown", "request_body_store_unavailable", "routing_default_invalid", "tool_call_id_lookup_unavailable", "tool_call_id_store_unavailable", "video_source_unavailable", "video_store_unavailable"],
  unsupported_parameter: ["count_tokens_translation_unsupported", "count_tokens_unsupported", "lane_continuation_unsupported", "lane_tool_handles_unsupported", "request_trust_policy_rejected", "streaming_unsupported", "translation_unsupported_audio", "translation_unsupported_builtin_tool", "translation_unsupported_candidates", "translation_unsupported_continuation", "translation_unsupported_feature", "translation_unsupported_file", "translation_unsupported_image_url", "translation_unsupported_logprobs", "translation_unsupported_value", "unsupported_hosted_tool", "unsupported_input_reference", "unsupported_long_context", "unsupported_request_field", "unsupported_response_format", "unsupported_service_tier"],
  upstream_body_incomplete: ["upstream_stream_empty", "upstream_stream_incomplete", "upstream_stream_interrupted"],
  upstream_error: ["invalid_upstream_json", "invalid_upstream_protocol", "invalid_upstream_response", "invalid_upstream_stream", "invalid_vendor_call", "translation_invalid_upstream", "translation_invalid_upstream_arguments", "upstream_account_refused", "upstream_answer_exceeds_limit", "upstream_answer_refused", "upstream_auth_failed", "upstream_body_limit", "upstream_content_forbidden", "upstream_content_redirects", "upstream_content_too_large", "upstream_content_unavailable", "upstream_frame_limit", "upstream_media_too_large", "upstream_media_unavailable", "upstream_no_image", "upstream_rejected", "upstream_stream_invalid", "upstream_stream_limit", "upstream_stream_type", "upstream_tool_call_ids_too_large", "upstream_trust_policy_rejected", "upstream_usage_exceeds_limit", "upstream_usage_missing"],
  video_not_ready: ["video_not_finished"],
};

const PUBLIC = new Set<string>(PUBLIC_ERROR_CODE_SET);

/** Detailed code -> public code, for every detailed code that is not itself public. */
export const PUBLIC_CODE_OF: ReadonlyMap<string, PublicErrorCodeName> = new Map(
  (Object.entries(FOLDED) as [PublicErrorCodeName, readonly string[]][]).flatMap(([target, members]) => members.map((member) => [member, target] as const)),
);

/**
 * The code a customer receives for the detailed code `code`: itself when it is public, else the code it folds into. A code
 * in neither is returned as it is: the ratchet reads every code a gateway or entry error can carry (rule 10) and holds it
 * to this map, so such a code is internal, a record code, or the console's own.
 */
export function publicCode(code: string): string {
  return PUBLIC.has(code) ? code : (PUBLIC_CODE_OF.get(code) ?? code);
}

/**
 * Every detailed code a customer told `code` may have met: `code` itself and each code that folds into it. One element
 * for a code nothing folds into, which so names exactly one detailed code.
 */
export function detailedCodesOf(code: string): readonly string[] {
  return [code, ...(FOLDED[code as PublicErrorCodeName] ?? [])];
}

/** Whether `code` is a detailed code that a customer never receives under its own name (it folds into another). */
export function isFoldedCode(code: string): boolean {
  return PUBLIC_CODE_OF.has(code);
}

/**
 * Codes that are neither public nor folded, passed on as they are, each with its reason: the code of a request record a
 * customer reads in Activity, where it says what was charged (ruled 2026-12-14). An error body carries one only as the 499
 * written for a client that has already left, which nobody reads. The error-categories ratchet holds every other code a
 * gateway or entry error can carry to the public set (rule 10).
 */
export const RECORD_CODES: Readonly<Record<string, string>> = {
  billing_finalize_delayed: "the answer was delivered; its charge is settled later",
  client_left_complete: "the client left after the whole answer was sent, and was charged for it",
  client_left_partial: "the client left during the answer, and was charged for what was sent",
  client_left_unread: "the client left before reading the answer",
  early_disconnect_zero_cost: "the client left before any cost, and was charged nothing",
};

/**
 * Every `metadata.limit_source` a gateway or entry error may carry: which limit refused the request (ruled
 * 2026-12-14). Not an error code, so it is not folded; a closed list all the same, which docs/api-errors.md names and
 * the error-categories ratchet holds to the sites (rule 9).
 */
export const LIMIT_SOURCES: readonly string[] = [
  "catalog_rate_limit",
  "free_disconnect_throttled",
  "gateway_large_body_concurrency",
  "gateway_memory",
  "key_rate_limit",
  "key_spend_limit",
  "key_status_rate_limit",
  "lane_policy_entry_concurrency",
  "lane_policy_key_concurrency",
  "model_group_concurrency_limit",
  "model_group_rate_limit",
  "provider_availability",
  "provider_rate_limit",
  "request_output_limit",
  "restored_tool_call_ids",
  "stack_capacity",
  "workspace_balance",
  "workspace_concurrency_limit",
  "workspace_debt",
  "workspace_rate_limit",
];
