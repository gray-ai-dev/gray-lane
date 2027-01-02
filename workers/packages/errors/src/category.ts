/**
 * The customer-safe error vocabulary: a gateway error code names an internal cause precisely; its category says
 * what a customer can do about it. The HTTP statuses each category is sent with are in status-table.ts.
 */

import { CLIENT_DISCONNECT_CODES, CLIENT_DISCONNECT_SPECS } from "./disconnect-codes.ts";

/** Every category, in a stable order. Anything not mapped is `internal`. */
export const ERROR_CATEGORIES = ["authentication", "budget_exhausted", "key_limit", "rate_limited", "no_verified_route", "routing_excluded", "region_unavailable", "invalid_request", "upstream_error", "upstream_timeout", "cancelled", "internal"] as const;
export type ErrorCategory = (typeof ERROR_CATEGORIES)[number];

/**
 * Who the caller is and what its key or token may do: a missing, unknown, revoked, expired or disabled credential,
 * a frozen workspace's keys, a Viewer's key, a model outside the key's scope, and the provider setup API's token. Only
 * another key, or a change on the Keys page, passes; the request's parameters are not at fault.
 */
const AUTHENTICATION = [
  "missing_api_key",
  "malformed_authorization_header",
  "invalid_api_key",
  "api_key_disabled",
  "api_key_revoked",
  "api_key_expired",
  "card_keys_frozen",
  "api_key_owner_viewer",
  // Public code (Brief 11) for a key that may not make this call: the viewer's key and a frozen card's keys fold into it.
  "api_key_forbidden",
  "model_scope_denied",
  "provider_token_missing",
  "provider_token_invalid",
  "provider_token_expired",
  "provider_token_revoked",
  "provider_access_lost",
  // A relay kit's signed report or message (the console's relay stack API): an unknown key, a bad signature or
  // timestamp, a report from a host that is not the relay's.
  "lane_stack_signature_invalid",
  "rendezvous_report_unknown_key",
  "rendezvous_report_timestamp_invalid",
  "rendezvous_report_signature_invalid",
  "rendezvous_report_host_mismatch",
] as const;

const BY_CODE: ReadonlyMap<string, ErrorCategory> = new Map<string, ErrorCategory>([
  ...AUTHENTICATION.map((code) => [code, "authentication"] as const),
  // A workspace in debt spends nothing until it is topped up.
  ...(["insufficient_allocated_budget", "account_in_debt"] as const).map((code) => [code, "budget_exhausted"] as const),
  ["key_spend_limit", "key_limit"],
  // A supplier's daily check budget (raised in its spec, or reset at midnight UTC) is a rate, not the workspace's credits.
  ...(
    [
      "key_rate_limit",
      "free_disconnect_throttled",
      "model_group_concurrency_limited",
      "model_group_rate_limited",
      "workspace_concurrency_limited",
      "workspace_rate_limited",
      "gateway_capacity",
      "upstream_rate_limited",
      "setup_claim_rate_limit",
      "provider_setup_rate_limit",
      "provider_setup_busy",
      "provider_check_budget_exhausted",
      "rendezvous_report_rate_limited",
      "lane_stack_tunnel_ticket_rate_limited",
      "lane_stack_account_earnings_rate_limited",
    ] as const
  ).map((code) => [code, "rate_limited"] as const),
  ...(
    [
      "no_verified_endpoint",
      "no_available_provider",
      "private_pool_unavailable",
      "unsupported_capability",
      "all_endpoints_in_recovery",
      // Every route was full, declining or out of accounts: capacity, with a Retry-After when Gray knows one. A quote
      // missing, changed or withdrawn is `supplier_quote_unavailable` (Brief 10, 2026-12-14). The older code
      // that named both is sent no more; it stays here for the records that carry it.
      "provider_at_capacity",
      "provider_capacity_or_quote_unavailable",
      "supplier_quote_unavailable",
      // Every candidate route was an attested external upstream whose attestation or pin check did not pass.
      "attested_upstream_unavailable",
      // Only the provider that holds a continued response's state can continue it, and it is not available now.
      "continuation_endpoint_unavailable",
    ] as const
  ).map((code) => [code, "no_verified_route"] as const),
  ["region_unavailable", "region_unavailable"],
  // An upstream answer the translation could not carry to the client's API is the upstream's, not the request's
  // (Brief 11: listed before the `translation_` prefix files it as invalid_request).
  ...(["translation_invalid_upstream", "translation_invalid_upstream_arguments"] as const).map((code) => [code, "upstream_error"] as const),
  // A translated answer that fails Gray's own check of the client's API (a stream or body that does not parse, tool calls
  // that differ from the upstream's) is Gray's failure, sent as 502 (ruled 2026-12-14; before, the `translation_` prefix
  // filed it as invalid_request).
  ...(["translation_client_stream_invalid", "translation_client_response_invalid", "translation_tool_call_mismatch"] as const).map((code) => [code, "internal"] as const),
  // Public codes (Brief 11): a job or continuation the request names does not exist; Gray's own service is down for a
  // moment (the detailed store, snapshot and billing 503s fold into it).
  ["not_found", "invalid_request"],
  ["service_unavailable", "internal"],
  // Gray is down on purpose, for a cutover's freeze (GRAY_MAINTENANCE on the gateway and console): Gray's side, as
  // service_unavailable, and a code of its own so that a client can tell a planned window from a failure.
  ["service_maintenance", "internal"],
  // Route-level `accepted_clients` allowlists excluded the caller's client (`client_not_accepted`, redacted to `route_ineligible` on lane records).
  ...(["client_not_accepted", "route_ineligible"] as const).map((code) => [code, "routing_excluded"] as const),
  ...(
    [
      "request_body_limit",
      "query_credentials_unsupported",
      "embedding_batch_too_large",
      "request_trust_policy_rejected",
      // More memory than the gateway gives one request: only a smaller request or a lower output limit passes.
      "gateway_memory_insufficient",
      "request_exceeds_reservation",
      "request_exceeds_cost_ceiling",
      "output_limit_exceeds_reservation",
      "reservation_cannot_cover_output",
      "model_not_found",
      // A model served at another address, Gray's confidential VM's.
      "model_at_lane",
      "wrong_api_for_model",
      "context_length_exceeded",
      "provider_request_forbidden",
      "provider_request_rejected",
      "request_refused_by_routes",
      "model_refused",
      "setup_code_invalid",
      "setup_code_expired",
      "setup_code_used",
      "setup_key_unusable",
      "agent_device_invalid",
      "agent_device_expired",
      "agent_device_denied",
      "agent_device_used",
      // What the client asked, as each API or Gray's routing reads it.
      "request_already_admitted",
      "request_still_running",
      "video_still_creating",
      "continuation_not_found",
      "continuation_endpoint_conflict",
      "routing_invalid",
      "routing_ambiguous",
      "routing_unknown_provider",
      // A model served only by tiered routes, asked without a routing mode.
      "routing_mode_required",
      // A price cap the request sets on a model without a reference price.
      "routing_reference_price_unavailable",
      // Verifiable routes are served at another address, or not for this API at all.
      "verifiable_routes_at_lane",
      "verifiable_routes_unavailable",
      // A ModelTrace probe that does not pin one route (Workers only, docs/model-authenticity-workflow.md).
      "model_check_unpinned",
      // A model request sent to the API Worker's address once it is closed to clients' content (Workers only,
      // docs/design/one-address.md): the client sends it to the entry instead.
      "served_at_lane",
      "count_tokens_request_rejected",
      "count_tokens_translation_unsupported",
      "count_tokens_unsupported",
      "streaming_unsupported",
      "multipart_form_required",
      "duplicate_form_field",
      "too_many_form_fields",
      "too_many_inputs",
      "too_many_documents",
      "prompt_required",
      "prompt_too_long",
      "seconds_required",
      "noncanonical_size",
      "audio_output_limit",
      "input_reference_too_large",
      "video_not_found",
      "video_not_finished",
      "video_not_ready",
      // The provider setup API's: its codes and its spec.
      "provider_setup_code_invalid",
      "provider_setup_code_expired",
      "provider_setup_code_used",
      "provider_setup_not_found",
      "provider_spec_invalid",
      "provider_spec_conflict",
      "provider_request_invalid",
      "provider_probe_price_required",
      "provider_capability_unverified",
      "provider_traffic_breakdown_retired",
      "provider_traffic_attempts_retired",
      "provider_traffic_aggregate_retired",
      "lane_relay_not_probed",
      "attested_path_only",
      // A model request sent to a confidential VM's address directly, not through its entry.
      "lane_entry_required",
      // A request the API Worker forwarded to the entry that the entry could not read as one.
      "api_forward_invalid",
      // What a confidential lane route cannot carry (hooks.ts `LANE_CODES`), and a relay's own policy refusing it.
      "lane_continuation_unsupported",
      "lane_tool_handles_unsupported",
      "lane_duplicate_key",
      "relay_policy_refused",
      // The provider console's and the relay kit's API: a name taken, a relay or account it does not know, a report
      // or message older or newer than the one it holds.
      "handle_unavailable",
      "provider_relay_not_found",
      "relay_id_owned_by_another_workspace",
      "lane_stack_relay_id_reserved",
      "lane_stack_relay_unknown",
      "lane_stack_account_unknown",
      "lane_stack_test_unknown",
      "lane_stack_messages_future",
      "lane_stack_messages_stale",
      "lane_stack_restart_future",
      "lane_stack_restart_stale",
      "lane_stack_restart_app_unknown",
      "lane_stack_restart_request_id_taken",
      "lane_stack_panel_view_future",
      "lane_stack_panel_view_stale",
      "lane_stack_agent_status_future",
      "lane_stack_agent_status_stale",
    ] as const
  ).map((code) => [code, "invalid_request"] as const),
  // The provider did not finish: its answer broke off (a broken connection, silence past its limit, the request's
  // deadline) or came empty. One catalog sentence, so one category.
  ...(["upstream_body_incomplete", "upstream_stream_incomplete", "upstream_stream_interrupted", "upstream_stream_empty"] as const).map(
    (code) => [code, "upstream_timeout"] as const,
  ),
  // The upstream refused this conversation on the provider's own account: the provider's, not a fault of
  // the request. A video job its provider failed, a token count no provider answered, and a provider call the
  // provider's answer described that is not one (the catalog's malformed-answer sentence).
  // A relay's software that broke off its provider's answer, which Gray then does not pass on (lane-stack/stack.ts
  // `laneRelayFailed`): an upstream's failure, retryable, never Gray's own (Brief 10 T1.1).
  ...(["upstream_account_refused", "video_failed", "count_tokens_unavailable", "invalid_vendor_call", "lane_relay_failed"] as const).map((code) => [code, "upstream_error"] as const),
  // A route Gray cannot send (its mapping names no method of the API) or whose credential Gray cannot use: Gray's
  // configuration of the provider, never the request's (before the `invalid_*` fallback below). A video job whose
  // charge Gray could not settle, so its content is withheld.
  ...(["invalid_native_mapping", "invalid_provider_credential", "video_content_withheld"] as const).map((code) => [code, "internal"] as const),
  // Client disconnects (sourced from the producer table in disconnect-codes.ts) and incomplete request bodies.
  ...CLIENT_DISCONNECT_CODES.filter((code) => CLIENT_DISCONNECT_SPECS[code].category === "cancelled").map((code) => [code, "cancelled"] as const),
  ...(["request_body_timeout", "request_body_incomplete"] as const).map((code) => [code, "cancelled"] as const),
]);

/**
 * The codes of the model refusals, the Gemini image path and the provider setup API (error_category.rs on
 * main): what the client asked, or a supplier's own daily check budget and setup rate.
 */
const MEDIA_AND_SETUP: ReadonlyMap<string, ErrorCategory> = new Map<string, ErrorCategory>([
  // A supplier's daily check budget: raised in its spec, or reset at midnight UTC.
  ...(["provider_check_budget_exhausted", "provider_setup_rate_limit", "provider_setup_busy"] as const).map((code) => [code, "rate_limited"] as const),
  ...(["provider_token_missing", "provider_token_invalid", "provider_token_expired", "provider_token_revoked", "provider_access_lost"] as const).map(
    (code) => [code, "authentication"] as const,
  ),
  ...(
    [
      "model_refused",
      "provider_setup_code_invalid",
      "provider_setup_code_expired",
      "provider_setup_code_used",
      "provider_setup_not_found",
      "provider_spec_invalid",
      "provider_spec_conflict",
      "provider_request_invalid",
      "provider_probe_price_required",
      "provider_capability_unverified",
      "provider_traffic_breakdown_retired",
      "provider_traffic_attempts_retired",
      "provider_traffic_aggregate_retired",
      "lane_relay_not_probed",
      "attested_path_only",
    ] as const
  ).map((code) => [code, "invalid_request"] as const),
]);

/** The category this module names for a code, or undefined for one it leaves to the prefix rules below. */
export function listedCategory(code: string): ErrorCategory | undefined {
  return MEDIA_AND_SETUP.get(code) ?? BY_CODE.get(code);
}

/** The category of a gateway error code (or of a hold's review reason). */
export function errorCategory(code: string): ErrorCategory {
  const listed = listedCategory(code);
  if (listed !== undefined) return listed;
  // The request's own provider preference, a requirement of its routing parameters or its price cap left no provider
  // (`routing_filter_excluded_all`, `routing_max_price_excluded_all`): only a wider request passes, not a retry.
  if (code.startsWith("routing_") && code.endsWith("_excluded_all")) return "routing_excluded";
  // Before `invalid_*`: a malformed upstream answer is the upstream's.
  if (code.startsWith("invalid_upstream_") || code.startsWith("upstream_")) return "upstream_error";
  // A translation refusal names a client field it cannot express.
  if (code.startsWith("invalid_") || code.startsWith("unsupported_") || code.startsWith("translation_")) return "invalid_request";
  return "internal";
}
