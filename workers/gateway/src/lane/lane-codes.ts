/**
 * The lane's closed code lists, in a module that imports nothing: read by `hooks.ts` (which re-exports them) and by
 * `dispatch-reasons.ts`, whose importers (`observability.ts`, and through it gray-lane-bridge) must not load the
 * gateway's request path.
 */

/**
 * The connector's closed error codes (`@gray/relay-connector` `RELAY_CONNECTOR_ERROR_CODES`), copied
 * here so the gateway does not import the connector's value code; `test/lane-hooks/lane-units.test.ts`
 * holds the copy to the connector's list. A lane pick or credential failure's cause is one of these
 * or `unknown` (D116(e)), never a string a thrower chose.
 */
export const LANE_CONNECTOR_CODES = [
  "quote_not_verified",
  "report_binding_invalid",
  "keyset_expired",
  "no_intake_key",
  "invalid_bundle",
  "invalid_envelope",
  "unknown_intake_key",
  "attestation_mismatch",
  "decryption_failed",
  "invalid_plaintext",
  "unknown_relay",
  "bad_relay_signature",
  "bundle_rollback",
  "bundle_replay",
  "bundle_expired",
  "bundle_not_yet_valid",
  "invalid_credential",
  "duplicate_account",
  "unknown_account",
  "credential_expired",
  "invalid_scheduler_request",
  "scheduler_timeout",
  "scheduler_transport",
  "scheduler_unauthorized",
  "scheduler_bad_response",
  "scheduler_bad_signature",
  "scheduler_stale_timestamp",
  "scheduler_unknown_account",
  "invalid_table",
  "table_rollback",
  "table_expired",
  "report_schema",
  "closed",
] as const;

/**
 * Closed set of skip reasons permitted inside `laneSafeLog`'s `skipped` summary (M13: excludes
 * `client_not_accepted`, derived from `LANE_CONNECTOR_CODES`).
 */
export const LANE_SAFE_SKIP_REASONS: ReadonlySet<string> = new Set([
  "route_inactive",
  "invalid_native_mapping",
  "request_body_limit",
  "invalid_protocol_request",
  "lane_upstream_not_official",
  "lane_policy_missing",
  "lane_account_unavailable:lane_no_account",
  ...LANE_CONNECTOR_CODES.map((code) => `lane_account_unavailable:${code}`),
  "lane_account_unavailable:unknown",
  "lane_stack_unavailable:protocol",
  "lane_stack_unavailable:upstream_not_official",
  "lane_stack_unavailable:peer_unpinned",
  "lane_stack_unavailable:stack_rewrite_refused",
  "lane_stack_unavailable:peer_capacity",
  "route_anchors_unverified",
  "attested_refuse_unverified",
  "attested_refuse_pin_mismatch",
  "attested_refuse_equivocated_quarantined",
  "attested_refuse_translation_unsupported",
  "deadline_exceeded",
  "other",
]);
