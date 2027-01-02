import {
  DISPATCH_NO_ATTEMPT_BUCKETS_MAX,
  DISPATCH_NO_ATTEMPT_SHARD_PATTERN,
  ENTRY_REFUSAL_REASONS,
  ENTRY_ROUTE_CLASSES,
  type DispatchNoAttemptBucket,
  type DispatchNoAttemptCounters,
  type EntryRefusalBucket,
  type EntryRefusalCounters,
  type EntryRefusalReason,
  type EntryRouteClass,
  VIDEO_READ_WORKSPACES_MAX,
  type VideoReadRefusalCounters,
} from "@gray/lane-wire";
import { ROUTING_DISPATCH_PERMIT_REASONS, ROUTING_DISPATCH_SKIP_STEPS } from "@gray/routing";
import { dispatchNoAttemptReason } from "./dispatch-reasons.ts";

/**
 * Process-scoped observability for a confidential lane entry:
 *
 * 1. `BridgeLiveness`: tracks the timestamp of the last successful `lane-bridge` RPC (a 2xx answer whose
 *    wire document parsed cleanly). Before the first successful call, age is measured from process boot so an
 *    entry that boots with broken outbound networking still crosses the staleness threshold.
 * 2. `EntryRefusalTracker`: pure aggregate refusal counters keyed by closed `(reason, route_class)` buckets.
 *    Never records workspace IDs, API keys, user IDs, request IDs, relay IDs, model names, or body content.
 */

export class BridgeLiveness {
  readonly #now: () => number;
  readonly #bootedAt: number;
  #lastOkAt: number | null = null;

  constructor(now: () => number = () => Date.now()) {
    this.#now = now;
    const booted = now();
    this.#bootedAt = Number.isFinite(booted) ? Math.max(0, Math.floor(booted)) : 0;
  }

  /** Process boot timestamp (ms), used as the reference before the first successful bridge RPC. */
  get bootedAtMs(): number {
    return this.#bootedAt;
  }

  /** Timestamp (ms) of the last successful bridge RPC, or null before any has succeeded. */
  get lastOkMs(): number | null {
    return this.#lastOkAt;
  }

  /** Record a successful bridge RPC at `atMs` (defaulting to the injected clock). */
  recordOk(atMs?: number): void {
    const at = atMs ?? this.#now();
    if (!Number.isFinite(at)) return;
    if (this.#lastOkAt === null || at > this.#lastOkAt) this.#lastOkAt = at;
  }

  /**
   * Non-negative integer milliseconds since the last successful bridge RPC, or since process boot
   * if no bridge RPC has succeeded yet.
   */
  lastOkAgeMs(nowMs?: number): number {
    const now = nowMs ?? this.#now();
    const ref = this.#lastOkAt ?? this.#bootedAt;
    if (!Number.isFinite(now) || !Number.isFinite(ref)) return 0;
    return Math.max(0, Math.floor(now - ref));
  }
}

const VALID_REASONS: ReadonlySet<string> = new Set(ENTRY_REFUSAL_REASONS);
const VALID_ROUTE_CLASSES: ReadonlySet<string> = new Set(ENTRY_ROUTE_CLASSES);

/** Minimal sink interface exposed on `LaneState` and `LaneDeps` so request paths can record refusals without importing the class. */
export interface EntryRefusalRecorder {
  record(reason: EntryRefusalReason, routeClass: EntryRouteClass): void;
}

/** Per-request once-only refusal recorder ensuring no single request can ever be counted twice (e.g. inside a handler and again in `serveLane`'s catch). */
export interface OnceEntryRefusalRecorder extends EntryRefusalRecorder {
  readonly recorded: boolean;
}

export function onceRefusalRecorder(target: EntryRefusalRecorder): OnceEntryRefusalRecorder {
  let recorded = false;
  return {
    get recorded() {
      return recorded;
    },
    record(reason: EntryRefusalReason, routeClass: EntryRouteClass): void {
      if (recorded) return;
      recorded = true;
      target.record(reason, routeClass);
    },
  };
}

/**
 * Bounded aggregate counter table for pre-admission and in-entry refusals.
 * Cardinality is capped at `ENTRY_REFUSAL_REASONS.length * ENTRY_ROUTE_CLASSES.length` (55 buckets).
 */
export class EntryRefusalTracker implements EntryRefusalRecorder {
  readonly #counts = new Map<string, { readonly reason: EntryRefusalReason; readonly routeClass: EntryRouteClass; count: number }>();
  #total = 0;

  /** Total aggregate refusals since process boot (exposed on public `/healthz` without the per-bucket breakdown). */
  get total(): number {
    return this.#total;
  }

  record(reason: EntryRefusalReason, routeClass: EntryRouteClass): void {
    const safeReason: EntryRefusalReason = VALID_REASONS.has(reason) ? reason : "other";
    const safeRouteClass: EntryRouteClass = VALID_ROUTE_CLASSES.has(routeClass) ? routeClass : "unrouted";
    const key = `${safeReason}\0${safeRouteClass}`;
    const existing = this.#counts.get(key);
    if (existing !== undefined) {
      existing.count += 1;
    } else {
      this.#counts.set(key, { reason: safeReason, routeClass: safeRouteClass, count: 1 });
    }
    this.#total += 1;
  }

  /** Deterministic snapshot sorted by `reason`, then `route_class`, omitting zero-count buckets. */
  snapshot(): EntryRefusalCounters {
    const by: EntryRefusalBucket[] = [...this.#counts.values()]
      .filter((entry) => entry.count > 0)
      .sort((a, b) => (a.reason < b.reason ? -1 : a.reason > b.reason ? 1 : a.routeClass < b.routeClass ? -1 : a.routeClass > b.routeClass ? 1 : 0))
      .map((entry) => ({ reason: entry.reason, route_class: entry.routeClass, count: entry.count }));
    return { total: this.#total, by };
  }
}

/** Records one video-read refusal (`video-routes.ts`) for the workspace refused; implemented by `VideoReadRefusals`. */
export interface VideoReadRefusalRecorder {
  record(workspaceId: string): void;
}

/**
 * Aggregate sealed-continuation counters since process boot (counts only, zero per-customer data):
 * separates AES-GCM decrypt failures (replica key split / tamper) from missing rows, expired rows,
 * and insert-only bind conflicts.
 */
export interface ContinuationCounters {
  readonly bind_conflicts: number;
  readonly decrypt_failures: number;
  readonly missing_rows: number;
  readonly expired_rows: number;
}

export interface ContinuationCounterRecorder {
  recordBindConflict(count?: number): void;
  recordDecryptFailure(): void;
  recordMissingRow(): void;
  recordExpiredRow(): void;
  snapshot(): ContinuationCounters;
}

export class ContinuationCounterTracker implements ContinuationCounterRecorder {
  #bindConflicts = 0;
  #decryptFailures = 0;
  #missingRows = 0;
  #expiredRows = 0;

  recordBindConflict(count = 1): void {
    if (Number.isFinite(count) && count > 0) this.#bindConflicts += Math.floor(count);
  }

  recordDecryptFailure(): void {
    this.#decryptFailures += 1;
  }

  recordMissingRow(): void {
    this.#missingRows += 1;
  }

  recordExpiredRow(): void {
    this.#expiredRows += 1;
  }

  snapshot(): ContinuationCounters {
    return {
      bind_conflicts: this.#bindConflicts,
      decrypt_failures: this.#decryptFailures,
      missing_rows: this.#missingRows,
      expired_rows: this.#expiredRows,
    };
  }
}

/**
 * Video-read refusals since boot (lane-wire `VideoReadRefusalCounters`): per workspace in this process's memory, at most
 * `VIDEO_READ_WORKSPACES_MAX` of them, and only aggregates in `snapshot()`. Workspace ids never leave this object.
 */
export class VideoReadRefusals implements VideoReadRefusalRecorder {
  readonly #byWorkspace = new Map<string, number>();
  #refused = 0;
  #overflow = 0;

  record(workspaceId: string): void {
    this.#refused += 1;
    const seen = this.#byWorkspace.get(workspaceId);
    if (seen !== undefined) this.#byWorkspace.set(workspaceId, seen + 1);
    else if (this.#byWorkspace.size < VIDEO_READ_WORKSPACES_MAX) this.#byWorkspace.set(workspaceId, 1);
    else this.#overflow += 1;
  }

  snapshot(): VideoReadRefusalCounters {
    const by = { one: 0, to_10: 0, to_100: 0, over_100: 0 };
    for (const n of this.#byWorkspace.values()) {
      if (n === 1) by.one += 1;
      else if (n <= 10) by.to_10 += 1;
      else if (n <= 100) by.to_100 += 1;
      else by.over_100 += 1;
    }
    return { refused: this.#refused, workspaces: this.#byWorkspace.size, overflow: this.#overflow, saturated: this.#overflow > 0, by_refusals: by };
  }
}

const DISPATCH_STEPS: ReadonlySet<string> = new Set(ROUTING_DISPATCH_SKIP_STEPS);
const DISPATCH_PERMIT_REASONS: ReadonlySet<string> = new Set(ROUTING_DISPATCH_PERMIT_REASONS);

/** Records one 0-attempt dispatch refusal from its lane-safe warn line (`laneSafeLog` output, inference/record.ts). */
export interface DispatchNoAttemptRecorder {
  record(line: Readonly<Record<string, unknown>>): void;
}

/**
 * Bounded aggregate of the entry's `dispatch_no_attempt_refusal` lines for the signed `GET /v1/aci/entry-refusals`
 * (`dispatch_no_attempt`), so a burst of them inside the VM is seen from outside it (gray-lane-watch). It reads only
 * `step`, `reason`, `permit_reason`, `borrowing`, `endpoint_shard` and `retry_after_s` of a line already filtered by
 * `laneSafeLog`, and checks each again against its closed list or token: a value outside it becomes `other` (step,
 * reason) or is left out (the rest). At most `DISPATCH_NO_ATTEMPT_BUCKETS_MAX` buckets; later ones count in `overflow`.
 */
export class DispatchNoAttemptTracker implements DispatchNoAttemptRecorder {
  readonly #buckets = new Map<string, { -readonly [K in keyof DispatchNoAttemptBucket]: DispatchNoAttemptBucket[K] }>();
  #total = 0;
  #overflow = 0;

  get total(): number {
    return this.#total;
  }

  record(line: Readonly<Record<string, unknown>>): void {
    const step = typeof line.step === "string" && DISPATCH_STEPS.has(line.step) ? line.step : "other";
    const reason = dispatchNoAttemptReason(line.reason);
    const permitReason = typeof line.permit_reason === "string" && DISPATCH_PERMIT_REASONS.has(line.permit_reason) ? line.permit_reason : null;
    const borrowing = typeof line.borrowing === "boolean" ? line.borrowing : null;
    const shard = typeof line.endpoint_shard === "string" && DISPATCH_NO_ATTEMPT_SHARD_PATTERN.test(line.endpoint_shard) ? line.endpoint_shard : null;
    const retry = line.retry_after_s;
    const retryAfterS = typeof retry === "number" && Number.isFinite(retry) && retry >= 0 ? Math.ceil(retry) : null;
    this.#total += 1;
    const key = JSON.stringify([step, reason, permitReason, borrowing, shard]);
    let bucket = this.#buckets.get(key);
    if (bucket === undefined) {
      if (this.#buckets.size >= DISPATCH_NO_ATTEMPT_BUCKETS_MAX) {
        this.#overflow += 1;
        return;
      }
      bucket = { step, reason, permit_reason: permitReason, borrowing, shard, count: 0, retry_after_s_max: null };
      this.#buckets.set(key, bucket);
    }
    bucket.count += 1;
    if (retryAfterS !== null && (bucket.retry_after_s_max === null || retryAfterS > bucket.retry_after_s_max)) bucket.retry_after_s_max = retryAfterS;
  }

  /** Deterministic snapshot: buckets sorted by their key fields. */
  snapshot(): DispatchNoAttemptCounters {
    const keyOf = (b: DispatchNoAttemptBucket): string => JSON.stringify([b.step, b.reason, b.permit_reason, b.borrowing, b.shard]);
    const by = [...this.#buckets.values()].map((b) => ({ ...b })).sort((a, b) => (keyOf(a) < keyOf(b) ? -1 : keyOf(a) > keyOf(b) ? 1 : 0));
    return { total: this.#total, overflow: this.#overflow, by };
  }
}

const AUTH_REFUSED_CODES: ReadonlySet<string> = new Set([
  "missing_api_key",
  "malformed_authorization_header",
  "invalid_api_key",
  "api_key_disabled",
  "card_keys_frozen",
  "api_key_revoked",
  "api_key_expired",
  "api_key_owner_viewer",
  "model_scope_denied",
  "query_credentials_unsupported",
]);

const BILLING_REJECTED_CODES: ReadonlySet<string> = new Set([
  "insufficient_allocated_budget",
  "account_in_debt",
  "key_spend_limit",
  "reservation_cannot_cover_output",
  "request_exceeds_cost_ceiling",
  "output_limit_exceeds_reservation",
  "request_exceeds_reservation",
  "billing_unit_price_missing",
  "unit_price_missing",
]);

const RATE_LIMITED_CODES: ReadonlySet<string> = new Set([
  "key_rate_limit",
  "free_disconnect_throttled",
  "model_group_concurrency_limited",
  "model_group_rate_limited",
  "workspace_concurrency_limited",
  "workspace_rate_limited",
  "gateway_capacity",
  "gateway_memory_insufficient",
  "provider_recovery_cooldown",
  "all_endpoints_in_recovery",
]);

const PEER_UNAVAILABLE_CODES: ReadonlySet<string> = new Set([
  "peer_unavailable",
  "relay_vm_unavailable",
]);

const ROUTE_AVAILABILITY_CODES: ReadonlySet<string> = new Set([
  "no_available_provider",
  "provider_at_capacity",
  // Retired by Brief 10 S1 (2026-12-14); kept so records written before it still classify.
  "provider_capacity_or_quote_unavailable",
  "verifiable_routes_unavailable",
  "count_tokens_unsupported",
]);

const NO_ROUTE_CODES: ReadonlySet<string> = new Set([
  "model_not_found",
  "model_at_lane",
  "wrong_api_for_model",
  "no_available_provider",
  "verifiable_routes_unavailable",
  "provider_at_capacity",
  "provider_capacity_or_quote_unavailable",
  "unsupported_capability",
  "unsupported_service_tier",
  "unsupported_hosted_tool",
  "unsupported_long_context",
  "supplier_quote_unavailable",
  "attested_upstream_unavailable",
  "region_unavailable",
  "routing_unknown_provider",
  "routing_filter_excluded_all",
  "client_not_accepted",
  "route_ineligible",
  "routing_max_price_excluded_all",
  "routing_mode_required",
  "routing_reference_price_unavailable",
  "count_tokens_unsupported",
  "count_tokens_translation_unsupported",
  "continuation_endpoint_unavailable",
  "continuation_endpoint_conflict",
  "continuation_not_found",
  "invalid_native_mapping",
  "invalid_provider_credential",
]);

const INVALID_REQUEST_CODES: ReadonlySet<string> = new Set([
  "invalid_json",
  "invalid_protocol_request",
  "invalid_models",
  "unsupported_protocol",
  "invalid_generation_config",
  "invalid_stream_options",
  "request_body_limit",
  "request_body_timeout",
  "request_body_incomplete",
  "unsupported_content_encoding",
  "invalid_content_encoding",
  "request_already_admitted",
  "request_still_running",
  "video_still_creating",
  "invalid_idempotency_key",
  "request_trust_policy_rejected",
  "invalid_continuation_reference",
  "routing_invalid",
  "routing_ambiguous",
  "routing_default_invalid",
  "model_check_unpinned",
  "translation_invalid_request",
  "streaming_unsupported",
  "unsupported_request_field",
  "unsupported_parameter",
  "unsupported_encoding_format",
  "unsupported_response_format",
  "duplicate_form_field",
  "invalid_form_field",
  "invalid_multipart",
  "multipart_form_required",
  "too_many_form_fields",
  "embedding_batch_too_large",
  "too_many_inputs",
  "too_many_documents",
  "audio_output_limit",
  "input_reference_too_large",
  "invalid_input_reference",
  "unsupported_input_reference",
  "invalid_limit",
  "invalid_order",
  "invalid_request_field",
  "invalid_seconds",
  "invalid_size",
  "prompt_required",
  "prompt_too_long",
  "invalid_request",
  "unsupported_request_value",
  "seconds_required",
  "noncanonical_size",
  "invalid_variant",
  "unsupported_variant",
  "duplicate_key",
  "lane_content_disabled",
  "lane_entry_required",
  "count_tokens_request_rejected",
  "context_length_exceeded",
  "api_forward_invalid",
  "verifiable_routes_at_lane",
]);

const ENTRY_UNAVAILABLE_CODES: ReadonlySet<string> = new Set([
  "lane_misconfigured",
  "internal_error",
  "continuation_lookup_unavailable",
  "tool_call_id_lookup_unavailable",
  "video_store_unavailable",
  "video_source_unavailable",
  "count_tokens_unavailable",
  "served_at_lane",
]);

/**
 * Pure total mapper from a gateway API error code (plus route-filtering context) to a bounded
 * canonical refusal reason. Never propagates raw or unbounded strings.
 */
export function entryRefusalReasonOf(
  code: string | null | undefined,
  options?: { readonly peerSkippedAll?: boolean },
): EntryRefusalReason {
  if (code === "billing_admission_unavailable" || code === "billing_finalize_failed" || code === "billing_review_failed") {
    return "billing_admission_unavailable";
  }
  if (code === "auth_snapshot_expired") return "auth_snapshot_expired";
  if (code === "client_cancelled") return "client_cancelled";
  if (code !== null && code !== undefined) {
    if (AUTH_REFUSED_CODES.has(code)) return "auth_refused";
    if (BILLING_REJECTED_CODES.has(code)) return "billing_rejected";
    if (RATE_LIMITED_CODES.has(code)) return "rate_limited";
    if (PEER_UNAVAILABLE_CODES.has(code)) return "peer_unavailable";
    if (options?.peerSkippedAll === true && ROUTE_AVAILABILITY_CODES.has(code)) return "peer_unavailable";
    if (NO_ROUTE_CODES.has(code)) return "no_route";
    if (INVALID_REQUEST_CODES.has(code) || code.startsWith("translation_")) return "invalid_request";
    if (ENTRY_UNAVAILABLE_CODES.has(code)) return "entry_unavailable";
  }
  return "other";
}

/** Minimal route shape needed for route-class classification. */
export interface ClassifiableRoute {
  readonly auth: "protocol_native" | "bearer" | "lane_relay";
  readonly lane?: { readonly mode?: string } | null;
}

/**
 * Pure total classifier for a candidate route set:
 * - empty -> `unrouted`
 * - all non-relay routes -> `direct`
 * - all stack relay routes (`auth === "lane_relay"` and `lane.mode === "stack"`) -> `relay_stack`
 * - all non-stack lane relay routes -> `lane_relay`
 * - mix of two or more classes -> `mixed`
 */
export function routeClassOfRoutes(routes: readonly ClassifiableRoute[]): EntryRouteClass {
  let single: EntryRouteClass | null = null;
  for (const route of routes) {
    const kind: EntryRouteClass =
      route.auth !== "lane_relay"
        ? "direct"
        : route.lane?.mode === "stack"
          ? "relay_stack"
          : "lane_relay";
    if (single === null) single = kind;
    else if (single !== kind) return "mixed";
  }
  return single ?? "unrouted";
}
