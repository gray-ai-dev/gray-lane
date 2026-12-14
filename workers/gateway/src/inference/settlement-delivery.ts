/**
 * Pure settlement-to-delivery decision matrix for buffered JSON, SSE streamed, and model API answers.
 *
 * Zero I/O and no runtime dependencies so unit tests and `specs/lean/GraySpecs/SettlementMatrix.lean`
 * (checked by `scripts/check-lean.mjs`) verify every cell directly against `src/`.
 *
 * Every column of `SettlementDeliveryDecision` (`bodyAction`, `holdAction`, `retryOtherRoute`,
 * `recordErrorCode`, `supplierFault`) is actively consumed by the production settlement callers
 * (`answer-buffered.ts`, `inference/answer.ts`, `apis/answer.ts`, `relay.ts`).
 *
 * `DeliveryStage` models the three reachable progress states without allowing impossible
 * `(committed = false, bytesReleased = true)` combinations:
 * - `uncommitted`: headers have not been sent and 0 bytes have been written.
 * - `committed_no_bytes`: headers/response already started (`committed`), but 0 payload bytes reached the client.
 * - `bytes_released`: headers started and at least 1 payload byte reached the client.
 *
 * Core invariants proved over this matrix:
 * - Never charge or schedule background settlement while truncating/aborting a buffered JSON body.
 * - Never deliver released (>24 KiB) bytes and withhold/release the hold for $0 when the shard is unavailable.
 * - Never record `billing_finalize_failed` when background settlement is active (prevents auto-refund).
 * - Never retry another route or keep a hold for retry once the response has committed (even with 0 bytes written).
 * - Model API (`media_answer`) and SSE stream callers never retry another route.
 * - Confirmed, unavailable, and Gray-internal refusals never blame the upstream supplier.
 */

export const DELIVERY_KINDS = ["buffered_json", "sse_stream", "media_answer"] as const;
export type DeliveryKind = (typeof DELIVERY_KINDS)[number];

export const DELIVERY_STAGES = ["uncommitted", "committed_no_bytes", "bytes_released"] as const;
export type DeliveryStage = (typeof DELIVERY_STAGES)[number];

export const SETTLE_RESULTS = ["confirmed", "unavailable", "refused_gray", "refused_usage"] as const;
export type SettleResult = (typeof SETTLE_RESULTS)[number];

export const BODY_ACTIONS = [
  "deliver_complete",
  "close_stream_cleanly",
  "error_response",
  "error_frame",
  "abort_body",
  "uncommitted_retry",
] as const;
export type BodyAction = (typeof BODY_ACTIONS)[number];

export const HOLD_ACTIONS = [
  "charged",
  "background_settle",
  "withhold_and_refund",
  "release",
  "keep_for_retry",
] as const;
export type HoldAction = (typeof HOLD_ACTIONS)[number];

export const RECORD_ERROR_CODES = [
  "none",
  "billing_finalize_delayed",
  "billing_finalize_failed",
  "caller_code",
] as const;
export type RecordErrorCode = (typeof RECORD_ERROR_CODES)[number];

export type UnavailableSettleMode = "background_settle" | "withhold_and_refund";

export interface SettlementDeliveryDecision {
  readonly bodyAction: BodyAction;
  readonly holdAction: HoldAction;
  readonly retryOtherRoute: boolean;
  readonly recordErrorCode: RecordErrorCode;
  readonly supplierFault: boolean;
}

/**
 * Canonical mapping from `(committed, bytesWritten)` to `DeliveryStage`.
 * Uncommitted responses always produce `"uncommitted"` (bytes cannot be released before commit);
 * committed responses distinguish 0 written bytes (`"committed_no_bytes"`, e.g. client left before
 * the first write or a gated/terminal-held stream) from >0 written bytes (`"bytes_released"`).
 */
export function deliveryStageOf(committed: boolean, bytesWritten: number): DeliveryStage {
  if (!committed) return "uncommitted";
  return bytesWritten > 0 ? "bytes_released" : "committed_no_bytes";
}

/**
 * Canonical input shape accepted by `classifySettlementResult` from `SettleOutcome`, `apis/settle.ts`,
 * and `RelayEnd` (`{ kind: "failed" }`).
 */
export interface SettleOutcomeClassificationInput {
  readonly ok: boolean;
  readonly code?: string;
  readonly reason?: string;
  readonly blameless?: boolean;
  readonly billingUnavailable?: boolean;
  readonly supplierFailure?: "timeout" | "upstream_error" | "invalid_response" | null;
}

/**
 * Single canonical classifier mapping a settlement or committed-stream failure into a
 * `SettleResult` matrix column. Keeps shard unavailability (`billingUnavailable === true`)
 * distinct from non-unavailable shard/Gray refusals so both unreleased `unavailable` and
 * `refused_gray` cells are reachable and governed by the matrix.
 */
export function classifySettlementResult(input: SettleOutcomeClassificationInput): SettleResult {
  if (input.ok) return "confirmed";
  if (input.billingUnavailable === true || input.code === "billing_finalize_delayed") return "unavailable";
  if (
    input.blameless === true ||
    input.code === "billing_finalize_failed" ||
    input.reason === "usage_evidence_invalid" ||
    input.supplierFailure === null
  ) {
    return "refused_gray";
  }
  return "refused_usage";
}

/**
 * Resolves the concrete gateway request-record error code mandated by `decision.recordErrorCode`.
 * Matrix-pinned codes (`billing_finalize_delayed`, `billing_finalize_failed`) come directly from
 * the matrix so callers cannot drift onto the wrong code (for example recording
 * `billing_finalize_failed` on a delivered background-settled answer).
 */
export function resolveRecordErrorCode<C extends string>(decision: Pick<SettlementDeliveryDecision, "recordErrorCode">, callerCode: C | null): C | "billing_finalize_delayed" | "billing_finalize_failed" | null {
  switch (decision.recordErrorCode) {
    case "none":
      return null;
    case "billing_finalize_delayed":
      return "billing_finalize_delayed";
    case "billing_finalize_failed":
      return "billing_finalize_failed";
    case "caller_code":
      return callerCode;
  }
}

/**
 * Decides how `charge()` handles an `unavailable` shard outcome when finalizing a hold:
 * once any response bytes reached the client (`bytesReleased === true`), settlement retries in the
 * background without releasing the hold for $0 or triggering a refund; otherwise the unreleased
 * answer is withheld and refunded if a late charge lands.
 */
export function chargeUnavailableMode(bytesReleased: boolean): UnavailableSettleMode {
  return bytesReleased ? "background_settle" : "withhold_and_refund";
}

/**
 * Total pure decision table mapping `(deliveryKind, deliveryStage, settleResult)` to the body
 * delivery, hold disposition, retry permission, recorded error code policy, and supplier blame.
 */
export function settlementDeliveryAction(
  kind: DeliveryKind,
  stage: DeliveryStage,
  result: SettleResult,
): SettlementDeliveryDecision {
  switch (result) {
    case "confirmed":
      return {
        bodyAction: "deliver_complete",
        holdAction: "charged",
        retryOtherRoute: false,
        recordErrorCode: "none",
        supplierFault: false,
      };
    case "unavailable":
      if (stage === "bytes_released") {
        return {
          bodyAction: kind === "sse_stream" ? "close_stream_cleanly" : "deliver_complete",
          holdAction: "background_settle",
          retryOtherRoute: false,
          recordErrorCode: "billing_finalize_delayed",
          supplierFault: false,
        };
      }
      return {
        bodyAction: kind === "sse_stream" ? "error_frame" : stage === "committed_no_bytes" ? "abort_body" : "error_response",
        holdAction: "withhold_and_refund",
        retryOtherRoute: false,
        recordErrorCode: "billing_finalize_failed",
        supplierFault: false,
      };
    case "refused_gray":
      if (kind === "sse_stream") {
        return {
          bodyAction: "error_frame",
          holdAction: "release",
          retryOtherRoute: false,
          recordErrorCode: "caller_code",
          supplierFault: false,
        };
      }
      return {
        bodyAction: stage === "uncommitted" ? "error_response" : "abort_body",
        holdAction: "release",
        retryOtherRoute: false,
        recordErrorCode: "caller_code",
        supplierFault: false,
      };
    case "refused_usage":
      if (kind === "buffered_json") {
        if (stage === "uncommitted") {
          return {
            bodyAction: "uncommitted_retry",
            holdAction: "keep_for_retry",
            retryOtherRoute: true,
            recordErrorCode: "none",
            supplierFault: true,
          };
        }
        return {
          bodyAction: "abort_body",
          holdAction: "release",
          retryOtherRoute: false,
          recordErrorCode: "caller_code",
          supplierFault: true,
        };
      }
      if (kind === "media_answer") {
        return {
          bodyAction: stage === "uncommitted" ? "error_response" : "abort_body",
          holdAction: "release",
          retryOtherRoute: false,
          recordErrorCode: "caller_code",
          supplierFault: true,
        };
      }
      return {
        bodyAction: "error_frame",
        holdAction: "release",
        retryOtherRoute: false,
        recordErrorCode: "caller_code",
        supplierFault: true,
      };
  }
}
