/**
 * Canonical producer definition of client-disconnect error codes emitted on `request_logs`
 * rows and public API error responses.
 *
 * Kept import-free so `@gray/errors`, `gray-gateway`, `gray-console`, `frontend`, and
 * `scripts/gen-disconnect-codes.mjs` share one producer source of truth without pulling
 * `workers/node_modules`.
 */

/** Client disconnected before any provider answered (499, or an uncharged non-inference route; strictly uncharged). */
export const CLIENT_CANCELLED_CODE = "client_cancelled" as const;
/** Client disconnected after a provider started answering; the provider finished within the drain window and the complete answer was settled. */
export const CLIENT_LEFT_COMPLETE_CODE = "client_left_complete" as const;
/** Client disconnected mid-stream past the drain window; Gray stopped the upstream stream and billed input plus produced output tokens. */
export const CLIENT_LEFT_PARTIAL_CODE = "client_left_partial" as const;
/** Client disconnected before the answer finished past the drain window; Gray stopped the upstream request and released the hold ($0). */
export const CLIENT_LEFT_UNREAD_CODE = "client_left_unread" as const;
/** Client stopped reading a streamed answer past the stall window; Gray finished reading and billed the complete answer. */
export const CLIENT_READ_TIMEOUT_CODE = "client_read_timeout" as const;

/** Every client-disconnect error code in declaration order. */
export const CLIENT_DISCONNECT_CODES = [
  CLIENT_CANCELLED_CODE,
  CLIENT_LEFT_COMPLETE_CODE,
  CLIENT_LEFT_PARTIAL_CODE,
  CLIENT_LEFT_UNREAD_CODE,
  CLIENT_READ_TIMEOUT_CODE,
] as const;

export type ClientDisconnectCode = (typeof CLIENT_DISCONNECT_CODES)[number];

/**
 * Complete-answer disconnect codes including legacy pre-Z26 rows, which stored `client_cancelled`
 * before `client_left_complete` was separated. Kept for backward-compatible reads of historical
 * `request_logs` rows; new charged complete disconnects always emit `client_left_complete`.
 */
export const LEGACY_COMPLETE_DISCONNECT_CODES = [
  CLIENT_LEFT_COMPLETE_CODE,
  CLIENT_CANCELLED_CODE,
] as const satisfies readonly ClientDisconnectCode[];

export interface ClientDisconnectSpec {
  /** Customer-safe error category (`errorCategory()`). */
  readonly category: "cancelled" | "internal";
  /** Billing scope for rows emitted with this code. */
  readonly billed: "never" | "partial" | "complete";
  /** Whether the provider completed its whole answer within the drain window. */
  readonly wholeAnswer: boolean;
  /** Public error catalog sentence (`catalog()`). */
  readonly catalog: string;
}

export const CLIENT_DISCONNECT_SPECS: Readonly<Record<ClientDisconnectCode, ClientDisconnectSpec>> = Object.freeze({
  [CLIENT_CANCELLED_CODE]: Object.freeze({
    category: "cancelled",
    billed: "never",
    wholeAnswer: false,
    catalog: "The client closed this request before any provider answered, so Gray asked no other provider. You are not charged for it.",
  }),
  [CLIENT_LEFT_COMPLETE_CODE]: Object.freeze({
    category: "cancelled",
    billed: "complete",
    wholeAnswer: true,
    catalog: "The client disconnected after the provider started answering. The provider finished the full answer within the drain window, and the completed answer was billed; the request log holds it.",
  }),
  [CLIENT_LEFT_PARTIAL_CODE]: Object.freeze({
    category: "cancelled",
    billed: "partial",
    wholeAnswer: false,
    catalog: "The client disconnected before the answer finished, and the provider did not finish within the drain window. Gray stopped the upstream stream and billed the input and produced output tokens.",
  }),
  [CLIENT_LEFT_UNREAD_CODE]: Object.freeze({
    category: "cancelled",
    billed: "never",
    wholeAnswer: false,
    catalog: "The client disconnected before the first byte of the answer, or before it finished and the provider did not finish within the drain window. Gray stopped the upstream request and released the hold. You are not charged for it.",
  }),
  [CLIENT_READ_TIMEOUT_CODE]: Object.freeze({
    category: "internal",
    billed: "complete",
    wholeAnswer: true,
    catalog: "Your client read nothing of this streamed answer for a minute, so Gray stopped sending it. Gray still read the whole answer from the provider and charged it; the request log holds it. Read streams as they arrive.",
  }),
});

const CLIENT_DISCONNECT_CODE_SET: ReadonlySet<string> = new Set(CLIENT_DISCONNECT_CODES);

/** Whether `code` is one of the canonical client-disconnect error codes. */
export function isClientDisconnectCode(code: string | null | undefined): code is ClientDisconnectCode {
  return typeof code === "string" && CLIENT_DISCONNECT_CODE_SET.has(code);
}

/**
 * Whether `code` indicates a client disconnect for relay-scheduler outcome reporting (`reportLaneOutcome`),
 * so client disconnects map to `client_left` and never falsely blame a healthy relay account as `upstream_error`.
 */
export function isLaneClientLeftCode(code: string | null | undefined): boolean {
  return code === "client_left" || isClientDisconnectCode(code);
}

/**
 * Resolves the `error_code` recorded when a provider finished a complete answer after the client disconnected.
 *
 * - Client stalled reading past `streamClientStallMs` -> `client_read_timeout`.
 * - Charged complete answer (200 streamed/buffered or 499 pre-header buffered drain) or 200 started complete
 *   answer (e.g. `model_check` / `usage_missing`) -> `client_left_complete`.
 * - Uncharged pre-header disconnect (`!started` and `!charged`) -> `client_cancelled` (499, uncharged only).
 */
export function completeDisconnectCode(options: {
  readonly presenceReason: string | null | undefined;
  readonly charged: boolean;
  readonly started: boolean;
}): ClientDisconnectCode {
  if (options.presenceReason === CLIENT_READ_TIMEOUT_CODE) return CLIENT_READ_TIMEOUT_CODE;
  if (options.charged || options.started) return CLIENT_LEFT_COMPLETE_CODE;
  return CLIENT_CANCELLED_CODE;
}
