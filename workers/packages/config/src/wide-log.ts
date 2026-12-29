/**
 * Canonical shared wide-event structured logging core with strict PII and secret redaction.
 *
 * Pure zero-I/O, zero-dependency, erasable TypeScript leaf module shared across Gray Workers
 * (`gray-console`, `gray-gateway`, `gray-jobs`, `gray-alerts`, `gray-lane-bridge`, `gray-credit`,
 * `gray-content`, `gray-identity`, `gray-lane-watch`).
 *
 * Design invariants:
 * - Closed-set `WideEventLevel` (`"info" | "warn" | "error"`): NEVER emits `level: "alert"`, so
 *   `gray-alerts` never confuses wide-event telemetry lines with catalog operator alerts.
 * - Closed-set `WideEventOutcome` (`"succeeded" | "refused" | "failed"`).
 * - Linear-time ReDoS-safe `redactSensitiveText`: pre-slices adversarial inputs before running
 *   regexes, trims partial cap-boundary tokens so straddling secrets cannot leak prefixes, and
 *   strips emails, Gray tokens/codes, third-party keys, JWTs, cookies, Bearer/Basic headers,
 *   named secret key=value pairs, `0x` wallets, 32+ hex secrets, IPv4/IPv6 addresses, URL
 *   userinfo/paths/queries, standalone query strings, and CRLF/control characters.
 * - Defense-in-depth `serializeWideEvent`: enforces closed-set key allowlists, drops forbidden
 *   PII/secret field names and non-primitive values, and sanitizes every emitted string value.
 * - Single canonical stdout emitter (`emitWideEvent`) for wide-event telemetry plus a companion
 *   structured operational/alert emitter (`emitStructuredLog`) that shares the exact same redactor,
 *   forbidden-key policy, and fail-closed sanitization while supporting `level: "alert"`, bounded
 *   nested diagnostic structures, lossless bigint counts, and explicit log/warn/error stream routing.
 */

export const WIDE_EVENT_LEVELS = ["info", "warn", "error"] as const;
export type WideEventLevel = (typeof WIDE_EVENT_LEVELS)[number];

export const STRUCTURED_LOG_LEVELS = ["info", "warn", "error", "alert"] as const;
export type StructuredLogLevel = (typeof STRUCTURED_LOG_LEVELS)[number];
export type StructuredLogStream = "log" | "warn" | "error";

export const WIDE_EVENT_OUTCOMES = ["succeeded", "refused", "failed"] as const;
export type WideEventOutcome = (typeof WIDE_EVENT_OUTCOMES)[number];

export type WideEventPrimitive = string | number | boolean | null;
export type StructuredLogValue =
  | WideEventPrimitive
  | bigint
  | readonly StructuredLogValue[]
  | { readonly [key: string]: StructuredLogValue };

export interface StructuredLogInput {
  readonly level?: unknown;
  readonly event?: unknown;
  readonly ts?: unknown;
  readonly service?: unknown;
}

export interface SerializeStructuredLogOptions {
  /** Optional closed-set top-level key allowlist (emitted in exact order). */
  readonly allowedKeys?: readonly string[];
  /** Extra opaque ID field names exempt from the 32+ hex-secret redaction rule. */
  readonly opaqueKeys?: Pick<ReadonlySet<string>, "has">;
  /** Maximum string length for defense-in-depth redaction on free-text string fields (default 512). */
  readonly maxStringLen?: number;
}

export interface EmitStructuredLogOptions extends SerializeStructuredLogOptions {
  /** Explicit console stream (`"log" | "warn" | "error"`). Defaults to error for error/alert, warn for warn, log for info. */
  readonly stream?: StructuredLogStream;
}

export interface DescribedLogError {
  readonly error_kind: string;
  readonly error_message: string;
  readonly http_status?: number;
  readonly retryable?: boolean;
}

export interface DescribeErrorForLogOptions {
  /** Maximum length of `error_message` after redaction (default 240). */
  readonly maxMessageLen?: number;
  /** Optional extra secret literals (e.g. appSecret, access tokens) scrubbed before redaction. */
  readonly extraSecrets?: readonly (string | undefined)[];
}

/** Bound service logger returned by `createServiceLogger(service, defaults)`. */
export interface ServiceLogger {
  readonly service: string;
  emit<T extends object & StructuredLogInput>(record: T, options?: EmitStructuredLogOptions): void;
  info(event: string, fields?: Readonly<Record<string, unknown>>, options?: EmitStructuredLogOptions): void;
  warn(event: string, fields?: Readonly<Record<string, unknown>>, options?: EmitStructuredLogOptions): void;
  error(event: string, fields?: Readonly<Record<string, unknown>>, options?: EmitStructuredLogOptions): void;
  alert(event: string, fields?: Readonly<Record<string, unknown>>, options?: EmitStructuredLogOptions): void;
}

export interface WideEventBase {
  readonly ts: string;
  readonly level: WideEventLevel;
  readonly event: string;
  readonly outcome?: WideEventOutcome;
  readonly duration_ms?: number;
  readonly request_id?: string;
  readonly error_code?: string | null;
}

export type WideEventRecord = WideEventBase & Readonly<Record<string, WideEventPrimitive | undefined>>;

export interface SerializeWideEventOptions {
  /**
   * Closed-set key allowlist for the emitted JSON object.
   * When provided, only keys listed here (in this exact order) are emitted; any other property
   * attached to the input object is dropped fail-closed.
   */
  readonly allowedKeys?: readonly string[];
  /**
   * Optional field names whose values are opaque IDs (e.g. 32-hex `trace_id`) exempt from the
   * 32+ hex-secret redaction rule while still rejecting known secret prefixes, emails, IPs,
   * wallets, and control characters.
   */
  readonly opaqueKeys?: ReadonlySet<string>;
  /** Maximum string length for defense-in-depth text redaction on free-text string fields (default 200). */
  readonly maxStringLen?: number;
}

/** Injectable wall/monotonic clock for deterministic testing across all Workers. */
export const wideLogClock = {
  now: (): number => Date.now(),
};

const WIDE_EVENT_LEVEL_SET: ReadonlySet<string> = new Set(WIDE_EVENT_LEVELS);
const STRUCTURED_LOG_LEVEL_SET: ReadonlySet<string> = new Set(STRUCTURED_LOG_LEVELS);
const WIDE_EVENT_OUTCOME_SET: ReadonlySet<string> = new Set(WIDE_EVENT_OUTCOMES);
const ALLOWED_HTTP_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);

const OPAQUE_REQUEST_ID = /^[0-9a-f]{32}$/;
const OPAQUE_HEX64 = /^0x[0-9a-fA-F]{64}$/;
const ISO_TIMESTAMP_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const SAFE_ROUTE_TEMPLATE = /^\/[A-Za-z0-9/_:{}.-]{0,127}$/;
const ROUTE_PARAM_COLON = /^:[A-Za-z][A-Za-z0-9_]{0,31}$/;
const ROUTE_PARAM_BRACE = /^\{[A-Za-z][A-Za-z0-9_]{0,31}\}$/;
const ROUTE_STATIC_SEGMENT = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SAFE_ERROR_CODE = /^[a-z][a-z0-9_.:-]{0,63}$/;
const SAFE_EVENT_NAME = /^[a-z][a-z0-9_.-]{0,63}$/;
const SAFE_SERVICE_NAME = /^[a-z][a-z0-9_-]{0,63}$/;
const SAFE_FIELD_KEY = /^[a-z][a-z0-9_]{0,47}$/;
const SAFE_NESTED_KEY = /^[A-Za-z0-9_.:-]{1,64}$/;
const SAFE_OPAQUE_ID = /^[A-Za-z0-9._-]{1,64}$/;
const SAFE_STRUCTURED_OPAQUE_ID = /^[A-Za-z0-9._:/-]{1,200}$/;
const OPAQUE_SECRET_PREFIX =
  /(?:^|[:/])(?:token|secret|password|passwd|api[_-]?key|ops[_-]?read[_-]?key|signature|invite[_-]?code|setup[_-]?code|private[_-]?key|cookie|authorization|claim[_-]?nonce|nonce|cf[_-]access[_-]jwt[_-]assertion):/i;
const IPV6_ADDRESS_PATTERN =
  /(?<![A-Za-z0-9_:])(?:(?:[0-9a-fA-F]{1,4}:){6}(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-fA-F]{1,4}:){1,5}:(?:[0-9a-fA-F]{1,4}:){0,4}(?:\d{1,3}\.){3}\d{1,3}|::(?:[0-9a-fA-F]{1,4}:){0,5}(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){7}|(?:[0-9a-fA-F]{1,4}:){1,6}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,5})?|:(?::[0-9a-fA-F]{1,4}){1,6})(?![A-Za-z0-9_:]|\.\d)/;
const IPV6_ADDRESS_GLOBAL = new RegExp(IPV6_ADDRESS_PATTERN.source, "g");

const MAX_STRUCTURED_DEPTH = 4;
const MAX_STRUCTURED_ITEMS = 64;

/**
 * Closed-set hash field names permitted to carry a verbatim 64-hex `0x` value (32-byte on-chain
 * transaction, block, or content digest hash). Because a 32-byte `0x`-prefixed hex string shares the
 * exact shape of an EVM private key, `OPAQUE_HEX64` is gated strictly to this allowlist in both
 * wide events and structured logs — non-hash opaque keys (`key`, `session`, `workspace_id`,
 * `request_id`, `origin`, `provider`, or caller-supplied `opaqueKeys` outside this set) always
 * redact `0x<64-hex>` values to `<hex_address>`.
 */
export const STRUCTURED_LOG_HEX64_KEYS: ReadonlySet<string> = new Set([
  "tx_hash",
  "tx_hashes",
  "block_hash",
  "batch_hash",
  "mint_tx_hash",
  "refund_tx_hash",
  "hash_now",
  "hash",
  "hashes",
  "ledger_pending_hash",
  "compose_hash",
  "digest",
  "keyset_digest",
  "root",
]);

/**
 * Default opaque identifier keys for operational/alert structured logs (`sanitizeStructuredLog`):
 * preserved verbatim when they are safe non-secret identifiers (such as `alert_key` strings,
 * `root` names, and `shard` paths), while still rejecting emails, tokens, JWTs, cookies, wallets,
 * IPs, query strings, and control characters. Verbatim 64-hex `0x` values are permitted only for
 * keys in `STRUCTURED_LOG_HEX64_KEYS`.
 */
export const STRUCTURED_LOG_OPAQUE_KEYS: ReadonlySet<string> = new Set([
  "request_id",
  "rid",
  "receipt_id",
  "trace_id",
  "span_id",
  "event_id",
  "alert_key",
  "request_key",
  "key_id",
  "key_ids",
  "entry_key_id",
  "key",
  "kid",
  "app_id",
  "compose_hash",
  "digest",
  "keyset_digest",
  "test_id",
  "check_id",
  "relay_id",
  "relay",
  "endpoint",
  "endpoint_id",
  "workspace",
  "workspace_id",
  "account_id",
  "account_ids",
  "job",
  "root",
  "shard",
  "home_shard",
  "endpoint_shard",
  // Correlation ids (checked 2026-12-14: each is generated by Gray or by the CVM provider, none is a credential): a
  // provisioning or operator-resume op, a model-check run and round, a maintenance job's or a peer's instance, a CVM,
  // a boot (the op that booted it), a mint or card order.
  "op_id",
  "run_id",
  "round_id",
  "instance_id",
  "cvm_id",
  "boot_id",
  "order_id",
  // Public 32-byte on-chain transaction, block, and batch hashes (64-hex `0x` hashes are never PII or secrets;
  // 40-hex EVM wallet addresses remain redacted even under opaque keys).
  "tx_hash",
  "tx_hashes",
  "block_hash",
  "batch_hash",
  "mint_tx_hash",
  "refund_tx_hash",
]);

const OPAQUE_ID_FORBIDDEN =
  /(?:@|gray_(?:key|rst|pst|session)_|(?:gsc|gpc|gray)-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|\b(?:sk|rk|pk|re|whsec|ghp|gho|glpat)_[a-z0-9_-]{8,}|\bsk-|\bbot[0-9]+:[A-Za-z0-9_-]{8,}\b|eyJ[A-Za-z0-9_-]{8,}|__Host-|cf_authorization\b|bearer\b|authorization\b|0x[0-9a-f]{16,}|(?:\d{1,3}\.){3}\d{1,3})/i;

const SENSITIVE_FIELD_VALUE =
  /(?:@|gray_(?:key|rst|pst|session)_|(?:gsc|gpc|gray)-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|\b(?:sk|rk|pk|re|whsec|ghp|gho|glpat)_[a-z0-9_-]{8,}|\bsk-|\bbot[0-9]+:[A-Za-z0-9_-]{8,}\b|eyJ[A-Za-z0-9_-]{8,}|__Host-|cf_authorization\b|bearer\b|authorization\b|0x[0-9a-f]{16,}|[0-9a-f]{32,}|(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}|::[0-9a-f]{1,4}|[?#\x00-\x1f\x7f\s])/i;

/**
 * Field names that must NEVER be emitted in wide-event JSON envelopes even if attached to an
 * event object or mistakenly passed in `allowedKeys`.
 */
export const FORBIDDEN_WIDE_EVENT_KEYS: ReadonlySet<string> = new Set([
  "email",
  "user_email",
  "password",
  "passwd",
  "token",
  "secret",
  "cookie",
  "cookies",
  "authorization",
  "auth_header",
  "api_key",
  "apikey",
  "private_key",
  "headers",
  "request_headers",
  "response_headers",
  "body",
  "request_body",
  "response_body",
  "query",
  "query_string",
  "client_ip",
  "remote_ip",
  "ip",
  "ip_address",
  "wallet",
  "wallet_address",
  "signature",
  "nonce",
  "claim_nonce",
  "code_challenge",
  "code_verifier",
  "access_token",
  "refresh_token",
  "jwt",
  "session_token",
  "setup_code",
  "invite_code",
  "ops_read_key",
  "cf_access_jwt_assertion",
]);

function isForbiddenWideEventKey(key: string): boolean {
  const lower = key.toLowerCase();
  return FORBIDDEN_WIDE_EVENT_KEYS.has(lower) || lower.startsWith("pay_");
}

/** Generates a fresh opaque 32-hex request ID (same format as gateway/console `newRequestId`). */
export function newWideRequestId(): string {
  return crypto.randomUUID().replaceAll("-", "");
}

/** Validates an opaque 32-hex request ID, generating a safe fresh ID if untrusted or malformed. */
export function normalizeRequestId(raw: string | null | undefined, fallbackId?: () => string): string {
  if (typeof raw === "string" && OPAQUE_REQUEST_ID.test(raw)) return raw;
  return fallbackId ? fallbackId() : newWideRequestId();
}

/** Normalizes an HTTP method against the closed allowlist so untrusted verbs cannot pollute logs. */
export function sanitizeMethod(method: string): string {
  const upper = method.trim().toUpperCase();
  return ALLOWED_HTTP_METHODS.has(upper) ? upper : "OTHER";
}

/**
 * Validates that `route` is a static/parameterized route template (never a raw user path containing
 * dynamic IDs, emails, query strings, or secrets). Unmatched or unsafe paths collapse to `"unmatched"`.
 */
export function sanitizeRouteTemplate(route: string | null | undefined): string {
  if (typeof route !== "string" || route === "") return "unmatched";
  if (!SAFE_ROUTE_TEMPLATE.test(route) || route.includes("..") || SENSITIVE_FIELD_VALUE.test(route)) {
    return "unmatched";
  }
  for (const segment of route.split("/")) {
    if (segment === "") continue;
    if (segment.startsWith(":")) {
      if (!ROUTE_PARAM_COLON.test(segment)) return "unmatched";
      continue;
    }
    if (segment.startsWith("{") && segment.endsWith("}")) {
      if (!ROUTE_PARAM_BRACE.test(segment)) return "unmatched";
      continue;
    }
    if (!ROUTE_STATIC_SEGMENT.test(segment)) return "unmatched";
  }
  return route;
}

/** Sanitizes an error code so tainted messages, emails, or tokens can never slip into `error_code`. */
export function sanitizeErrorCode(code: string | null | undefined): string | null {
  if (typeof code !== "string") return null;
  const trimmed = code.trim();
  if (trimmed === "") return null;
  if (!SAFE_ERROR_CODE.test(trimmed) || SENSITIVE_FIELD_VALUE.test(trimmed)) return "redacted";
  return trimmed;
}

/** Sanitizes an event name against the closed lowercase identifier grammar. */
export function sanitizeEventName(event: string | null | undefined): string {
  if (typeof event !== "string") return "invalid_event";
  const trimmed = event.trim();
  if (!SAFE_EVENT_NAME.test(trimmed) || SENSITIVE_FIELD_VALUE.test(trimmed)) return "invalid_event";
  return trimmed;
}

/** Sanitizes a canonical service identifier (e.g. `"gray-jobs"`) against the closed lowercase grammar. */
export function sanitizeServiceName(service: string | null | undefined): string {
  if (typeof service !== "string") return "unknown_service";
  const trimmed = service.trim();
  if (!SAFE_SERVICE_NAME.test(trimmed) || SENSITIVE_FIELD_VALUE.test(trimmed)) return "unknown_service";
  return trimmed;
}

/** Clamps/validates an HTTP status code to `[100, 599]`, defaulting invalid values to `500`. */
export function normalizeHttpStatus(status: number): number {
  return Number.isInteger(status) && status >= 100 && status <= 599 ? status : 500;
}

/** Default opaque error code when a non-2xx/3xx response did not record a structured `ApiError.code`. */
export function defaultErrorCodeForStatus(status: number): string | null {
  if (status < 400) return null;
  switch (status) {
    case 400:
      return "bad_request";
    case 401:
      return "unauthorized";
    case 403:
      return "forbidden";
    case 404:
      return "not_found";
    case 405:
      return "method_not_allowed";
    case 409:
      return "conflict";
    case 413:
      return "payload_too_large";
    case 421:
      return "misdirected_request";
    case 422:
      return "unprocessable_entity";
    case 429:
      return "rate_limited";
    case 502:
      return "bad_gateway";
    case 503:
      return "service_unavailable";
    case 504:
      return "gateway_timeout";
    default:
      return status >= 500 ? "internal_error" : "client_error";
  }
}

/** Maps an HTTP status code to the closed-set `WideEventOutcome`. */
export function wideEventOutcome(status: number): WideEventOutcome {
  if (status >= 500) return "failed";
  if (status >= 400) return "refused";
  return "succeeded";
}

/**
 * Maps an HTTP status code to `WideEventLevel` (`"info" | "warn" | "error"`).
 * Never returns `"alert"`: `gray-alerts` reserves `"alert"` exclusively for catalog operator alerts.
 */
export function wideEventLevel(status: number, warnOn4xx = false): WideEventLevel {
  if (status >= 500) return "error";
  if (warnOn4xx && status >= 400) return "warn";
  return "info";
}

// RFC-3339 4-digit UTC year bounds (`0000-01-01T00:00:00.000Z` .. `9999-12-31T23:59:59.999Z`),
// matching `ISO_TIMESTAMP_UTC` so `wideEventTimestamp`, `buildConsoleWideEvent`, and
// `sanitizeWideEvent` agree on every valid timestamp and never emit non-RFC-3339 6-digit years.
const MIN_ISO_DATE_MS = -62_167_219_200_000;
const MAX_ISO_DATE_MS = 253_402_300_799_999;

function isValidDateMs(ms: number): boolean {
  return Number.isFinite(ms) && ms >= MIN_ISO_DATE_MS && ms <= MAX_ISO_DATE_MS;
}

/** Formats a safe 4-digit-year UTC ISO-8601 timestamp, falling back to `now()` on non-finite or out-of-range timestamps. */
export function wideEventTimestamp(atMs: number, now: () => number = wideLogClock.now): string {
  const candidate = isValidDateMs(atMs) ? atMs : now();
  return new Date(isValidDateMs(candidate) ? candidate : Date.now()).toISOString();
}

/** Computes a non-negative integer duration in milliseconds, safely guarding skew and non-finite inputs. */
export function wideEventDurationMs(startedAtMs: number, endedAtMs: number): number {
  if (!Number.isFinite(startedAtMs) || !Number.isFinite(endedAtMs)) return 0;
  return Math.max(0, Math.round(endedAtMs - startedAtMs));
}

/**
 * Redacts PII, credentials, tokens, cookies, emails, wallet addresses, IP addresses, URL paths,
 * query strings, and CRLF control characters from free-text error strings in bounded linear time.
 */
export function redactSensitiveText(raw: string, maxLen = 200): string {
  const safeMaxLen = Number.isFinite(maxLen) && maxLen >= 2 ? Math.min(Math.floor(maxLen), 4_096) : 200;
  // Cap working text BEFORE running regexes so huge adversarial error strings cannot cause CPU stalls.
  const cap = Math.min(Math.max(safeMaxLen * 8, 2_048), 16_384);
  let bounded = raw;
  let wasTruncated = false;
  if (bounded.length > cap) {
    bounded = bounded.slice(0, cap);
    // Trim any partial trailing non-whitespace token so a secret straddling the cap boundary cannot leak.
    let cut = bounded.length;
    while (cut > 0 && bounded.charCodeAt(cut - 1) > 32) cut -= 1;
    if (cut > 0) bounded = bounded.slice(0, cut);
    wasTruncated = true;
  }

  const singleLine = bounded.replace(/[\x00-\x1f\x7f]+/g, " ").trim();
  let redacted = singleLine
    // Strip URL userinfo, paths, queries, and fragments across all URI schemes (http, https, postgres, redis, etc.).
    // A `<redacted_path>` right after a URL is this function's own earlier output: taken with the URL and written once,
    // so text redacted twice reads as text redacted once (gray-alerts redacts a line on intake and again on its page).
    .replace(/[a-z][a-z0-9+.-]{1,15}:\/\/[^\s"'`<>]+(?:<redacted_path>)?/gi, (whole) => {
      const match = whole.endsWith("<redacted_path>") ? whole.slice(0, -"<redacted_path>".length) : whole;
      if (/^https?:\/\//i.test(match)) {
        try {
          const u = new URL(match);
          return `${u.protocol}//${u.host}/<redacted_path>`;
        } catch {
          return "<redacted_url>";
        }
      }
      return "<redacted_url>";
    });

  // Bounded linear email regex guarded on "@" (immune to quadratic backtracking).
  if (redacted.includes("@")) {
    redacted = redacted.replace(
      /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,10}/g,
      "<email>",
    );
  }

  redacted = redacted
    // Gray keys, relay/setup/session tokens, and setup/invite codes (GSC-/GPC-/GRAY-XXXX-XXXX-XXXX).
    .replace(/gray_(?:key|rst|pst|session)_[A-Za-z0-9_-]+/gi, "<redacted_token>")
    .replace(/\b(?:GSC|GPC|GRAY)-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}\b/gi, "<redacted_code>")
    // Common third-party API / webhook / Telegram bot keys.
    .replace(/\b(?:sk|rk|pk|re|whsec|ghp|gho|glpat)_[A-Za-z0-9_-]{8,}\b/g, "<redacted_key>")
    .replace(/\bsk-[A-Za-z0-9_-]{8,}\b/g, "<redacted_key>")
    .replace(/\bbot[0-9]+:[A-Za-z0-9_-]{8,}\b/g, "bot<redacted>")
    // JWTs (header.payload[.signature]).
    .replace(/\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]*)?\b/g, "<jwt>")
    // Bearer / Basic auth headers.
    .replace(/\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi, "$1 <redacted>")
    // Console and Cloudflare Access cookies.
    .replace(/(?:__Host-gray_session|__Host-gray_beta_gate|CF_Authorization)\s*=\s*[^\s;,]+/gi, "<cookie>")
    // Named secret key=value / key:value fragments, including JSON/shell-quoted keys and values.
    .replace(
      /(["']?)\b(token|secret|password|passwd|api[_-]?key|ops[_-]?read[_-]?key|signature|invite[_-]?code|setup[_-]?code|private[_-]?key|cookie|authorization|claim[_-]?nonce|nonce|cf[_-]access[_-]jwt[_-]assertion)\b\1\s*([:=])\s*(?:"(?:[^"\\\r\n]|\\.){0,512}"?|'(?:[^'\\\r\n]|\\.){0,512}'?|[^\s;,&"'}\]]+)/gi,
      "$2$3<redacted>",
    )
    // Tron addresses (Base58Check, 34 characters from T): a supplier's payout wallet, as an EVM address is.
    .replace(/\bT[1-9A-HJ-NP-Za-km-z]{33}\b/g, "<tron_address>")
    // EVM addresses and long hex secrets.
    .replace(/\b0x[0-9a-fA-F]{40,}\b/g, "<hex_address>")
    .replace(/\b[0-9a-fA-F]{32,}\b/g, "<hex_secret>");

  // Client IPv6 (including IPv4-mapped/embedded forms) and IPv4 addresses (bounded linear regexes guarded on ":" / ".").
  if (redacted.includes(":")) {
    redacted = redacted.replace(IPV6_ADDRESS_GLOBAL, "<ip>");
  }
  if (redacted.includes(".")) {
    redacted = redacted.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "<ip>");
  }

  // Strip standalone relative/bare query strings (`?key=value&...`) AFTER all secret/token/auth
  // passes so query stripping can never swallow a keyword (`Bearer`, `authorization=`, `nonce:`,
  // `password=`) before secret patterns see it; stops at `,` and `;` while consuming prior
  // `<redacted*>` placeholders inside `&`-joined query parameters.
  if (redacted.includes("?")) {
    redacted = redacted.replace(
      /(?:^|(?<=[\sA-Za-z0-9/_.\-"'(=:,;]))\?[A-Za-z0-9_%+.-]+=(?:<[a-z_]{1,24}>|[^\s"'`<>)}\],;])*/g,
      "?<redacted_query>",
    );
  }

  if (redacted.length > safeMaxLen) return `${redacted.slice(0, safeMaxLen - 1)}…`;
  return wasTruncated ? (redacted.length < safeMaxLen ? `${redacted}…` : `${redacted.slice(0, safeMaxLen - 1)}…`) : redacted;
}

function sanitizeFieldValue(
  key: string,
  value: unknown,
  opaqueKeys: ReadonlySet<string> | undefined,
  maxStringLen: number,
): WideEventPrimitive | undefined {
  // Canonical envelope fields always materialize safe defaults even when missing or `undefined`.
  if (key === "ts") {
    if (typeof value === "string" && ISO_TIMESTAMP_UTC.test(value) && !Number.isNaN(Date.parse(value))) {
      return value;
    }
    return wideEventTimestamp(wideLogClock.now());
  }
  if (key === "level") {
    return typeof value === "string" && WIDE_EVENT_LEVEL_SET.has(value) ? value : "error";
  }
  if (key === "event") {
    return sanitizeEventName(typeof value === "string" ? value : undefined);
  }
  if (value === undefined) return undefined;
  if (key === "request_id") {
    return normalizeRequestId(typeof value === "string" ? value : undefined);
  }
  if (key === "method") {
    return sanitizeMethod(typeof value === "string" ? value : "");
  }
  if (key === "route") {
    return sanitizeRouteTemplate(typeof value === "string" ? value : undefined);
  }
  if (key === "error_code") {
    if (value === null) return null;
    return sanitizeErrorCode(typeof value === "string" ? value : undefined);
  }
  if (key === "outcome") {
    return typeof value === "string" && WIDE_EVENT_OUTCOME_SET.has(value) ? value : "failed";
  }
  if (key === "duration_ms") {
    return typeof value === "number" && Number.isFinite(value) ? Math.max(0, Math.round(value)) : 0;
  }
  if (value === null) return null;
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value === "string") {
    if (
      opaqueKeys?.has(key) &&
      ((STRUCTURED_LOG_HEX64_KEYS.has(key) && OPAQUE_HEX64.test(value)) ||
        (SAFE_OPAQUE_ID.test(value) && !OPAQUE_ID_FORBIDDEN.test(value)))
    ) {
      return value;
    }
    return redactSensitiveText(value, maxStringLen);
  }
  // Drop nested objects, arrays, functions, symbols, bigints fail-closed so raw Request/Headers/Error cannot leak.
  return undefined;
}

/**
 * Produces a clean, flat, redacted wide-event object enforcing strict key allowlists,
 * forbidden-key rejection, closed-set envelope fields, and defense-in-depth value redaction.
 */
export function sanitizeWideEvent<T extends WideEventBase>(
  event: T,
  options: SerializeWideEventOptions = {},
): Record<string, WideEventPrimitive> {
  const maxStringLen = options.maxStringLen ?? 200;
  const rawRecord = event as Readonly<Record<string, unknown>>;
  const keys = options.allowedKeys !== undefined ? options.allowedKeys : Object.keys(rawRecord);
  const out: Record<string, WideEventPrimitive> = {};

  for (const key of keys) {
    if (!SAFE_FIELD_KEY.test(key)) continue;
    if (isForbiddenWideEventKey(key)) continue;
    if (!Object.prototype.hasOwnProperty.call(rawRecord, key)) {
      if (key === "ts") out.ts = wideEventTimestamp(wideLogClock.now());
      else if (key === "level") out.level = "error";
      else if (key === "event") out.event = "invalid_event";
      continue;
    }
    const sanitized = sanitizeFieldValue(key, rawRecord[key], options.opaqueKeys, maxStringLen);
    if (sanitized !== undefined) {
      out[key] = sanitized;
    }
  }

  // Always guarantee canonical envelope fields even if missing from input.
  if (!Object.prototype.hasOwnProperty.call(out, "ts")) {
    out.ts = sanitizeFieldValue("ts", rawRecord.ts, options.opaqueKeys, maxStringLen) as string;
  }
  if (!Object.prototype.hasOwnProperty.call(out, "level")) {
    out.level = sanitizeFieldValue("level", rawRecord.level, options.opaqueKeys, maxStringLen) as string;
  }
  if (!Object.prototype.hasOwnProperty.call(out, "event")) {
    out.event = sanitizeFieldValue("event", rawRecord.event, options.opaqueKeys, maxStringLen) as string;
  }

  return out;
}

/** Serializes a wide event into a single safe redacted JSON line. */
export function serializeWideEvent<T extends WideEventBase>(
  event: T,
  options: SerializeWideEventOptions = {},
): string {
  return JSON.stringify(sanitizeWideEvent(event, options));
}

/**
 * Canonical single-owner stdout emitter for structured wide events.
 * Serializes with defense-in-depth key allowlist and redaction; never throws back into request handling.
 */
export function emitWideEvent<T extends WideEventBase>(
  event: T,
  options: SerializeWideEventOptions = {},
): void {
  try {
    const line = serializeWideEvent(event, options);
    console.log(line);
  } catch {
    // Telemetry failure must never fail a Worker request or background job.
  }
}

function isPlainRecord(value: unknown): value is Readonly<Record<string, unknown>> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isSafeStructuredOpaqueId(key: string, value: string): boolean {
  if (STRUCTURED_LOG_HEX64_KEYS.has(key) && OPAQUE_HEX64.test(value)) return true;
  if (!SAFE_STRUCTURED_OPAQUE_ID.test(value)) return false;
  if (value.includes("://")) return false;
  if (OPAQUE_SECRET_PREFIX.test(value)) return false;
  if (OPAQUE_ID_FORBIDDEN.test(value)) return false;
  if (value.includes(":") && IPV6_ADDRESS_PATTERN.test(value)) return false;
  return true;
}

function sanitizeStructuredValue(
  key: string,
  value: unknown,
  extraOpaqueKeys: Pick<ReadonlySet<string>, "has"> | undefined,
  maxStringLen: number,
  depth: number,
  ancestors: Set<object>,
): StructuredLogValue | undefined {
  if (value === undefined) return undefined;
  if (value === null || typeof value === "boolean" || typeof value === "bigint") return value;
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value === "string") {
    const allowedOpaqueKey =
      STRUCTURED_LOG_OPAQUE_KEYS.has(key) || STRUCTURED_LOG_HEX64_KEYS.has(key) || extraOpaqueKeys?.has(key) === true;
    if (allowedOpaqueKey && isSafeStructuredOpaqueId(key, value)) {
      return value;
    }
    return redactSensitiveText(value, maxStringLen);
  }
  if (depth >= MAX_STRUCTURED_DEPTH) return undefined;
  if (Array.isArray(value)) {
    if (ancestors.has(value)) return undefined;
    ancestors.add(value);
    try {
      const out: StructuredLogValue[] = [];
      const limit = Math.min(value.length, MAX_STRUCTURED_ITEMS);
      for (let i = 0; i < limit; i += 1) {
        const sanitized = sanitizeStructuredValue(key, value[i], extraOpaqueKeys, maxStringLen, depth + 1, ancestors);
        if (sanitized !== undefined) out.push(sanitized);
      }
      return out;
    } finally {
      ancestors.delete(value);
    }
  }
  if (isPlainRecord(value)) {
    if (ancestors.has(value)) return undefined;
    ancestors.add(value);
    try {
      const out: Record<string, StructuredLogValue> = {};
      let kept = 0;
      for (const k of Object.keys(value)) {
        if (kept >= MAX_STRUCTURED_ITEMS) break;
        if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
        if (!SAFE_NESTED_KEY.test(k) || isForbiddenWideEventKey(k)) continue;
        const sanitized = sanitizeStructuredValue(k, value[k], extraOpaqueKeys, maxStringLen, depth + 1, ancestors);
        if (sanitized !== undefined) {
          out[k] = sanitized;
          kept += 1;
        }
      }
      return out;
    } finally {
      ancestors.delete(value);
    }
  }
  // Drop non-plain objects (Request, Headers, Error, Map, Set, functions, symbols) fail-closed.
  return undefined;
}

function stringifyStructuredJson(value: StructuredLogValue): string {
  if (typeof value === "bigint") return value.toString();
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => stringifyStructuredJson(item)).join(",")}]`;
  }
  const parts: string[] = [];
  for (const [k, v] of Object.entries(value)) {
    if (v === undefined) continue;
    parts.push(`${JSON.stringify(k)}:${stringifyStructuredJson(v)}`);
  }
  return `{${parts.join(",")}}`;
}

function defaultStreamForLevel(level: unknown): StructuredLogStream {
  if (level === "info") return "log";
  if (level === "warn") return "warn";
  return "error";
}

/**
 * Produces a redacted structured operational/alert log object preserving `level: "alert"` (for
 * `gray-alerts` catalog routing), exact field names, lossless `bigint` counters, and bounded nested
 * diagnostic records while rejecting forbidden PII/secret keys and redacting every free-text string.
 */
export function sanitizeStructuredLog<T extends object & StructuredLogInput>(
  record: T,
  options: SerializeStructuredLogOptions = {},
): Record<string, StructuredLogValue> {
  const maxStringLen = options.maxStringLen ?? 512;
  const rawRecord = record as Readonly<Record<string, unknown>>;
  const keys = options.allowedKeys !== undefined ? options.allowedKeys : Object.keys(rawRecord);
  const out: Record<string, StructuredLogValue> = {};
  const ancestors = new Set<object>([rawRecord]);

  for (const key of keys) {
    if (!SAFE_FIELD_KEY.test(key)) continue;
    if (isForbiddenWideEventKey(key)) continue;
    if (!Object.prototype.hasOwnProperty.call(rawRecord, key)) {
      if (key === "level") out.level = "error";
      else if (key === "event") out.event = "invalid_event";
      continue;
    }
    const rawValue = rawRecord[key];
    if (key === "level") {
      out.level = typeof rawValue === "string" && STRUCTURED_LOG_LEVEL_SET.has(rawValue) ? rawValue : "error";
      continue;
    }
    if (key === "event") {
      out.event = sanitizeEventName(typeof rawValue === "string" ? rawValue : undefined);
      continue;
    }
    if (key === "service") {
      if (rawValue !== undefined) {
        out.service = sanitizeServiceName(typeof rawValue === "string" ? rawValue : undefined);
      }
      continue;
    }
    if (key === "ts") {
      if (rawValue !== undefined) {
        out.ts =
          typeof rawValue === "string" && ISO_TIMESTAMP_UTC.test(rawValue) && !Number.isNaN(Date.parse(rawValue))
            ? rawValue
            : wideEventTimestamp(wideLogClock.now());
      }
      continue;
    }
    const sanitized = sanitizeStructuredValue(key, rawValue, options.opaqueKeys, maxStringLen, 0, ancestors);
    if (sanitized !== undefined) {
      out[key] = sanitized;
    }
  }

  if (!Object.prototype.hasOwnProperty.call(out, "level")) {
    out.level = typeof rawRecord.level === "string" && STRUCTURED_LOG_LEVEL_SET.has(rawRecord.level) ? rawRecord.level : "error";
  }
  if (!Object.prototype.hasOwnProperty.call(out, "event")) {
    out.event = sanitizeEventName(typeof rawRecord.event === "string" ? rawRecord.event : undefined);
  }

  return out;
}

/**
 * Redacts a whole record under the rules `sanitizeStructuredLog` applies to nested records: every key of a safe shape is
 * kept (camelCase included) unless it is a forbidden PII/secret key, an opaque id under an opaque key is kept, every other
 * string is redacted (`redactSensitiveText`), and non-plain values are dropped. `level` and `event` get no special
 * treatment. For a line that is passed on as it is (gray-alerts' pages), not for a line being emitted.
 */
export function sanitizeStructuredRecord(
  record: Readonly<Record<string, unknown>>,
  options: Pick<SerializeStructuredLogOptions, "opaqueKeys" | "maxStringLen"> = {},
): { readonly [key: string]: StructuredLogValue } {
  const out = sanitizeStructuredValue("", record, options.opaqueKeys, options.maxStringLen ?? 512, 0, new Set<object>());
  // Array.isArray does not narrow a readonly array out of the union.
  if (out === null || typeof out !== "object" || Array.isArray(out)) return {};
  return out as { readonly [key: string]: StructuredLogValue };
}

/** Serializes a redacted structured operational/alert log record into a single JSON line (lossless for `bigint`). */
export function serializeStructuredLog<T extends object & StructuredLogInput>(
  record: T,
  options: SerializeStructuredLogOptions = {},
): string {
  return stringifyStructuredJson(sanitizeStructuredLog(record, options));
}

/**
 * Canonical single-owner emitter for structured operational and catalog-alert logs across Workers.
 * Auto-injects a UTC ISO-8601 `ts` (via `wideLogClock.now()`) when absent, redacts all free-text
 * values, drops forbidden PII/secret keys, preserves `level: "alert"` for `gray-alerts`, routes
 * to the chosen console stream, and never throws back into request handling.
 */
export function emitStructuredLog<T extends object & StructuredLogInput>(
  record: T,
  options: EmitStructuredLogOptions = {},
): void {
  try {
    const sanitized = sanitizeStructuredLog(record, options);
    if (!Object.prototype.hasOwnProperty.call(sanitized, "ts")) {
      sanitized.ts = wideEventTimestamp(wideLogClock.now());
    }
    const stream = options.stream ?? defaultStreamForLevel(sanitized.level);
    const line = stringifyStructuredJson(sanitized);
    (stream === "error" ? console.error : stream === "warn" ? console.warn : console.log)(line);
  } catch {
    // Telemetry failure must never fail a Worker request or background job.
  }
}

function mergeOpaqueKeys(
  base: Pick<ReadonlySet<string>, "has"> | undefined,
  extra: Pick<ReadonlySet<string>, "has"> | undefined,
): Pick<ReadonlySet<string>, "has"> | undefined {
  if (base === undefined) return extra;
  if (extra === undefined) return base;
  return { has: (key: string) => base.has(key) || extra.has(key) };
}

/**
 * Creates a Worker-scoped structured logger that binds canonical `service` onto every emitted log
 * line and forwards default `EmitStructuredLogOptions` (`opaqueKeys`, `maxStringLen`, `stream`,
 * `allowedKeys`) to `emitStructuredLog`.
 */
export function createServiceLogger(
  service: string,
  defaults: EmitStructuredLogOptions = {},
): ServiceLogger {
  const canonicalService = sanitizeServiceName(service);

  const emit = <T extends object & StructuredLogInput>(
    record: T,
    options?: EmitStructuredLogOptions,
  ): void => {
    const mergedOptions: EmitStructuredLogOptions =
      options === undefined
        ? defaults
        : {
            ...defaults,
            ...options,
            opaqueKeys: mergeOpaqueKeys(defaults.opaqueKeys, options.opaqueKeys),
          };
    const allowedKeys =
      mergedOptions.allowedKeys !== undefined && !mergedOptions.allowedKeys.includes("service")
        ? [...mergedOptions.allowedKeys, "service"]
        : mergedOptions.allowedKeys;
    const withService = { ...record, service: canonicalService };
    emitStructuredLog(withService, allowedKeys === mergedOptions.allowedKeys ? mergedOptions : { ...mergedOptions, allowedKeys });
  };

  const emitLevel = (
    level: StructuredLogLevel,
    event: string,
    fields?: Readonly<Record<string, unknown>>,
    options?: EmitStructuredLogOptions,
  ): void => {
    emit({ ...(fields ?? {}), level, event }, options);
  };

  const logger: ServiceLogger = {
    service: canonicalService,
    emit,
    info: (event, fields, options) => emitLevel("info", event, fields, options),
    warn: (event, fields, options) => emitLevel("warn", event, fields, options),
    error: (event, fields, options) => emitLevel("error", event, fields, options),
    alert: (event, fields, options) => emitLevel("alert", event, fields, options),
  };

  return Object.freeze(logger);
}

const GENERIC_ERROR_NAMES: ReadonlySet<string> = new Set([
  "Error",
  "TypeError",
  "RangeError",
  "ReferenceError",
  "SyntaxError",
  "URIError",
  "EvalError",
  "AggregateError",
  "DOMException",
  "Object",
]);

const BUILTIN_ERROR_KINDS: Readonly<Record<string, string>> = {
  TypeError: "type_error",
  RangeError: "range_error",
  ReferenceError: "reference_error",
  SyntaxError: "syntax_error",
  URIError: "uri_error",
  EvalError: "eval_error",
  AggregateError: "aggregate_error",
  DOMException: "dom_exception",
};

const PG_SQLSTATE_PATTERN = /^[0-9A-Z]{5}$/;
const SYS_ERROR_CODE_PATTERN = /^[A-Z][A-Z0-9_]{2,47}$/;
const CLEAN_ERROR_IDENT = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const HTTP_STATUS_IN_TEXT = /\b(?:http(?:\/[0-9.]+)?\s+|status(?:\s+code)?[:=\s]+)([1-5]\d{2})\b/i;

function scrubExtraSecrets(text: string, extraSecrets: readonly (string | undefined)[] | undefined): string {
  if (extraSecrets === undefined || extraSecrets.length === 0) return text;
  let out = text;
  for (const secret of extraSecrets) {
    if (typeof secret === "string" && secret.length > 0) {
      out = out.replaceAll(secret, "<redacted>");
    }
  }
  return out;
}

function toSafeErrorKind(raw: string): string | null {
  const trimmed = raw.trim();
  if (!CLEAN_ERROR_IDENT.test(trimmed)) return null;
  const snake = trimmed
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase();
  if (!SAFE_ERROR_CODE.test(snake) || SENSITIVE_FIELD_VALUE.test(snake) || OPAQUE_ID_FORBIDDEN.test(snake)) {
    return null;
  }
  return snake;
}

function errorChain(err: unknown): readonly unknown[] {
  const items: unknown[] = [];
  let current: unknown = err;
  for (let depth = 0; depth < 3 && current !== undefined && current !== null; depth += 1) {
    items.push(current);
    if (typeof current === "object" && "cause" in current) {
      current = (current as { readonly cause?: unknown }).cause;
    } else {
      break;
    }
  }
  return items;
}

function extractHttpStatus(chain: readonly unknown[], rawMessage: string): number | undefined {
  for (const item of chain) {
    if (item === null || typeof item !== "object") continue;
    const obj = item as { readonly status?: unknown; readonly statusCode?: unknown; readonly httpStatus?: unknown };
    for (const candidate of [obj.status, obj.statusCode, obj.httpStatus]) {
      if (typeof candidate === "number" && Number.isInteger(candidate) && candidate >= 100 && candidate <= 599) {
        return candidate;
      }
    }
  }
  const match = HTTP_STATUS_IN_TEXT.exec(rawMessage.slice(0, 512));
  if (match !== null) {
    const parsed = Number(match[1]);
    if (Number.isInteger(parsed) && parsed >= 100 && parsed <= 599) return parsed;
  }
  return undefined;
}

function extractSqlstate(chain: readonly unknown[]): string | undefined {
  for (const item of chain) {
    if (item === null || typeof item !== "object") continue;
    const code = (item as { readonly code?: unknown }).code;
    if (typeof code === "string" && PG_SQLSTATE_PATTERN.test(code)) return code;
  }
  return undefined;
}

function extractSystemCode(chain: readonly unknown[]): string | undefined {
  for (const item of chain) {
    if (item === null || typeof item !== "object") continue;
    const code = (item as { readonly code?: unknown }).code;
    if (typeof code === "string" && !PG_SQLSTATE_PATTERN.test(code) && SYS_ERROR_CODE_PATTERN.test(code)) {
      return code;
    }
  }
  return undefined;
}

function extractExplicitRetryable(chain: readonly unknown[]): boolean | undefined {
  for (const item of chain) {
    if (item === null || typeof item !== "object") continue;
    const obj = item as { readonly retryable?: unknown; readonly transient?: unknown };
    if (typeof obj.retryable === "boolean") return obj.retryable;
    if (obj.transient === true) return true;
  }
  return undefined;
}

function extractRawErrorMessage(err: unknown, chain: readonly unknown[]): string {
  if (typeof err === "string") return err.trim();
  if (err === null || err === undefined) return "";
  if (typeof err === "object") {
    const parts: string[] = [];
    for (const item of chain) {
      let piece = "";
      if (item instanceof Error) {
        piece = typeof item.message === "string" ? item.message.trim() : "";
      } else if (typeof item === "string") {
        piece = item.trim();
      } else if (item !== null && typeof item === "object") {
        const obj = item as { readonly message?: unknown; readonly error?: unknown };
        if (typeof obj.message === "string") piece = obj.message.trim();
        else if (typeof obj.error === "string") piece = obj.error.trim();
      }
      if (piece !== "" && !parts.some((existing) => existing.includes(piece))) {
        parts.push(piece);
      }
    }
    if (parts.length > 0) return parts.join(": ");
    if (err instanceof Error) return "";
  }
  try {
    return String(err).trim();
  } catch {
    return "";
  }
}

function classifySqlstateRetryable(sqlstate: string): boolean | undefined {
  if (
    sqlstate.startsWith("08") ||
    sqlstate.startsWith("53") ||
    sqlstate === "40001" ||
    sqlstate === "40P01" ||
    sqlstate === "57P01" ||
    sqlstate === "57P02" ||
    sqlstate === "57P03" ||
    sqlstate === "57014"
  ) {
    return true;
  }
  if (sqlstate.startsWith("22") || sqlstate.startsWith("23") || sqlstate === "42501" || sqlstate === "42P01" || sqlstate === "42601") {
    return false;
  }
  return undefined;
}

/**
 * Extracts a human-readable, redacted structured error description for operational and alert logs.
 *
 * Never collapses an error with a real message into bare `"Error"`: always returns a low-cardinality
 * `snake_case` `error_kind` plus a bounded, `redactSensitiveText`-sanitized `error_message` (stripping
 * URL paths/userinfo/query strings, API keys, tokens, emails, IPs, and wallets), along with optional
 * `http_status` and `retryable` metadata when determinable.
 */
export function describeErrorForLog(err: unknown, options: DescribeErrorForLogOptions = {}): DescribedLogError {
  const maxMessageLen =
    typeof options.maxMessageLen === "number" && Number.isFinite(options.maxMessageLen) && options.maxMessageLen >= 16
      ? Math.min(Math.floor(options.maxMessageLen), 4_096)
      : 240;
  const chain = errorChain(err);
  const rawMessage = extractRawErrorMessage(err, chain);
  const httpStatus = extractHttpStatus(chain, rawMessage);
  const sqlstate = extractSqlstate(chain);
  const sysCode = extractSystemCode(chain);
  const explicitRetryable = extractExplicitRetryable(chain);

  const errName = err instanceof Error && typeof err.name === "string" ? err.name.trim() : "";
  const ctorName =
    err !== null && typeof err === "object" && typeof (err as { readonly constructor?: { readonly name?: unknown } }).constructor?.name === "string"
      ? (err as { readonly constructor: { readonly name: string } }).constructor.name.trim()
      : "";
  const kindProp =
    err !== null && typeof err === "object" && typeof (err as { readonly kind?: unknown }).kind === "string"
      ? (err as { readonly kind: string }).kind.trim()
      : "";

  const isTimeout =
    errName === "TimeoutError" ||
    errName === "AbortError" ||
    errName === "WithinTimeout" ||
    sysCode === "ETIMEDOUT" ||
    sysCode === "UND_ERR_CONNECT_TIMEOUT" ||
    sysCode === "UND_ERR_HEADERS_TIMEOUT" ||
    sysCode === "UND_ERR_BODY_TIMEOUT" ||
    /\b(?:timed?\s*out|timeout|took longer than)\b/i.test(rawMessage);

  const isRateLimited =
    httpStatus === 429 ||
    kindProp === "rate_limited" ||
    /\b(?:rate[_\s-]*limit(?:ed)?|too many requests)\b/i.test(rawMessage);

  let errorKind: string;
  let retryable: boolean | undefined = explicitRetryable;

  if (isTimeout) {
    errorKind = "timeout";
    retryable = retryable ?? true;
  } else if (isRateLimited) {
    errorKind = "rate_limited";
    retryable = retryable ?? true;
  } else if (httpStatus !== undefined) {
    errorKind = `http_${httpStatus}`;
    if (retryable === undefined) {
      if (httpStatus === 408 || httpStatus >= 500) retryable = true;
      else if (httpStatus >= 400) retryable = false;
    }
  } else if (sqlstate !== undefined) {
    errorKind = `pg_${sqlstate.toLowerCase()}`;
    retryable = retryable ?? classifySqlstateRetryable(sqlstate);
  } else if (
    sysCode?.includes("TLS") === true ||
    sysCode?.includes("CERT") === true ||
    /\b(?:tls|ssl|cert(?:ificate)?|x509)\b/i.test(rawMessage)
  ) {
    errorKind = "tls_error";
    retryable = retryable ?? false;
  } else if (
    sysCode === "ENOTFOUND" ||
    sysCode === "EAI_AGAIN" ||
    /\b(?:dns|enotfound|eai_again|getaddrinfo|could not resolve)\b/i.test(rawMessage)
  ) {
    errorKind = "dns_error";
    retryable = retryable ?? true;
  } else if (
    sysCode === "ECONNRESET" ||
    sysCode === "ECONNREFUSED" ||
    sysCode === "EPIPE" ||
    sysCode === "EHOSTUNREACH" ||
    sysCode === "ENETUNREACH" ||
    sysCode === "UND_ERR_SOCKET" ||
    /\b(?:socket hang up|econnreset|econnrefused|network connection lost|fetch failed|connection closed|connection reset|connection refused|unreachable|broken pipe|network error)\b/i.test(
      rawMessage,
    )
  ) {
    errorKind = "network_error";
    retryable = retryable ?? true;
  } else {
    const customCandidate =
      !GENERIC_ERROR_NAMES.has(errName) && errName !== ""
        ? toSafeErrorKind(errName)
        : !GENERIC_ERROR_NAMES.has(ctorName) && ctorName !== ""
          ? toSafeErrorKind(ctorName)
          : null;
    const safeKindProp = kindProp !== "" ? toSafeErrorKind(kindProp) : null;
    if (customCandidate !== null) {
      if (safeKindProp !== null) {
        const stem = customCandidate.endsWith("_error") ? customCandidate.slice(0, -"_error".length) : customCandidate;
        const combined = `${stem}_${safeKindProp}`;
        errorKind = SAFE_ERROR_CODE.test(combined) ? combined : customCandidate;
      } else {
        errorKind = customCandidate;
      }
    } else if (BUILTIN_ERROR_KINDS[errName] !== undefined) {
      errorKind = BUILTIN_ERROR_KINDS[errName]!;
    } else if (BUILTIN_ERROR_KINDS[ctorName] !== undefined) {
      errorKind = BUILTIN_ERROR_KINDS[ctorName]!;
    } else if (err instanceof Error) {
      errorKind = "unexpected_error";
    } else if (typeof err === "string") {
      errorKind = "thrown_string";
    } else {
      errorKind = "unknown_error";
    }
  }

  let errorMessage = "";
  if (rawMessage !== "") {
    const scrubbed = scrubExtraSecrets(rawMessage, options.extraSecrets);
    errorMessage = redactSensitiveText(scrubbed, maxMessageLen);
  }
  if (errorMessage === "" || errorMessage === "Error") {
    if (httpStatus !== undefined) errorMessage = `HTTP ${httpStatus} error`;
    else if (sqlstate !== undefined) errorMessage = `PostgreSQL error ${sqlstate}`;
    else errorMessage = errorKind.replaceAll("_", " ");
  }

  return {
    error_kind: errorKind,
    error_message: errorMessage,
    ...(httpStatus !== undefined ? { http_status: httpStatus } : {}),
    ...(retryable !== undefined ? { retryable } : {}),
  };
}
