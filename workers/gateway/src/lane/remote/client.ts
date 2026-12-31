import { parsePlain, parseStrict } from "@gray/json";
import {
  BRIDGE_ERROR_CODE_HEADER,
  BRIDGE_ERROR_OVERLOADED_HEADER,
  BRIDGE_ERROR_RESET_HEADER,
  BRIDGE_ERROR_RETRYABLE_HEADER,
  BRIDGE_REQUEST_ID_HEADER,
  BRIDGE_REQUEST_ID_PATTERN,
  BRIDGE_REQUEST_MAX_BYTES,
  bridgeResponseMaxBytes,
  BridgeWireError,
  LANE_BRIDGE_CALL_MS,
  LANE_BRIDGE_TOOK_HEADER,
  encodeBridgeRequest,
  parseBridgeErrorCodeHeader,
  parseBridgeErrorFlagHeader,
  parseBridgeRequest,
  parseBridgeRequestIdHeader,
  parseBridgeResponse,
  parseBridgeTookHeader,
  signBridgeRequest,
  type BridgeCall,
  type BridgeOp,
  type BridgeRequestOf,
  type BridgeResponseOf,
  type BridgeSigner,
  STACK_LOGIN_LATER_KEYS,
  STACK_OBSERVE_COUNTERS,
} from "@gray/lane-wire";
import { laneNonceSpread } from "./nonces.ts";

/**
 * The lane's one transport to the bridge (design v2 section D): every remote client under
 * `lane/remote/` is a thin mapping of a gateway-local interface onto `bridgeCall` calls made
 * through this file, so the error table (B6) lives in exactly one place.
 *
 * The error table, as it decides money:
 *
 * - a `fetch` throw (the connection refused, reset or never made), a timeout (`bridge_timeout`),
 *   a non-2xx status, a body that is not the op's document (`parseBridgeResponse`'s
 *   `BridgeWireError`) — all **throw**, never become an `AdmitResult`/`SettleResult`/`AcquireResult`
 *   of another code. `admitWithRetry`, `settleWithRetry` and the in-doubt logic take exactly the
 *   branch they take for a failed Durable Object call; a lost settle or a lost release is read as
 *   "the shard may have committed", never as "refused".
 * - only a 2xx answer carrying the op's well-formed document becomes a result.
 *
 * One call is signed with the provisioned lane key (`gray-lane-bridge-v1`: the op, the target
 * address, the method, the path, the timestamp, the nonce and the body SHA-256), so a call cannot
 * be replayed as another op, at another target or inside another path (M26).
 */

/** Narrow rolling-upgrade downgrade reasons parsed from a 400 `bad_request` `stack.report` rejection. */
export type StackReportDowngrade = "entry_refusals" | "login_telemetry" | "observe_counters" | "client_policy" | "passed_over";

/** Why a call could not be read as a result: transport or timeout, never a schema problem. */
export class BridgeCallError extends Error {
  override readonly name = "BridgeCallError";
  readonly code: "bridge_transport" | "bridge_timeout";
  /** The HTTP status a non-2xx answer carried; null when no answer arrived. */
  readonly status: number | null;
  /** Validated `x-gray-bridge-code` error code header from the bridge; null when absent, malformed, or no answer arrived. */
  readonly bridgeCode: string | null;
  /**
   * Top-level unrecognized key names extracted from a bounded 400 `bad_request` schema-mismatch body when the caller
   * opted in (`readUnrecognizedKeysOn400`; `readUnrecognizedMembersOn400`: names at any depth, each with its path), or
   * null otherwise. Never carries raw body text.
   */
  readonly unrecognizedKeys: readonly string[] | null;
  /**
   * Narrowly matched rolling-upgrade downgrade reasons extracted from a bounded 400 `bad_request` `stack.report`
   * schema-mismatch body when the caller opted in (`readStackReportDowngradesOn400`), or null otherwise.
   */
  readonly stackReportDowngrades: readonly StackReportDowngrade[] | null;
  /** True iff the bridge reported that the target Durable Object threw `.overloaded === true` (never retry, P7). */
  readonly overloaded?: true;
  /** True iff the bridge reported a non-overloaded Durable Object reset (code update or storage reset). */
  readonly bridgeReset?: true;
  /** True iff the bridge reported a non-overloaded platform-retryable Durable Object failure (DO reset or `.retryable === true`). */
  readonly retryable?: true;

  constructor(
    code: "bridge_transport" | "bridge_timeout",
    message: string,
    status: number | null = null,
    bridgeCode: string | null = null,
    unrecognizedKeys: readonly string[] | null = null,
    flags?: {
      readonly overloaded?: boolean;
      readonly bridgeReset?: boolean;
      readonly retryable?: boolean;
      readonly stackReportDowngrades?: readonly StackReportDowngrade[] | null;
    },
  ) {
    super(message);
    this.code = code;
    this.status = status;
    this.bridgeCode = bridgeCode;
    this.unrecognizedKeys = unrecognizedKeys;
    this.stackReportDowngrades = flags?.stackReportDowngrades ?? null;
    if (flags?.overloaded === true) {
      this.overloaded = true;
    } else if (flags?.bridgeReset === true) {
      this.bridgeReset = true;
      this.retryable = true;
    } else if (flags?.retryable === true) {
      this.retryable = true;
    }
  }
}

/** Upper bound on a 400 `bad_request` body read when an op opts into `readUnrecognizedKeysOn400` or `readUnrecognizedMembersOn400`. */
const BAD_REQUEST_DETAIL_MAX_BYTES = 4096;
/** Upper bound when reading multi-account `stack.report` 400 Zod issue lists (up to `STACK_ACCOUNTS_MAX` accounts) for rolling-upgrade downgrade detection. */
const STACK_REPORT_BAD_REQUEST_DETAIL_MAX_BYTES = 1_048_576;
const WIRE_KEY_NAME = /^[a-z0-9_]{1,64}$/;
const LEGACY_BRIDGE_LOGIN_CODES: readonly string[] = ["vendor_rejected", "invalid_answer", "proxy_failed", "connect_failed", "timeout", "egress_error"];

/**
 * A refusal's body, or its `detail`, read as the downgrades below read it (`parsePlain`), but only when it names no
 * member twice at any depth (`parseStrict`, keys compared after unescaping): JSON.parse keeps the last of two equal
 * keys, so `"keys":["tokens"],"keys":["after_reset"]` would read as a refusal of `after_reset` alone and drop a member
 * the bridge took. Such a text throws, and the caller reads no downgrade from it.
 */
function parseRefusal(text: string): unknown {
  parseStrict(text);
  return parsePlain(text);
}

/**
 * The flags of a target object's failure (lane-bridge src/errors.ts `failureBodyValue`). The bridge writes them in the
 * error body only beside their headers, on an `object_unavailable` 5xx; a `bad_request` envelope never has them.
 */
const TARGET_OBJECT_FLAGS = ["overloaded", "reset", "retryable"] as const;

/**
 * The `detail` of a refusal that is plainly `bad_request`, `{"ok":false,"error":{"code":"bad_request","detail":"..."}}`
 * read with `parseRefusal`, else null. An `error` that names a target object's flag (`TARGET_OBJECT_FLAGS`), whatever
 * its value, contradicts its own code, as a 400 carrying that flag's header does (`BridgeClient.call`): it is no
 * refusal of members, and no downgrade is read from it.
 */
function badRequestDetail(bytes: Uint8Array): string | null {
  const parsed: unknown = parseRefusal(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return null;
  const envelope = parsed as Record<string, unknown>;
  if (envelope.ok !== false) return null;
  const err = envelope.error;
  if (typeof err !== "object" || err === null || Array.isArray(err)) return null;
  const errRec = err as Record<string, unknown>;
  if (errRec.code !== "bad_request" || typeof errRec.detail !== "string") return null;
  if (TARGET_OBJECT_FLAGS.some((flag) => Object.prototype.hasOwnProperty.call(errRec, flag))) return null;
  return errRec.detail;
}

/**
 * Strictly extracts rolling-upgrade downgrade reasons from a bridge 400 `bad_request` JSON body on `stack.report`.
 * Returns non-null ONLY when EVERY Zod issue in `detail` is one of:
 * - top-level `unrecognized_keys` of `entry_refusals` (pre-Z23 bridge) and `capabilities` alone,
 * - `config` `unrecognized_keys: ["egress_console_version"]` or `accounts[i]` `["client_refusals"]` (with `capabilities`, a
 *   bridge from before the accounts' client limits), and `accounts[i]` `["passed_over"]`, alone or beside it (one from
 *   before that count),
 * - `accounts[i].login` `unrecognized_keys` of STACK_LOGIN_LATER_KEYS alone (a bridge older than one of them), or
 * - `accounts[i].login.last.code` `invalid_value`/`invalid_enum_value` listing exactly the 6 legacy login codes, or
 * - `counters` `unrecognized_keys` naming only observe counters (`STACK_OBSERVE_COUNTERS`, pre-R12 bridge).
 * Any unrelated issue, malformed-value error, or unexpected key returns `null` so real validation defects never downgrade.
 * A body or `detail` that names one member twice, or an `error` that names a target object's flag, returns `null` too
 * (`badRequestDetail`).
 */
export function parseBridgeStackReportDowngrades(bytes: Uint8Array): readonly StackReportDowngrade[] | null {
  try {
    const detail = badRequestDetail(bytes);
    if (detail === null) return null;
    const issues: unknown = parseRefusal(detail);
    if (!Array.isArray(issues) || issues.length === 0 || issues.length > 2048) return null;
    let entryRefusals = false;
    let loginTelemetry = false;
    let observeCounters = false;
    let clientPolicy = false;
    let passedOver = false;
    for (const issue of issues) {
      if (typeof issue !== "object" || issue === null || Array.isArray(issue)) return null;
      const rec = issue as Record<string, unknown>;
      const path = rec.path;
      if (!Array.isArray(path)) return null;
      if (
        rec.code === "unrecognized_keys" &&
        path.length === 0 &&
        Array.isArray(rec.keys) &&
        rec.keys.length > 0 &&
        rec.keys.length <= 2 &&
        new Set(rec.keys).size === rec.keys.length &&
        rec.keys.every((key) => key === "entry_refusals" || key === "capabilities")
      ) {
        entryRefusals ||= rec.keys.includes("entry_refusals");
        clientPolicy ||= rec.keys.includes("capabilities");
        continue;
      }
      if (
        rec.code === "unrecognized_keys" &&
        Array.isArray(rec.keys) &&
        rec.keys.length === 1 &&
        path.length === 1 &&
        path[0] === "config" &&
        rec.keys[0] === "egress_console_version"
      ) {
        clientPolicy = true;
        continue;
      }
      if (
        rec.code === "unrecognized_keys" &&
        Array.isArray(rec.keys) &&
        rec.keys.length > 0 &&
        rec.keys.length <= 2 &&
        new Set(rec.keys).size === rec.keys.length &&
        path.length === 2 &&
        path[0] === "accounts" &&
        typeof path[1] === "number" &&
        Number.isInteger(path[1]) &&
        path[1] >= 0 &&
        rec.keys.every((key) => key === "client_refusals" || key === "passed_over")
      ) {
        clientPolicy ||= rec.keys.includes("client_refusals");
        passedOver ||= rec.keys.includes("passed_over");
        continue;
      }
      if (
        rec.code === "unrecognized_keys" &&
        path.length === 3 &&
        path[0] === "accounts" &&
        typeof path[1] === "number" &&
        Number.isInteger(path[1]) &&
        path[1] >= 0 &&
        path[2] === "login" &&
        Array.isArray(rec.keys) &&
        rec.keys.length > 0 &&
        rec.keys.length <= STACK_LOGIN_LATER_KEYS.length &&
        new Set(rec.keys).size === rec.keys.length &&
        rec.keys.every((key) => (STACK_LOGIN_LATER_KEYS as readonly unknown[]).includes(key))
      ) {
        loginTelemetry = true;
        continue;
      }
      if (
        rec.code === "unrecognized_keys" &&
        path.length === 1 &&
        path[0] === "counters" &&
        Array.isArray(rec.keys) &&
        rec.keys.length > 0 &&
        rec.keys.length <= STACK_OBSERVE_COUNTERS.length &&
        new Set(rec.keys).size === rec.keys.length &&
        rec.keys.every((key) => (STACK_OBSERVE_COUNTERS as readonly unknown[]).includes(key))
      ) {
        observeCounters = true;
        continue;
      }
      if (
        (rec.code === "invalid_value" || rec.code === "invalid_enum_value") &&
        path.length === 5 &&
        path[0] === "accounts" &&
        typeof path[1] === "number" &&
        Number.isInteger(path[1]) &&
        path[1] >= 0 &&
        path[2] === "login" &&
        path[3] === "last" &&
        path[4] === "code"
      ) {
        const allowed = Array.isArray(rec.values) ? rec.values : Array.isArray(rec.options) ? rec.options : null;
        if (
          allowed !== null &&
          allowed.length === LEGACY_BRIDGE_LOGIN_CODES.length &&
          LEGACY_BRIDGE_LOGIN_CODES.every((c) => allowed.includes(c))
        ) {
          loginTelemetry = true;
          continue;
        }
      }
      return null;
    }
    const out: StackReportDowngrade[] = [];
    if (entryRefusals) out.push("entry_refusals");
    if (loginTelemetry) out.push("login_telemetry");
    if (observeCounters) out.push("observe_counters");
    if (clientPolicy) out.push("client_policy");
    if (passedOver) out.push("passed_over");
    return out.length > 0 ? out : null;
  } catch {
    return null;
  }
}

/** The names and the path of one Zod issue that is plainly `unrecognized_keys`, or null. */
function unrecognizedKeysIssue(issue: unknown): { readonly path: readonly unknown[]; readonly keys: readonly string[] } | null {
  if (typeof issue !== "object" || issue === null || Array.isArray(issue)) return null;
  const { code, path, keys } = issue as Record<string, unknown>;
  if (code !== "unrecognized_keys" || !Array.isArray(path)) return null;
  if (!Array.isArray(keys) || keys.length === 0 || keys.length > 16) return null;
  return keys.every((key): key is string => typeof key === "string" && WIRE_KEY_NAME.test(key)) ? { path, keys } : null;
}

/**
 * Strictly extracts `unrecognized_keys` names from a bridge 400 `bad_request` JSON body
 * (`{"ok":false,"error":{"code":"bad_request","detail":"[...]"}}` where `detail` is Zod's serialized issue array)
 * at `expectedPath` (default `[]`, top-level).
 * Returns the key names ONLY when the error contains a single `unrecognized_keys` issue at `expectedPath` —
 * never when another validation issue, another path, or a field-value error is present, nor when the body or its
 * `detail` names one member twice or its `error` names a target object's flag (`badRequestDetail`). Never throws or
 * retains raw body text.
 */
export function parseBridgeUnrecognizedKeys(bytes: Uint8Array, expectedPath: readonly string[] = []): readonly string[] | null {
  try {
    const detail = badRequestDetail(bytes);
    if (detail === null) return null;
    const issues: unknown = parseRefusal(detail);
    if (!Array.isArray(issues) || issues.length !== 1) return null;
    const issue = unrecognizedKeysIssue(issues[0]);
    if (issue === null || issue.path.length !== expectedPath.length || expectedPath.some((at, i) => issue.path[i] !== at)) return null;
    return issue.keys;
  } catch {
    return null;
  }
}

/**
 * `parseBridgeUnrecognizedKeys` for a document whose newer members are at more than one depth: Zod reports one
 * `unrecognized_keys` issue per object, so a bridge two releases behind names them in two. Returns every name with its
 * object's path before it (`permit.health_exempt`, `tokens`), and only when every issue is one of those.
 */
export function parseBridgeUnrecognizedMembers(bytes: Uint8Array): readonly string[] | null {
  try {
    const detail = badRequestDetail(bytes);
    if (detail === null) return null;
    const issues: unknown = parseRefusal(detail);
    if (!Array.isArray(issues) || issues.length === 0 || issues.length > 16) return null;
    const members: string[] = [];
    for (const each of issues) {
      const issue = unrecognizedKeysIssue(each);
      if (issue === null || !issue.path.every((at) => typeof at === "string" && WIRE_KEY_NAME.test(at))) return null;
      members.push(...issue.keys.map((key) => [...issue.path, key].join(".")));
    }
    return members;
  } catch {
    return null;
  }
}

/** The default deadline of one bridge call, from the wire package so the bridge can validate
 * its snapshot path against it (bridge-3). Re-exported here for the callers that read it. */
export { LANE_BRIDGE_CALL_MS };

/** Header used to propagate lane-minted request correlation ids across `gateway/entry -> lane-bridge` hops. */
export { BRIDGE_REQUEST_ID_HEADER, BRIDGE_REQUEST_ID_PATTERN };

/** Returns a validated lane-minted `x-request-id` (compact lowercase RFC 9562 UUIDv7), or undefined when absent or malformed. */
export function sanitizeBridgeRequestId(value: string | null | undefined): string | undefined {
  return parseBridgeRequestIdHeader(value);
}

/** What a remote client needs to place calls: a base URL, the lane key and a transport. */
export interface BridgeClientOptions {
  /**
   * The bridge's base URL, no trailing slash (`https://bridge.example`). The bridge routes exact
   * `@gray/lane-wire` paths, so a path prefix is not served (I-02): every call under one would 404.
   */
  readonly baseUrl: string;
  /** The provisioned lane key's id, as the bridge's configuration lists it. */
  readonly keyId: string;
  /** The lane key: a 32-byte seed, a function, or a `{sign}` object (the per-boot provider wrapper). */
  readonly signingKey: BridgeSigner;
  /** Injected for tests; production passes the binding's fetch. */
  readonly fetch?: (input: string, init: RequestInit) => Promise<Response>;
  /** The clock; `Date.now` by default. */
  readonly now?: () => number;
  /** Per-call deadline in milliseconds, default `LANE_BRIDGE_CALL_MS`. */
  readonly timeoutMs?: number;
  /** Invoked with the clock reading whenever a bridge RPC completes with a valid 2xx response document. */
  readonly onOk?: (atMs: number) => void;
  /** Shown the headers of every answer the bridge sends (2xx or not), before its body is read (`BridgeAdmitReads`). */
  readonly onHeaders?: (headers: Headers) => void;
  /** Told of a call for a hold or a permit that took LANE_BRIDGE_CALL_WARN_MS or more, answered or not. */
  readonly onSlowCall?: (call: SlowBridgeCall) => void;
  /** Optional public request id (`x-request-id`) or getter attached to outbound bridge calls for trace correlation. */
  readonly requestId?: string | (() => string | undefined);
}

interface BridgeBase {
  readonly base: string;
  readonly keyId: string;
  readonly signingKey: BridgeSigner;
  readonly fetch: (input: string, init: RequestInit) => Promise<Response>;
  readonly now: () => number;
  readonly timeoutMs: number;
  readonly onOk?: (atMs: number) => void;
  readonly onHeaders?: (headers: Headers) => void;
  readonly onSlowCall?: (call: SlowBridgeCall) => void;
  readonly requestId?: string | (() => string | undefined);
}

function normalize(options: BridgeClientOptions): BridgeBase {
  const baseUrl = options.baseUrl.replace(/\/+$/, "");
  const parsed = new URL(`${baseUrl}/`);
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback(parsed.hostname))) {
    throw new BridgeCallError("bridge_transport", "the bridge URL is not https (a loopback http is for tests only)");
  }
  return {
    base: baseUrl,
    keyId: options.keyId,
    signingKey: options.signingKey,
    fetch: options.fetch ?? ((input, init) => fetch(input, init)),
    now: options.now ?? (() => Date.now()),
    timeoutMs: options.timeoutMs ?? LANE_BRIDGE_CALL_MS,
    ...(options.onOk === undefined ? {} : { onOk: options.onOk }),
    ...(options.onHeaders === undefined ? {} : { onHeaders: options.onHeaders }),
    ...(options.onSlowCall === undefined ? {} : { onSlowCall: options.onSlowCall }),
    ...(options.requestId === undefined ? {} : { requestId: options.requestId }),
  };
}

function isLoopback(hostname: string): boolean {
  const host = hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

/** From here on a call a request waits for is told as slow: a third of a settlement's 3 s. */
export const LANE_BRIDGE_CALL_WARN_MS = 1_000;

/** The calls whose slowness is told: a request waits for them, for its hold or its permit. */
export const tellsSlowBridgeCall = (op: BridgeOp): boolean => op.startsWith("account.") || op.startsWith("endpoint.");

/**
 * Where the time of one slow call went. `ownMs`: this process prepared the call, or was busy with other work so that its
 * timers ran late. `took`: what the bridge said of its own time, undefined without an answer. The two can overlap,
 * since the bridge works while this process is busy: together more than `tookMs`, they say the answer was there and this
 * process had no time to read it. Only without an overlap is the rest the way there and back. `code` says how a call without
 * a result ended.
 */
export interface SlowBridgeCall {
  readonly requestId: string | undefined;
  readonly op: BridgeOp;
  readonly tookMs: number;
  readonly ownMs: number;
  readonly took: ReturnType<typeof parseBridgeTookHeader>;
  readonly code: "bridge_transport" | "bridge_timeout" | "bridge_answer" | undefined;
}

const OWN_LATE_EVERY_MS = 100;

/** How late this process's timers run from now on: the time it was busy with other work. The answer ends the watch. */
function watchOwnLateness(now: () => number): () => number {
  let lateMs = 0;
  let due = now() + OWN_LATE_EVERY_MS;
  const late = (): number => Math.max(0, now() - due);
  const tick = (): void => {
    lateMs += late();
    due = now() + OWN_LATE_EVERY_MS;
    timer = setTimeout(tick, OWN_LATE_EVERY_MS);
  };
  let timer = setTimeout(tick, OWN_LATE_EVERY_MS);
  return () => {
    clearTimeout(timer);
    return lateMs + late();
  };
}

/** A remote client over `options`; each subclass maps one gateway-local interface. */
export abstract class BridgeClient {
  private readonly inner: BridgeBase;

  protected constructor(options: BridgeClientOptions) {
    this.inner = normalize(options);
  }

  /**
   * The request document, encoded and checked, of `op`'s call to `call`.
   * The call's `path` must already be under the op's (`bridgeCall` enforces it).
   *
   * `options.signal` is an outer cancellation (the scheduler client's own per-call deadline, G5):
   * when it aborts, this call's controller aborts too, so a bridge call does not keep running after
   * its caller has already taken the fallback.
   *
   * `options.timeoutMs` replaces the client's per-call deadline for this one call. The scheduler
   * transport passes what is left of the exchange's budget when it sends, the forward's `budget_ms`
   * (D109', D122' c'): the bridge holds a forward open for that long from its own start, which may be
   * longer than `LANE_BRIDGE_CALL_MS`, so the client's default would cut a pick the setting allows.
   */
  protected async call<O extends BridgeOp>(
    op: O,
    call: BridgeCall,
    request: BridgeRequestOf<O>,
    options: {
      readonly signal?: AbortSignal;
      readonly timeoutMs?: number;
      readonly headers?: Readonly<Record<string, string>>;
      readonly requestId?: string;
      readonly readUnrecognizedKeysOn400?: boolean | readonly string[];
      readonly readUnrecognizedMembersOn400?: boolean;
      readonly readStackReportDowngradesOn400?: boolean;
    } = {},
  ): Promise<BridgeResponseOf<O>> {
    const startedAt = this.inner.now();
    const timeoutMs = options.timeoutMs ?? this.inner.timeoutMs;
    const parsed = parseBridgeRequest(op, request);
    const body = encodeBridgeRequest(op, parsed);
    if (body.byteLength > BRIDGE_REQUEST_MAX_BYTES) throw new BridgeCallError("bridge_transport", `the ${op} request is over ${BRIDGE_REQUEST_MAX_BYTES} bytes`);
    const signed = await signBridgeRequest({
      call,
      keyId: this.inner.keyId,
      timestampMs: this.inner.now(),
      // The nonce names the bridge object that remembers it; the lane's calls keep to as few as its rate allows (M14).
      nonce: laneNonceSpread(this.inner.keyId).next(this.inner.now()),
      body,
      signingKey: this.inner.signingKey,
      ...(options.headers === undefined ? {} : { extraHeaders: options.headers }),
    });
    const callerRequestIdKey =
      options.headers === undefined
        ? undefined
        : Object.keys(options.headers).find((k) => k.toLowerCase() === BRIDGE_REQUEST_ID_HEADER);
    const propagatedRequestId = sanitizeBridgeRequestId(
      options.requestId ??
        (callerRequestIdKey === undefined ? undefined : options.headers![callerRequestIdKey]) ??
        (typeof this.inner.requestId === "function" ? this.inner.requestId() : this.inner.requestId),
    );
    const callerHeaders =
      options.headers === undefined || callerRequestIdKey === undefined
        ? options.headers
        : Object.fromEntries(Object.entries(options.headers).filter(([k]) => k.toLowerCase() !== BRIDGE_REQUEST_ID_HEADER));
    const headers: Record<string, string> = {
      ...(callerHeaders === undefined ? {} : callerHeaders),
      ...(propagatedRequestId !== undefined ? { [BRIDGE_REQUEST_ID_HEADER]: propagatedRequestId } : {}),
      ...signed,
    };
    const url = `${this.inner.base}${call.path}`;
    let response: Response;
    const controller = new AbortController();
    const outer = options.signal;
    const onAbort = (): void => controller.abort();
    if (outer !== undefined) {
      if (outer.aborted) onAbort();
      else outer.addEventListener("abort", onAbort, { once: true });
    }
    let took: ReturnType<typeof parseBridgeTookHeader>;
    let failed: SlowBridgeCall["code"];
    const sentAt = this.inner.now();
    const ownLateness = this.inner.onSlowCall !== undefined && tellsSlowBridgeCall(op) ? watchOwnLateness(this.inner.now) : null;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const deadline = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        // Named before the abort: a fetch may reject on its signal synchronously, and the race must
        // read this call's own deadline as `bridge_timeout`, not as the transport failure of that abort.
        reject(new BridgeCallError("bridge_timeout", `${op} took longer than ${timeoutMs} ms`));
        controller.abort();
      }, timeoutMs);
    });
    try {
      response = await Promise.race([
        this.inner.fetch(url, {
          method: call.method,
          headers,
          ...(call.method === "GET" ? {} : { body }),
          signal: controller.signal,
          redirect: "manual",
        }),
        deadline,
      ]);
      took = parseBridgeTookHeader(response.headers.get(LANE_BRIDGE_TOOK_HEADER));
      this.inner.onHeaders?.(response.headers);
      // A non-2xx body is never read (bridge-5): read the closed error-code header (if present),
      // cancel the body unread, and report status + bridgeCode so a bridge error stream is never buffered.
      // Exception: ops opting into `readUnrecognizedKeysOn400` (rolling-upgrade unknown-key detection on
      // `stack.report`, `account.release`, the continuation ops and `endpoint.release` with a newer member) or
      // `readUnrecognizedMembersOn400` (the same for a health-exempt permit's `endpoint.release`) read at
      // most `BAD_REQUEST_DETAIL_MAX_BYTES` (4 KiB) on an HTTP 400 that is plainly `bad_request` and extract only
      // validated key names (`plainBadRequest`).
      if (response.status < 200 || response.status >= 300) {
        const rawCode = response.headers.get(BRIDGE_ERROR_CODE_HEADER);
        const bridgeCode = parseBridgeErrorCodeHeader(rawCode);
        const targetObjectFailure = response.status >= 500 && (bridgeCode === "object_unavailable" || bridgeCode === null);
        const overloaded = targetObjectFailure && parseBridgeErrorFlagHeader(response.headers.get(BRIDGE_ERROR_OVERLOADED_HEADER));
        const bridgeReset = targetObjectFailure && !overloaded && parseBridgeErrorFlagHeader(response.headers.get(BRIDGE_ERROR_RESET_HEADER));
        const retryable = targetObjectFailure && !overloaded && (bridgeReset || parseBridgeErrorFlagHeader(response.headers.get(BRIDGE_ERROR_RETRYABLE_HEADER)));
        let unrecognizedKeys: readonly string[] | null = null;
        let stackReportDowngrades: readonly StackReportDowngrade[] | null = null;
        const readUnrecognized = options.readUnrecognizedKeysOn400;
        const unrecognizedPath = Array.isArray(readUnrecognized) ? readUnrecognized : readUnrecognized === true ? [] : null;
        const readMembers = options.readUnrecognizedMembersOn400 === true;
        const readDowngrades = options.readStackReportDowngradesOn400 === true;
        // Plainly `bad_request`: the code header says so, or is absent (a bridge before the header). A header present but
        // malformed (a value the pattern refuses, two values joined) is not an absent one, and a 400 that also carries a
        // flag only a target object's 5xx carries (overloaded, reset, retryable) contradicts itself: either is ambiguous,
        // so its body is left unread and no downgrade is read from it.
        const plainBadRequest =
          response.status === 400 &&
          (rawCode === null || bridgeCode === "bad_request") &&
          response.headers.get(BRIDGE_ERROR_OVERLOADED_HEADER) === null &&
          response.headers.get(BRIDGE_ERROR_RESET_HEADER) === null &&
          response.headers.get(BRIDGE_ERROR_RETRYABLE_HEADER) === null;
        if ((unrecognizedPath !== null || readMembers || readDowngrades) && plainBadRequest) {
          const maxBytes = readDowngrades ? STACK_REPORT_BAD_REQUEST_DETAIL_MAX_BYTES : BAD_REQUEST_DETAIL_MAX_BYTES;
          const statedErr = response.headers.get("content-length");
          if (statedErr === null || (/^[0-9]+$/.test(statedErr) && Number(statedErr) <= maxBytes)) {
            const errReading = readBoundedBody(op, response, maxBytes);
            errReading.catch(() => undefined);
            const errBytes = await Promise.race([errReading, deadline]).catch(() => null);
            if (errBytes !== null) {
              if (readMembers) unrecognizedKeys = parseBridgeUnrecognizedMembers(errBytes);
              else if (unrecognizedPath !== null) unrecognizedKeys = parseBridgeUnrecognizedKeys(errBytes, unrecognizedPath);
              if (readDowngrades) stackReportDowngrades = parseBridgeStackReportDowngrades(errBytes);
            }
          } else {
            await response.body?.cancel().catch(() => undefined);
          }
        } else {
          await response.body?.cancel().catch(() => undefined);
        }
        throw new BridgeCallError("bridge_transport", `${op} answered ${response.status}`, response.status, bridgeCode, unrecognizedKeys, {
          overloaded,
          bridgeReset,
          retryable,
          stackReportDowngrades,
        });
      }
      const stated = response.headers.get("content-length");
      if (stated !== null && /^[0-9]+$/.test(stated) && Number(stated) > bridgeResponseMaxBytes(op)) {
        await response.body?.cancel().catch(() => undefined);
        throw new BridgeCallError("bridge_transport", `${op} answered ${stated} bytes, over ${bridgeResponseMaxBytes(op)}`, response.status);
      }
      // The deadline covers the body too: a bridge that sends headers and then stalls must not hold
      // the request path (the relay scheduler's client has the same rule). The body is read with a
      // bound and cancelled past it, as the bridge reads a request (bridge-5).
      const reading = readBoundedBody(op, response, bridgeResponseMaxBytes(op));
      // The deadline may win; a late rejection of the read is expected and already handled by the throw.
      reading.catch(() => undefined);
      const bytes = await Promise.race([reading, deadline]);
      // A well-formed answer or a throw: `parseBridgeResponse` covers the schema half of the table.
      const answer = parseBridgeResponse(op, bytes);
      this.inner.onOk?.(this.inner.now());
      return answer;
    } catch (error) {
      failed = error instanceof BridgeCallError ? error.code : error instanceof BridgeWireError ? "bridge_answer" : "bridge_transport";
      if (error instanceof BridgeCallError) throw error;
      // A 2xx answer that is not the op's document is a wire fault, not a transport one: this class
      // is "transport or timeout, never a schema problem" (above). Keeping the `BridgeWireError`
      // lets a caller name it correctly (the scheduler transport's VBF-4 mapping is
      // `scheduler_bad_response`, not `scheduler_transport`).
      if (error instanceof BridgeWireError) throw error;
      throw new BridgeCallError("bridge_transport", `${op} failed in transport: ${error instanceof Error ? error.name : "error"}`);
    } finally {
      outer?.removeEventListener("abort", onAbort);
      if (timer !== null) clearTimeout(timer);
      if (ownLateness !== null) {
        const ownMs = sentAt - startedAt + ownLateness();
        const tookMs = this.inner.now() - startedAt;
        if (tookMs >= LANE_BRIDGE_CALL_WARN_MS) this.inner.onSlowCall?.({ requestId: propagatedRequestId, op, tookMs, ownMs, took, code: failed });
      }
    }
  }
}

/**
 * Read a 2xx body with a running bound, cancelling the stream once it is past `max` (bridge-5). The
 * bridge's own `readBody` uses the same shape for a request; here it keeps a runaway snapshot
 * answer from being buffered before `parseBridgeResponse` refuses its size.
 */
async function readBoundedBody(op: BridgeOp, response: Response, max: number): Promise<Uint8Array> {
  const body = response.body;
  if (body === null) return new Uint8Array(0);
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      total += next.value.byteLength;
      if (total > max) {
        await reader.cancel().catch(() => undefined);
        throw new BridgeCallError("bridge_transport", `${op} answered over ${max} bytes`, response.status);
      }
      chunks.push(next.value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}
