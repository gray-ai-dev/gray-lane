/**
 * @gray/config/gateway: the gateway and confidential lane Worker vars, their shared parser engine,
 * and the typed `GatewayConfig` contract.
 *
 * Kept separate from non-gateway Workers (console, jobs, identity, alerts, content, deposits, card
 * top-ups) in `index.ts` so the confidential lane bundle and public-source export carry only the
 * configuration surface the gateway and lane actually read.
 *
 * Pure code, erasable TypeScript only: loaded by workerd, vitest and Node (deploy checks).
 */

import { LOCATION_HINTS, type LocationHint } from "./region.ts";
import {
  WORKSPACE_MAX_CONCURRENT_MAX,
  WORKSPACE_MAX_RPM_MAX,
  workspaceConcurrencyOverridesProblem,
  workspaceRpmOverridesProblem,
} from "./workspace-limits.ts";

export type WorkerName = "gateway" | "jobs" | "console" | "identity" | "alerts" | "content";
export const DEPLOY_ENVS = ["local", "testnet", "production"] as const;
export type DeployEnv = (typeof DEPLOY_ENVS)[number];
/** The region rule and location hints (`region.ts`): shared by the gateway, account, and lane bridge. */
export { durableObjectCodeUpdatedReset, durableObjectOverloaded, durableObjectReset, durableObjectRetryable, retryOnceIfRetryable, rpcMethodMissing } from "./platform.ts";
export { DEFAULT_HOME_REGION, isLocationHint, LOCATION_HINTS, requestRegion, type LocationHint, type RequestPlace } from "./region.ts";
export {
  WORKSPACE_CONCURRENCY_RETRY_AFTER_MS,
  WORKSPACE_LIMITS_CACHE_TTL_MS,
  WORKSPACE_LIMITS_ERROR_CACHE_TTL_MS,
  WORKSPACE_LIMITS_KV_KEY,
  WORKSPACE_LIMITS_KV_READ_MS,
  WORKSPACE_LIMITS_MAX_OVERRIDES,
  WORKSPACE_MAX_CONCURRENT_MAX,
  WORKSPACE_MAX_CONCURRENT_MIN,
  WORKSPACE_MAX_RPM_MAX,
  WORKSPACE_MAX_RPM_MIN,
  WorkspaceLimitsCache,
  parseAdmitWorkspaceLimits,
  parseWorkspaceLimitOverridesCsv,
  parseWorkspaceLimitsOverride,
  resolveAdmitWorkspaceLimits,
  resolveEffectiveWorkspaceLimits,
  workspaceConcurrencyOverridesProblem,
  workspaceRpmOverridesProblem,
  type AdmitWorkspaceLimits,
  type EffectiveWorkspaceLimits,
  type EnvWorkspaceLimits,
  type ParseResult as WorkspaceLimitsParseResult,
  type WorkspaceLimitSource,
  type KvOverrideCacheOptions,
  type WorkspaceLimitsKvReader,
  type WorkspaceLimitsOverride,
} from "./workspace-limits.ts";
export {
  LIMIT_BUCKETS,
  LIMIT_REASONS,
  MODEL_BUCKETS_MAX,
  MODEL_LIMIT_BUCKETS,
  VIDEO_CONCURRENCY_RETRY_AFTER_MS,
  WORKSPACE_BUCKET_LIMITS_KV_KEY,
  WorkspaceBucketLimitsCache,
  admittedBucket,
  concurrencyRetryAfterMs,
  isLimitBucket,
  isModelLimitBucket,
  parseAdmitBucketLimits,
  parseWorkspaceBucketLimits,
  requestBucket,
  resolveBucketLimits,
  workspaceLimitHit,
  type BucketLimits,
  type BucketLimitsMap,
  type LimitBucket,
  type LimitHit,
  type LimitReason,
  type LimitUse,
  type ModelLimitBucket,
  type WorkspaceBucketLimitsOverride,
} from "./workspace-buckets.ts";
/** The RPC surfaces between Workers and between two versions of one, and the rules a release keeps them by (`rpc.ts`). */
export {
  ADDED_CALLS,
  detachRpcValue,
  RETIRED_CALLS,
  RPC_SURFACES,
  rpcChanges,
  rpcLists,
  rpcProblems,
  type CallsOnly,
  type Exposes,
  type MethodNames,
  type RpcSurface,
  type RpcSurfaceId,
  type RpcWorker,
} from "./rpc.ts";
/** USAGE_MISSING values: what an answer without usage gets (release 2's GRAY_USAGE_MISSING without `estimate`). */
export const USAGE_MISSING_RULES = ["free", "refuse"] as const;
export type UsageMissingRule = (typeof USAGE_MISSING_RULES)[number];
/** OUTPUT_OVERRUN values: what an answer reporting more output than the client's cap gets (@gray/protocol `OutputOverrun`). */
export const OUTPUT_OVERRUN_RULES = ["refuse", "charge_limit"] as const;
export type OutputOverrunRule = (typeof OUTPUT_OVERRUN_RULES)[number];
/** IMAGE_USAGE_UNSPLIT values: what a Gemini image answer whose usage does not count the image apart is billed at (release 4's GRAY_IMAGE_USAGE_UNSPLIT). */
export const IMAGE_USAGE_UNSPLIT_POLICIES = ["image_price", "free"] as const;
export type ImageUsageUnsplit = (typeof IMAGE_USAGE_UNSPLIT_POLICIES)[number];
/** ACCOUNT_CLIENT_KEY_FALLBACK values (@gray/account client.ts ClientKeyFallback). */
export const CLIENT_KEY_FALLBACKS = ["local", "none"] as const;
export type ClientKeyFallbackSetting = (typeof CLIENT_KEY_FALLBACKS)[number];
/**
 * TRANSLATION_FALLBACK values: the server's GRAY_TRANSLATION_FALLBACK (crates/gray-gateway/src/translation/mod.rs
 * `Fallback`), @gray/translation `Fallback`.
 */
export const TRANSLATION_FALLBACKS = ["open_ai_responses", "off"] as const;
export type TranslationFallback = (typeof TRANSLATION_FALLBACKS)[number];
/**
 * translation/mod.rs `FALLBACK_RULE` without the variable's name, which each side puts before it (the server's
 * "GRAY_TRANSLATION_FALLBACK must be open_ai_responses or off", here `ConfigError`'s "TRANSLATION_FALLBACK: ...").
 */
export const TRANSLATION_FALLBACK_RULE = "must be open_ai_responses or off";
/** ERROR_TEXT_FALLBACK values: the server's GRAY_ERROR_TEXT_FALLBACK (crates/gray-gateway/src/config/requests.rs), @gray/errors `readRest`'s `text`. */
export const ERROR_TEXT_FALLBACK_MODES = ["on", "off"] as const;
export type ErrorTextFallback = (typeof ERROR_TEXT_FALLBACK_MODES)[number];
/** ENTRY_FORWARD_KEY_REQUIRE_V2 values: whether GET/HEAD /v1/key refuses verified v1 entry forward-marks after all entries emit v2. */
export const ENTRY_FORWARD_KEY_REQUIRE_V2_MODES = ["off", "on"] as const;
export type EntryForwardKeyRequireV2 = (typeof ENTRY_FORWARD_KEY_REQUIRE_V2_MODES)[number];
/** DARK_POOL_COMMITMENT's values (`off` by default everywhere). */
export const DARK_POOL_MODES = ["off", "on"] as const;
/** DEBT_MODE's values: `auto` turns debt mode on for the workspaces DEBT_MODE_WORKSPACES lists. */
export const DEBT_MODES = ["off", "auto"] as const;
export type DebtMode = (typeof DEBT_MODES)[number];
/** ROUTING_CONGESTION_MODE's values: isolate-local SoftCapacity congestion pricing switch (`off` by default everywhere). */
export const ROUTING_CONGESTION_MODES = ["off", "redraw_only", "all"] as const;
export type RoutingCongestionMode = (typeof ROUTING_CONGESTION_MODES)[number];

/** Why a workspace list (`none`, `*`, or comma-separated workspace ids) is malformed; null when it is well formed. */
export function workspaceListProblem(value: string): string | null {
  return value === "none" || value === "*" || value.split(",").every((w) => /^[A-Za-z0-9_.:-]{1,128}$/.test(w.trim()) && w.trim() !== "none")
    ? null
    : "must be `none`, `*`, or a comma-separated list of workspace ids";
}

/** Whether a workspace list names `workspace`: every workspace for `*`, none for `none`, and none for a malformed list. */
export function listsWorkspace(value: string, workspace: string): boolean {
  if (workspaceListProblem(value) !== null) return false;
  if (value === "*") return true;
  if (value === "none") return false;
  return value.split(",").some((w) => w.trim() === workspace);
}
export type DarkPoolMode = (typeof DARK_POOL_MODES)[number];

export interface SettingSpec {
  /** The Worker var. */
  readonly name: string;
  /** The property in the parsed configuration. */
  readonly key: string;
  readonly workers: readonly WorkerName[];
  /** `text`: a string the row's `textCheck` accepts (an origin, an address, a list). */
  readonly type: "int" | "enum" | "text";
  /** Absent: required. */
  readonly default?: string;
  /**
   * Confidential lane entry default when unset or empty (`laneGatewayConfig`), where bridge round trips need a
   * different default from the main gateway's direct Durable Object calls. Absent: uses `default`.
   */
  readonly laneDefault?: string;
  /** Inclusive bounds of an int. */
  readonly min?: number;
  readonly max?: number;
  readonly values?: readonly string[];
  /** What an enum row says of a value not among its `values`; absent: the values it takes. */
  readonly refusal?: string;
  /** A further rule on a parsed int; returns the problem or null. */
  readonly check?: (value: number) => string | null;
  /** The rule of a text row (required for one); returns the problem or null. "" reaches it only as a default. */
  readonly textCheck?: (value: string) => string | null;
  /** Where the default and the bounds come from. Required. */
  readonly source: string;
  /**
   * The default as the server's settings table writes it, where the value is not a literal one (Rust `Setting`'s
   * `shown_default`): what an unset var means, `unset` or where the value comes from. The settings-registry replay
   * compares it with the server's default; `default` is still what a var left unset reads as.
   */
  readonly shown?: string;
  /**
   * Why this var's default or bounds are not the server's GRAY_ setting's: a platform reason, which the
   * settings-registry replay reads (conformance/README.md): it compares such a pair's description only, and holds its
   * default or bounds to still differing. Absent: the server's default and bounds.
   */
  readonly platform?: string;
  /**
   * What it does, in one line. For a var the server has too, its description of its GRAY_ setting, with each setting
   * named as the Workers name it (no `GRAY_`): one text true on both (the settings-registry replay).
   */
  readonly doc: string;
}

const powerOfTwo = (n: number): string | null => ((n & (n - 1)) === 0 ? null : `${n} is not a power of two`);

/**
 * Validates `CONTINUATION_EARLIER_BUCKETS`: empty, or a comma-separated list of distinct
 * power-of-two bucket counts in 1..1024.
 */
export function continuationEarlierBucketsProblem(value: string): string | null {
  if (value === "") return null;
  const seen = new Set<number>();
  for (const raw of value.split(",")) {
    const part = raw.trim();
    if (!/^[1-9][0-9]*$/.test(part)) return "must be empty or a comma-separated list of distinct powers of two in 1..1024";
    const n = Number(part);
    if (!Number.isSafeInteger(n) || n < 1 || n > 1024 || powerOfTwo(n) !== null) {
      return "must be empty or a comma-separated list of distinct powers of two in 1..1024";
    }
    if (seen.has(n)) return `lists duplicate bucket count ${n}`;
    seen.add(n);
  }
  return null;
}

/**
 * Parses `CONTINUATION_EARLIER_BUCKETS` into bucket counts to probe on a continuation miss,
 * omitting `currentBuckets` if present.
 */
export function parseContinuationEarlierBuckets(value: string, currentBuckets?: number): number[] {
  if (value === "") return [];
  const out: number[] = [];
  for (const raw of value.split(",")) {
    const n = Number(raw.trim());
    if (Number.isSafeInteger(n) && n >= 1 && n <= 1024 && (n & (n - 1)) === 0 && n !== currentBuckets && !out.includes(n)) {
      out.push(n);
    }
  }
  return out;
}


/** The server's GRAY_ORIGIN rule (crates/gray-gateway/src/config/mod.rs:331-343), parsed by the platform's URL parser. */
export function originProblem(value: string): string | null {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return "is not a URL";
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return "must be an http or https origin";
  if (url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "" || url.pathname !== "/") {
    return "must be an origin, without user, path, query or fragment";
  }
  if (value !== url.origin && value !== `${url.origin}/`) return "must be written as an origin (scheme://host[:port])";
  return null;
}

/** Maximum number of origins CONSOLE_ORIGIN may list. */
export const CONSOLE_ORIGINS_MAX = 8;

/** CONSOLE_ORIGIN as a normalized list of unique origins; [] for "". */
export function consoleOriginList(value: string): string[] {
  if (value === "") return [];
  return value.split(",").map((part) => {
    const trimmed = part.trim();
    try {
      return new URL(trimmed).origin;
    } catch {
      return trimmed;
    }
  });
}

/** Why `value` is not CONSOLE_ORIGIN (empty, or 1 to CONSOLE_ORIGINS_MAX unique http(s) origins), or null. */
export function consoleOriginsProblem(value: string): string | null {
  if (value === "") return null;
  const parts = value.split(",").map((part) => part.trim());
  if (parts.length > CONSOLE_ORIGINS_MAX) return `has more than ${CONSOLE_ORIGINS_MAX} console origins`;
  const seen = new Set<string>();
  for (const part of parts) {
    const problem = originProblem(part);
    if (problem !== null) return problem;
    const normalized = new URL(part).origin;
    if (seen.has(normalized)) return "lists a console origin twice";
    seen.add(normalized);
  }
  return null;
}

/** A JSON document (its shape is the reader's to check: TRUST_POLICY is compiled by @gray/trust). */
export function jsonDocumentProblem(value: string): string | null {
  return jsonDocument(value).ok ? null : "is not JSON";
}

/** `value` read as JSON, for a rule of a configured value only: what the Worker uses is read again by @gray/json. */
export function jsonDocument(value: string): { readonly ok: true; readonly document: unknown } | { readonly ok: false } {
  try {
    return { ok: true, document: JSON.parse(value) };
  } catch {
    return { ok: false };
  }
}

/**
 * A list of public keys, `keyId:<64 hex digits>` entries separated by commas (an entry's key may start with
 * 0x): the credit Workers' AUTH_KEYS_* format and rule (workers/credit/src/lib/config.ts `parseKeyList`).
 * Throws on a malformed entry; "" is no key.
 */
export function keyListOf(value: string): Map<string, string> {
  const keys = new Map<string, string>();
  for (const part of value.split(",")) {
    const item = part.trim();
    if (item === "") continue;
    const sep = item.indexOf(":");
    const kid = sep > 0 ? item.slice(0, sep) : "";
    const hex = item.slice(sep + 1).toLowerCase().replace(/^0x/, "");
    if (sep <= 0 || !/^[A-Za-z0-9._-]{1,64}$/.test(kid) || !/^[0-9a-f]{64}$/.test(hex)) throw new Error(`malformed public key entry for key id ${JSON.stringify(kid)}`);
    keys.set(kid, hex);
  }
  return keys;
}

export function keyListProblem(value: string): string | null {
  try {
    keyListOf(value);
    return null;
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}


export type Value = number | string;
export interface Problem {
  readonly name: string;
  readonly message: string;
  /** A rule between two vars (`CrossCheck`): both, the one whose bound it is first. */
  readonly names?: readonly [string, string];
}

/**
 * The least of CONTENT_TAIL_RESERVE_MS that two send timeouts must leave for the record's put to the R2 outbox
 * (docs/request-path-availability.md 4.2 M9: 3 + 3 + 1 s). One put of at most a Queue message's 128 KB to the content
 * bucket, which the request already writes; R2's put latency is E-C1's to measure (docs/cloudflare-native/content.md 13).
 */
export const OUTBOX_PUT_SHARE_MIN_MS = 1_000;

export interface CrossCheck {
  readonly workers: readonly WorkerName[];
  /** The vars, the one whose bound it is first. */
  readonly names: readonly [string, string];
  /** The problem, or null; called only when both vars parsed. */
  readonly check: (a: number, b: number) => string | null;
  readonly source: string;
}

/** A bound between two text vars (CrossCheck's, for values that are not numbers). */
export interface TextCrossCheck {
  readonly workers: readonly WorkerName[];
  /** The vars, the one whose bound it is first. */
  readonly names: readonly [string, string];
  /** The problem, or null; called only when both vars parsed. */
  readonly check: (a: string, b: string) => string | null;
  readonly source: string;
}

/**
 * Total retry budget for background hold release / delayed settlement (`workers/gateway/src/withheld.ts`,
 * 3 attempts inside Cloudflare's 30 s waitUntil minus content reserve). Shared here so gateway startup
 * enforces `ACCOUNT_HOLD_MARGIN_MS >= REQUEST_POST_BUDGET_MS + WITHHELD_BUDGET_MS` from one source of truth.
 */
export const WITHHELD_BUDGET_MS = 15_000;

/**
 * Paired post-disconnect budget constants (single source of truth shared between `@gray/config` startup
 * cross-checks, `workers/gateway/src/client.ts` drain window, and `workers/gateway/src/inference/hold.ts`
 * `settleTiming`):
 *
 * - `AFTER_CLIENT_LEFT_MS` (30,000 ms): Cloudflare Workers `waitUntil` cap after client disconnect (C3).
 * - `AFTER_CLIENT_LEFT_CLOCK_SKEW_MS` (1,000 ms): isolate/DO clock skew & stream teardown headroom.
 * - `AFTER_CLIENT_LEFT_RECORD_RESERVE_MS` (7,000 ms): minimum record-emission reserve (queue send + retry + R2 outbox).
 * - `AFTER_CLIENT_LEFT_SLACK_MS` (1,000 ms): strict positive slack so outer 30 s > sum of inner budgets.
 * - `effectiveRecordReserveMs(contentTailReserveMs)`: single canonical reserve `max(7 s, contentTailReserveMs)`.
 * - `afterClientLeftFinalizeReserveMs(contentTailReserveMs)`: `effectiveRecordReserve + clockSkew + slack` (9 s default).
 * - `afterClientLeftDrainMs(accountAdmitBudgetMs, contentTailReserveMs)`: remaining drain window inside 30 s.
 */
export const AFTER_CLIENT_LEFT_MS = 30_000;
export const AFTER_CLIENT_LEFT_CLOCK_SKEW_MS = 1_000;
export const AFTER_CLIENT_LEFT_RECORD_RESERVE_MS = 7_000;
export const AFTER_CLIENT_LEFT_SLACK_MS = 1_000;
export const AFTER_CLIENT_LEFT_FINALIZE_RESERVE_MS =
  AFTER_CLIENT_LEFT_RECORD_RESERVE_MS + AFTER_CLIENT_LEFT_CLOCK_SKEW_MS + AFTER_CLIENT_LEFT_SLACK_MS;

/** Canonical post-disconnect record-emission reserve used by BOTH drain sizing and `settleTiming`. */
export function effectiveRecordReserveMs(contentTailReserveMs: number): number {
  return Math.max(AFTER_CLIENT_LEFT_RECORD_RESERVE_MS, Math.max(0, contentTailReserveMs));
}

/** Combined non-drain finalization reserve (`effectiveRecordReserve + clockSkew + slack`). */
export function afterClientLeftFinalizeReserveMs(
  contentTailReserveMs: number = AFTER_CLIENT_LEFT_RECORD_RESERVE_MS,
): number {
  return effectiveRecordReserveMs(contentTailReserveMs) + AFTER_CLIENT_LEFT_CLOCK_SKEW_MS + AFTER_CLIENT_LEFT_SLACK_MS;
}

/**
 * Post-disconnect upstream drain window paired with `accountAdmitBudgetMs` and `effectiveRecordReserveMs(contentTailReserveMs)`.
 * For every config passing `CROSS_CHECKS`:
 *   `drain + accountAdmitBudgetMs + effectiveRecordReserveMs(contentTailReserveMs) + AFTER_CLIENT_LEFT_CLOCK_SKEW_MS
 *    === AFTER_CLIENT_LEFT_MS - AFTER_CLIENT_LEFT_SLACK_MS < AFTER_CLIENT_LEFT_MS`
 * and `settleTiming` sees the full `accountAdmitBudgetMs` when the drain window ends.
 */
export function afterClientLeftDrainMs(
  accountAdmitBudgetMs: number,
  contentTailReserveMs: number = AFTER_CLIENT_LEFT_RECORD_RESERVE_MS,
): number {
  return Math.max(
    0,
    AFTER_CLIENT_LEFT_MS - Math.max(0, accountAdmitBudgetMs) - afterClientLeftFinalizeReserveMs(contentTailReserveMs),
  );
}

/**
 * Paired confidential-lane continuation budgets (single source of truth shared between the lane entry's
 * outer wait `CONTINUATION_CALL_TIMEOUT_MS + LANE_BRIDGE_ANSWER_MARGIN_MS` inside `REQUEST_PRE_BUDGET_MS`
 * and `lane-bridge`'s inner ceilings):
 *
 * - `LANE_CONTINUATION_LEGACY_CALL_MS` (3,000 ms): `lane-bridge`'s ceiling when an older Z23 entry calls
 *   `continuation.pin` without wire `timeout_ms` (keeping `lane-bridge` strictly below Z23's 3,500 ms outer
 *   wait, `LANE_CONTINUATION_LEGACY_ENTRY_OUTER_MS`), and `continuation.bind`'s ceiling (>= 2x measured 7-day
 *   staging `continuation.bind` p99 of 1,245 ms). Also bounds `continuation.pin` pre-parse body reads and
 *   DB key lookups because wire `timeout_ms` is inside the signed JSON body.
 * - `LANE_CONTINUATION_LEGACY_ENTRY_OUTER_MS` (3,500 ms): Z23 entry's outer bridge wait
 *   (`3,000 ms + 500 ms` answer margin), paired directly with `LANE_CONTINUATION_LEGACY_CALL_MS` so
 *   legacy callers without wire `timeout_ms` always receive an answer before timing out.
 * - `LANE_CONTINUATION_CALL_MS` (4,000 ms): `lane-bridge`'s hard ceiling from request arrival when Z24+
 *   entries pass wire `timeout_ms` across handler overhead (`keyViewFor`, `readBody`, `consumeNonce`) and up to
 *   two fresh-stub `LaneContinuationDO.lookup()` attempts sharing one deadline (`attempt0 + attempt1 <= ceiling`).
 * - `LANE_CONTINUATION_ENTRY_TIMEOUT_DEFAULT_MS` (4,000 ms): the lane entry's `CONTINUATION_CALL_TIMEOUT_MS`
 *   default (`laneDefault`), matching `LANE_CONTINUATION_CALL_MS` (`2 x 2,000 ms` fresh-stub DO lookups).
 * - `LANE_BRIDGE_ANSWER_MARGIN_DEFAULT_MS` (500 ms): the lane entry's `LANE_BRIDGE_ANSWER_MARGIN_MS` default,
 *   added onto `CONTINUATION_CALL_TIMEOUT_MS` for the entry's outer bridge wait (4,500 ms inside the 8,000 ms
 *   `REQUEST_PRE_BUDGET_MS`, leaving 3,500 ms for admission), so the outer wait stays strictly longer than
 *   `LANE_CONTINUATION_CALL_MS` and the entry reads `unavailable` as an answer.
 */
export const LANE_CONTINUATION_LEGACY_CALL_MS = 3_000;
export const LANE_CONTINUATION_LEGACY_ENTRY_OUTER_MS = 3_500;
export const LANE_CONTINUATION_CALL_MS = 4_000;
export const LANE_CONTINUATION_ENTRY_TIMEOUT_DEFAULT_MS = 4_000;
export const LANE_BRIDGE_ANSWER_MARGIN_DEFAULT_MS = 500;

/**
 * Paired `video.due` call budget: `lane-bridge`'s deadline for `LaneVideoDueDO.claim()` from request
 * arrival (`arrivedMs`), strictly below the entry's outer `LANE_BRIDGE_CALL_MS` (20,000 ms,
 * `@gray/lane-wire`, matching `INTERNAL_CALL_TIMEOUT_MS`'s default) and `VideoJobPolls.run`'s
 * `VIDEO_LEASE_MS` (60,000 ms) so a stalled due index fails cleanly with `object_unavailable` (502)
 * and leaves headroom for up to 4 parallel `LaneVideoJobDO.lease()` calls inside one bridge call.
 */
export const LANE_VIDEO_DUE_CALL_MS = 5_000;

/**
 * Paired `video.put` and `video.get` inner DO call budget: `lane-bridge`'s shared deadline across
 * attempt 1 and at most one deploy-reset retry from request arrival (`arrivedMs`), leaving
 * `LANE_BRIDGE_ANSWER_MARGIN_DEFAULT_MS` (500 ms) of headroom inside the entry's outer 5,000 ms
 * `VIDEO_PUT_ATTEMPT_MS` and `VIDEO_PROBE_MS` (and 6,000 ms `VIDEO_GET_ATTEMPT_MS`) so a stalled
 * DO fails cleanly with 502 `object_unavailable` before the entry aborts the bridge call.
 */
export const LANE_VIDEO_OP_CALL_MS = LANE_VIDEO_DUE_CALL_MS - LANE_BRIDGE_ANSWER_MARGIN_DEFAULT_MS;

/**
 * Canonical persisted receipt and R2 lifecycle retention windows (single source of truth).
 * Each R2 margin keeps objects readable past the signed receipt retention window to absorb flush delay and clock skew.
 */
export const RECEIPT_PERSISTED_RETENTION_DAYS = 30;
export const RECEIPT_PERSISTED_RETENTION_SECONDS = RECEIPT_PERSISTED_RETENTION_DAYS * 86_400;
export const LANE_RECEIPTS_R2_MARGIN_DAYS = 1;
export const LANE_ATTESTATIONS_R2_MARGIN_DAYS = 2;
export const LANE_SESSIONS_R2_MARGIN_DAYS = 2;
export const LANE_RECEIPTS_R2_RETENTION_SECONDS = (RECEIPT_PERSISTED_RETENTION_DAYS + LANE_RECEIPTS_R2_MARGIN_DAYS) * 86_400;
export const LANE_ATTESTATIONS_R2_RETENTION_SECONDS = (RECEIPT_PERSISTED_RETENTION_DAYS + LANE_ATTESTATIONS_R2_MARGIN_DAYS) * 86_400;
export const LANE_SESSIONS_R2_RETENTION_SECONDS = (RECEIPT_PERSISTED_RETENTION_DAYS + LANE_SESSIONS_R2_MARGIN_DAYS) * 86_400;

/**
 * Verified host eligibility timing (@gray/snapshot verified-host.ts), the check and its reader side by side:
 *
 * - `VERIFIED_HOST_CHECK_INTERVAL_MS` (5 min): how often the console checks each Bedrock endpoint (its model
 *   invocation logging and the inference profiles its mappings name).
 * - `VERIFIED_HOST_CHECK_DEADLINE_MS` (30 s): the most one such check may take, every call of it included; one that
 *   runs out is inconclusive (no pass, no failure).
 * - `VERIFIED_HOST_WINDOW_MS` (15 min): how old the last pass may be, by the reader's (the entry's) own clock, for a
 *   verified route to match its host id in a trusted-hosts list. Three intervals: two checks in a row may be lost (a
 *   network error, a missed maintenance tick, a deploy) without an honest provider dropping out, and a checker that
 *   stops for any reason takes every route out within 15 minutes (review F7's bound). It does not bound how long logging
 *   can be on between two checks; that is the check interval, and what the provider terms say of it is review F8.
 *
 * `verifiedHostTimingProblems` holds the window longer than an interval and a check's deadline together, so one check
 * that runs to its deadline after a lost one still lands inside the window.
 */
export const VERIFIED_HOST_CHECK_INTERVAL_MS = 300_000;
export const VERIFIED_HOST_CHECK_DEADLINE_MS = 30_000;
export const VERIFIED_HOST_WINDOW_MS = 900_000;

/** What is wrong with a set of verified host timings: the window must outlast two intervals and a check's deadline. */
export function verifiedHostTimingProblems(t: { readonly intervalMs: number; readonly deadlineMs: number; readonly windowMs: number }): string[] {
  const problems: string[] = [];
  if (!(t.deadlineMs > 0 && t.deadlineMs < t.intervalMs)) problems.push("the check deadline must be positive and shorter than the check interval");
  if (!(t.windowMs > 2 * t.intervalMs + t.deadlineMs)) problems.push("the window must be longer than two check intervals and a check deadline");
  return problems;
}

export const GATEWAY_SETTINGS: readonly SettingSpec[] = [
  {
    name: "DEPLOY_ENV",
    key: "deployEnv",
    workers: ["gateway", "jobs", "console", "identity", "alerts", "content"],
    type: "enum",
    values: DEPLOY_ENVS,
    source: "Required, no default. Same names as workers/credit/src/lib/config.ts DEPLOY_ENVS; equals the wrangler env name.",
    doc: "Which environment this is. `local` in the local-only wrangler files.",
  },
  {
    name: "ACCOUNT_SHARD_COUNT",
    key: "accountShardCount",
    workers: ["gateway"],
    type: "int",
    default: "32",
    min: 1,
    max: 32,
    check: powerOfTwo,
    source:
      "docs/cloudflare-native/scaling.md section 5 (measured 2026-10-17): K = 32 carried 2,992 requests a second for one workspace with no errors " +
      "(m0/raw/shard-ws2k-k32-20261017.jsonl); one shard tops out near 1,060. The maximum is the largest K measured. " +
      "Powers of two only: K changes only by doubling (scaling.md section 5, on changing the shard count).",
    doc:
      "The most account shards per workspace and region. The root starts a region at one shard and doubles or halves K with load " +
      "(ACCOUNT_SHARD_TARGET_RPS) up to this; a request's shard is chosen by hashing its request key and attempt.",
  },
  {
    name: "ACCOUNT_SHARD_TARGET_RPS",
    key: "accountShardTargetRps",
    workers: ["gateway"],
    type: "int",
    default: "350",
    min: 1,
    max: 1060,
    source:
      "docs/cloudflare-native.md section 2.6: one third of the single-shard ceiling of about 1,060 requests a second measured 2026-10-17 " +
      "(m0/raw/shard-capacity-k1-gm20-20261017.jsonl). The maximum is that measured ceiling.",
    doc:
      "Requests a second per shard above which the root doubles a region's K. It halves K when the region's rate falls below a quarter of " +
      "this per shard, so the halved shards stay under half the target and a halving never triggers a doubling.",
  },
  {
    name: "SETTLE_BATCH_MS",
    key: "settleBatchMs",
    workers: ["gateway"],
    type: "int",
    default: "20",
    min: 0,
    max: 100,
    source:
      "docs/cloudflare-native/scaling.md section 5: the shard prototype batched settlements for 20 ms in every measured run " +
      "(shard-capacity-k1-gm20, shard-ws2k-k32, shard-crash-k8). The maximum is the 100 ms upper end of the window in section 3.",
    doc:
      "The longest a shard collects settlements before writing them as one row; the final frame waits for the write. A shard that expects " +
      "less than one more settlement within the window writes at once, since waiting would gather nothing (scaling.md section 5, change 5).",
  },
  {
    name: "ACCOUNT_ALLOWANCE_SECONDS",
    key: "accountAllowanceSeconds",
    workers: ["gateway"],
    type: "int",
    default: "10",
    min: 1,
    max: 60,
    source:
      "docs/cloudflare-native.md section 2.6: a grant covers about 10 s of the shard's recent use, so the root sees about K / 10 grants a " +
      "second; with K = 32 the root took 4.6 calls a second (scaling.md section 5, shard-ws2k-k32). Active shards check in every " +
      "ACCOUNT_VERSION_CHECK_MS anyway, so grants sized past a minute only lock more of the balance in one shard.",
    doc: "How many seconds of a shard's recent spending one grant from the root covers.",
  },
  {
    name: "ACCOUNT_ALLOWANCE_MIN_MICROUSD",
    key: "accountAllowanceMinMicroUsd",
    workers: ["gateway"],
    type: "int",
    default: "2000000",
    min: 1,
    max: 100000000,
    source:
      "The prototype's fixed refill of 2,000,000 micro-USD (docs/cloudflare-native/m0/shard-proto/src/index.ts:85), with which almost no " +
      "request waited on the root in the measured runs (scaling.md section 5). The maximum is $100, the most a single request may cost " +
      "(docs/holds-debt-mode.md 3.1, K).",
    doc: "The smallest grant a shard asks for, so a shard with little history does not go to the root for every request.",
  },
  {
    name: "ACCOUNT_LOW_WATER_PERCENT",
    key: "accountLowWaterPercent",
    workers: ["gateway"],
    type: "int",
    default: "25",
    min: 0,
    max: 100,
    source:
      "docs/cloudflare-native.md section 2.6 and the prototype, which refilled below a quarter of its grant " +
      "(docs/cloudflare-native/m0/shard-proto/src/index.ts:167); in the measured runs almost no request waited on the root.",
    doc:
      "A shard asks the root for more, in the background, when what it has left falls below this percentage of one grant. 0: only when a hold does not fit.",
  },
  {
    name: "ACCOUNT_IDLE_RETURN_MS",
    key: "accountIdleReturnMs",
    workers: ["gateway"],
    type: "int",
    default: "30000",
    min: 2000,
    max: 600000,
    source:
      "docs/cloudflare-native.md section 2.6: 30 s without a call (open holds keep what they hold), not much longer than the 10 s after which a " +
      "hibernatable object may be evicted (C19), long enough not to grant and return in a loop. The minimum is the 2 s first retry of a " +
      "failed alarm (C22); the maximum, 10 minutes, keeps an idle shard's allowance from sitting out most of a stream's hour.",
    doc:
      "After this long without a call a shard hands its unused allowance back to the root, all but a standing allowance it keeps for the " +
      "first request after the pause (ACCOUNT_STANDING_RETURN_MS). K changes no faster than this, so at most two generations of shards hold " +
      "allowance at once.",
  },
  {
    name: "ACCOUNT_STANDING_RETURN_MS",
    key: "accountStandingReturnMs",
    workers: ["gateway"],
    type: "int",
    default: "3600000",
    min: 2000,
    max: 3600000,
    source:
      "The 90th percentile of the measured human think time between turns, 3,070 s (perf-agent-load/model/wm2/workload_spec_v2.json " +
      "session_process.tables.think: p50 186 s, p75 716 s, p90 3,070 s, measured over 548 active Claude Code hours on one machine; branch " +
      "perf/agent-load-20261015), rounded up to the hour, which is also the longest stream (STREAM_TOTAL_SECONDS): nine of ten turns that " +
      "start after a pause find the standing allowance and need no call to the root, which may be a region away (174-229 ms, " +
      "m0/raw/dolat-online-20261017.jsonl), and a shard stays warm through any request it serves; the owner's decision of 2026-10-29 " +
      "(docs/request-path-availability.md M2, keep-warm). It was the 75th percentile, 12 minutes: one turn in four after a pause waited on " +
      "the root. Maximum: the hour; longer only keeps money from the workspace's other shards. At least ACCOUNT_IDLE_RETURN_MS and at " +
      "most ACCOUNT_LEASE_MS (cross checks).",
    doc:
      "How long an idle shard keeps its standing allowance: in each pool the most it had out at once in that time (a burst of requests " +
      "together, not only the largest one), and of a key's requests per minute its largest minute. After this long without a call it hands " +
      "that back too.",
  },
  {
    name: "ACCOUNT_VERSION_CHECK_MS",
    key: "accountVersionCheckMs",
    workers: ["gateway"],
    type: "int",
    default: "2000",
    min: 250,
    max: 60000,
    source:
      "The server refreshes its key snapshot every 2 s (crates/gray-gateway/src/background.rs:67), so a revocation takes effect within 2 s " +
      "(docs/cloudflare-native.md section 4.1). Minimum: 32 shards checking every 250 ms make 128 root calls a second, an eighth of the " +
      "1,000 a second one object takes (C20). Maximum: 60 s, the server's REFRESH_TTL (crates/gray-gateway/src/inference.rs:118-120), the " +
      "longest the server serves a key snapshot it could not refresh.",
    doc:
      "An active shard asks the root for the key list's version this often, in the background; the root also pushes every change to active shards.",
  },
  {
    name: "ACCOUNT_LEASE_MS",
    key: "accountLeaseMs",
    workers: ["gateway"],
    type: "int",
    default: "3600000",
    min: 2000,
    max: 3600000,
    source:
      "ACCOUNT_STANDING_RETURN_MS, an hour (the measured 90th percentile think time; a cross check keeps the lease at least that): a shard " +
      "that wakes within its standing period admits without a call to the root only while its lease runs, so a lease as long as the " +
      "standing period needs no renewal calls while the shard is idle (docs/request-path-availability.md M2). It was 15 minutes, the " +
      "standing period's 12 rounded up. A change the root makes is pushed to every shard whose lease may still run (root.ts `broadcast`), " +
      "and the owner gave the snapshot hours on 2026-10-18 (CONFIG_MAX_AGE_MS). " +
      "Revocations do not wait on it: while the root does not answer, keys are refused after ACCOUNT_KEY_LIST_MAX_AGE_MS. Minimum: the " +
      "server's 2 s refresh (crates/gray-gateway/src/background.rs:67). Maximum: an hour, the longest stream (STREAM_TOTAL_SECONDS).",
    doc:
      "How long a shard may admit from the allowance it holds, by the key list the root last confirmed, without hearing from the root. " +
      "While the root does not answer, a shard admits until its allowance runs out or this lease expires, then refuses (`unavailable`); " +
      "an admit under a key stops earlier, at ACCOUNT_KEY_LIST_MAX_AGE_MS. The root pushes every change to each shard whose lease may still run.",
  },
  {
    name: "ACCOUNT_KEY_LIST_MAX_AGE_MS",
    key: "accountKeyListMaxAgeMs",
    workers: ["gateway"],
    type: "int",
    default: "60000",
    min: 2000,
    max: 3600000,
    source:
      "The server's REFRESH_TTL = 60 s (crates/gray-gateway/src/inference.rs:118-120): it refuses every request once its key snapshot could " +
      "not be refreshed for a minute (inference.rs:1640-1650), so a revocation the server cannot read waits at most that long. Whether to " +
      "serve longer on the last confirmed list was docs/cloudflare-native.md section 12 item 9; the owner's answer of 2026-10-18 (hours) is " +
      "for PostgreSQL and Hyperdrive, while the roots answer and revocations reach the shards, so this stays. The owner may raise it up to " +
      "ACCOUNT_LEASE_MS (a cross check). Minimum: the server's 2 s refresh (crates/gray-gateway/src/background.rs:67).",
    doc:
      "After a call to the root failed, a shard refuses (`unavailable`) admits under a key once the key list was last confirmed longer ago " +
      "than this, since a revocation may be waiting at the root. An idle shard that wakes asks the root in the background and admits meanwhile: " +
      "the root pushes every change to it, so its list is current unless a push and that check both fail.",
  },
  {
    name: "ACCOUNT_CLIENT_KEY_FALLBACK",
    key: "accountClientKeyFallback",
    workers: ["gateway"],
    type: "enum",
    values: CLIENT_KEY_FALLBACKS,
    default: "local",
    source:
      "docs/cloudflare-native.md 2.3 and the owner's rule of 2026-10-17: no single point on the request path. A request under a client's " +
      "Idempotency-Key is pinned to one shard of the home region (workers/packages/account/README.md); `local` lets it fall back, " +
      "degraded, to the region it came in when that shard fails or answers `unavailable`, so one shard or the home region is no single " +
      "point. `none` keeps it on the one shard and refuses instead: exactly-once admission over availability, the owner's to choose.",
    doc:
      "Where a request under a client's key goes when its home shard cannot admit it: `local`, the attempt's shard of the region it came " +
      "in, as a key the gateway made up (a repeat there is caught only by the projection, as in wave 1); `none`, nowhere (`unavailable`).",
  },
  {
    name: "ACCOUNT_LIMIT_GRANT_PERCENT",
    key: "accountLimitGrantPercent",
    workers: ["gateway"],
    type: "int",
    default: "10",
    min: 5,
    max: 100,
    source:
      "Measured 2026-10-17 with workers/packages/account/test/workerd/limits.test.ts (workerd, test clock; rerun by setting this var in " +
      "test/workerd/wrangler.jsonc): a key of 300 a minute over 8 shards at twice the limit for 3 minutes, admits that waited for the root " +
      "out of 900 / units left at a shard the root could not recall (limit 40, the error below the limit): 1% 321 / 12, 5% 99 / 13, " +
      "10% 98 / 15, 25% 116 / 20, 50% 207 / 23, 75% 268 / 30, 100% 354 / 30. At half the limit every value waited 8 times of 450, and the " +
      "spend budget was used up exactly. 10% is the fewest waits; at 1% a grant is one unit and waits triple, hence the minimum 5. " +
      "One machine, synthetic traffic: recheck with real traffic.",
    doc:
      "Of a key's limit (requests per minute, spend budget) left beyond what waiting admits need, the most one grant to a shard gives. " +
      "Lower keeps more for the next shard that asks; higher makes fewer shards ask again.",
  },
  {
    name: "ACCOUNT_HOLD_MARGIN_MS",
    key: "accountHoldMarginMs",
    workers: ["gateway"],
    type: "int",
    default: "30000",
    min: 5000,
    max: 120000,
    source:
      "After the response or a disconnect a Worker keeps working at most 30 s (C3, developers.cloudflare.com/workers/runtime-apis/context/; " +
      "measured in m0/disconnect.md, E1): a gateway settles or releases at the latest that long after its stream ends. It must also cover " +
      "the gateway's settlement retries, which take up to ACCOUNT_ADMIT_BUDGET_MS (a cross check); the minimum, 5 s, is above that " +
      "budget's 3 s default. Above four times C3 a margin only delays the return of a crashed shard's allowance.",
    doc:
      "A hold token lives STREAM_TOTAL_SECONDS plus this. A restarted shard returns the allowance of its lost holds (in doubt) the token " +
      "lifetime plus this after the restart (scaling.md section 5, change 2).",
  },
  {
    name: "ACCOUNT_REPLAY_CACHE_MS",
    key: "accountReplayCacheMs",
    workers: ["gateway"],
    type: "int",
    default: "30000",
    min: 1000,
    max: 60000,
    source:
      "C3: after its client leaves a gateway keeps working on a request at most 30 s, so the retries of a settlement arrive within that; " +
      "later replays are answered from the stored batches. Maximum: an object resets without an error past about 130-180 MB " +
      "(m0/memory.md, E2/E8); at the measured 1,060 requests a second per shard (scaling.md section 5) a minute is about 64,000 records. " +
      "One closed hold kept in the shard's three maps (by hold, by request key, decision) took 384-504 bytes of V8 heap, measured " +
      "2026-10-17 with node --expose-gc on 200,000 records with 64-character request keys and evidence hashes (Node 26.10, V8 as in " +
      "workerd): about 32 MB for a minute.",
    doc:
      "How long a shard keeps closed holds in memory to answer a repeated settlement with the first result; a restarted shard rebuilds this window from its batches.",
  },
  {
    name: "ACCOUNT_SHARD_FLOOR_MICROUSD",
    key: "accountShardFloorMicroUsd",
    workers: ["gateway"],
    type: "int",
    default: "100000000",
    min: 1,
    max: 100000000,
    source:
      "$100, the most a single request may cost (docs/holds-debt-mode.md 3.1, K: at most the contract's per-entry cap). With less than this " +
      "per shard of the workspace's money left, one shard could not hold the largest request while K shards each hold a fragment " +
      "(scaling.md section 5, on fragments of the allowance). Above $100 no single request needs more.",
    doc:
      "The root keeps a region at most (money left / this) shards, rounded down to a power of two and at least one, so a low balance is not split into fragments.",
  },
  {
    name: "ACCOUNT_ROOT_CALL_TIMEOUT_MS",
    key: "accountRootCallTimeoutMs",
    workers: ["gateway"],
    type: "int",
    default: "3000",
    min: 100,
    max: AFTER_CLIENT_LEFT_MS - AFTER_CLIENT_LEFT_FINALIZE_RESERVE_MS,
    source:
      "Staging soak r4 (2026-10-29), the account roots' own wall time for the 29,904 calls of its two runs (Workers Logs, AccountDO jsrpc; " +
      "an apac root, its shards in apac and wnam): median 106 and 143 ms, p99 267 and 326 ms, p99.9 747 and 399 ms, longest 3,056 and 2,724 ms " +
      "at about 0 ms of CPU; 14 calls took over 1 s, 3 over 2 s, 1 over 3 s. With the earlier 1 s the wnam shard gave up on 16 of them " +
      "(root_exchange_failed), and each turned the admits waiting on it into 503s. Cloudflare sets no limit of its own: a Durable Object call " +
      "runs as long as its caller stays connected (developers.cloudflare.com/durable-objects/platform/limits, wall time by invocation type, " +
      "read 2026-10-29), so this is the only bound. Default: the admission budget's (ACCOUNT_ADMIT_BUDGET_MS): a call serves every admit " +
      "that waits for it, the gateway's next attempt on the same shard too (each admit waits only its own ACCOUNT_ADMIT_ATTEMPT_MS); past " +
      "the budget none of them is left, and a call that hangs longer only keeps the next ones from asking afresh (a cross check). It covers " +
      "all but 1 in 29,904 measured calls. The minimum is 20 times the 2-5 ms of a same-region call; the maximum the budget's. The root " +
      "waits half of it for the shards it recalls allowance from, so it still answers in time, and as long for a shard when it reads the " +
      "customer's balance: a workspace's first such read, the root's first call to that shard, took 668 ms and 703 ms in production " +
      "(2026-10-23, new-customer run 8: Singapore to Hong Kong), later ones 85-92 ms.",
    doc:
      "How long a shard waits for the root before it gives up on that call (the call may still land; the next exchange settles the totals); " +
      "an admit waiting for it gives up at its own wait, and the call goes on for the next. As long for another shard of its region (a " +
      "client key's claim and arbitration during a change of K). How long the root waits for a shard when it reads the customer's balance " +
      "(a shard that did not answer is asked once more), and half of it for a shard it recalls allowance from.",
  },
  {
    name: "ACCOUNT_ADMIT_ATTEMPT_MS",
    key: "accountAdmitAttemptMs",
    workers: ["gateway"],
    type: "int",
    default: "1500",
    laneDefault: "3000",
    min: 100,
    max: 6000,
    source:
      "Today's per-attempt admission timeout GRAY_CREDIT_ADMIT_ATTEMPT_MS = 1500 (deploy/runtime/compose.production.yaml:101) for direct " +
      "same-region Durable Object calls; the confidential lane entry defaults to 3000 ms over the lane bridge (measured 7-day unsampled " +
      "p99: 543 ms prod, 910 ms staging; >= 2x p99 plus the 500 ms bridge answer margin). Maximum 6000 ms leaves headroom above 2x p99 " +
      "plus the bridge answer margin.",
    doc:
      "How long the gateway waits for one admit (default 1500 ms on the main gateway, 3000 ms on the confidential lane entry). A failed or " +
      "slow attempt goes to the shard of the next attempt number (scaling.md section 5, change 4).",
  },
  {
    name: "ACCOUNT_ADMIT_BUDGET_MS",
    key: "accountAdmitBudgetMs",
    workers: ["gateway"],
    type: "int",
    default: "3000",
    laneDefault: "6000",
    min: 100,
    max: AFTER_CLIENT_LEFT_MS - AFTER_CLIENT_LEFT_FINALIZE_RESERVE_MS,
    source:
      "Today's admission budget GRAY_CREDIT_ADMIT_BUDGET_MS = 3000 (deploy/runtime/compose.production.yaml:102) for direct Durable Object " +
      "calls; the confidential lane entry defaults to 6000 ms (two 3000 ms attempts over the lane bridge). The maximum (21,000 ms) is " +
      "AFTER_CLIENT_LEFT_MS (30,000 ms) minus the minimum post-disconnect finalize reserve (9,000 ms: 7 s record reserve + 1 s clock skew + 1 s slack), " +
      "and a cross check tightens it further when CONTENT_TAIL_RESERVE_MS exceeds 7,000 ms.",
    doc:
      "How long the gateway keeps trying admits for one request before it answers that credit is unavailable (default 3000 ms on the main " +
      "gateway, 6000 ms on the confidential lane entry).",
  },
  {
    name: "REQUEST_PRE_BUDGET_MS",
    key: "requestPreBudgetMs",
    workers: ["gateway"],
    type: "int",
    default: "3000",
    laneDefault: "8000",
    min: 100,
    max: 30000,
    source:
      "The longest single cross-region root call measured, 3,056 ms (staging soak r4, ACCOUNT_ROOT_CALL_TIMEOUT_MS's source), and the " +
      "server's production admission budget GRAY_CREDIT_ADMIT_BUDGET_MS = 3000 (deploy/runtime/compose.production.yaml:108): one far call " +
      "fits, two do not (docs/request-path-availability.md section 3.3). The confidential lane entry defaults to 8000 ms to cover " +
      "snapshot/continuation pin plus two 3000 ms admit attempts over the bridge. The maximum is ACCOUNT_ADMIT_BUDGET_MS's: 30 s.",
    doc:
      "How long a request may wait on Gray's own dependencies before its first upstream byte, the client's own upload excluded (default " +
      "3000 ms on the main gateway, 8000 ms on the confidential lane entry; docs/request-path-availability.md section 3.3, M1).",
  },
  {
    name: "REQUEST_POST_BUDGET_MS",
    key: "requestPostBudgetMs",
    workers: ["gateway"],
    type: "int",
    default: "3000",
    laneDefault: "6000",
    min: 100,
    max: 30000,
    source:
      "The longest single cross-region root call measured, 3,056 ms (staging soak r4, ACCOUNT_ROOT_CALL_TIMEOUT_MS's source), and the " +
      "server's production admission budget GRAY_CREDIT_ADMIT_BUDGET_MS = 3000 (deploy/runtime/compose.production.yaml:108): one far call " +
      "fits, two do not (docs/request-path-availability.md section 3.3). The confidential lane entry defaults to 6000 ms to cover two " +
      "3000 ms foreground settle attempts over the bridge. The maximum is ACCOUNT_ADMIT_BUDGET_MS's: 30 s.",
    doc:
      "How long a request may wait on Gray's own dependencies between the last upstream byte and the final frame (default 3000 ms on the " +
      "main gateway, 6000 ms on the confidential lane entry; docs/request-path-availability.md section 3.3, M1).",
  },
  {
    name: "ANSWER_MARGIN_MS",
    key: "answerMarginMs",
    workers: ["gateway"],
    type: "int",
    default: "100",
    min: 10,
    max: 6000,
    source:
      "A Durable Object call in one region takes 2-5 ms (docs/cloudflare-native/scaling.md section 1): the default is 20 times the slowest, " +
      "so a shard's answer reaches a gateway in its region before the gateway's own timer. Minimum: twice the slowest, the call's way there " +
      "and its answer's way back. Maximum: ACCOUNT_ADMIT_ATTEMPT_MS's maximum; it must also stay below ACCOUNT_ADMIT_ATTEMPT_MS (a check).",
    doc:
      "How long before the gateway stops waiting for an admit or a count an account shard that is still waiting on its root answers " +
      "unavailable: the gateway then reads an answer, not a silence, and may try the same shard again, joining its root call " +
      "(docs/request-path-availability.md M4).",
  },
  {
    name: "ACCOUNT_MINUTE_CEILING_CHUNKS",
    key: "accountMinuteCeilingChunks",
    workers: ["gateway"],
    type: "int",
    default: "4",
    min: 1,
    max: 10000,
    source:
      "Four: a key at its share writes the lease row at most four times a minute for it, and a restart counts at most a quarter of the " +
      "share more than was admitted (docs/request-path-availability.md M3). Minimum: one chunk is the whole share, a restart counting the " +
      "minute as used up (the behaviour before the ceiling). Maximum: a key's largest limit, 10,000 requests a minute " +
      "(crates/gray-gateway/src/app.rs:735), beyond which every chunk is already one request.",
    doc:
      "In how many chunks an account shard writes ahead how much of a key's minute it has counted (`countedUpTo`): a shard restarted with " +
      "requests open counts the minute from that ceiling instead of as used up, so a key with share left is admitted without the root.",
  },
  {
    name: "PROJECTION_INTERVAL_MS",
    key: "projectionIntervalMs",
    workers: ["gateway"],
    type: "int",
    default: "1000",
    min: 100,
    max: 60000,
    source:
      "docs/cloudflare-native/m0/account.md section 3: variants A-C sent their projection within 1 s, D-F once a minute (the maximum); " +
      "section 5.3 wants PostgreSQL a few seconds behind. One send an interval keeps a busy shard at one watermark write a second.",
    doc: "How often a shard hands its new settlement batches to the projection queue.",
  },
  {
    name: "PROJECTION_RETRY_MAX_MS",
    key: "projectionRetryMaxMs",
    workers: ["gateway"],
    type: "int",
    default: "60000",
    min: 100,
    max: 600000,
    source:
      "Not a measurement of a failing queue: m0 variants D-F projected once a minute by design and reconciled line by line " +
      "(docs/cloudflare-native/m0/account.md section 3), so a back-off capped at a minute keeps a failing queue's retries at least as " +
      "frequent as a projection interval known to work. The maximum, 10 minutes, is a sixth of the hour whose round closes only below " +
      "every shard's watermark (docs/cloudflare-native.md 5.4); a longer gap would hold that close for a large part of the hour. It is at " +
      "least PROJECTION_INTERVAL_MS (a cross check).",
    doc: "After a failed send to the projection queue a shard waits PROJECTION_INTERVAL_MS doubling with each failure, at most this long.",
  },
  {
    name: "FREE_DISCONNECT_WINDOW_MS",
    key: "freeDisconnectWindowMs",
    workers: ["gateway"],
    type: "int",
    default: "600000",
    min: 60000,
    max: 3600000,
    source:
      "Ten minutes: long enough to separate repeated free-disconnect abuse (on still-free paths such as unfinished stack-peer hops, " +
      "model-API streams, and buffered responses) from isolated network drops while keeping per-key bucket state bounded (CASE-05 B1).",
    doc: "Rolling observation window in milliseconds for per-key free-disconnect ratio throttling.",
  },
  {
    name: "FREE_DISCONNECT_COOLDOWN_MS",
    key: "freeDisconnectCooldownMs",
    workers: ["gateway"],
    type: "int",
    default: "60000",
    min: 5000,
    max: 600000,
    source:
      "Sixty seconds: short enough for a misconfigured client to recover quickly once it stops dropping streams, long enough to stop " +
      "tight $0 disconnect loops across isolates and POPs (CASE-05 B1).",
    doc: "Cooldown duration in milliseconds for which a key exceeding the free-disconnect ratio threshold receives 429 free_disconnect_throttled.",
  },
  {
    name: "FREE_DISCONNECT_MIN_BYTES",
    key: "freeDisconnectMinBytes",
    workers: ["gateway"],
    type: "int",
    default: "1024",
    min: 0,
    max: 1048576,
    source:
      "1 KiB of response bytes delivered to the client before disconnect: excludes tiny pre-content " +
      "cancels while catching clients reading substantive answers before disconnecting free (CASE-05 B1).",
    doc: "Minimum bytes delivered to the client before a $0 release of an answer under way counts toward per-key free-disconnect throttling. A client that left before it was sent anything is counted without it.",
  },
  {
    name: "FREE_DISCONNECT_MIN_VOLUME",
    key: "freeDisconnectMinVolume",
    workers: ["gateway"],
    type: "int",
    default: "8",
    min: 1,
    max: 10000,
    source:
      "Eight admitted requests in the rolling window: prevents a fresh key hitting a few honest cancellations or stalled upstreams from " +
      "tripping the ratio throttle while capping sustained abuse loops promptly (CASE-05 B1).",
    doc: "Minimum admitted requests for a key within FREE_DISCONNECT_WINDOW_MS before free-disconnect ratio throttling can trigger.",
  },
  {
    name: "FREE_DISCONNECT_MIN_COUNT",
    key: "freeDisconnectMinCount",
    workers: ["gateway"],
    type: "int",
    default: "5",
    min: 1,
    max: 10000,
    source:
      "Five qualifying $0 disconnects (@gray/account FREE_DISCONNECT_CLASSES): at most FREE_DISCONNECT_MIN_VOLUME (a cross check) " +
      "so the ratio threshold requires both repeated free disconnects and sufficient volume (CASE-05 B1).",
    doc: "Minimum qualifying $0 disconnects for a key within FREE_DISCONNECT_WINDOW_MS before free-disconnect ratio throttling can trigger.",
  },
  {
    name: "FREE_DISCONNECT_RATIO_BPS",
    key: "freeDisconnectRatioBps",
    workers: ["gateway"],
    type: "int",
    default: "3000",
    min: 100,
    max: 10000,
    source:
      "3000 bps (30%): over 400x above the measured 0.07% production baseline of unread disconnects, leaving honest high-cancel sessions " +
      "(such as Claude Code Esc cancellations) unthrottled while stopping abusive $0 disconnect loops (CASE-05 B1).",
    doc: "Minimum ratio of qualifying $0 disconnects to admitted requests for a key (in basis points, 10000 = 100%) required to trigger throttling.",
  },
  {
    name: "FREE_DISCONNECT_LATE_MIN_COUNT",
    key: "freeDisconnectLateMinCount",
    workers: ["gateway"],
    type: "int",
    default: "20",
    min: 1,
    max: 10000,
    source:
      "Ruled 2026-12-24 on a replay of seven days of production (230 keys): the entry had noticed at most 7 leavings of any age in 10 " +
      "minutes on one key. Counting every request past 100 s that was not streamed as left, answered or not, gives at most 24 and stops " +
      "no key together with FREE_DISCONNECT_LATE_RATIO_BPS.",
    doc: "Late leavings of a key within FREE_DISCONNECT_WINDOW_MS (requests not streamed, left unanswered after 60 s or more) before they can stop it. They count apart from FREE_DISCONNECT_MIN_COUNT.",
  },
  {
    name: "FREE_DISCONNECT_LATE_RATIO_BPS",
    key: "freeDisconnectLateRatioBps",
    workers: ["gateway"],
    type: "int",
    default: "5000",
    min: 100,
    max: 10000,
    source:
      "Ruled 2026-12-24, 5000 bps (half): a slow model makes an honest client give up on some of its requests, and a key that loses half " +
      "of them gets no use from Gray either.",
    doc: "Minimum share of a key's admitted requests (in basis points, 10000 = 100%) its late leavings must reach to stop it.",
  },
  {
    name: "ENDPOINT_ROOT_LOCATION_HINT",
    key: "endpointRootLocationHint",
    // Every caller passes it, so the first call places the root here whoever makes it (C51): the
    // gateway's endpoint shards (reports, borrows, probe leases), the console (configure, withdraw,
    // health) and the jobs.
    workers: ["gateway", "jobs", "console"],
    type: "enum",
    values: LOCATION_HINTS,
    default: "wnam",
    source:
      "The database's region, DEFAULT_HOME_REGION = wnam (region.ts): a root is reached on the request path only when a shard holds no " +
      "permit for an acquire (a borrow) or a probe lease is claimed, and the console that configures it runs next to the database in " +
      "western North America (placement aws:us-west-1). Measured 2026-10-22 on staging: roots created without a hint sat in Hong Kong, " +
      "161 ms from SJC; a wnam root is 2-3 ms from SJC and 105 ms from NRT (gateway.md section 14).",
    doc:
      "Where every EndpointRootDO is created (a location hint; an object never moves). One root per capacity key; its shards are in every " +
      "region. A region's shard that holds no permit waits for one round trip to the root on an acquire (at most ENDPOINT_ROOT_CALL_TIMEOUT_MS).",
  },
  {
    name: "STREAM_TOTAL_SECONDS",
    key: "streamTotalSeconds",
    workers: ["gateway"],
    type: "int",
    default: "3600",
    min: 1,
    max: 3600,
    source:
      "Today's server default (GRAY_STREAM_TOTAL_SECONDS, crates/gray-gateway/src/config/mod.rs:187). Not raised: Cloudflare runtime updates give a request " +
      "at most 20 minutes (C1, C18 in docs/cloudflare-native.md section 5.6); whether to lower it is item 4 of section 12.",
    platform:
      "At most its default, an hour, where the server's bound is its clock's far future (30 years): Cloudflare cuts a Worker's request on its own " +
      "runtime updates (docs/cloudflare-native.md section 5.6, C1 and C18), so a longer bound is not offered.",
    doc: "The longest a streamed request may run, from the end of its body",
  },
  // The request path of gray-gateway (workers/gateway/src/inference.ts). The server values cited are
  // crates/gray-gateway/src/config/mod.rs Timeouts::default (lines 123-197) unless a row says otherwise.
  // A client that disconnects ends the upstream at once (the owner's decision of 2026-10-17,
  // docs/cloudflare-native.md 5.6), so no var keeps reading an upstream after its client left.
  {
    name: "BODY_PARSE_MAX_BYTES",
    key: "bodyParseMaxBytes",
    workers: ["gateway"],
    type: "int",
    default: "4194304",
    min: 1048576,
    max: 16777216,
    source:
      "docs/cloudflare-native.md section 3 (tier A up to 4 MiB) and m0/memory.md (measured 2026-10-17): a parsed 4 MB body takes about 5-5.5 MB, " +
      "1.25-1.36 times its bytes, and an isolate reset after 33-36 parsed 4 MB bodies. Maximum 16 MiB: a parsed body of about 22 MB, a sixth of " +
      "the 128 MB isolate limit (C1). Minimum 1 MiB: smaller would send most agent bodies to tier B (p90 3.59 MB, docs/limits.md:107).",
    doc:
      "Tier A: a body up to this many bytes is parsed whole (every feature, translation included). Above it the body is tier B (raw bytes, " +
      "top-level fields read from the bytes, native routes only). Also the most of a translated non-streaming answer the gateway reads: " +
      "the translation needs the whole document, so a longer one is refused with 502 upstream_body_limit (limit_source gateway_memory, " +
      "not charged). To be set from E2.",
  },
  {
    name: "BODY_RAW_MAX_BYTES",
    key: "bodyRawMaxBytes",
    workers: ["gateway"],
    type: "int",
    default: "25165824",
    min: 1048576,
    max: 67108864,
    source:
      "docs/cloudflare-native.md section 3 (tier B 4-24 MiB, default pending E2). m0/memory.md: raw bytes reached about 180 MB in one isolate " +
      "before it reset; the maximum, 64 MiB, keeps one request's raw body at a third of that.",
    doc:
      "Tier B ends here: a body up to this many bytes is held as raw bytes; a larger one (tier C) is spooled to R2 as it arrives and sent " +
      "upstream from there. Every API's own limit still applies (@gray/limits requestLimit). The longest single value (string or number) " +
      "of a tier C body is held whole while its layout is read, so a tier C body with a longer one is refused with 413 (limit_source gateway_memory).",
  },
  {
    name: "AFFINITY_ENTRIES_PER_WORKSPACE",
    key: "affinityEntriesPerWorkspace",
    workers: ["gateway"],
    type: "int",
    default: "128",
    min: 1,
    max: 512,
    source:
      "The isolate's session store (gateway preference.ts `isolateSessions`; since r17 sessions replace the cache affinity map, whose " +
      "names these settings keep) frees entries only when a workspace's shard or the store is full, so it grows to its bounds over an " +
      "isolate's life. Measured for the affinity map by the release 4 routing-preference check (Node on the 5090 box, 2026-10-23, 64-hex " +
      "keys): about 200 bytes an entry, 100 workspaces of 512 entries 10 MiB, 4,096 of them 409 MiB, past the isolate's 128 MB (C1); a " +
      "session's entry also holds its prices and a second time (not measured again). With AFFINITY_WORKSPACES the default holds 40,960 " +
      "entries, about 8 MB at that size. Maximum: the server's own bound (session.rs `SessionStore::default`, 512); the two together are " +
      "bounded by a cross check. A session is one entry (a client session id, a stated cache key, or an API key and a model), an " +
      "Anthropic conversation one for each cache breakpoint its turn writes, at most four (ANTHROPIC_MAX_BREAKPOINTS), so 128 hold the " +
      "latest 32 sessions or more of a workspace in one isolate for their idle time (the routing policy's `session_idle_ms`, 10 minutes by " +
      "default).",
    doc: "The most session entries the gateway's isolate keeps for one workspace; past it the idle ones go, then the one idle longest.",
  },
  {
    name: "AFFINITY_WORKSPACES",
    key: "affinityWorkspaces",
    workers: ["gateway"],
    type: "int",
    default: "320",
    min: 1,
    max: 4096,
    source:
      "AFFINITY_ENTRIES_PER_WORKSPACE source: 320 workspaces of 128 entries are about 8 MB of the isolate's 128 MB. Maximum: the server's own " +
      "bound (session.rs `SessionStore::default`, 4096).",
    doc:
      "The most workspaces the gateway's isolate keeps sessions for; a new one's sessions are not kept until a workspace has had no " +
      "request for the session idle time.",
  },
  {
    name: "ANSWER_HELD_MAX_BYTES",
    key: "answerHeldMaxBytes",
    workers: ["gateway"],
    type: "int",
    default: "67108864",
    min: 1048576,
    max: 67108864,
    source:
      "docs/limits.md section 4 and its answer examples (sources read 2026-10-15): a 128,000-token answer, the largest output of the reference " +
      "catalog's agent models (Claude Sonnet 5.5, GPT-5.5), takes at most 48.8 MB in Chat Completions, the largest of the generation APIs " +
      "(Responses 37.4 MB, Messages 18.3 MB; Claude Code's own 64,000 tokens 9.15 MB). m0/memory.md (measured 2026-10-17): raw bytes reached " +
      "about 180 MB in one isolate before it reset; 64 MiB keeps one held answer at a third of that, as BODY_RAW_MAX_BYTES' maximum keeps a body, " +
      "and the answers held in one isolate together at the same third (workers/gateway/src/retained.ts AnswerPool). " +
      "Minimum 1 MiB: an answer of about 2,700 tokens in Chat.",
    doc:
      "The most of one answer the gateway holds in memory: the frames a gated or translated stream holds back, one SSE frame of any stream, " +
      "and what a non-streaming answer keeps while it passes (its bytes not yet sent, tool calls being checked, the value being read and its " +
      "projection, each with its measured factor, and the projection's nodes at their measured heap bytes, workers/gateway/src/answer.ts). " +
      "A non-streaming answer past it fails with 502 upstream_body_limit, not charged. It also bounds the sum over the answers in flight in one " +
      "isolate, each counted as its own bound counts it: an answer that grows past the sum fails with 429 gateway_capacity before it started " +
      "(a cut body, or a stream's error event, after), not charged and not the endpoint's fault. Nothing of an answer is sized at admission, " +
      "whatever the request's output limit: a stream's held frames and its frames are counted as they arrive, and past this the stream ends " +
      "with upstream_stream_limit or upstream_frame_limit, free.",
  },
  {
    name: "ANSWER_PRIME_BYTES",
    key: "answerPrimeBytes",
    workers: ["gateway"],
    type: "int",
    default: "24384",
    min: 0,
    max: 16777216,
    source:
      "CLIENT_QUEUE_BYTES (workers/gateway/src/client.ts): the server's 64 steps (CLIENT_FRAMES) of the largest token event of any generation " +
      "API (381 bytes, Chat), 64 x 381 = 24,384 bytes. Before a non-streaming answer starts to go out these bytes wait where the client's " +
      "queue waits after, and the two never exist at once. Maximum: BODY_PARSE_MAX_BYTES (cross check), the most of one document the gateway " +
      "holds whole (m0/memory.md); the row's own maximum is that var's. 0 sends from the first byte that may go.",
    doc:
      "A non-streaming answer is held until more than this many of its bytes may go out, or until it ends. Until then it behaves as before: " +
      "an answer that fails, or a 2xx error body, gets the JSON error with its status, and a whole answer is sent with Content-Length. Past " +
      "it the response starts (200, no Content-Length): the rest follows as it arrives, the closing brace last, after the checks and the " +
      "charge; a later failure ends the body without it (not charged), and a later retry is impossible.",
  },
  {
    name: "USAGE_MISSING",
    key: "usageMissing",
    workers: ["gateway"],
    type: "enum",
    values: USAGE_MISSING_RULES,
    default: "free",
    source:
      "The owner's decision of 2026-10-16 and release 2's GRAY_USAGE_MISSING (default free; some relays bill such turns at $0): an " +
      "answer without usage is delivered and charged nothing. release 2's third value, estimate, is not ported.",
    doc:
      "What becomes of an answer whose provider did not report its usage (no usage object, or one without a counter Gray bills on): free delivers " +
      "it as it came, charges nothing, repeats nothing and pays its supplier nothing (the owner's decision of 2026-10-16); refuse fails the attempt " +
      "with upstream_usage_missing, uncharged (docs/api-errors.md)",
  },
  {
    name: "OUTPUT_OVERRUN",
    key: "outputOverrun",
    workers: ["gateway"],
    type: "enum",
    values: OUTPUT_OVERRUN_RULES,
    default: "charge_limit",
    source:
      "R2-P0-01 (2026-12-11) & OD-199 (2026-12-15): an endpoint's declared output allowance let its own usage report bill past the client's max_tokens, " +
      "up to max_tokens + 65,536 (one charged answer: 65,000 output tokens for max_tokens 64). The billing bound is now the client's cap alone; " +
      "reports above (max_tokens + output_overhead_tokens) x candidates are always refused, while overruns within the route's declared allowance default to charge_limit.",
    doc:
      "What becomes of an answer whose provider reports more output than the request's max_tokens (times its candidates) while staying within the route's " +
      "declared output allowance hard guard ((max_tokens + output_overhead_tokens) x candidates): charge_limit (default) delivers it and charges its output at the cap " +
      "(recording cappedFrom in settlement evidence, with the supplier paid for the same); refuse fails the attempt with upstream_usage_exceeds_limit, uncharged. " +
      "Reports above the hard guard are always refused with upstream_usage_exceeds_limit, uncharged.",
  },
  {
    name: "TRANSLATION_FALLBACK",
    key: "translationFallback",
    workers: ["gateway"],
    type: "enum",
    values: TRANSLATION_FALLBACKS,
    default: "off",
    refusal: TRANSLATION_FALLBACK_RULE,
    source:
      "Release 4's GRAY_TRANSLATION_FALLBACK (crates/gray-gateway/src/translation/mod.rs `Fallback::from_env`): decision (b) of 2026-10-23, " +
      "after a relay answered buffered Responses requests with HTTP 500 while its Chat route served (final-design.md " +
      "B12). Off by default since the owner's decision of 2026-11-17: a translated answer is not the provider's answer, and a translation's " +
      "errors would be silent. Unset and empty mean off, as on the server; any other value is refused at start.",
    doc:
      "The implied Responses fallback, off by default: `open_ai_responses` translates a Responses request of a model some endpoint maps on " +
      "Responses, which no live native Responses route can take because of what its verification proved, to a live Chat, Messages or Gemini " +
      "route of the same model (in that order, the first that serves it; an operator translation rule for the model replaces the list). " +
      "`off` leaves it off: such a request gets the answer it gets without a translation. An operator translation rule applies either way. " +
      "A request admitted before a change keeps its plan.",
  },
  {
    name: "IMAGE_USAGE_UNSPLIT",
    key: "imageUsageUnsplit",
    workers: ["gateway"],
    type: "enum",
    values: IMAGE_USAGE_UNSPLIT_POLICIES,
    default: "image_price",
    source:
      "Release 4's GRAY_IMAGE_USAGE_UNSPLIT (crates/gray-gateway/src/config/requests.rs `ImageUsageUnsplit::DEFAULT`), whose default " +
      "image_price is the owner's decision of 2026-10-20: a relay charges for the image whether its usage counts it apart or not (a Gemini " +
      "image relay can return output tokens without candidatesTokensDetails, which would otherwise bill as text at $0, " +
      "docs/supplier-accounting.md). free is the operator's alternative.",
    doc:
      "What becomes of a Gemini answer with a generated image on a route priced by image output tokens whose usage does not count the image tokens " +
      "apart (no IMAGE entry in candidatesTokensDetails): image_price bills the visible output (candidatesTokenCount; thoughts stay text output) at " +
      "the image output price (the owner's decision of 2026-10-20); free delivers it at $0 and pays its supplier nothing; either way with the alert " +
      "image_usage_unsplit (docs/supplier-accounting.md)",
  },
  {
    name: "REQUEST_BODY_MS",
    key: "requestBodyMs",
    workers: ["gateway"],
    type: "int",
    default: "600000",
    min: 1000,
    max: 600000,
    source:
      "GRAY_REQUEST_BODY_SECONDS, default 600 (config/mod.rs:174-179): Claude Code's request timeout API_TIMEOUT_MS of 600,000 ms, the longest " +
      "of the documented agent clients, after which the client has given up.",
    doc: "How long a request body may take to arrive; past it the request ends with 408 request_body_timeout.",
  },
  {
    name: "UPSTREAM_HEADER_MS",
    key: "upstreamHeaderMs",
    workers: ["gateway"],
    type: "int",
    default: "600000",
    min: 1000,
    max: 3600000,
    source:
      "GRAY_UPSTREAM_HEADER_SECONDS, default 600 (config/mod.rs:124-134). Maximum: the longest stream, STREAM_TOTAL_SECONDS at its maximum.",
    doc:
      "How long a streamed request waits, from admission and across its attempts, for an upstream to answer with response headers. A buffered " +
      "request waits until NON_STREAM_TOTAL_MS instead, since a buffered answer sends its headers only when complete.",
  },
  {
    name: "UPSTREAM_SILENCE_MS",
    key: "upstreamSilenceMs",
    workers: ["gateway"],
    type: "int",
    default: "600000",
    min: 1000,
    max: 3600000,
    source: "GRAY_UPSTREAM_SILENCE_SECONDS, default 600 (config/mod.rs:135-138). Maximum: STREAM_TOTAL_SECONDS at its maximum.",
    doc:
      "The longest gap between two reads of an upstream body once the upstream answered. An upstream behind a Cloudflare zone is cut " +
      "sooner by that zone's Proxy Read Timeout, 125 s without a byte by default (docs/edge-load-balancing.md proxy-1, proxy-5): the " +
      "stream then ends with upstream_stream_interrupted, free, and the release says how long the upstream had been silent (staging " +
      "2026-10-18: a supplier's 220 s stall was cut at 124 s). Whether to end such a stream sooner is open (docs/limits.md, #31).",
  },
  {
    name: "NON_STREAM_TOTAL_MS",
    key: "nonStreamTotalMs",
    workers: ["gateway"],
    type: "int",
    default: "1740000",
    min: 1000,
    max: 1740000,
    source:
      "GRAY_NON_STREAM_TOTAL_SECONDS, default 1740 (config/mod.rs:142-148): a minute under the edge's longest read timeout of 1800 s, so a client " +
      "gets Gray's own error rather than the edge's. Not raised above it for the same reason.",
    doc: "The longest a buffered request may run, from the end of its body, admission included.",
  },
  {
    name: "STREAM_HEADERS_MS",
    key: "streamHeadersMs",
    workers: ["gateway"],
    type: "int",
    default: "30000",
    min: 100,
    max: 120000,
    source:
      "GRAY_STREAM_HEADERS_SECONDS, default 30 (config/mod.rs:149-151). Maximum: under the edge's default read timeout of 125 s for a silent " +
      "origin (crates/gray-gateway/src/inference.rs sse_reply).",
    doc: "A streamed response sends its headers when an upstream answers, or this long after admission if none has yet.",
  },
  {
    name: "LANE_SCHEDULER_PICK_MS",
    key: "laneSchedulerPickMs",
    workers: ["gateway"],
    type: "int",
    default: "2500",
    min: 100,
    max: 30000,
    source:
      "D109': the confidential lane's pick budget, initially @gray/relay-connector's DEFAULT_SCHEDULER_TIMINGS.pickTimeoutMs = 1500 " +
      "(staging 2026-10-22, 48 picks, max 987 ms), raised to 2500 ms after 7-day unsampled staging lane-bridge measurements " +
      "(2026-11-23..30, 116 scheduler.forward calls: p50 77 ms, p90 317 ms, p99 918 ms, max 1,136 ms, 1 canceled): >= 2x p99 plus " +
      "round-trip margin. Minimum matches ACCOUNT_ADMIT_ATTEMPT_MS (100 ms); maximum is STREAM_HEADERS_MS's default (30000 ms).",
    doc:
      "How long the lane (the gateway in the TEE) waits for one scheduler pick, through the lane bridge to the relay's scheduler (default " +
      "2500 ms). Each forward carries what is left of it when the TEE sends as budget_ms, and the bridge's deadline for that forward is " +
      "that remainder. Read by the lane only.",
  },
  {
    name: "LANE_ROUTE_WARM_MS",
    key: "laneRouteWarmMs",
    workers: ["gateway"],
    type: "int",
    default: "10000",
    min: 1000,
    max: 60000,
    source:
      "docs/request-path-availability.md M13, sized from staging 2026-10-30 (1.1, C9): a new endpoint's root answered its first report " +
      "4,583 ms after it was asked (wall time, 10 ms of CPU; idle 7 min 23 s since its configure), and a shard that had never served " +
      "started 0.5-1.03 s after the bridge's call. 10 s is about twice their sum. It bounds background work only, never a request. The " +
      "minimum is ENDPOINT_ROOT_CALL_TIMEOUT_MS's default (one root call); the maximum a minute, past which a root that has not answered " +
      "is a stall (C6), not a cold start.",
    doc:
      "How long the lane (the gateway in the TEE) keeps asking a route's endpoint shard in its region to hold its standing permit when " +
      "the route goes live (its boot, a new route, a relay's credentials) or its last warm is half a standing return old: one bridge " +
      "endpoint.warm call per root-call timeout until the shard holds a permit. Read by the lane only.",
  },
  {
    name: "LANE_BRIDGE_ANSWER_MARGIN_MS",
    key: "laneBridgeAnswerMarginMs",
    workers: ["gateway"],
    type: "int",
    default: String(LANE_BRIDGE_ANSWER_MARGIN_DEFAULT_MS),
    min: 0,
    max: 6000,
    source:
      "docs/request-path-availability.md M14, raised from 250 ms to 500 ms after 7-day unsampled lane-bridge measurements (2026-11-23..30; " +
      "account.admit p99 543 ms prod / 910 ms staging, one staging slow spell at 2-3x the medians): gives the bridge response and return trip twice " +
      "the earlier margin so shard `unavailable` answers reach the entry before its attempt timer. Maximum: ACCOUNT_ADMIT_ATTEMPT_MS's " +
      "maximum; it must also stay below ACCOUNT_ADMIT_ATTEMPT_MS (a check).",
    doc:
      "How much of an admission attempt's wait the lane keeps for the way back from the bridge: it tells the bridge the attempt's wait " +
      "less this margin (`wait_ms`), the bridge takes off its own time before it calls the account shard, and the shard answers by what " +
      "is left (ANSWER_MARGIN_MS before it), so its answer, `unavailable` included, reaches the lane before the lane's own timer. Read by " +
      "the lane only.",
  },
  {
    name: "LANE_STACK_POLL_MS",
    key: "laneStackPollMs",
    workers: ["gateway"],
    type: "int",
    default: "5000",
    min: 1000,
    max: 60000,
    source:
      "S21.2: a relay stack's container polls the entry's GET /v1/relay/config/version every 5 s, and the entry's refreshes ride on those " +
      "polls (workerd runs nothing between requests), so a shorter interval tells the relay nothing sooner. Maximum: " +
      "LANE_STACK_PROXY_CHECK_EXPIRY_MS's default (120 s) less egress's 60 s cap on a proxied connect (proxyConnectCap, " +
      "deploy/tee/egress/server.go): a proxy check picked up one interval after it was queued still answers before it expires. Minimum: " +
      "one bridge round (stack.config, snapshot.current, stack.proxy_checks) per second per VM at most [estimated].",
    doc:
      "How often a relay-stack lane asks the bridge for its relay's configuration (stack.config with the version it has) and for pending " +
      "proxy checks (stack.proxy_checks), and how often it pushes an unchanged account table to egress again; also the timeout of one " +
      "push. At most once per interval, on the relay's polls, intake and client requests. Read by the lane in the relay-stack layout only.",
  },
  {
    name: "LANE_ENTRY_ROLE_POLL_MS",
    key: "laneEntryRolePollMs",
    workers: ["gateway"],
    type: "int",
    default: "5000",
    min: 1000,
    max: 60000,
    source:
      "docs/design/entry-replicas.md ER9 as the entry replicas' operating spec of 2026-11-17 revised it: the release tool sets a " +
      "replica draining, disables its load-balancer endpoint and waits at least 60 s (PROVISION_DRAIN_MIN_MS) before it reads " +
      "the replica's in-flight count, so a role read every 5 s (LANE_STACK_POLL_MS's default, the stack VMs' role poll) is " +
      "seen well inside that wait. The maximum is that wait itself; the minimum is one bridge call per second per replica at " +
      "most [estimated].",
    doc:
      "How often an entry replica (a lane entry with a replica index, LANE_REPLICA) asks the bridge for its role (entry.role): " +
      "serving, or draining while the release tool takes it out for an update. At most once per interval, behind the " +
      "requests the replica serves (workerd runs nothing between requests); an answer it cannot read keeps the role it last " +
      "read. Read by the lane in the entry layout with a replica index only.",
  },
  {
    name: "LANE_FORM_MAX_BYTES",
    key: "laneFormMaxBytes",
    workers: ["gateway"],
    type: "int",
    default: "67108864",
    min: 1048576,
    max: 67108864,
    source:
      "docs/design/video-protocol-v2.5.md and docs/design/standard-media-at-entry.md section 2.3 and D4: 64 MiB, aligned " +
      "with egress's maxRouteMaxBodyBytes (64 MiB in deploy/tee/egress/config.go and deploy/tee/app-compose.mjs), " +
      "supporting Video Protocol v2.5 multi-reference uploads (up to 9 images at 20 MiB each, reference videos up to " +
      "50 MiB, and reference audio up to 20 MiB) within Cloudflare Workers' 100 MiB Free/Pro cap and LANE_FORM_HELD_MAX_BYTES " +
      "(256 MiB, four concurrent 64 MiB forms). Egress's `-route-max-body-bytes` in the entry's compose carries exactly " +
      "this value (deploy/tee/app-compose.mjs holds the two together). Pre-entry-release staging re-measurement required: " +
      "form-bound, 64 MiB, 4 concurrent, lane and egress against the 512 MiB limit.",
    doc:
      "The largest multipart form the confidential entry reads for the standard APIs it serves itself (image edits, " +
      "transcriptions, translations, videos). The form is held whole in memory, never written to disk; a larger one is " +
      "refused with 413 request_body_limit before anything is sent. Read by the lane in the entry layout.",
  },
  {
    name: "LANE_FORM_HELD_MAX_BYTES",
    key: "laneFormHeldMaxBytes",
    workers: ["gateway"],
    type: "int",
    default: "268435456",
    min: 1048576,
    max: 268435456,
    source:
      "docs/design/standard-media-at-entry.md D4 and section 6.1, measured 2026-11-21 UTC. What one byte of a held form costs: with ten " +
      "24 MiB forms held together (240 MiB) on the build box, the entry's own workerd and egress (deploy/tee/e2e.sh lane, the " +
      "form-bound step, four runs), workerd's resident memory rose by 262 to 318 MiB (at most 1.33 times the forms held) and " +
      "egress's, which reads a route's body whole, by 486 to 515 MiB (at most 2.15 times): at most 3.48 bytes together for each " +
      "byte held, and workerd kept its high-water mark afterwards. What the machine has: staging's entry replicas (tdx.medium, " +
      "3,729 MiB of guest memory) had at least 2,897 MiB available at every sample of the form runs of 2026-11-21. The bound " +
      "keeps half of that free when the sum is full, because the ratio was measured on the build box and not in the CVM, and " +
      "the answers' sum and everything else the three containers hold share the guest: 2,897 / (2 x 3.48) is 416 MiB, and " +
      "256 MiB is the largest power of two under it (ten forms of LANE_FORM_MAX_BYTES at once; 891 MiB at the measured " +
      "ratio). Maximum: the default; a larger sum was not measured. The 64 MiB the forms shared with the answers before " +
      "came from a Workers isolate's 128 MB, which this process does not have.",
    doc:
      "The most bytes of multipart forms the confidential entry's process holds at once, summed over the requests in " +
      "flight: each form counts its stated length from before its first byte is read until its answer commits. A form " +
      "that does not fit now is refused with 429 gateway_capacity (limit_source gateway_memory) before it is read. " +
      "Apart from the answers' sum (ANSWER_HELD_MAX_BYTES). Read by the lane in the entry layout.",
  },
  {
    name: "LANE_ENTRY_READY_BOUND_MS",
    key: "laneEntryReadyBoundMs",
    workers: ["gateway"],
    type: "int",
    default: "180000",
    min: 30000,
    max: 900000,
    source:
      "docs/design/entry-replicas.md §13 (readiness), from release S, staging's first rolling release (2026-11-17, §10.3): a " +
      "replica's new boot answered its first 200 51 s and 76 s before the release tool's gate passed (stack VMs' sessions " +
      "pinned and routes warmed), so 180 s is over twice the slowest. A VM that is down, or a console the boot cannot read, " +
      "keeps a replica out of the load balancer for this long at most. The maximum is the drain's bound " +
      "(PROVISION_DRAIN_MAX_MS, 15 min); the minimum is under the faster of the two measured boots.",
    doc:
      "How long after its boot an entry's GET /readyz answers 200 even when a route has not warmed or a stack relay holds no " +
      "pinned session (fail open): a VM that is down, or a console that cannot be read, must never keep every replica out " +
      "of the load balancer. A replica told to stop is never ready. Read by the lane in the entry layout.",
  },
  {
    name: "LANE_STACK_REPORT_MIN_MS",
    key: "laneStackReportMinMs",
    workers: ["gateway"],
    type: "int",
    default: "15000",
    min: 1000,
    max: 60000,
    source:
      "S42 (docs/confidential-lane-supply-implementation.md section 9a): 15 s is the fastest refresh of the panel that reads the report, " +
      "sub2api's ops dashboard. The minimum is LANE_STACK_POLL_MS's minimum, the lane's refresh step that builds the report; the maximum is " +
      "LANE_STACK_REPORT_HEARTBEAT_MS's default, by which a report is sent changed or not [estimated].",
    doc:
      "The shortest interval between two stack.report calls of a relay-stack lane that carry a change of its VM's state (accounts served, " +
      "paused or excluded, sealed credentials, cooling, windows). Read by the lane in the relay-stack layout only.",
  },
  {
    name: "LANE_STACK_REPORT_HEARTBEAT_MS",
    key: "laneStackReportHeartbeatMs",
    workers: ["gateway"],
    type: "int",
    default: "60000",
    min: 15000,
    max: 180000,
    source:
      "S42: the panel's \"as of\" names the report's age; a report a minute old at most, whether anything changed. The minimum is " +
      "LANE_STACK_REPORT_MIN_MS's default; the maximum is the age past which the panel says \"as of\" (3 min, S46), so a lane at its maximum " +
      "still keeps a quiet relay's panel current [estimated].",
    doc:
      "How often a relay-stack lane sends stack.report when nothing changed. Read by the lane in the relay-stack layout only.",
  },
  {
    name: "PEER_PROBE_MS",
    key: "peerProbeMs",
    workers: ["gateway"],
    type: "int",
    default: "15000",
    min: 1000,
    max: 60000,
    source:
      "docs/confidential-lane-stack-routing.md sections 4.3 and 4.4 (PR 5): a pinned peer's /healthz every 15 s finds a reboot (a new " +
      "SPKI, peer_pin_mismatch) before a request does. Egress keeps an idle peer connection 3 s (-peer-idle-timeout, under workerd's 5 s), " +
      "so 15 s keeps none warm; keeping one warm needs a probe under 3 s per peer to save a new connection's cost (X1, " +
      "deploy/tee/probe/routing-measure/README.md, 2026-10-31: a new connection p50 89 ms, p99 130 ms in region), which X1 on staging " +
      "decides. The minimum, 1 s, allows that (a warm probe took about 5 ms, X1); the maximum is PEER_DOWN_MAX_MS's default, a minute: a " +
      "reboot the probe has not seen yet waits no longer than a down peer's longest rest [estimated].",
    doc:
      "How often an entry asks each pinned stack VM's /healthz through the peer hop, which finds a reboot (a new TLS key) before a " +
      "request does. Read by the lane (an entry with LANE_PEERS on) only.",
  },
  {
    name: "PEER_DOWN_MS",
    key: "peerDownMs",
    workers: ["gateway"],
    type: "int",
    default: "1000",
    min: 200,
    max: 10000,
    source:
      "docs/confidential-lane-stack-routing.md section 4.7, row 1: a dial that sent nothing rests the peer 1 s, doubling to " +
      "PEER_DOWN_MAX_MS. The minimum is egress's -peer-connect-timeout minimum, 200 ms (deploy/tee/egress/config.go), above X1's largest " +
      "new connection (165 ms, deploy/tee/probe/routing-measure/README.md): a sooner retry would start before a dial at that bound could " +
      "have ended. The maximum, 10 s, keeps the first rest of a transient fault short [estimated].",
    doc:
      "How long an entry rests a stack VM after ENDPOINT_BREAKER_FAILURE_THRESHOLD dials in a row that sent nothing, the first within " +
      "PEER_DOWN_MAX_MS (one alone only sends its own request to the next route), or after a list, collateral or hello it could not get, " +
      "doubling with each failure up to PEER_DOWN_MAX_MS. Read by the lane (an entry with LANE_PEERS on) only.",
  },
  {
    name: "PEER_DOWN_MAX_MS",
    key: "peerDownMaxMs",
    workers: ["gateway"],
    type: "int",
    default: "60000",
    min: 1000,
    max: 300000,
    source:
      "docs/confidential-lane-stack-routing.md section 4.7, row 1: the backoff doubles from PEER_DOWN_MS up to 60 s. The minimum is " +
      "PEER_DOWN_MS's default, a backoff that does not grow; it is never below PEER_DOWN_MS (a check). The maximum is PEER_RECHECK_MS's " +
      "default (5 min): a peer down for a transient fault never rests longer than a refused one (a check).",
    doc: "The longest rest of a stack VM that keeps failing, PEER_DOWN_MS doubled. Read by the lane (an entry with LANE_PEERS on) only.",
  },
  {
    name: "PEER_RECHECK_MS",
    key: "peerRecheckMs",
    workers: ["gateway"],
    type: "int",
    default: "300000",
    min: 60000,
    max: 1800000,
    source:
      "docs/confidential-lane-stack-routing.md section 5, rows 16 and 17 (PR 5): a refused peer is attested again after 5 min. Each check " +
      "costs the stack VM an attestation (about 1.0 s in the VM, X5, deploy/tee/probe/routing-measure/README.md) and the entry a " +
      "verification; the minimum keeps that to one per peer per minute [estimated]. The maximum is LISTS_REFRESH_MS (30 min, " +
      "workers/gateway/src/lane/peer.ts: a list is read again every 30 min), so a peer refused on a list that has changed since is checked " +
      "against the new one by then.",
    doc:
      "How long after an entry refused a stack VM (its report did not verify, or it refused the entry's hello) the entry attests it " +
      "again. Read by the lane (an entry with LANE_PEERS on) only.",
  },
  {
    name: "PEER_RENEW_MS",
    key: "peerRenewMs",
    workers: ["gateway"],
    type: "int",
    default: "300000",
    min: 60000,
    max: 900000,
    source:
      "docs/confidential-lane-stack-routing.md section 4.3 (PR 5): a pin or a hello is renewed 5 min before it lapses (at most an hour " +
      "after it was made, PEER_PIN_MAX_MS), so a busy peer never lapses under its traffic. A renewal is at most four background calls " +
      "(the attestation, the pin push, the challenge, the hello), each bounded by PEER_CALL_MS, so it is at least four of them (a check); " +
      "the minimum, a minute, is four calls at PEER_CALL_MS's default. The maximum, 15 min, a quarter of the pin's hour, leaves a pin " +
      "45 min between renewals [estimated].",
    doc:
      "How long before a stack VM's pin or hello lapses the entry renews it, in the background, while the old one keeps serving. Read " +
      "by the lane (an entry with LANE_PEERS on) only.",
  },
  {
    name: "PEER_CALL_MS",
    key: "peerCallMs",
    workers: ["gateway"],
    type: "int",
    default: "15000",
    min: 2000,
    max: 60000,
    source:
      "PR 5 (workers/gateway/src/lane/peer-client.ts): one background call of the entry's peer registry (the attestation route, the " +
      "challenge, the hello, a probe, a pin push). The attestation route took at most 1,075 ms in the VM and 1,499 ms to its last byte on " +
      "a warm connection (X5, deploy/tee/probe/routing-measure/README.md), and a new connection adds at most 165 ms (X1). The default is " +
      "the lane's bound on a bridge background call (BACKGROUND_CALL_MS, 15 s, workers/gateway/src/lane/remote/background.ts). The " +
      "minimum, 2 s, is above the slowest attestation measured with a new connection; the maximum, a minute: a call not answered by then " +
      "is a stall, and the peer rests for its backoff [estimated].",
    doc:
      "The bound of one background call an entry makes to a stack VM through egress (attestation, challenge, hello, probe) or to egress " +
      "(the pin table). Read by the lane (an entry with LANE_PEERS on) only.",
  },
  {
    name: "PEER_FOLLOW_UP_MS",
    key: "peerFollowUpMs",
    workers: ["gateway"],
    type: "int",
    default: "2000",
    min: 500,
    max: 30000,
    source:
      "docs/confidential-lane-stack-routing.md section 4.7 (PR 5): the follow-up is a new connection (X1, " +
      "deploy/tee/probe/routing-measure/README.md: p99 130 ms in region, 165 ms at most) and an answer from the stack VM's memory, with " +
      "room for a loaded VM, and never more than the request's pre phase has left. The minimum is egress's -peer-connect-timeout default, " +
      "500 ms (deploy/tee/egress/config.go), which the follow-up's new connection may take; the maximum is REQUEST_PRE_BUDGET_MS's " +
      "maximum, past which the pre phase's own bound cuts it first.",
    doc:
      "The longest an entry asks a stack VM what became of an attempt the peer hop left unknown (GET /v1/peer/attempts/<rid>), within " +
      "what the request's pre phase has left. Read by the lane (an entry with LANE_PEERS on) only.",
  },
  {
    name: "LANE_POLICY_FUEL_PER_MS",
    key: "lanePolicyFuelPerMs",
    workers: ["gateway"],
    type: "int",
    default: "188401",
    min: 1,
    max: 1000000,
    source:
      "F2 D128' measurement, 2026-10-22: workers/packages/relay-policy/bench/policy-step.ts on an AMD Ryzen 9 9950X3D " +
      "(idle; workerd 1.20261006.1, the version the lane image runs; 50 timed runs per cell). " +
      "The benchmark runs the lane's real sandbox on modules that spend their whole fuel " +
      "budget, in three shapes (a branch loop, a loop over the input, a loop of calls) at 1 KiB to 4 MiB, and takes the smallest " +
      "fuel / (p99 - LANE_POLICY_OVERHEAD_MS), rounded down: 188,401 fuel per ms in workerd, set by the branch loop (burn-branch), the " +
      "slowest shape. That worst shape, not a scan, is what bounds a module that spends its whole budget: a full scan runs about " +
      "686,000 fuel per ms (17,841,890 fuel in 26.0 ms, workerd on an Apple M3 Ultra, relay-policy IMPLEMENTATION_NOTES §7), so " +
      "dividing by the scan rate would let a branch-heavy module outlast its step. Node on the same box measured 199,430 (not used: " +
      "the lane runs workerd). The lane also measures all three shapes at boot on its own CPU (which one is slowest depends on the " +
      "CPU) with a derivation that can only read slow, and uses the slower of the two " +
      "(workers/gateway/src/lane/calibration.ts), so this value is a ceiling on speed. Minimum 1: a fuel count is an integer. " +
      "Maximum: @gray/relay-policy's fuelBase, 1,000,000, at which the whole fixed budget would run in 1 ms.",
    doc:
      "The confidential lane's policy sandbox throughput, in wasmi fuel per millisecond, on the slowest module shape. The lane's " +
      "policy step waits ceil(fuel / LANE_POLICY_FUEL_PER_MS) + LANE_POLICY_OVERHEAD_MS for a request, at most LANE_POLICY_STEP_MS " +
      "(or the cap the boot raises it to when its calibration would make LANE_POLICY_STEP_MS bind, F2 D130), " +
      "where fuel is the sandbox's budget for that request's input (a function of its size), so the wait depends only on the input's " +
      "size. A run observed past it is policy_unavailable. The lane lowers it at boot when its own calibration is slower. Read by " +
      "the lane only.",
  },
  {
    name: "LANE_POLICY_OVERHEAD_MS",
    key: "lanePolicyOverheadMs",
    workers: ["gateway"],
    type: "int",
    default: "3",
    min: 0,
    max: 60000,
    source:
      "F2 D128' measurement, 2026-10-22, the same run as LANE_POLICY_FUEL_PER_MS (AMD Ryzen 9 9950X3D; workerd " +
      "1.20261006.1; 50 runs per cell): the largest p99 of a module that answers at once (allow), " +
      "over every input size from 1 KiB to 4 MiB, rounded up: 3 ms in workerd (Node on the same box: 2). The benchmark as committed " +
      "with D128 (21a4127e9) ended each workerd sample with a setTimeout(0) (it assumed workerd's clock stood still during a run), so " +
      "that timer's latency is inside this number and it errs long. The lane takes the larger of this and its own boot calibration " +
      "(workers/gateway/src/lane/calibration.ts). Maximum: LANE_POLICY_STEP_MS's own maximum, 60,000 " +
      "(workers/gateway/src/lane/entry.ts laneTiming).",
    doc:
      "The fixed cost around one policy run on the lane, in ms: building the module's input, a fresh instance, reading its answer. It " +
      "is added to every request's policy step wait (see LANE_POLICY_FUEL_PER_MS); the lane raises it at boot when its own " +
      "calibration is larger. Read by the lane only.",
  },
  {
    name: "STREAM_KEEPALIVE_MS",
    key: "streamKeepAliveMs",
    workers: ["gateway"],
    type: "int",
    default: "15000",
    min: 100,
    max: 120000,
    source:
      "GRAY_STREAM_KEEPALIVE_SECONDS, default 15 (config/mod.rs:153-155). Maximum: under the edge's default read timeout of 125 s (inference.rs " +
      "sse_reply), and Claude Code's event-level idle watchdog of 300 s.",
    doc:
      "A streamed response that has written nothing for this long writes a keep-alive between whole frames: a comment, or Anthropic's own ping " +
      "event for an Anthropic client.",
  },
  {
    name: "STREAM_CLIENT_STALL_MS",
    key: "streamClientStallMs",
    workers: ["gateway"],
    type: "int",
    default: "60000",
    min: 1000,
    max: 600000,
    source:
      "GRAY_STREAM_CLIENT_STALL_SECONDS, default 60 (config/mod.rs:163-167). Maximum: REQUEST_BODY_MS's maximum, the longest an agent client " +
      "waits on a request before giving up.",
    doc:
      "How long a stream, or a non-streaming answer that has started to go out, waits for a client that takes nothing from a full buffer. " +
      "Then it is treated as a client that left: a stream ends with the client_read_timeout error event, a non-streaming body is cut off, " +
      "the upstream is cancelled and nothing is charged (docs/cloudflare-native.md 5.6).",
  },
  {
    name: "CONFIG_VERSION_CHECK_MS",
    key: "configVersionCheckMs",
    workers: ["gateway"],
    type: "int",
    default: "2000",
    min: 250,
    max: 60000,
    source:
      "The server refreshes its key and route snapshot every 2 s (crates/gray-gateway/src/background.rs:67); docs/cloudflare-native.md 2.6 and " +
      "4.1 keep that interval for the isolate's version check. Maximum: the alert age's default (CONFIG_ALERT_AGE_MS, 60 s): a copy confirmed " +
      "less often would cross the alert age between checks while its source is well.",
    doc: "How often an isolate asks its snapshot source for the current version of the key and route snapshot (at most once per interval).",
  },
  {
    name: "CONFIG_MAX_AGE_MS",
    key: "configMaxAgeMs",
    // gray-jobs' ConfigDO lists no public catalog past it, as the server's lists none once its snapshot expired (`public_catalog`).
    workers: ["gateway", "console", "jobs"],
    type: "int",
    default: "21600000",
    min: 2000,
    max: 21600000,
    source:
      "owner, 2026-10-18: \"a few hours\" (while PostgreSQL or Hyperdrive is down, the gateway keeps serving from the last snapshot for hours and " +
      "alerts; docs/cloudflare-native/database.md section 8 item 14). 6 hours, which is also the maximum: a longer grace is the owner's " +
      "call. It replaces the server's REFRESH_TTL of 60 s (crates/gray-gateway/src/inference.rs:120), the refusal age until then and " +
      "now the alert age (CONFIG_ALERT_AGE_MS). Minimum: the server's 2 s refresh (crates/gray-gateway/src/background.rs:67).",
    doc:
      "How long an isolate serves from a snapshot whose writer (gray-jobs' ConfigDO) has not completed a rebuild from PostgreSQL. Past it " +
      "requests answer 503 auth_snapshot_expired. Before it, keys, routes and prices are those of the last rebuild: a key, an offer or a " +
      "price changed in the database meanwhile waits for it; revocations and balances are decided by the account shards and roots, not by " +
      "the snapshot, and take effect as before. The console reads the same value to report, in the operations investigation's route " +
      "health, when the current snapshot expires: set it alike on both.",
  },
  {
    name: "CONFIG_ALERT_AGE_MS",
    key: "configAlertAgeMs",
    workers: ["gateway", "jobs"],
    type: "int",
    default: "60000",
    min: 2000,
    max: 21600000,
    source:
      "REFRESH_TTL of 60 s (crates/gray-gateway/src/inference.rs:120): the age past which the server refuses every request with " +
      "auth_snapshot_expired, and this gateway did until the owner's decision of 2026-10-18 to serve for hours and alert (CONFIG_MAX_AGE_MS). " +
      "Minimum: the server's 2 s refresh (crates/gray-gateway/src/background.rs:67). Maximum: CONFIG_MAX_AGE_MS's maximum; a cross check " +
      "keeps it at most CONFIG_MAX_AGE_MS, since an alert past the refusal would never be raised while serving. gray-jobs reads the same " +
      "value, so its writer says the outage at the age the isolates do; set it to the gateway's.",
    doc:
      "Snapshot freshness age (60 s default) past which a gateway read marks the copy `stale` (so keyed reads confirm against the account " +
      "root) and isolates stop trusting an unrefreshed ranking base. Left untouched when `snapshot_stale` paging moved to " +
      "CONFIG_STALE_PAGE_AGE_MS (2026-12-22).",
  },
  {
    name: "CONFIG_STALE_PAGE_AGE_MS",
    key: "configStalePageAgeMs",
    workers: ["gateway", "jobs"],
    type: "int",
    default: "180000",
    min: 2000,
    max: 21600000,
    source:
      "2026-12-22 snapshot_stale incident (a single 66.9 s ConfigDO rebuild on a dead Hyperdrive connection paged while copies stayed well " +
      "within CONFIG_MAX_AGE_MS): paging moves to 180 s via this dedicated setting while CONFIG_ALERT_AGE_MS stays 60 s for `stale` read " +
      "signaling, ranking base freshness and lane-bridge. Minimum: CONFIG_ALERT_AGE_MS's minimum (2 s); maximum: CONFIG_MAX_AGE_MS's maximum " +
      "(6 h). Cross checks keep CONFIG_ALERT_AGE_MS <= CONFIG_STALE_PAGE_AGE_MS <= CONFIG_MAX_AGE_MS.",
    doc:
      "Snapshot age past which a gateway isolate that still serves, or gray-jobs ConfigDO while rebuilds fail, raises the `snapshot_stale` " +
      "page alert (`level: alert`, Workers Logs) once per outage under `snapshot_stale:<refreshedAt>`. Resolved by ConfigDO when a rebuild " +
      "ends the outage or slow-rebuild gap, and by any isolate that paged once it holds a newer copy.",
  },
  {
    name: "ALERT_GROUP_MS",
    key: "alertGroupMs",
    workers: ["gateway", "jobs", "alerts"],
    type: "int",
    default: "3600000",
    min: 60000,
    max: 86400000,
    source:
      "The reconciliation's period, RECONCILE_INTERVAL_MS (1 hour, docs/cloudflare-native.md 5.3): an alert that comes with requests (an " +
      "Idempotency-Key admitted degraded because its home shard failed, a duplicate charge refunded) says the same thing for as long as it " +
      "lasts, and the hourly reconciliation counts what is still open (refund_credit_pending, open mismatches), so a page an hour per sick " +
      "shard or per workspace is enough. Minimum: CONFIG_ALERT_AGE_MS's default (60 s), the shortest wait before any alert here. Maximum: " +
      "a day, SEAL_MAX_AGE_MS (the longest a charge waits for its hourly entry).",
    doc:
      "How long the alerts that come with requests group under one `alert_key` (docs/cloudflare-native/jobs.md section 1.4): the gateway's " +
      "`admission_degraded`, keyed by the home shard that failed, said at level alert by each isolate at its first degraded admission and " +
      "again at the first one half this long after its last alert, at warn for every other request; gray-jobs' `projection_mismatch` for a " +
      "duplicate charge it refunded, keyed by the workspace and the period of the repeat's request_at. Set it alike in the gateway, the jobs " +
      "and gray-alerts. gray-alerts closes a key no authoritative resolve line closes (an alert line without `alert_key`, a cause without " +
      "`resolvedBy` in its catalog such as these two, an invocation outcome, its own `alert_delivery_failed`) once this long passes " +
      "without an alert line of it, and sends its resolve; each of its isolates hands such a key to its object at most once per half this " +
      "long, counting the lines between (workers/alerts/src/forwarding.ts).",
  },
  {
    name: "PLATFORM_FEE_BPS",
    key: "platformFeeBps",
    // gray-jobs' ConfigDO prices the public catalog with it, as the server's catalog reads its own (inference.rs `refresh_catalog`).
    workers: ["gateway", "console", "jobs"],
    type: "int",
    default: "500",
    min: 0,
    max: 10000,
    source:
      "GRAY_PLATFORM_FEE_BPS, default DEFAULT_PLATFORM_FEE_BPS = 500 (crates/gray-gateway/src/config/mod.rs:23, :394-403); the maximum is " +
      "gray-ledger's MAX_PLATFORM_FEE_BPS (10,000), which @gray/holds customerRate enforces.",
    doc: "Gray's fee on a supplier's quoted price, in basis points: the customer rate is the quote times (1 + fee), rounded up (customerRate). The console's " +
      "/api/v1/config states it.",
  },
  {
    name: "GATEWAY_FALLBACK_REGION",
    key: "gatewayFallbackRegion",
    // The console names a new workspace's home region with the same rule (`requestRegion`), so it reads the same fallback.
    workers: ["gateway", "console"],
    type: "enum",
    values: LOCATION_HINTS,
    default: "wnam",
    source:
      "DEFAULT_HOME_REGION (region.ts, wnam: the database's region, workers/credit/wrangler.api.jsonc ACCOUNT_LOCATION_HINT): a request whose " +
      "location Cloudflare does not state (request.cf without a continent, as in local development) is served where the database is.",
    doc:
      "The region (Durable Object location hint) of a request whose continent is unknown. Otherwise the region comes from request.cf " +
      "(`requestRegion`, this package's `region.ts`). The console names a new workspace's home region by the same rule.",
  },
  {
    name: "CONSOLE_ORIGIN",
    key: "consoleOrigin",
    workers: ["gateway"],
    type: "text",
    default: "",
    textCheck: consoleOriginsProblem,
    source:
      "docs/two-region-launch.md section 3 (settled 2026-10-15): the console stays on the apex and the model API has its own host, so the " +
      "console's Media Playground, which calls the model API as an application would, calls another origin. The console's ORIGIN (or up to " +
      "8 comma-separated origins during a domain move); empty where both are one origin (the server, local development).",
    doc:
      "The console's origin (https://gray.ai) or a comma-separated list of up to 8 origins whose pages may call the model API from " +
      "a browser: the gateway answers their CORS preflights and echoes the matched origin (workers/gateway/src/cors.ts). No credentials ride " +
      "on such a call (the page sends an API key it created, never a cookie). The gateway's errors link to the first console origin listed " +
      "(`public_errors::Origins`). Empty: no cross-origin call is allowed, and the errors link to the request's own origin, as one origin for both.",
  },
  {
    name: "LANE_ENTRY_PUBLIC_KEYS",
    key: "laneEntryPublicKeys",
    workers: ["gateway"],
    type: "text",
    default: "",
    textCheck: keyListProblem,
    source:
      "docs/design/one-address.md: the confidential entry forwards every path it does not serve to this Worker, marked with a signature by its " +
      "bridge key (@gray/lane-wire forward-mark.ts). The entries' bridge public keys: production's values file laneBridgePublicKeys (lane-1), " +
      "staging's lane-1 key its keys tool derives. Never a per-provider VM's key.",
    doc:
      "keyId:<64 lowercase hex>[,...]: the Ed25519 public keys of the confidential entries' bridge keys. A request whose x-gray-entry-forward " +
      "mark one of them signed is taken as forwarded by the entry: it records no client address (the entry has none to give) and its " +
      "per-network setup limits count in the entry's window. Empty: no mark is accepted, and every mark is taken off as a client's.",
  },
  {
    name: "ENTRY_FORWARD_KEY_REQUIRE_V2",
    key: "entryForwardKeyRequireV2",
    workers: ["gateway"],
    type: "enum",
    values: ENTRY_FORWARD_KEY_REQUIRE_V2_MODES,
    default: "off",
    source:
      "docs/design/one-address.md (P1-231): two-step retirement of v1 entry forward-marks on GET/HEAD /v1/key so plaintext API keys leave " +
      "the entry-to-API hop. Ships off while existing entry replicas still send v1; enable only after every entry replica emits v2 marks " +
      "binding x-gray-key-sha256 and key_forward_accept shows zero v1 traffic on /v1/key.",
    doc:
      "Whether GET/HEAD /v1/key refuses entry-forwarded requests carrying a verified v1 x-gray-entry-forward mark (502 entry_forward_invalid " +
      "and a rate-limited entry_forward_mark_invalid alert with problem v1_retired). Direct client requests without an entry mark and " +
      "/v1/setup/* routes are unaffected. Default off.",
  },
  {
    name: "LANE_ENTRY_ORIGIN",
    key: "laneEntryOrigin",
    workers: ["gateway"],
    type: "text",
    default: "",
    textCheck: (v) => (v === "" ? null : originProblem(v)),
    source:
      "docs/design/one-address.md: customers use the confidential entry's address for every path, this Worker's stays as the older alias. " +
      "Set by the deploy session once every entry replica accepts this Worker's x-gray-api-forward mark (its compose measures " +
      "LANE_API_FORWARD_PUBLIC_KEY); empty until then.",
    doc:
      "The confidential entry's origin (https://api.gray.ai). Set: a chat request without a verifiable routing preference is " +
      "forwarded there with this Worker's signed mark, a verifiable one is refused naming it, and every answer to a request that did not come " +
      "through the entry carries Deprecation and a successor-version Link naming it. Empty: chat is answered here, as before.",
  },
  {
    name: "CLIENT_CONTENT_ORIGIN",
    key: "clientContentOrigin",
    workers: ["gateway"],
    type: "text",
    default: "",
    textCheck: (v) => (v === "" ? null : originProblem(v)),
    source:
      "The owner's decision of 2026-11-21 (docs/design/one-address.md, \"Model content at the API address\"): Gray's one customer address is " +
      "the confidential entry's, where TLS ends in the VM and request content is not stored, so this Worker stops taking model content " +
      "straight from clients. The deploy session sets it to the environment's entry (<env:laneStackEntryOrigin>), staging first.",
    doc:
      "The confidential entry's origin (https://api.gray.ai), where clients send model requests. Set: every request to a model " +
      "path (chat, Gemini generation, embeddings, rerank, images, audio, video jobs and their polling, System One) that did not come " +
      "through the entry (a verified x-gray-entry-forward mark) is answered 410 served_at_lane naming it, before its body is read, so " +
      "nothing of it is spooled or stored; the console's model checks pass with their signed ticket over the console's service binding, and " +
      "the errors' model listing link names it. /v1/key, the setup routes and the model listings are served as before. Empty: model " +
      "requests are served here, as before.",
  },
  // Endpoint permits and circuits: EndpointRootDO and EndpointShardDO (workers/packages/endpoint,
  // docs/cloudflare-native/endpoint.md). The server values cited are crates/gray-gateway/src/ranking.rs
  // RankingConfig::default and crates/gray-gateway/src/config/mod.rs Timeouts::default.
  {
    name: "ENDPOINT_REPORT_MS",
    key: "endpointReportMs",
    workers: ["gateway"],
    type: "int",
    default: "2000",
    min: 500,
    max: 10000,
    source:
      "Routing state may be 2 s stale everywhere else: the server refreshes its snapshot every 2 s (crates/gray-gateway/src/background.rs:67) and " +
      "docs/cloudflare-native.md section 2.6 checks revocations every 2 s. Minimum: 32 shards reporting every 0.5 s are 64 calls a second, far below " +
      "the ~1,000 a second one object takes (scaling.md section 1). Maximum: a key's outcomes reach its circuit within one interval, a third of the " +
      "30 s cooldown (ranking.rs `cooldown_ms`).",
    doc:
      "How often an active endpoint shard reports its counts, each rank key's outcomes and its lease to the root; and the longest a shard waits " +
      "for a report's answer: one still unanswered counts as failed and is sent again, so a root that stalls holds no alarm and no later " +
      "report (docs/request-path-availability.md M3).",
  },
  {
    name: "ENDPOINT_BREAKER_FAILURE_THRESHOLD",
    key: "endpointBreakerFailureThreshold",
    workers: ["gateway"],
    type: "int",
    default: "3",
    min: 1,
    max: 4096,
    source:
      "The server's failure_threshold 3 (crates/gray-gateway/src/ranking.rs, RankingConfig::default; `record` opens a key's circuit at it). " +
      "Minimum 1, as the server's EndpointRanker::new refuses 0. Maximum: 4,096 failures in a row fill the most samples the server lets a key " +
      "keep (its EndpointRanker::new bound on max_samples_per_endpoint), and the failure-rate rule opens the circuit first.",
    doc: "First-call supplier failures in a row at one rank key (a route in one mode) that open that key's circuit.",
  },
  {
    name: "ENDPOINT_BREAKER_MIN_SAMPLES",
    key: "endpointBreakerMinSamples",
    workers: ["gateway"],
    type: "int",
    default: "5",
    min: 1,
    max: 128,
    source:
      "The server's minimum_samples 5 (crates/gray-gateway/src/ranking.rs, RankingConfig::default), its failure-rate rule's least count (`record`). " +
      "Maximum: the server's default 128 samples per key (max_samples_per_endpoint); at most ENDPOINT_BREAKER_MAX_SAMPLES (a cross check, as EndpointRanker::new).",
    doc: "The failure-rate rule: at least this many recent first calls at a rank key, of at least half this much half-life weight, before their failure rate can open its circuit.",
  },
  {
    name: "ENDPOINT_BREAKER_FAILURE_RATE_PERCENT",
    key: "endpointBreakerFailureRatePercent",
    workers: ["gateway"],
    type: "int",
    default: "60",
    min: 1,
    max: 100,
    source: "The server's failure_rate_threshold 0.6 (crates/gray-gateway/src/ranking.rs, RankingConfig::default; the rule in `record`).",
    doc: "The failure-rate rule: recent first calls at a rank key failing at least this percentage of their half-life weight open its circuit.",
  },
  {
    name: "ENDPOINT_BREAKER_HALF_LIFE_SECONDS",
    key: "endpointBreakerHalfLifeSeconds",
    workers: ["gateway"],
    type: "int",
    default: "120",
    min: 10,
    max: 600,
    source:
      "The server's half_life_ms 120,000 (crates/gray-gateway/src/ranking.rs, RankingConfig::default). Minimum: the server's 10 s trial window " +
      "(trial_window_ms). At most ENDPOINT_BREAKER_STALE_SECONDS (a cross check, as EndpointRanker::new).",
    doc: "A first call's weight in the failure-rate rule halves every this many seconds.",
  },
  {
    name: "ENDPOINT_BREAKER_STALE_SECONDS",
    key: "endpointBreakerStaleSeconds",
    workers: ["gateway"],
    type: "int",
    default: "600",
    min: 10,
    max: 3600,
    source:
      "The server's stale_after_ms 600,000 (crates/gray-gateway/src/ranking.rs, RankingConfig::default). Minimum: the half-life's. Maximum: " +
      "an hour, thirty half-lives at the default, past which a sample weighs less than 1e-9.",
    doc: "Outcomes older than this many seconds count in no rank key's circuit.",
  },
  {
    name: "ENDPOINT_BREAKER_MAX_SAMPLES",
    key: "endpointBreakerMaxSamples",
    workers: ["gateway"],
    type: "int",
    default: "128",
    min: 1,
    max: 128,
    source:
      "The server's max_samples_per_endpoint 128 (crates/gray-gateway/src/ranking.rs, RankingConfig::default). Maximum 128 (the server's " +
      "EndpointRanker::new allows 4,096): a key's samples travel to every gateway isolate, gray-jobs replica and the ranking collector " +
      "(the ranking feed), whose memory was measured at 4,096 keys x 128 samples in workerd: an isolate's base 18.4 MB of the 21 MB share " +
      "of ISOLATE_TABLE_ENTRIES' precedent, a replica's copy and the collector 23.1 MB (workers/gateway/measure/ranking-heap.ts, " +
      "docs/cloudflare-native/endpoint.md section 12; review r31). Past 128 a key would outgrow that share and the replicas' bound.",
    doc:
      "The newest outcomes a rank key's circuit keeps; also the most runs of alike outcomes a shard holds per key between two reports " +
      "(the oldest go first, which only a root that took no report for a long time misses).",
  },
  {
    name: "ENDPOINT_BREAKER_COOLDOWN_SECONDS",
    key: "endpointBreakerCooldownSeconds",
    workers: ["gateway"],
    type: "int",
    default: "30",
    min: 1,
    max: 600,
    source: "Today's server value (`RankingConfig::default` `cooldown_ms`, 30,000, crates/gray-gateway/src/ranking.rs). Maximum: the server's 600 s stale window (`stale_after_ms`).",
    doc: "How long an isolated endpoint gets no traffic before probes may test it, and the wait after a failed probe.",
  },
  {
    name: "ENDPOINT_PROBE_CEILING_SECONDS",
    key: "endpointProbeCeilingSeconds",
    workers: ["gateway"],
    type: "int",
    default: "60",
    min: 1,
    max: 3600,
    source:
      "Rule of 2026-12-13: every scheduler deferral has a hard ceiling. On 2026-12-12 a relay's circuit stayed open about 2 h " +
      "after a 30 s cooldown because session hits and tool-call-issuer traffic never carry a probe. 60 s is two cooldowns: traffic gets the first chance.",
    doc:
      "How long a circuit's recovery probe may stay due with no request carrying it before the endpoint root asks for a synthetic one, a model " +
      "check sent by console maintenance (`probe_due`). Recovery then takes at most the cooldown, this ceiling and the probe's own time.",
  },
  {
    name: "ENDPOINT_PROBE_LEASE_SECONDS",
    key: "endpointProbeLeaseSeconds",
    workers: ["gateway"],
    type: "int",
    default: "120",
    min: 1,
    max: 3600,
    source: "Today's server value (`RankingConfig::default` `recovery_lease_ms`, 120,000, crates/gray-gateway/src/ranking.rs). Maximum: the stream total (STREAM_TOTAL_SECONDS).",
    doc: "How long one probe holds the endpoint's only probe lease; its result counts only within it, and no other probe goes meanwhile.",
  },
  {
    name: "ENDPOINT_RECOVERY_SUCCESSES",
    key: "endpointRecoverySuccesses",
    workers: ["gateway"],
    type: "int",
    default: "2",
    min: 1,
    max: 10,
    source:
      "Today's server value (`RankingConfig::default` `recovery_successes`, 2, crates/gray-gateway/src/ranking.rs). Maximum: 10 probes a 30 s cooldown apart keep recovery " +
      "within 5 minutes, half the server's 600 s stale window (`stale_after_ms`).",
    doc: "Successful probes in a row that close the breaker.",
  },
  {
    name: "ENDPOINT_HEALTH_SAVE_MS",
    key: "endpointHealthSaveMs",
    workers: ["gateway"],
    type: "int",
    default: "5000",
    min: 1000,
    max: 9000,
    source:
      "A Durable Object with nothing to do may leave memory after 10 s (docs C19: a hibernatable object idle 10 s; workerd evicts after 10 s of " +
      "inactivity, workerd.capnp `preventEviction`), and the endpoint root holds the outcomes of the reports since its last write of its circuits in " +
      "memory (a busy root writes them at most ENDPOINT_HEALTH_CHECKPOINT_MS apart). Half of those 10 s: an alarm late by up to 5 s on a loaded " +
      "host still finds the object in memory, and a route that is serving reports every ENDPOINT_REPORT_MS (2 s), so it writes when the route pauses, " +
      "not between two reports. Maximum: below the 10 s. Minimum: 1 s.",
    doc:
      "How long after the last report that brought supplier outcomes the endpoint root writes its circuits to disk, when the disk does not hold " +
      "them yet: a root the platform took out of memory comes back with every outcome its circuits held.",
  },
  {
    name: "ENDPOINT_HEALTH_CHECKPOINT_MS",
    key: "endpointHealthCheckpointMs",
    workers: ["gateway"],
    type: "int",
    default: "30000",
    min: 1000,
    max: 600000,
    source:
      "The server writes its runtime checkpoint, its ranker's circuits among it, at most every 30 s (crates/gray-gateway/src/inference.rs " +
      "`checkpoint_runtime`). Minimum 1 s: at most one write a second per root, a thousandth of the ~1,000 calls a second one object takes " +
      "(scaling.md section 1); maximum the server's 600 s stale window, past which the outcomes it would keep say nothing.",
    doc:
      "While reports keep bringing supplier outcomes, the endpoint root writes its circuits at least this often (each opening, closing and probe " +
      "is written at once): what a root that fails between two writes loses.",
  },
  {
    name: "ENDPOINT_UNOBSERVED_WORK_SECONDS",
    key: "endpointUnobservedWorkSeconds",
    workers: ["gateway"],
    type: "int",
    default: "120",
    min: 60,
    max: 3600,
    source:
      "Today's server value (GRAY_UNOBSERVED_WORK_SECONDS, default 120, crates/gray-gateway/src/config/mod.rs:191); the server holds at least 60 s " +
      "(inference.rs close_attempt, .max(60 s)). Maximum: the stream total.",
    doc: "How long a permit stays taken after Gray stopped reading an attempt the supplier may still be working on.",
  },
  {
    name: "ENDPOINT_PERMIT_HEADROOM_PERCENT",
    key: "endpointPermitHeadroomPercent",
    workers: ["gateway"],
    type: "int",
    default: "25",
    min: 0,
    max: 100,
    source:
      "The account shard prototype refilled its allowance when a quarter was left (docs/cloudflare-native/m0/shard-proto/src/index.ts, chunk / 4), and " +
      "almost no request waited on the root (docs/cloudflare-native.md section 2.6). Maximum 100: doubling.",
    doc: "Permits a shard asks for above its recent peak in use, and the margin of its in-use bound on disk.",
  },
  {
    name: "ENDPOINT_IDLE_RETURN_SECONDS",
    key: "endpointIdleReturnSeconds",
    workers: ["gateway"],
    type: "int",
    default: "30",
    min: 10,
    max: 3600,
    source:
      "The plan's idle return of leased allowance, 30 s without a call (docs/cloudflare-native.md section 2.6): not much longer than the 10 s after which " +
      "a hibernatable Durable Object may leave memory (C19), long enough to avoid leasing and returning back and forth. Minimum: those 10 s. Maximum: the stream total.",
    doc:
      "A shard with no permit in use and no request for this long gives its lease back down to one standing permit (ENDPOINT_STANDING_RETURN_SECONDS); " +
      "before that it keeps what it held, so a request after an eviction needs no root call.",
  },
  {
    name: "ENDPOINT_STANDING_RETURN_SECONDS",
    key: "endpointStandingReturnSeconds",
    workers: ["gateway"],
    type: "int",
    default: "3600",
    min: 10,
    max: 3600,
    source:
      "ACCOUNT_STANDING_RETURN_MS's source, the same hour: the 90th percentile of the measured human think time between turns, 3,070 s " +
      "(perf-agent-load/model/wm2/workload_spec_v2.json session_process.tables.think, branch perf/agent-load-20261015), rounded up to the " +
      "longest stream, the owner's keep-warm decision of 2026-10-29 (docs/request-path-availability.md M2; it was 12 minutes). An endpoint shard that " +
      "returned everything after ENDPOINT_IDLE_RETURN_SECONDS made the first request after a pause wait for a borrow from the route's root: two " +
      "Durable Objects in a row on the request path, each possibly cold. Measured on staging 2026-10-22 07:35-08:01Z with a request every ~12 s: an " +
      "object's call waited 1.9-3.2 s now and then before or while it ran (a nonce object 3.2 s before it started, an endpoint shard 1.95 s with its root " +
      "answering in 13 ms), past ENDPOINT_ACQUIRE_WAIT_MS (1.5 s), and the request was refused 503 (docs/cloudflare-native/gateway.md section 14). A " +
      "standing permit another region needs is recalled within that region's wait (ReportReply `recalled`). Minimum: ENDPOINT_IDLE_RETURN_SECONDS' " +
      "minimum. Maximum: an hour, as the account's.",
    doc:
      "How long a shard with no permit in use keeps its standing permits after its idle return, as many as it had in use at once in its last busy " +
      "spell (at least one, at most what the root grants), so the first requests after a pause, a burst of them too, are served without a call to " +
      "the route's root. At least ENDPOINT_IDLE_RETURN_SECONDS (a cross check).",
  },
  {
    name: "ENDPOINT_SHARD_TARGET_RPS",
    key: "endpointShardTargetRps",
    workers: ["gateway"],
    type: "int",
    default: "350",
    min: 50,
    max: 1000,
    source:
      "A third of the measured single-shard ceiling of ~1,060 requests a second (m0/raw/shard-capacity-k1-gm20-20261017.jsonl, docs/cloudflare-native.md " +
      "section 2.6). Maximum: that ceiling, rounded down. Minimum: the 62 a second per shard of 2,000 a second over 32 shards (scaling.md section 2).",
    doc: "Permits issued per second per shard above which the root doubles the endpoint's shards per region.",
  },
  {
    name: "ENDPOINT_SHARD_MAX",
    key: "endpointShardMax",
    workers: ["gateway"],
    type: "int",
    default: "32",
    min: 1,
    max: 32,
    check: powerOfTwo,
    source:
      "As ACCOUNT_SHARD_COUNT: K = 32 is the largest shard count measured (2,992 requests a second, no errors, m0/raw/shard-ws2k-k32-20261017.jsonl). " +
      "Powers of two only: the count changes only by doubling (scaling.md section 5).",
    doc: "The most endpoint shards per region. The root never asks for more shards than the endpoint has permits.",
  },
  {
    name: "ENDPOINT_ROOT_CALL_TIMEOUT_MS",
    key: "endpointRootCallTimeoutMs",
    workers: ["gateway"],
    type: "int",
    default: "1000",
    min: 250,
    max: 5000,
    source:
      "A Durable Object call across regions took 156-229 ms at the median (scaling.md section 1, m0/raw/dolat-online-20261017.jsonl); the default is " +
      "about four times the slowest. Minimum: just above it. Maximum: the server waits at most 5 s on a rate-limited upstream before retrying " +
      "(inference.rs:4711-4716).",
    doc:
      "How long a request waits for the endpoint root: a borrow when its shard has no permit to give, or the probe lease of an endpoint in recovery; " +
      "and, before it asks a route again, the rest its own failure filed at that route's root (so the next attempt's answer ends it, as the server's). " +
      "The wait also ends at the caller's answerBy (when the gateway stops waiting), so a borrow that lands later stays in the shard's lease. " +
      "Then the shard answers busy (or breaker_recovering) and stops waiting on the root for a report interval, as it does after a report " +
      "whose call failed; a cold pass's one repeat (awaitLease) still waits on the report in flight, and sends a failed one again at most " +
      "once a report interval per shard. A shard also waits at most this long for the root to take a probe's result, an answer that ends " +
      "rests, and a probe's answer or departure: a root that does not answer holds no release (docs/request-path-availability.md M3).",
  },
  {
    name: "ENDPOINT_ROOT_DELIVERY_TIMEOUT_MS",
    key: "endpointRootDeliveryTimeoutMs",
    workers: ["gateway"],
    type: "int",
    default: "3000",
    min: 250,
    max: 30000,
    source:
      "A Durable Object call to an object idle for 15 min or never called took 221 ms at the median and 727-2,278 ms at the 99th percentile " +
      "(1,767 calls over two days, workers/gateway/src/lane/remote/nonces.ts:10); 3 s covers cold shard and sibling-root calls while keeping " +
      "fan-out bounded so a wedged target cannot hold EndpointRoot's delivery loop forever.",
    doc:
      "How long EndpointRoot waits on each shard `apply` delivery or sibling-root `endRests` call during fan-out. A delivery that times out " +
      "stays pending in EndpointRootCore and is resent on the next alarm (`apply` is versioned and idempotent).",
  },
  {
    name: "ENDPOINT_ROOT_FILE_REST_TIMEOUT_MS",
    key: "endpointRootFileRestTimeoutMs",
    workers: ["gateway"],
    type: "int",
    default: "10000",
    min: 1000,
    max: 30000,
    source:
      "Background `fileRest -> EndpointRootDO.rest` runs in `waitUntil` (Cloudflare's 30 s post-response ceiling, C3) with up to two " +
      "attempts (`retryOnceIfRetryable`), each running an inner shard fan-out bounded by ENDPOINT_ROOT_DELIVERY_TIMEOUT_MS (default 3,000 ms) " +
      "while a foreground retry may wait up to ENDPOINT_ROOT_CALL_TIMEOUT_MS (default 1,000 ms, `RestFilings.of`). 10 s leaves 4 s of " +
      "headroom above two 3 s fan-outs inside C3. Minimum 1,000 ms matches ENDPOINT_ROOT_CALL_TIMEOUT_MS's default and exceeds twice " +
      "ENDPOINT_ROOT_DELIVERY_TIMEOUT_MS's 250 ms minimum; maximum 30,000 ms is C3.",
    doc:
      "Total outer deadline for background `fileRest -> EndpointRootDO.rest` (up to two attempts in `waitUntil`). Must exceed twice " +
      "ENDPOINT_ROOT_DELIVERY_TIMEOUT_MS and stay at least ENDPOINT_ROOT_CALL_TIMEOUT_MS (cross checks).",
  },
  {
    name: "ENDPOINT_ROOT_STARTUP_ALARM_MIN_MS",
    key: "endpointRootStartupAlarmMinMs",
    workers: ["gateway"],
    type: "int",
    default: "5000",
    min: 1000,
    max: 60000,
    source:
      "An EndpointRootDO waking on a deploy or with an unfitted buffered-estimate window must arm its startup alarm strictly in the future " +
      "(>= 1,000 ms minimum alarm floor) lazily on its first non-alarm RPC rather than at `now` in the constructor, avoiding Durable Object " +
      "storage resets under deploy waves. Default 5,000 ms paired with ENDPOINT_ROOT_STARTUP_ALARM_JITTER_MS (25,000 ms) spreads 70+ roots " +
      "across 5 s..30 s while keeping quiet-route refit staleness bounded to 30 s (preserving review 1b blocker 6). Their sum stays within " +
      "60,000 ms (cross check).",
    doc:
      "Minimum delay before an endpoint root's lazily armed startup alarm runs to refit a buffered-estimate window or push a startup " +
      "record revision; paired with ENDPOINT_ROOT_STARTUP_ALARM_JITTER_MS (default freshness bound 5 s..30 s).",
  },
  {
    name: "ENDPOINT_ROOT_STARTUP_ALARM_JITTER_MS",
    key: "endpointRootStartupAlarmJitterMs",
    workers: ["gateway"],
    type: "int",
    default: "25000",
    min: 0,
    max: 60000,
    source:
      "Deterministic per-root jitter span (`fnv1a32(rootName) % (jitter + 1)`) added on top of ENDPOINT_ROOT_STARTUP_ALARM_MIN_MS so a " +
      "post-deploy sweep of 70+ endpoint roots spreads startup refit alarms over 5 s..30 s instead of firing in a synchronized burst. " +
      "Minimum 0 disables spread; sum with ENDPOINT_ROOT_STARTUP_ALARM_MIN_MS stays within 60,000 ms (cross check).",
    doc: "Deterministic per-root jitter span added to ENDPOINT_ROOT_STARTUP_ALARM_MIN_MS for endpoint root startup alarms.",
  },
  {
    name: "ENDPOINT_RANKING_SWEEP_ATTEMPT_MS",
    key: "endpointRankingSweepAttemptMs",
    workers: ["gateway"],
    type: "int",
    default: "5000",
    min: 250,
    max: 12000,
    source:
      "Per-attempt timeout for `EndpointRankingDO.round()` calling `EndpointRootDO.rankingExport()`. Default 5,000 ms matches " +
      "CONFIG_CALL_TIMEOUT_MS; minimum 250 ms matches CONFIG_CALL_TIMEOUT_MS's minimum; maximum 12,000 ms keeps two attempts plus retry " +
      "headroom inside Cloudflare's 30 s `waitUntil` ceiling (C3). Paired with ENDPOINT_RANKING_SWEEP_DEADLINE_MS (cross check).",
    doc: "Per-attempt timeout for `EndpointRankingDO`'s sweep call to `EndpointRootDO.rankingExport()`.",
  },
  {
    name: "ENDPOINT_RANKING_SWEEP_DEADLINE_MS",
    key: "endpointRankingSweepDeadlineMs",
    workers: ["gateway"],
    type: "int",
    default: "12000",
    min: 600,
    max: 30000,
    source:
      "Total outer per-root deadline for `EndpointRankingDO.round()` across up to two `rankingExport()` attempts (initial call plus one " +
      "fresh-stub retry on `durableObjectReset`). Default 12,000 ms leaves 2 s headroom above two 5,000 ms attempts " +
      "(ENDPOINT_RANKING_SWEEP_ATTEMPT_MS); minimum 600 ms exceeds twice the 250 ms attempt minimum; maximum 30,000 ms is C3. Must strictly " +
      "exceed twice ENDPOINT_RANKING_SWEEP_ATTEMPT_MS (cross check).",
    doc:
      "Outer per-root deadline for `EndpointRankingDO`'s sweep of one endpoint root across initial `rankingExport()` and at most one " +
      "fresh-stub retry on `durableObjectReset`. Must exceed twice ENDPOINT_RANKING_SWEEP_ATTEMPT_MS.",
  },
  {
    name: "ENDPOINT_ACQUIRE_WAIT_MS",
    key: "endpointAcquireWaitMs",
    workers: ["gateway"],
    type: "int",
    default: "1500",
    laneDefault: "3000",
    min: 100,
    max: 5500,
    source:
      "The same wait as one admission attempt (ACCOUNT_ADMIT_ATTEMPT_MS: today's GRAY_CREDIT_ADMIT_ATTEMPT_MS = 1500, " +
      "deploy/runtime/compose.production.yaml:101) for direct Durable Object calls, and 3000 ms on the confidential lane entry over the " +
      "lane bridge (measured 7-day unsampled endpoint.acquire p99: 548 ms prod, 693 ms staging; max 2,743 ms). On direct calls the root " +
      "wait (ENDPOINT_ROOT_CALL_TIMEOUT_MS, 1 s) leaves 0.5 s for the call to the shard, a same-region call taking 2-5 ms (scaling.md " +
      "section 1). Maximum: the root wait's maximum with the same margin. It does not cover a new shard's first borrow (production, " +
      "gray.requests_v2 and durableObjectsInvocationsAdaptiveGroups for gray-cf-prod-gateway, 2026-10-22/23: a new shard starts at least " +
      "0.2-0.66 s after the call, then runs 0.94-1.56 s wall; an apac report to a cold wnam root takes p50 0.56-0.70 s). That case is covered " +
      "by answerBy and the one cold repeat (docs/cloudflare-native/gateway.md section 14), not by a longer wait, so failover to another " +
      "operator stays fast.",
    doc:
      "How long the gateway waits for an endpoint shard's permit (acquire), cut to what is left of the request's wait for an answer " +
      "(default 1500 ms on the main gateway, 3000 ms on the confidential lane entry); it counts towards the time to first token. A permit " +
      "that arrives later is handed back at once. A route passed over because its permit was still being borrowed is asked once more, after " +
      "every other operator, when more than this wait is left (the cold repeat).",
  },
  // Retries (docs/cloudflare-native/gateway.md section 5; the server's GRAY_RETRY_*,
  // crates/gray-gateway/src/config/requests.rs, and docs/runtime-operations.md "Retries"). Each default is
  // a source's value, named beside it, as the server names it.
  {
    name: "RETRY_MAX_ATTEMPTS",
    key: "retryMaxAttempts",
    workers: ["gateway"],
    type: "int",
    default: "3",
    min: 1,
    max: 5,
    source:
      "GRAY_RETRY_MAX_ATTEMPTS, default 3 (config/requests.rs): AWS `max_attempts` 3 (AWS SDKs and Tools Reference Guide, \"Retry behavior\"); " +
      "the Anthropic and OpenAI SDKs' `DEFAULT_MAX_RETRIES` 2. Maximum: gRPC A6 treats `maxAttempts` above 5 as 5.",
    doc: "Upstream attempts per request, the first included; 1 turns retries off",
  },
  {
    name: "RETRY_SAME_OPERATOR",
    key: "retrySameOperator",
    workers: ["gateway"],
    type: "int",
    default: "1",
    min: 0,
    max: 2,
    source: "GRAY_RETRY_SAME_OPERATOR, default 1 (config/requests.rs): Envoy's `num_retries` default of 1 (route_components.proto); 2 is the SDKs' two retries.",
    doc: "Repeats per request at an operator already tried (another of its routes or the same one); 0 stops every same-operator attempt",
  },
  {
    name: "RETRY_SECOND_OPINION",
    key: "retrySecondOpinion",
    workers: ["gateway"],
    type: "int",
    default: "1",
    min: 0,
    max: 1,
    source: "GRAY_RETRY_SECOND_OPINION, default 1 (config/requests.rs): an on/off switch for one same-operator repeat of a refusal, within RETRY_SAME_OPERATOR (Envoy's 1).",
    doc: "Second opinions per request: one same-operator repeat of a refusal when no other operator can take the request; 0 stops refusal re-sampling",
  },
  {
    name: "RETRY_BACKOFF_MS",
    key: "retryBackoffMs",
    workers: ["gateway"],
    type: "int",
    default: "500",
    min: 1,
    max: 20000,
    source: "GRAY_RETRY_BACKOFF_MS, default 500 (config/requests.rs): the SDKs' `INITIAL_RETRY_DELAY` 0.5 s (`_constants.py`). Maximum: AWS's backoff cap of 20 s.",
    doc: "The first wait before a same-operator attempt; it doubles per repeat up to RETRY_BACKOFF_MAX_MS, less up to 25 % jitter",
  },
  {
    name: "RETRY_BACKOFF_MAX_MS",
    key: "retryBackoffMaxMs",
    workers: ["gateway"],
    type: "int",
    default: "8000",
    min: 1,
    max: 20000,
    source: "GRAY_RETRY_BACKOFF_MAX_MS, default 8000 (config/requests.rs): the SDKs' `MAX_RETRY_DELAY` 8 s (`_constants.py`). Maximum: AWS's backoff cap of 20 s.",
    doc: "The longest backoff before a same-operator attempt",
  },
  {
    name: "RETRY_AFTER_MAX_SECONDS",
    key: "retryAfterMaxSeconds",
    workers: ["gateway"],
    type: "int",
    default: "5",
    min: 0,
    max: 120,
    source:
      "GRAY_RETRY_AFTER_MAX_SECONDS, default 5 (config/requests.rs): AWS clamps a server-stated delay to at most its backoff plus 5,000 ms " +
      "(botocore `_RETRY_AFTER_MAX_ADDITIONAL` 5). Maximum: the OpenAI SDK's `MAX_RETRY_AFTER_DELAY` of 120 s, beyond which it does not retry at all.",
    doc: "The longest delay an upstream states that Gray waits before asking it again; a longer one goes to another operator at once, or back to the client",
  },
  {
    name: "RETRY_BUDGET_TOKENS",
    key: "retryBudgetTokens",
    workers: ["gateway"],
    type: "int",
    default: "500",
    min: 1,
    max: 1000,
    source: "GRAY_RETRY_BUDGET_TOKENS, default 500 (config/requests.rs): AWS's retry quota of 500. Maximum: gRPC A6 bounds `maxTokens` to (0, 1000].",
    doc:
      "Each workspace's retry budget at each route; a request served by its first attempt adds 1, a same-operator retry takes its cost, and one " +
      "that is served gets it back",
  },
  {
    name: "RETRY_TRANSIENT_COST",
    key: "retryTransientCost",
    workers: ["gateway"],
    type: "int",
    default: "14",
    min: 1,
    max: 1000,
    source: "GRAY_RETRY_TRANSIENT_COST, default 14 (config/requests.rs): AWS's 14 per transient retry (standard retry mode). At most RETRY_BUDGET_TOKENS (a cross check).",
    doc: "What a same-operator retry after a server error, a broken connection or a refusal takes from the budget",
  },
  {
    name: "RETRY_THROTTLED_COST",
    key: "retryThrottledCost",
    workers: ["gateway"],
    type: "int",
    default: "5",
    min: 1,
    max: 1000,
    source: "GRAY_RETRY_THROTTLED_COST, default 5 (config/requests.rs): AWS's 5 per throttled retry (standard retry mode). At most RETRY_BUDGET_TOKENS (a cross check).",
    doc: "What a same-operator retry after a rate limit takes from the budget",
  },
  {
    name: "RETRY_CONCURRENCY_PERCENT",
    key: "retryConcurrencyPercent",
    workers: ["gateway"],
    type: "int",
    default: "20",
    min: 0,
    max: 100,
    source: "GRAY_RETRY_CONCURRENCY_PERCENT, default 20 (config/requests.rs): Envoy's `RetryBudget` `budget_percent` 20 % of the active requests (circuit_breaker.proto).",
    doc: "The share of a route's slots in use that same-operator retries may take at once",
  },
  {
    name: "RETRY_CONCURRENCY_MIN",
    key: "retryConcurrencyMin",
    workers: ["gateway"],
    type: "int",
    default: "3",
    min: 0,
    max: 100000,
    source:
      "GRAY_RETRY_CONCURRENCY_MIN, default 3 (config/requests.rs): Envoy's `RetryBudget` `min_retry_concurrency` 3 (circuit_breaker.proto). Maximum: an " +
      "offer's largest max_concurrency (crates/gray-control/src/provider_applications.rs:378, 1..=100000): no route has more slots, so a larger minimum " +
      "bounds nothing more. The server's bound by GRAY_MAX_INFLIGHT has no Worker counterpart: an isolate has no process-wide slot count.",
    platform:
      "At most an offer's largest max_concurrency, 100,000 (no route has more slots), where the server's bound is its semaphore's (tokio " +
      "Semaphore::MAX_PERMITS), which a Worker has no counterpart of, checked against GRAY_MAX_INFLIGHT.",
    doc: "The fewest same-operator retries at a route that may run at once, whatever its load",
  },
  // Rests (the server's config/requests.rs "rests"; docs/runtime-operations.md "Rests"; @gray/errors rests.ts): how
  // long a route that failed for a known cause is passed over. The defaults are magpie's constants
  // (github.com/yetone/magpie, src/internal/gateway/routing.go), with the reasons its comments give; the key's is the
  // lead's. Each is at most a calendar month (31 days), the longest allowance window a vendor states.
  {
    name: "REST_RATE_MAX_SECONDS",
    key: "restRateMaxSeconds",
    workers: ["gateway"],
    type: "int",
    default: "3600",
    min: 1,
    max: 2678400,
    source: "GRAY_REST_RATE_MAX_SECONDS, default 3600 (config/requests.rs): magpie's `longestWait`, \"the most a vendor's own 'try again at' is trusted\". At most 31 days.",
    doc:
      "The longest rest a rate limit gets from the reset its upstream states (Retry-After, a rate-limit reset header, its error's text); a rate " +
      "limit that states none keeps the circuit alone",
  },
  {
    name: "REST_QUOTA_SECONDS",
    key: "restQuotaSeconds",
    workers: ["gateway"],
    type: "int",
    default: "900",
    min: 1,
    max: 2678400,
    source: "GRAY_REST_QUOTA_SECONDS, default 900 (config/requests.rs): magpie's `quotaRest`, \"out of quota, with no word of when it resets\". At most 31 days.",
    doc: "How long an endpoint's model rests after its allowance was used up, when the upstream states no reset; the whole endpoint when the supplier's code is quota_exhausted",
  },
  {
    name: "REST_QUOTA_MAX_SECONDS",
    key: "restQuotaMaxSeconds",
    workers: ["gateway"],
    type: "int",
    default: "691200",
    min: 1,
    max: 2678400,
    source:
      "GRAY_REST_QUOTA_MAX_SECONDS, default 691200 (config/requests.rs): magpie's `longestQuota`, \"a week's window, and a day over\", so that a reset " +
      "time read wrong does not bench the account. At most 31 days.",
    doc: "The longest rest a used-up allowance gets from the reset its upstream states",
  },
  {
    name: "REST_CREDIT_SECONDS",
    key: "restCreditSeconds",
    workers: ["gateway"],
    type: "int",
    default: "1800",
    min: 1,
    max: 2678400,
    source: "GRAY_REST_CREDIT_SECONDS, default 1800 (config/requests.rs): magpie's `creditRest`, \"out of credit: until someone tops it up\". At most 31 days.",
    doc: "How long an endpoint's model rests after its upstream refused its balance or payment (402, insufficient balance); the whole endpoint when the supplier's code is balance_exhausted",
  },
  {
    name: "REST_AUTH_SECONDS",
    key: "restAuthSeconds",
    workers: ["gateway"],
    type: "int",
    default: "1800",
    min: 1,
    max: 2678400,
    source: "GRAY_REST_AUTH_SECONDS, default 1800 (config/requests.rs): the lead's 30 minutes (2026-10-21); a key refused rests until the key changes, which makes new routes at once, or this long. At most 31 days.",
    doc: "How long an endpoint rests after its upstream refused its key (401, invalid key); a rotated key or a changed configuration serves at once",
  },
  {
    name: "REST_RESTRICTED_SECONDS",
    key: "restRestrictedSeconds",
    workers: ["gateway"],
    type: "int",
    default: "7200",
    min: 1,
    max: 2678400,
    source: "GRAY_REST_RESTRICTED_SECONDS, default 7200 (config/requests.rs): magpie's `restrictedRest`, an account its vendor restricted \"is out until the vendor lifts it, which takes an appeal, not a wait\". At most 31 days.",
    doc: "How long an endpoint rests after its upstream account was suspended or banned by its vendor",
  },
  {
    name: "ERROR_TEXT_FALLBACK",
    key: "errorTextFallback",
    workers: ["gateway"],
    type: "enum",
    values: ERROR_TEXT_FALLBACK_MODES,
    default: "on",
    source:
      "GRAY_ERROR_TEXT_FALLBACK, default on (config/requests.rs): the owner's decision of 2026-10-29 that suppliers' failures are read by " +
      "error codes, with the words as a fallback until no endpoint needs them (docs/supplier-error-codes.md, \"Removing the text fallback\").",
    doc:
      "Whether a supplier's failure that no error code decides is read by its message's words, the legacy reading (docs/supplier-error-codes.md): " +
      "on reads them and records each failure they decided as legacy_text; off reads codes and statuses only, so an uncoded failure keeps its " +
      "circuit alone and rests nothing",
  },
  // Above 60, a streamed request left between 60 s and this bound counts as a late leaving (@gray/account LATE_LEAVING_MS),
  // which is meant for requests that are not streamed: change both together.
  {
    name: "UPSTREAM_ATTEMPT_SECONDS",
    key: "upstreamAttemptSeconds",
    workers: ["gateway"],
    type: "int",
    default: "0",
    shown: "unset",
    min: 0,
    max: 3599,
    source:
      "GRAY_UPSTREAM_ATTEMPT_SECONDS, unset by default (config/requests.rs; opt-in, like Envoy's `per_try_timeout`, which has no default); 0 here is " +
      "unset. Below UPSTREAM_HEADER_MS when set (a cross check): an attempt bound as long as the whole wait for an answer bounds nothing. " +
      "GRAY_UPSTREAM_CONNECT_SECONDS has no counterpart: a Worker's fetch has no connect timeout of its own (a refused connection fails at once, a " +
      "hanging one is bounded by the attempt's deadline).",
    platform:
      "Unset is written 0 here, the default of an int var, where the server's reader leaves the value out (from 1); at most 3,599, under the " +
      "longest UPSTREAM_HEADER_MS (an hour), where the server bounds it by its own header bound in a check between the two (from any u64).",
    doc:
      "Bounds a streamed attempt until its first bytes after the response headers, while an operator not yet tried can take the request and the " +
      "route's measured time to first token is not longer; shorter than the wait for the response headers",
  },
  {
    name: "ENDPOINT_RECOVERY_WAIT_MS",
    key: "endpointRecoveryWaitMs",
    workers: ["gateway"],
    type: "int",
    default: "10000",
    min: 1,
    max: 3600000,
    source:
      "The server's RankingConfig::recovery_wait_ms, 10,000 (crates/gray-gateway/src/ranking.rs, 1a52b95b): a probe still out after it is no evidence " +
      "of failure. At most the probe lease, ENDPOINT_PROBE_LEASE_SECONDS (a cross check, as the server's config check).",
    doc:
      "How long the recovery probe of an endpoint holds back requests with nowhere else to go, from when it went out: then they go on as trials (and at " +
      "once when it answered); a probe that fails ends their wait with 503 all_endpoints_in_recovery.",
  },
  // The tool gate: workers/packages/trust, docs/cloudflare-native/trust.md.
  {
    name: "TRUST_REGEX_COMPILE_MAX_BYTES",
    key: "trustRegexCompileMaxBytes",
    workers: ["gateway"],
    type: "int",
    default: "10485760",
    min: 10485760,
    max: 16777216,
    source:
      "10 MiB, measured in a fresh instance of the engine's build (workers/vendor/rregex-nowee; docs/cloudflare-native/trust.md section 3): the " +
      "patterns of real tool schemas peak at 64 KiB, a Unicode `.` at 320 KiB, x{65535} (the largest counted repetition Rust accepts) at 9.3 MiB, " +
      "so every trust-schema fixture decides as Rust; ^\\p{L}{150}$ (which Rust accepts) at 20.5 MiB, and patterns Rust refuses for size at up to " +
      "50 MiB before refusing. Any engine instance holds at most its start (1.44 MiB), the compiled-pattern cache (16 MiB), one compile and one " +
      "search's caches (4.25 MiB, regex's defaults): 31.7 MiB at this budget. Minimum: the default, since below it x{65535} would be refused " +
      "(whether a pattern parses no longer depends on the budget). Maximum: the cache, so every pattern a budget allows can be kept.",
    doc:
      "The most memory one compile of a tool schema's regex may take. A new pattern that needs more than 1 MiB is compiled first in a fresh " +
      "engine instance whose memory can grow by this much; a pattern that needs more is refused like one past Rust's size limit " +
      "(trust_invalid_tool_schema at admission). Compiled patterns are kept in a bounded cache that frees what falls out.",
  },
  {
    name: "TRUST_SCHEMA_COMPILE_BUDGET_MS",
    key: "trustSchemaCompileBudgetMs",
    workers: ["gateway"],
    type: "int",
    default: "1500",
    min: 250,
    max: 30000,
    source:
      "Estimated, not timed (Workers' clock does not move during CPU work): the tool gate counts a schema's values and charges each the most " +
      "a value of its draft took to compile, 300 us (draft 4) to 1,200 us (2019-09), measured in Node 26 (docs/cloudflare-native/trust.md " +
      "section 4.3). The largest real-shaped tool schema of the trust-schema fixtures estimates 10.3 ms (measured 3.3 ms); 1,500 ms lets a " +
      "request declare 128 of them, OpenAI's documented cap on functions per request, and holds an isolate at most that long per request. " +
      "Minimum: 22 such tools (the 22-tool request of trust.md 4.3) estimate 226 ms. Maximum: the Workers CPU limit's default, 30 s per " +
      "request (C1).",
    doc:
      "The estimated time to compile one request's declared tool schemas. A compile blocks every other request of the isolate while it runs; " +
      "past this the request is refused trust_tool_schemas_too_complex before anything is compiled. The Rust gate has no such bound.",
  },
  {
    name: "TRUST_SCHEMA_CACHE_SUBSCHEMAS",
    key: "trustSchemaCacheSubschemas",
    workers: ["gateway"],
    type: "int",
    default: "1600",
    min: 1024,
    max: 26214,
    source:
      "A compiled validator holds 0.7 KiB (empty subschemas) to 2.5 KiB (real-shaped tool schemas, 19.6 KiB for about 8 values) per value of its " +
      "schema, measured in Node 26 (docs/cloudflare-native/trust.md section 4.3): 1,600 values is at most 4 MiB of the isolate's 128 MB (C1). " +
      "Minimum: the 128 calls one answer may carry (MAX_TOOLS, trust.rs line 31), each to a different real-shaped tool of about 8 values. " +
      "Maximum: 64 MiB at 2.5 KiB, half the isolate.",
    doc:
      "How many schema values (JSON objects and booleans) the compiled validators kept across requests may hold. What falls out is compiled " +
      "again when an answer calls its tool.",
  },
  {
    name: "TRUST_VERDICT_CACHE_KEY_UNITS",
    key: "trustVerdictCacheKeyUnits",
    workers: ["gateway"],
    type: "int",
    default: "1048576",
    min: 65536,
    max: 8388608,
    source:
      "1 Mi UTF-16 units of keys, about 2 MiB of the isolate's 128 MB (C1), for each of three maps: schema verdicts, pattern translations, " +
      "patterns the regex build refused (docs/cloudflare-native/trust.md section 4.3). Minimum: one schema at the 64 KiB limit " +
      "(trust.rs MAX_SCHEMA_BYTES). Maximum: 16 MiB each.",
    doc:
      "The bound of each of the tool gate's maps of verdicts by schema or pattern text. Agents send the same tool schemas with every request; " +
      "what falls out is worked out again.",
  },
  {
    name: "ISOLATE_TABLE_ENTRIES",
    key: "isolateTableEntries",
    workers: ["gateway"],
    type: "int",
    default: "4096",
    min: 64,
    max: 65536,
    source:
      "Memory: an entry of these tables takes about 110 bytes of heap with its key (measured 2026-10-19: 109 bytes with lru-cache 11.5.3, " +
      "92 with a Map, 41-character keys built as the gateway builds them, Node 26.10, the V8 of workerd), so a table of 4,096 holds about " +
      "0.45 MB and the three about 1.3 MB of the isolate's 128 MB (C1). An entry that falls out costs no call: a count is learned again " +
      "from the next answer (the shard a count of 1 points at, index 0, always exists and answers with the count). Maximum: about 21 MB " +
      "for the three, a sixth of the isolate.",
    doc:
      "The most entries each of the gateway isolate's learned tables keeps, the least recently used going first: K per workspace and " +
      "region (@gray/account ShardCountTable), shards per endpoint and region, and the home shards a degraded admission alerted " +
      "(gateway/src/tables.ts). Without a bound they would grow with every workspace and endpoint an isolate ever served.",
  },
  {
    name: "TRUST_POLICY",
    key: "trustPolicy",
    workers: ["gateway"],
    type: "text",
    default: "{}",
    textCheck: jsonDocumentProblem,
    source:
      "The server's tool gate policy, the JSON document of GRAY_TRUST_POLICY_FILE read with serde_json (crates/gray-gateway/src/config/mod.rs:460); " +
      "unset there it is the policy's Default, which `{}` reads as: tools authorised by the request's own declarations, no secret markers " +
      "(docs/cloudflare-native/trust.md section 2). The gate observes only (the owner's decision of 2026-11-17): the document has no mode, " +
      "one naming `mode` is refused as any unknown field, and the gate records what it finds without refusing, holding or rewriting " +
      "anything. Kept as a deploy-time document, as the server keeps a file. Here only its JSON is checked; the gateway compiles it with " +
      "@gray/trust at an isolate's first request, and a document the server would refuse fails every request rather than serving without the gate.",
    doc:
      "The tool gate's policy (workers/gateway/src/trust.ts): allowed tools with their operator schemas, URL and command rules, and secret " +
      "markers. The gate only observes (owner, 2026-11-17): every rule is checked and what it finds is recorded (security events, request " +
      "evidence, the per-route tool-call and structured-output checks); nothing is refused, held or rewritten for it. No `mode`.",
  },
  {
    name: "CONTINUATION_BUCKETS",
    key: "continuationBuckets",
    workers: ["gateway"],
    type: "int",
    default: "256",
    min: 1,
    max: 1024,
    check: powerOfTwo,
    source:
      "Storage: a binding takes about 240 bytes in a store's SQLite (measured in workerd with random ids, " +
      "workers/packages/continuation/test/workerd/store.test.ts); one object holds at most 10 GB (C20). Sized for the upper-bound shape " +
      "(docs/cloudflare-native.md section 10, shape B: busy all day): a workspace at 2,000 requests a second (the owner's figure, " +
      "docs/cloudflare-native.md section 0), every reply a stored Responses reply, binds 5.2 billion in the 30 days a binding lives, " +
      "about 1.24 TB: 125 buckets at the hard limit. A new count takes full effect only after those 30 days (old bindings stay in their " +
      "buckets until they expire), so a bucket must be able to take twice its load meanwhile: at most half the limit, 249 buckets, " +
      "rounded up to 256 (4.9 GB each in that shape). A bucket that fills refuses bindings, which are best effort (continuation 404 later). " +
      "Calls: at most four a request (two references looked up, two bound), 8,000 a second, against a third (scaling.md section 5's rule) " +
      "of the about 930 calls a second a single object took with writes (E3-3, m0/raw/hot-one-object-20261017.jsonl) need 26; storage " +
      "decides. Maximum: four times the default; each further power of two adds one call to every lookup that misses. " +
      "Powers of two only: a bucket's references then split between it and one new bucket when the count doubles.",
    doc:
      "Continuation stores per workspace and region (@gray/continuation). A binding goes to bucket SHA-256(kind, reference) mod this count; a " +
      "lookup that misses asks only this count across regions plus any counts named in CONTINUATION_EARLIER_BUCKETS during a 30-day resize window.",
  },
  {
    name: "CONTINUATION_EARLIER_BUCKETS",
    key: "continuationEarlierBuckets",
    workers: ["gateway"],
    type: "text",
    default: "",
    textCheck: continuationEarlierBucketsProblem,
    source:
      "Empty by default so an unknown continuation reference does not fan out across all 11 powers of two in every region (GW-07). " +
      "When changing CONTINUATION_BUCKETS, set this to the replaced power-of-two bucket count(s) for 30 days until bindings written under the old count expire, then clear it.",
    doc:
      "Comma-separated earlier power-of-two CONTINUATION_BUCKETS counts (1..1024) probed on a continuation miss during a bucket-count resize. Empty outside a resize.",
  },
  {
    name: "CONTINUATION_CALL_TIMEOUT_MS",
    key: "continuationCallTimeoutMs",
    workers: ["gateway"],
    type: "int",
    default: "1000",
    laneDefault: String(LANE_CONTINUATION_ENTRY_TIMEOUT_DEFAULT_MS),
    min: 100,
    max: 6000,
    source:
      "A Durable Object call across regions took 156-229 ms at the median (E3-2, scaling.md section 1), and a " +
      "lookup that misses asks the other regions; 1 s leaves room for a slow one on direct DO calls, while the confidential lane entry " +
      "defaults to 4000 ms to match lane-bridge's LANE_CONTINUATION_CALL_MS (2 x 2,000 ms fresh-stub DO lookups inside a 4,500 ms outer " +
      "wait within the 8,000 ms REQUEST_PRE_BUDGET_MS; 7-day unsampled continuation.bind p99 1,245 ms staging, 761 ms prod). It bounds a " +
      "whole lookup (the local store, then on a miss the other stores in parallel, on one deadline) and a whole binding; a request's " +
      "references are looked up in parallel, so a request waits at most this long here. Minimum: 20 times the 2-5 ms of a same-region " +
      "call. Maximum: 6000 ms leaves headroom above 2x p99.",
    doc:
      "How long the gateway waits for a continuation lookup (the local store and, on a miss, the other stores, on one deadline) or a " +
      "binding (default 1000 ms on the main gateway, 4000 ms on the confidential lane entry). A lookup with no answer is 503 " +
      "continuation_lookup_unavailable; a binding with no answer is left unbound (best effort, as in the server version).",
  },
  {
    name: "TOOL_CALL_ID_MINTING",
    key: "toolCallIdMinting",
    workers: ["gateway"],
    type: "enum",
    values: ["off", "on"],
    default: "off",
    source:
      "The server's GRAY_TOOL_CALL_ID_MINTING (crates/gray-gateway/src/config/tool_call_ids.rs, default off; docs/design/tool-call-ids.md " +
      "\"Rollout\"): a build that restores handles ships with it off, and it is turned on once every region runs one. The server runs it on " +
      "in production since #69 (a7ee93d0, deploy/runtime/compose.production.yaml); this deployment turns it on only after it restores every " +
      "handle the server issued (docs/cloudflare-native/tool-call-ids.md section 6).",
    doc:
      "Whether the gateway issues handles in place of tool-call ids not every client passes back intact; off still restores the handles issued " +
      "before. Turn it on only once every region runs a gateway that restores them",
  },
  {
    name: "TOOL_CALL_ID_CACHE_BYTES",
    key: "toolCallIdCacheBytes",
    workers: ["gateway"],
    type: "int",
    default: "4194304",
    min: 0,
    max: 16777216,
    source:
      "The server keeps up to 64 MiB of handles a process (GRAY_TOOL_CALL_ID_CACHE_MIB, crates/gray-gateway/src/config/tool_call_ids.rs) at " +
      "about 200 bytes a handle. An isolate has 128 MB in all (C1), of which the answers in flight may hold ANSWER_HELD_MAX_BYTES (64 MiB) " +
      "and a parse BODY_PARSE_MAX_BYTES at 2.36 times (m0/memory.md): 4 MiB holds about 20,000 handles, the conversations an isolate served " +
      "in its last minutes, and the maximum keeps the cache at an eighth of the isolate. 0: no cache, every lookup asks its shards.",
    doc:
      "Bytes of an isolate's memory for tool-call id handles it looked up or issued in the last ten minutes, so that a conversation's next " +
      "turn served by the same isolate asks no shard (each entry weighed by its strings, its original and a fixed overhead).",
  },
  {
    name: "TOOL_CALL_ID_CALL_TIMEOUT_MS",
    key: "toolCallIdCallTimeoutMs",
    workers: ["gateway"],
    type: "int",
    default: "1000",
    min: 100,
    max: 3000,
    source:
      "As CONTINUATION_CALL_TIMEOUT_MS: a Durable Object call across regions took 156-229 ms at the median (E3-2, scaling.md section 1), and a " +
      "handle a request sends back may live in the region that issued it; 1 s leaves room for a slow one. A request's shards are asked in " +
      "parallel on one deadline, so a lookup or a write waits at most this long. Minimum: 20 times the 2-5 ms of a same-region call. Maximum: " +
      "the 3 s a request may spend on admission before dispatch (ACCOUNT_ADMIT_BUDGET_MS default).",
    doc:
      "How long the gateway waits for a request's tool-call id shards: a lookup with no answer is 503 tool_call_id_lookup_unavailable before " +
      "any provider sees the request; a write with no answer fails the answer with tool_call_id_store_unavailable, not charged.",
  },
  // The model APIs and video jobs (workers/packages/media, workers/gateway/src/media.ts and, at the confidential entry,
  // src/lane/video-jobs.ts and src/lane/video-routes.ts; docs/design/standard-media-at-entry.md section 2.7). The server
  // values cited are crates/gray-gateway/src/inference.rs, apis/images.rs, apis/video.rs, apis/video/poll.rs and
  // apis/video/content.rs.
  {
    name: "MEDIA_RESPONSE_BYTES",
    key: "mediaResponseBytes",
    // The console's model-API checks read an answer under the same bound (@gray/verifier `ServingBounds`).
    workers: ["gateway", "console"],
    type: "int",
    default: "33554432",
    min: 1048576,
    max: 33554432,
    source:
      "Today's server value, 32 MiB (inference.rs MEDIA_RESPONSE_LIMIT), which the server marks picked, not sourced (docs/limits.md, open items). " +
      "Maximum: not raised before E2 measures what an isolate holds (128 MB per isolate, C1; docs/cloudflare-native.md section 3). Minimum: " +
      "one embedding at the widest `dimensions` still fits (16,384 floats at 33 bytes each plus the item and envelope bytes, apis/embeddings.rs " +
      "MAX_DIMENSIONS, FLOAT_BYTES, ITEM_BYTES, ENVELOPE_BYTES, about 0.5 MiB); below it the embeddings API would refuse every request.",
    doc:
      "The largest answer the model APIs read whole: speech audio, embeddings, image answers, transcriptions, " +
      "video creates excepted (1 MiB, a contract constant shared with the admission probe). It also sizes the largest embeddings batch. " +
      "The console's checks read a speech or image answer under the same bound, so that admission reads what serving reads: set it alike on both.",
  },
  {
    name: "LANE_PRIVATE_POOLS",
    key: "lanePrivatePools",
    workers: ["gateway"],
    type: "enum",
    values: ["off", "on"],
    default: "off",
    source:
      "Stage 3A (lane): off by default so a lane entry asks lane-bridge for no private pools, as every entry before it. On, " +
      "an entry's snapshot reads add `private_pools=1`: lane-bridge answers the pools and their reserved lane relay routes to " +
      "an entry's key alone, a pool the lane cannot settle as a paused stub, so its member is refused rather than served publicly.",
    doc:
      "Whether a confidential lane entry asks for private pools with its snapshot reads (`private_pools=1`). Off: none are asked, " +
      "and every request is routed publicly as before.",
  },
  {
    name: "LANE_VIDEO_V25_WIRE",
    key: "laneVideoV25Wire",
    workers: ["gateway"],
    type: "enum",
    values: ["off", "on", "input_terms"],
    default: "off",
    source:
      "docs/design/video-protocol-v2.5.md (two-phase lane-wire rollout): off by default while lane-bridge and entry " +
      "replicas roll out v2.5 readers so writers do not emit `seconds_requested`, `input_media_held`, or `input_media_billed` " +
      "to older strict lane-bridge schemas or older entry replicas polling due batches. Flip to `on` only after lane-bridge, " +
      "account, jobs, and every entry replica run v2.5 (one-way door for lane-bridge once v2.5 records are written). " +
      "`input_terms` also writes `input_images_uploaded` and routes offers that price reference video by resolution or take images free: " +
      "only after lane-bridge and every entry replica read them.",
    doc:
      "Whether gateway/entry video job writers emit Video Protocol v2.5 wire fields (`seconds_requested`, `input_media_held`, " +
      "`input_media_billed`) on `video.put` and `video.update`. Off still reads those fields; turn on only after lane-bridge and " +
      "every entry replica run v2.5.",
  },
  {
    name: "LANE_FIDES_UPSTREAMS",
    key: "laneFidesUpstreams",
    workers: ["gateway"],
    type: "enum",
    values: ["off", "on", "served"],
    default: "off",
    source:
      "docs/design/attested-upstream-rollout.md section 7.3 (R27 fides-cvm/v1): off until a signed fides-cvm/v1 anchor; " +
      "`served` in staging, `on` in production until the owner decides on serving the evidence (ruled 2026-12-25). " +
      "Entry-only; the compose that sets `on` or `served` also gives egress -fides-upstreams.",
    doc:
      "Whether a lane entry verifies and pins fides-cvm/v1 attested upstreams (src/lane/fides-upstream.ts), keeps the evidence " +
      "it checked them with, and sends to them (src/lane/fides-forward.ts). `served` also gives that evidence to the receipt's " +
      "owner (`GET /v1/aci/receipts/{id}/upstream-evidence/{session id}`); `on` keeps it without giving it out. Off: no " +
      "registry, and an endpoint on a fides anchor's host is passed over as unverified.",
  },
  {
    name: "ROUTING_CONGESTION_MODE",
    key: "routingCongestionMode",
    workers: ["gateway"],
    type: "enum",
    values: ROUTING_CONGESTION_MODES,
    default: "off",
    source:
      "Congestion-priced utility routing rollout switch (2026-12-19, PR #3122): off by default everywhere so " +
      "gateway routing stays byte-identical to legacy DeclineMemory until explicitly enabled (`redraw_only` for " +
      "session redraws after pre-dial declines, or `all` once the 7-day replay decision bar passes).",
    doc:
      "Whether isolate-local SoftCapacity congestion pricing runs in utility ranking: `off` (default, legacy " +
      "DeclineMemory only), `redraw_only` (only on session redraws after a pre-dial decline), or `all` (every ranking).",
  },
  {
    name: "VIDEO_POLL_INTERVAL_MS",
    key: "videoPollIntervalMs",
    workers: ["gateway"],
    type: "int",
    default: "5000",
    min: 1000,
    max: 60000,
    source:
      "Today's server cadence: the reconciler advances every pending video job every 5 s (crates/gray-gateway/src/main.rs:101-117). Minimum: " +
      "the server's least time between two polls of one job (apis/video/poll.rs POLL_INTERVAL_MS, 1 s). Maximum: a minute, so a finished " +
      "job is settled within a minute.",
    doc: "How long after one upstream poll a video job at the confidential entry is due again for the next.",
  },
  {
    name: "VIDEO_POLL_MIN_MS",
    key: "videoPollMinMs",
    workers: ["gateway"],
    type: "int",
    default: "1000",
    min: 1000,
    max: 60000,
    source:
      "Today's server value (apis/video/poll.rs POLL_INTERVAL_MS: least time between two upstream polls of one job). Range: as " +
      "VIDEO_POLL_INTERVAL_MS, and at most it (a cross check).",
    doc:
      "The least time between two rounds of an entry replica's due video jobs: each round asks the lane bridge for the jobs whose poll is " +
      "due and polls them.",
  },
  {
    name: "VIDEO_JOB_TTL_SECONDS",
    key: "videoJobTtlSeconds",
    workers: ["gateway"],
    type: "int",
    default: "21600",
    min: 600,
    max: 21600,
    source:
      "Today's server value, 6 hours (apis/video.rs JOB_TTL_SECONDS). Maximum: the server value. Minimum: the 10 minutes of " +
      "VIDEO_MISSING_GRACE_SECONDS, so a missing job can fail as missing before it expires.",
    doc: "A video job not finished this long after creation fails as `expired` after one last poll, and its hold is released.",
  },
  {
    name: "VIDEO_MISSING_POLLS",
    key: "videoMissingPolls",
    workers: ["gateway"],
    type: "int",
    default: "3",
    min: 1,
    max: 100,
    source:
      "Today's server value (apis/video/poll.rs MAX_POLL_FAILURES). Maximum: a hundred, still within the polls of one job at the longest " +
      "interval and TTL.",
    doc: "A job the upstream keeps answering \"no such job\" (404 or 410) for fails after this many answers in a row, over VIDEO_MISSING_GRACE_SECONDS.",
  },
  {
    name: "VIDEO_MISSING_GRACE_SECONDS",
    key: "videoMissingGraceSeconds",
    workers: ["gateway"],
    type: "int",
    default: "600",
    min: 60,
    max: 3600,
    source:
      "Today's server value (apis/video/poll.rs MISSING_GRACE_SECONDS: a job just created, or a briefly misrouting upstream, can answer 404 for " +
      "a moment). Range: a minute to an hour; at most VIDEO_JOB_TTL_SECONDS (a cross check).",
    doc: "How long an upstream must keep answering \"no such job\" before the job fails as `upstream_job_missing`.",
  },
  {
    name: "VIDEO_CONTENT_BYTES",
    key: "videoContentBytes",
    workers: ["gateway"],
    type: "int",
    default: "536870912",
    min: 1048576,
    max: 536870912,
    source:
      "Today's server value, 512 MiB (apis/video/content.rs CONTENT_LIMIT). The bytes stream through and are not held, so the isolate's " +
      "128 MB (C1) does not bound it. Maximum: the server value.",
    doc: "The largest finished video the gateway proxies; a longer transfer is cut off.",
  },
  {
    name: "VIDEO_CONTENT_HEADERS_MS",
    key: "videoContentHeadersMs",
    workers: ["gateway"],
    type: "int",
    default: "30000",
    min: 1000,
    max: 120000,
    source: "Today's server value (apis/video/content.rs HEADERS_TIMEOUT). Range: one second to two minutes.",
    doc: "The longest wait for an upstream's response headers when fetching a finished video or one of its content steps.",
  },
  {
    name: "VIDEO_CONTENT_IDLE_MS",
    key: "videoContentIdleMs",
    workers: ["gateway"],
    type: "int",
    default: "30000",
    min: 1000,
    max: 120000,
    source: "Today's server value (apis/video/content.rs IDLE_TIMEOUT). Range: one second to two minutes.",
    doc: "The longest wait for the next chunk of a finished video's bytes.",
  },
  {
    name: "VIDEO_CONTENT_TOTAL_MS",
    key: "videoContentTotalMs",
    workers: ["gateway"],
    type: "int",
    default: "600000",
    min: 10000,
    max: 1200000,
    source:
      "Today's server value, 10 minutes (apis/video/content.rs TOTAL_TIMEOUT). Maximum: 20 minutes, what a Worker request keeps when the runtime " +
      "is updated (C1, C18 in docs/cloudflare-native.md section 5.6).",
    doc: "The longest whole download of a finished video.",
  },
  {
    name: "JOBS_LOCATION_HINT",
    key: "jobsLocationHint",
    // The gateway (the snapshot's last source) and the console (publish, operations, the chain reader's
    // and the grants' state) reach ConfigDO and the RoundDOs too, and whichever call comes first places
    // the object for good (C51): staging's ConfigDO and all six RoundDOs were created in Singapore by a
    // call without a hint and rebuilt across the Pacific (docs/cloudflare-native/gateway.md section 14).
    workers: ["jobs", "gateway", "console"],
    type: "enum",
    values: LOCATION_HINTS,
    default: "wnam",
    source:
      "The primary database is in western North America, 3 ms from AWS us-west-1 (measured); wnam is the location hint " +
      "for western North America (C51). Placement does not apply to Durable Objects, which run where they were created (C9). Measured " +
      "2026-10-22: a new wnam object is in SJC, 2-3 ms from a Worker there; staging's ConfigDO, created without a hint in Singapore, is 167 ms " +
      "from SJC and took 3.3 s per rebuild (gateway.md section 14).",
    doc:
      "Where gray-jobs' objects that query PostgreSQL are created: ConfigDO (every CONFIG_REBUILD_MS), SchedulerDO (the reconciliation) and " +
      "the RoundDOs (the background ledger: the chain reader, the hourly rounds, the mints and grants, debt mode's readings). The gateway " +
      "and the console pass the same hint on every call they make to ConfigDO and the RoundDOs, so none of them can create one elsewhere; " +
      "the production check holds the three equal.",
  },
  {
    name: "CONFIG_REPLICAS_PER_REGION",
    key: "configReplicasPerRegion",
    workers: ["gateway"],
    type: "int",
    default: "4",
    min: 1,
    max: 32,
    source:
      "docs/cloudflare-native.md section 4.1: 300 isolates checking every 2 s make 150 calls a second (research/map-control.md), and 2-4 " +
      "replicas per region suffice [estimated]; one object takes about 1,000 calls a second (scaling.md section 1). The maximum is the largest " +
      "shard count measured (ACCOUNT_SHARD_COUNT).",
    doc: "How many ConfigReplicaDO copies each region has; an isolate draws one at random when it starts and keeps it for its life.",
  },
  {
    name: "CONFIG_CALL_TIMEOUT_MS",
    key: "configCallTimeoutMs",
    workers: ["gateway", "jobs"],
    type: "int",
    default: "5000",
    min: 250,
    max: 20000,
    source:
      "A Durable Object call across regions took 156-229 ms at the median (scaling.md section 1, m0/raw/dolat-online-20261017.jsonl). A " +
      "snapshot check can also carry the snapshot, up to SNAPSHOT_MAX_BYTES (16 MiB), whose transfer time is not measured yet [estimated; E7 in " +
      "staging]; 5 s is over 20 times the slowest median. Minimum: just above that median. Maximum: an isolate tries three sources in one " +
      "check (its replica, the next one, ConfigDO), and three of these fit in the alert age's 60 s default (CONFIG_ALERT_AGE_MS), so hung " +
      "replicas alone never raise the stale-snapshot alert while ConfigDO answers.",
    doc:
      "How long one call of the snapshot plane may take before it is given up: an isolate's check (then the next source is tried), a " +
      "replica's sync with ConfigDO, and each publication ConfigDO sends to an account or endpoint root (sent again after the next rebuild).",
  },
  {
    name: "CONFIG_HEDGE_MS",
    key: "configHedgeMs",
    workers: ["gateway"],
    type: "int",
    default: "1000",
    min: 50,
    max: 20000,
    source:
      "The slowest healthy replica call measured, a new object's start included: SJC to the wnam replicas 6-46 ms, a new object 0.2-0.66 s " +
      "before it runs (docs/cloudflare-native/gateway.md section 14); 1 s is above both, so a healthy replica is never hedged " +
      "(docs/request-path-availability.md section 4.2, M4). Minimum: above the slowest same-region replica call measured (46 ms). Maximum: " +
      "CONFIG_CALL_TIMEOUT_MS's; cross checks keep it at most CONFIG_CALL_TIMEOUT_MS (a later hedge is the next source in turn) and every " +
      "source of a check asked within REQUEST_PRE_BUDGET_MS.",
    doc:
      "How long an isolate's snapshot check waits for a source before it also asks the next one: its replica, after this the region's next " +
      "replica, after twice this ConfigDO, the first answer that serves taking the check (a source that fails or cannot serve it is followed " +
      "at once). A new isolate's read of the writer's copy in Workers KV is joined by the replicas after this long too " +
      "(docs/request-path-availability.md section 4.2, M4 and M5).",
  },
  {
    name: "INTERNAL_CALL_TIMEOUT_MS",
    key: "internalCallTimeoutMs",
    workers: ["console", "jobs", "gateway"],
    type: "int",
    default: "20000",
    min: 1000,
    max: 60000,
    source:
      "The server's client for the services it calls (MOSS, the identity bridge) times out after 20 s (crates/gray-gateway/src/state.rs:181); " +
      "the setup scripts agent.md hands an agent wait 60 s for each answer (setup.rs opencode_python, urlopen timeout=60), the maximum here " +
      "(checked on gray-console so SnapshotRenewalDO's full worst-case renewal cycle fits strictly below the snapshot renewal bound: min(375 s margin, 225 s renewal age)). " +
      "gray-jobs' wait for the console's payment reconciliation is the same call to another service; the server's mint loop waits for that " +
      "step without a limit (background.rs mints), so this bound only keeps the mints going, and a call given up on is not started again " +
      "until it ends, however long the mint period (CREDIT_MINT_SECONDS).",
    doc:
      "How long the console waits for another Gray Worker or object: the account root, the snapshot writer, gray-gateway's setup catalog and " +
      "the claim window of a network (capped at 32,999 ms on gray-console so SnapshotRenewalDO's full worst-case renewal cycle fits below the 75 s " +
      "snapshot renewal margin). Then the call answers 503; a write that committed says so. In gray-jobs, how long the `mints` object " +
      "waits for the console's payment reconciliation (ConsoleBackground) before it goes on with the mints. In gray-gateway, how long " +
      "`GET /v1/key` waits for the console's key status (its use and its workspace's balance) before it answers 503 " +
      "`billing_admission_unavailable`.",
  },
  // The background ledger's rows (src/ledger.ts).
  // Request content (docs/cloudflare-native/content.md section 3.9): the gateway seals each request's
  // content into R2 as it streams; the content Worker (workers/content) holds the identities and reads.
  {
    name: "CONTENT_ISOLATE_MAX_BYTES",
    key: "contentIsolateMaxBytes",
    workers: ["gateway"],
    type: "int",
    default: "16777216",
    min: 4194304,
    max: 67108864,
    source:
      "docs/cloudflare-native/content.md 3.2 (an allocation, to be set from E2): of an isolate's 128 MB (C1), the gateway's own largest blocks at " +
      "once (a held answer of ANSWER_HELD_MAX_BYTES 64 MiB, a tier B body of 24 MiB, a snapshot of up to 16 MiB) leave about 24 MiB; content " +
      "takes two thirds of that. Range 4-64 MiB (content.md 3.9).",
    doc:
      "The most bytes the request content writers of one isolate hold together: the frames they keep, the blocks waiting to be compressed and " +
      "sealed, the sealed chunks waiting for their upload and the piece being uploaded, a body's rest copied out. Past 75% the writers with the " +
      "most sealed bytes upload early; a writer that cannot get room stops storing that part (truncated, capture_budget), and one that cannot open " +
      "stores nothing (shed). The request itself is always served.",
  },
  {
    name: "CONTENT_PIECE_BYTES",
    key: "contentPieceBytes",
    workers: ["gateway"],
    type: "int",
    default: "1048832",
    min: 262208,
    max: 4195328,
    check: (n) => (n % 65552 === 0 ? null : `${n} is not a whole number of age chunks (65,552 bytes each)`),
    source:
      "docs/cloudflare-native/content.md 3.2 and 9: 16 age chunks (16 x 65,552 bytes, about 1 MiB); the load test's average sealed request " +
      "(133-200 KB) and a heavy Claude Code request's median (about 0.68 MB) are both one PUT. Range 4-64 chunks; the format allows at most 64 " +
      "chunks in a piece (content.md 4.3).",
    doc: "A piece of this many sealed bytes is written to R2 once it is sealed; what is left at the end goes into the tail object. Whole age chunks only.",
  },
  {
    name: "CONTENT_PUT_TIMEOUT_MS",
    key: "contentPutTimeoutMs",
    workers: ["gateway"],
    type: "int",
    default: "30000",
    min: 1000,
    max: 30000,
    source:
      "docs/cloudflare-native/content.md 3.3: the platform's 30 s for waitUntil (developers.cloudflare.com/workers/runtime-apis/context/): a PUT " +
      "that does not fit in the end window is not worth waiting for mid-stream either. To be set from E-C1's p99.",
    doc: "The longest one PUT of a piece or of the tail object is waited for (never past the content deadline). The R2 binding takes no AbortSignal: a late answer is not waited for, and an orphan it leaves is swept.",
  },
  {
    name: "CONTENT_TAIL_RESERVE_MS",
    key: "contentTailReserveMs",
    workers: ["gateway"],
    type: "int",
    default: "7000",
    min: 2000,
    max: 10000,
    source:
      "docs/request-path-availability.md 4.2 M9: what the record needs after the content, one send that does not answer (SINK_SEND_TIMEOUT_MS, " +
      "3 s), one retry of it (3 s) and one put of the record to the R2 outbox (1 s): 7 s. With 3 s (content.md 3.6, the settlement's reserve " +
      "until 2026-10-30) a content tail slowed by R2 left the index row one try and no retry (#164's retry starts only while 4 s are left). " +
      "At least two send timeouts and a second for the put (a cross check). To be revisited with the Queue send's p99 from E-C1.",
    doc:
      "The content deadline is the end of the answer plus the platform's 30 s less this: then the content work stops, the content is failed " +
      "with `deadline` if it was not written, and the index row, the wide event and the point are sent, a failed send retried or written to " +
      "the R2 outbox within what is left (sinks.ts `emitRecord`).",
  },
  {
    name: "INDEX_SEND_RETRY_MS",
    key: "indexSendRetryMs",
    workers: ["gateway"],
    type: "int",
    default: "100",
    min: 50,
    max: 5000,
    source:
      "Cloudflare's exponential backoff for a failed platform call, 100 ms doubling with each failure (developers.cloudflare.com/" +
      "durable-objects/best-practices/error-handling, read 2026-10-29; the account shards' SHARD_RETRY_BASE_MS). Queues documents a send " +
      "that throws past the per-queue throughput (5,000 messages a second) 'until your producer falls below the limit' " +
      "(developers.cloudflare.com/queues/platform/limits, read 2026-10-29), and no backoff of its own. Staging 2026-10-29 13:50:06-13:50:32Z " +
      "(shard-verify run A): 18 index sends failed with `Error` in a 26 s platform window and their request records were lost; nothing sent " +
      "them again.",
    doc:
      "After a send of a request's index row to the request-index Queue that failed with an error the gateway waits this long and sends it " +
      "again, doubling the wait each time up to INDEX_SEND_RETRY_MAX_MS, while the next try can still end (SINK_SEND_TIMEOUT_MS) with the " +
      "outbox put's share left before the platform's 30 s after the answer end (AFTER_CLIENT_LEFT_MS); then the row goes to the R2 outbox. " +
      "A send that does not answer is not tried again: it goes to the outbox at once.",
  },
  {
    name: "INDEX_SEND_RETRY_MAX_MS",
    key: "indexSendRetryMaxMs",
    workers: ["gateway"],
    type: "int",
    default: "4000",
    min: 250,
    max: 10000,
    source:
      "ctx.waitUntil() extends a request 'for up to 30 seconds after the response is sent or the client disconnects', shared by all its " +
      "waitUntil calls, after which they are cancelled (developers.cloudflare.com/workers/runtime-apis/context, read 2026-10-29). With the " +
      "first wait at 100 ms, a cap of 4 s gives about ten tries within the 26 s a try may start in (a send timeout and the outbox put's share kept back for the last one), " +
      "the last ones 4 s apart, so a failure window like staging's 26 s at 13:50Z (INDEX_SEND_RETRY_MS) still meets a try after it ends for " +
      "a request that finished in its first seconds. Maximum: a third of the 30 s. At least INDEX_SEND_RETRY_MS (a cross check).",
    doc: "The longest wait between two sends of one index row.",
  },
  {
    name: "SINK_SEND_TIMEOUT_MS",
    key: "sinkSendTimeoutMs",
    workers: ["gateway"],
    type: "int",
    default: "3000",
    min: 500,
    max: 4500,
    source:
      "docs/request-path-availability.md 4.2 M9. Queues documents no time limit on a send (developers.cloudflare.com/queues/platform/limits, " +
      "read 2026-10-29) and Workers set none on a subrequest (developers.cloudflare.com/workers/platform/limits/#subrequests): a send that " +
      "hung waited until the platform cancelled the request's waitUntil at 30 s and its record was lost without a log line. 3 s: the longest " +
      "one platform call the request path waits for (ACCOUNT_ADMIT_BUDGET_MS: the measured 3,056 ms root-call maximum, soak r4); a healthy " +
      "send answers in milliseconds (its p99 is E-C1's to measure, docs/cloudflare-native/content.md 13), so the bound only turns a hang into " +
      "a failure. At most half of CONTENT_TAIL_RESERVE_MS less a second (a cross check), so the reserve holds a send, a retry and the put.",
    doc:
      "How long the gateway waits for one send of a request's index row (Queue) or wide event (Pipelines). A send that has not answered by " +
      "then is given up, not tried again (it keeps its connection until it settles, outbound.ts), and the record goes to the R2 outbox " +
      "(sinks.ts `emitRecord`); the send may still land, and gray-jobs keeps the row once, readers the event once (its id).",
  },
  {
    name: "CONTENT_REQUEST_BLOCK_BYTES",
    key: "contentRequestBlockBytes",
    workers: ["gateway"],
    type: "int",
    default: "262144",
    min: 65536,
    max: 1048576,
    source:
      "docs/cloudflare-native/content.md 3.9 and 13 (measured in local workerd 2026-10-18): deflate in 256 KiB blocks compresses within 0.5-1.8% " +
      "of the whole; 64 KiB blocks lose 2.2-7.0%. Maximum: the request record's 1 MiB (content.md 4.2).",
    doc: "The request body is sealed in records of this many bytes, compressed one at a time.",
  },
  {
    name: "CONTENT_DEFLATE_LEVEL",
    key: "contentDeflateLevel",
    workers: ["gateway"],
    type: "int",
    default: "6",
    min: 1,
    max: 9,
    source: "zlib's default level; docs/cloudflare-native/content.md 13 (measured 2026-10-18): level 6 takes 2.5-6.5 times level 1's time for 7-22% better ratios.",
    doc: "The deflate level of every content record.",
  },
  {
    name: "CONTENT_RECIPIENT_KEYS",
    key: "contentRecipientKeys",
    workers: ["gateway"],
    type: "text",
    default: "",
    textCheck: (v) => {
      if (v === "") return null;
      const seen = new Set<string>();
      for (const entry of v.split(",").map((e) => e.trim()).filter((e) => e !== "")) {
        const at = entry.indexOf(":");
        if (at <= 0) return "each entry is kid:base64";
        const kid = entry.slice(0, at);
        if (seen.has(kid)) return `key ${kid} appears twice`;
        seen.add(kid);
        if (!/^[A-Za-z0-9+/]{43}=$/.test(entry.slice(at + 1))) return `key ${kid} is not base64 of 32 bytes`;
      }
      return null;
    },
    source:
      "docs/cloudflare-native/content.md 2.7: the public halves of the content Worker's signing keys, `kid:base64(32-byte Ed25519 public key)`, " +
      "the form of jobs' SNAPSHOT_VERIFYING_KEYS; both keys of a rotation at once (6.2). Empty: no record verifies, no content is sealed.",
    doc:
      "The keys the gateway verifies recipient records with, once per isolate and record. A record that does not verify, or that names a key not " +
      "here, is never sealed to: the content is failed with recipient_invalid and a security alert is logged.",
  },
  {
    name: "DARK_POOL_COMMITMENT",
    key: "darkPoolCommitment",
    // The account root runs in gray-credit, which reads the gateway's settings (credit/src/api/account-root.ts).
    workers: ["gateway"],
    type: "enum",
    values: DARK_POOL_MODES,
    default: "off",
    source:
      "Committed private pools (pool-commitment design, sections 4 and 11): the account root reserves a pool term's commitment from the paid " +
      "balance only while this is `on`. Kept off until every account shard runs code that knows commit pools, then turned on; turned off " +
      "before any rollback, which waits until every commitment has closed and its commit pools are pruned. Refuses any unknown value.",
    doc:
      "Whether the account root reserves private-pool commitments (`off` by default everywhere; `off` answers reserveCommitment `unavailable`).",
  },
  {
    name: "KEY_SOFT_CAP_TAIL_MICROUSD",
    key: "keySoftCapTailMicrousd",
    // The account root runs in gray-credit, which reads the gateway's settings (credit/src/api/account-root.ts); the
    // console tells a workspace's members which cap its keys have (Keys, Docs). Production's check requires one value in both.
    workers: ["gateway", "console"],
    type: "int",
    default: "0",
    min: 0,
    // @gray/holds MAX_ENTRY_MICROUSD: the most one text request is ever held for.
    max: 100_000_000,
    source:
      "Key spend limit soft cap (feedback round 3 item 2; ruled 2026-12-13 on the owner's word). 0, the hard cap, in every " +
      "environment until its own switch step: account shards and roots everywhere must first run code that reads `keytail/` pools (a code " +
      "rollback below it is refused once a tail was granted; the rollback is this var back to 0). Production's value when on: 100000000 " +
      "(MAX_ENTRY_MICROUSD), so a tail covers the largest hold (production 7 days to 2026-12-13: keyed holds p99 $14.01, max $25.70) and " +
      "min(limit, it) keeps a small key within double its limit.",
    doc:
      "The key spend limit soft cap's tail ceiling, in micro-USD: when a key's limit has something left but less than a request may cost, the " +
      "request runs, and the rest of its hold comes from a tail of at most min(limit, this) a period. A key's spend in a period never passes " +
      "its limit plus that. 0: the hard cap (a request is refused when the limit cannot hold all it may cost).",
  },
  {
    name: "KEY_SOFT_CAP_WORKSPACES",
    key: "keySoftCapWorkspaces",
    workers: ["gateway", "console"],
    type: "text",
    default: "none",
    source:
      "The key soft cap's canary (its m-order): one of Gray's own workspaces first, then `*` once approved. `none`: no workspace, the " +
      "hard cap everywhere, whatever KEY_SOFT_CAP_TAIL_MICROUSD says.",
    textCheck: workspaceListProblem,
    doc: "The workspaces the key spend limit soft cap is on for: `*` for every workspace, a comma-separated list, or `none`.",
  },
  {
    name: "ACCOUNT_DISCOUNT_BALANCE_PERCENT",
    key: "accountDiscountBalancePercent",
    // The account root runs in gray-credit, which reads the gateway's settings (credit/src/api/account-root.ts); gray-credit's
    // own row of the same name has no default, so every environment that runs account roots states it.
    workers: ["gateway"],
    type: "int",
    // 0: no discount room at all, the closed side, for a Worker that runs no account root.
    default: "0",
    min: 0,
    max: 10_000,
    source:
      "Brief 25 item 6 (2026-12-14): the debt allowance (`exposure`) counts every paid top-up and never shrinks as the money is spent, so " +
      "a workspace with $1 left of $1,000 paid could hold $999 of discount and run that far past its balance in one burst. The root now " +
      "grants discount only within min(exposure, left of the balance x this / 100, ACCOUNT_DISCOUNT_CAP_MICROUSD) " +
      "(@gray/account discount-room.ts). 200 (the brief's factor 2) wherever account roots run.",
    doc:
      "Debt mode's discount room as a percent of what is left of the workspace's balance: the discount all its shards hold together never " +
      "passes this share of the balance left (and never the paid top-ups or ACCOUNT_DISCOUNT_CAP_MICROUSD). 0: no discount.",
  },
  {
    name: "ACCOUNT_DISCOUNT_CAP_MICROUSD",
    key: "accountDiscountCapMicroUsd",
    workers: ["gateway"],
    type: "int",
    // 0: no discount room at all, as ACCOUNT_DISCOUNT_BALANCE_PERCENT's default.
    default: "0",
    min: 0,
    max: 1_000_000_000,
    source:
      "Brief 25 item 6 (2026-12-14): the hard cap on debt mode's discount for any one workspace, whatever its balance and paid top-ups. " +
      "100000000 ($100, @gray/holds MAX_ENTRY_MICROUSD, the most one text request is ever held for) wherever account roots run, so one " +
      "workspace never runs more than that past its balance.",
    doc: "The most debt mode's discount one workspace may have out at its shards, in micro-USD. 0: no discount.",
  },
  {
    name: "ACCOUNT_WORKSPACE_MAX_CONCURRENT",
    key: "accountWorkspaceMaxConcurrent",
    workers: ["gateway", "console"],
    type: "int",
    default: "0",
    min: 0,
    max: WORKSPACE_MAX_CONCURRENT_MAX,
    source:
      "Per-workspace concurrent in-flight hold cap (2026-12-16): caps live non-expired open holds per workspace on AccountShardDO " +
      "across both confidential-lane and gateway traffic so a single workspace cannot starve shared supplier capacity. " +
      "0 disables enforcement in local/test defaults; production sets 20 with live SNAPSHOT_KV dial-down via workspace-limits:v1.",
    doc: "Maximum concurrent in-flight holds per workspace enforced by AccountShardDO (0 disables enforcement).",
  },
  {
    name: "ACCOUNT_WORKSPACE_CONCURRENCY_OVERRIDES",
    key: "accountWorkspaceConcurrencyOverrides",
    workers: ["gateway", "console"],
    type: "text",
    default: "",
    textCheck: workspaceConcurrencyOverridesProblem,
    source:
      "Per-workspace concurrency override list (2026-12-16): comma-separated workspaceId:limit pairs (1..1000) for VIP or internal workspaces " +
      "above ACCOUNT_WORKSPACE_MAX_CONCURRENT. Live SNAPSHOT_KV overrides take precedence over env overrides.",
    doc: "Optional comma-separated workspaceId:limit overrides for ACCOUNT_WORKSPACE_MAX_CONCURRENT (empty for none).",
  },
  {
    name: "ACCOUNT_WORKSPACE_MAX_RPM",
    key: "accountWorkspaceMaxRpm",
    workers: ["gateway", "console"],
    type: "int",
    default: "0",
    min: 0,
    max: WORKSPACE_MAX_RPM_MAX,
    source:
      "Per-workspace admitted requests-per-minute cap (2026-12-16): bounds aggregate keyed admissions across all API keys of a workspace " +
      "per UTC minute on AccountShardDO so creating multiple API keys cannot multiply workspace throughput past launch capacity. " +
      "0 disables enforcement in local/test defaults; production sets 240 with live SNAPSHOT_KV dial-down via workspace-limits:v1.",
    doc: "Maximum admitted keyed requests per UTC minute across all keys of one workspace on AccountShardDO (0 disables enforcement).",
  },
  {
    name: "ACCOUNT_WORKSPACE_RPM_OVERRIDES",
    key: "accountWorkspaceRpmOverrides",
    workers: ["gateway", "console"],
    type: "text",
    default: "",
    textCheck: workspaceRpmOverridesProblem,
    source:
      "Per-workspace RPM override list (2026-12-16): comma-separated workspaceId:limit pairs (1..10000) for VIP or internal workspaces " +
      "above ACCOUNT_WORKSPACE_MAX_RPM. Live SNAPSHOT_KV overrides take precedence over env overrides.",
    doc: "Optional comma-separated workspaceId:limit overrides for ACCOUNT_WORKSPACE_MAX_RPM (empty for none).",
  },
  {
    name: "DEBT_MODE",
    key: "debtMode",
    workers: ["gateway", "console"],
    type: "enum",
    values: DEBT_MODES,
    laneDefault: "off",
    source:
      "GRAY_DEBT_MODE of the server, off or auto (crates/gray-gateway/src/config/mod.rs:84-86, debt_mode.rs:60). No default (ruled " +
      "2026-12-13): every environment states it, and production's check holds the gateway's and the " +
      "console's equal. The confidential lane's switch is gray-lane-bridge's own DEBT_MODE (read through this row, `debt.mode`, since " +
      "2026-12-14), which production's check holds equal to the gateway's; a lane entry's own value stays off and decides nothing.",
    shown: "off",
    doc:
      "Debt mode (docs/holds-debt-mode.md), which the operators' ledger overview reports: off holds every request for the most it can cost; auto " +
      "lets a gateway whose release has debt mode hold a workspace that paid for credit for what a text request is expected to cost and let it owe " +
      "what its balance cannot cover, and is turned on only once every gateway runs such a release",
  },
  {
    name: "DEBT_MODE_WORKSPACES",
    key: "debtModeWorkspaces",
    workers: ["gateway"],
    type: "text",
    laneDefault: "none",
    source:
      "Debt mode's canary: one of Gray's own funded workspaces first, then `*` once approved. No default: every " +
      "environment states it, gray-lane-bridge's too (the confidential lane's list, held equal to the gateway's). A malformed value lists no workspace at run time (`listsWorkspace`, fail closed) instead of failing every " +
      "request, and the deploy checks refuse it (`workspaceListProblem`).",
    textCheck: () => null,
    doc: "The workspaces debt mode is on for while DEBT_MODE is auto: `*` for every workspace, a comma-separated list, or `none`.",
  },
  {
    name: "SUPPLIER_HOLDBACK_FROM",
    key: "supplierHoldbackFrom",
    // gray-jobs holds from it; gray-console tells the supplier on Earnings that it applies and from when. Production's
    // check (workers/production/src/check.ts) requires one value in both.
    workers: ["jobs", "console"],
    type: "text",
    default: "off",
    source:
      "Supplier payout holdback (docs/design/supplier-payout-holdback.md; owner 2026-12-11): prospective only, " +
      "so its cutover is set by its own switch step once the owner fixes the effective date. Off by default in every environment, as the " +
      "dark-pool switches are: off holds nothing and pays as before.",
    textCheck: (value) =>
      value === "off" || (/^(0|[1-9][0-9]{0,15})$/.test(value) && Number.isSafeInteger(Number(value)))
        ? null
        : 'must be "off" or a Unix time in milliseconds',
    doc:
      "`off`, or the Unix time in milliseconds from which payout rounds hold back 30 % of each supplier's earnings for 30 days " +
      "(the jobs payout holdback); earnings of requests before it pay in full. The console's provider earnings say from when it applies.",
  },
  {
    name: "SUPPLIER_PROBATION_DAILY_PAYOUT_CAP_MICROUSD",
    key: "supplierProbationDailyPayoutCapMicrousd",
    // gray-jobs caps probation payouts with it; gray-console reports the effective daily cap on Earnings.
    // Production's check (workers/production/src/check.ts) requires one non-unset value in both.
    workers: ["jobs", "console"],
    type: "text",
    // `unset` is no cap value: a payout round refuses to run without one (fail closed; the chain driver pages), and the
    // rest of gray-jobs runs on. A required row would refuse every gray-jobs config, deposits and ledger included.
    default: "unset",
    source:
      "Owner 2026-12-15 11:40Z: USD 50,000 a UTC day for every supplier in probation (Bedrock design adjustments section 2 item 6, review F20). " +
      "No number in code: each environment states it in its wrangler vars, and a round refuses to pay without it.",
    textCheck: (value) =>
      value === "unset" || (/^[1-9][0-9]{0,15}$/.test(value) && Number(value) <= 1_000_000_000_000_000) ? null : 'must be "unset" or a whole number of micro-USD from 1 to 1000000000000000',
    doc:
      "The most a payout round pays a supplier in probation (not yet established, or with a fraud or SLA ruling) in one UTC day, in micro-USD; " +
      "what does not fit waits for a later round. An operator's per-supplier cap replaces it. `unset`: payout rounds do not run.",
  },
  {
    name: "LEDGER_SINCE",
    key: "ledgerSince",
    // gray-console only: GET /config `credit.ledger_since_ms`. Production's check (workers/production/src/check.ts)
    // requires a time once credit runs on mainnet 4326, the chain its testnet ledger was archived for.
    workers: ["console"],
    type: "text",
    default: "off",
    source:
      "Chain cutover (docs/cloudflare-native/cutover.md 11.6): `database ledger-archive-reset` archives and empties the ledger " +
      "tables and keeps request_logs and route_activity, whose rows carry no chain. Off by default: a ledger never reset has " +
      "no earlier rows.",
    textCheck: (value) =>
      value === "off" || (/^(0|[1-9][0-9]{0,15})$/.test(value) && Number.isSafeInteger(Number(value)))
        ? null
        : 'must be "off" or a Unix time in milliseconds',
    doc:
      "`off`, or the Unix time in milliseconds at which the current credit ledger began (the cutover's ledger archive-reset). " +
      "The pages show a request logged before it, and a route's last paid request before it, as charged on the archived " +
      "ledger instead of waiting for a charge record that no longer exists.",
  },
  {
    name: "DECLINING_MIN_DECLINES",
    key: "decliningMinDeclines",
    workers: ["jobs", "console"],
    type: "int",
    default: "5",
    min: 1,
    max: 1000,
    source: "Production read 2026-12-12 (request_logs.route_attempts, 7 days): the busy relay that serves had decline-only runs of at most 186 min, and the relay that stopped serving whole models had 5 to 13 declines over 52 to 58 h (Fable 5: 7 over 53.8 h). Ruled 2026-12-12 (@gray/snapshot declining.ts). Low on purpose: a relay that declines a rarely asked model sees few requests.",
    doc: "How many bare relay_declined attempts in a row, with nothing served or dialed between them, a route needs before the model listings drop it.",
  },
  {
    name: "DECLINING_MIN_AGE_MS",
    key: "decliningMinAgeMs",
    workers: ["jobs", "console"],
    type: "int",
    default: "21600000",
    min: 600000,
    max: 604800000,
    source: "Production read 2026-12-12 (request_logs.route_attempts, 7 days): the busy relay that serves had decline-only runs of at most 186 min, and the relay that stopped serving whole models had 5 to 13 declines over 52 to 58 h (Fable 5: 7 over 53.8 h). Ruled 2026-12-12 (@gray/snapshot declining.ts). About twice the busy relay's longest decline-only run, so a relay that serves the traffic it wants never reaches it.",
    doc: "How long before now a route's first decline of the run must lie before the model listings drop it (milliseconds, 6 h by default).",
  },
  {
    name: "DECLINING_CHECK_INTERVAL_MS",
    key: "decliningCheckIntervalMs",
    workers: ["console"],
    type: "int",
    default: "1800000",
    min: 300000,
    max: 21600000,
    source: "Ruled 2026-12-12: a declining route's own Gray check is the main way back to the listing (a served check lists it again, a declined one keeps it unlisted), so it runs well inside the 6 h lapse; one request each, on declining routes only.",
    doc: "How often console maintenance sends one model check to a route whose relay declines every request for its model (milliseconds, 30 min by default).",
  },
  {
    name: "DECLINING_RECOVERY_CEILING_MS",
    key: "decliningRecoveryCeilingMs",
    workers: ["jobs", "console"],
    type: "int",
    default: "7200000",
    min: 600000,
    max: 86400000,
    source: "Brief 10 S2-b (2026-12-14): a declining route lists again only on a served or passing attempt, never after a quiet spell, so its Gray check is its way back and must come within a hard ceiling. Four check intervals (30 min each): a check delayed by a full queue, a retry wait or a deferral still runs within it, since an overdue declining route is planned first and its endpoint skips those waits.",
    doc: "The longest a route whose relay declines every request for its model may go without its model check: past it, console maintenance plans the check ahead of routine work and past retry and deferral waits (milliseconds, 2 h by default). Must exceed DECLINING_CHECK_INTERVAL_MS and stay under DECLINING_WINDOW_MS.",
  },
  {
    name: "DECLINING_WINDOW_MS",
    key: "decliningWindowMs",
    workers: ["jobs", "console"],
    type: "int",
    default: "604800000",
    min: 3600000,
    max: 604800000,
    source: "Production read 2026-12-12 (request_logs.route_attempts, 7 days): the busy relay that serves had decline-only runs of at most 186 min, and the relay that stopped serving whole models had 5 to 13 declines over 52 to 58 h (Fable 5: 7 over 53.8 h). Ruled 2026-12-12 (@gray/snapshot declining.ts). 7 days, the uptime lookback: a 24 h window would have missed Fable 5, whose 7 declines span 53.8 h. The read takes 93 ms on production.",
    doc: "How far back gray-jobs reads request_logs for routes' decline runs (milliseconds, 7 days by default).",
  },
];

export const GATEWAY_CROSS_CHECKS: readonly CrossCheck[] = [
  {
    workers: ["gateway"],
    names: ["ACCOUNT_ROOT_CALL_TIMEOUT_MS", "ACCOUNT_ADMIT_BUDGET_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most ACCOUNT_ADMIT_BUDGET_MS (${b})`),
    source:
      "A shard's call to the root serves the admits that wait for it, the gateway's later attempts on the same shard included; past the " +
      "admission budget none of them is left, and a call that hangs longer only keeps the next ones from asking afresh " +
      "(ACCOUNT_ROOT_CALL_TIMEOUT_MS source).",
  },
  {
    workers: ["gateway"],
    names: ["PEER_DOWN_MS", "PEER_DOWN_MAX_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most PEER_DOWN_MAX_MS (${b})`),
    source: "A down peer's first rest doubles up to the longest (docs/confidential-lane-stack-routing.md section 4.7, row 1); a first rest above it would be cut at once.",
  },
  {
    workers: ["gateway"],
    names: ["PEER_DOWN_MAX_MS", "PEER_RECHECK_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most PEER_RECHECK_MS (${b})`),
    source: "A peer down for a transient fault (a dial, a list, a hello it could not get) is never rested longer than one refused on its evidence (PEER_DOWN_MAX_MS source).",
  },
  {
    workers: ["gateway"],
    names: ["PEER_RENEW_MS", "PEER_CALL_MS"],
    check: (a, b) => (a >= 4 * b ? null : `${a} must be at least four PEER_CALL_MS (4 x ${b})`),
    source:
      "A renewal is at most four background calls (the attestation, the pin push, the challenge, the hello), each bounded by " +
      "PEER_CALL_MS, and the old pin serves only until it lapses: the renewal starts early enough to end before (PEER_RENEW_MS source).",
  },
  {
    workers: ["gateway"],
    names: ["INDEX_SEND_RETRY_MS", "INDEX_SEND_RETRY_MAX_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most INDEX_SEND_RETRY_MAX_MS (${b})`),
    source: "The first wait doubles up to the longest (INDEX_SEND_RETRY_MAX_MS source).",
  },
  {
    workers: ["gateway"],
    names: ["SINK_SEND_TIMEOUT_MS", "CONTENT_TAIL_RESERVE_MS"],
    check: (a, b) => (2 * a + OUTBOX_PUT_SHARE_MIN_MS <= b ? null : `twice ${a} and ${OUTBOX_PUT_SHARE_MIN_MS} ms must fit in CONTENT_TAIL_RESERVE_MS (${b})`),
    source:
      "The reserve after the content holds a send that does not answer, one retry and the put to the R2 outbox (CONTENT_TAIL_RESERVE_MS " +
      "source); the put's share is what the two sends leave, at least OUTBOX_PUT_SHARE_MIN_MS.",
  },
  {
    workers: ["gateway"],
    names: ["ACCOUNT_VERSION_CHECK_MS", "ACCOUNT_LEASE_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most ACCOUNT_LEASE_MS (${b})`),
    source: "An active shard's background check renews its lease before the lease runs out (ACCOUNT_LEASE_MS doc).",
  },
  {
    workers: ["gateway"],
    names: ["ACCOUNT_IDLE_RETURN_MS", "ACCOUNT_STANDING_RETURN_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most ACCOUNT_STANDING_RETURN_MS (${b})`),
    source: "The standing allowance is what the idle return keeps; it goes back after the longer idle (ACCOUNT_STANDING_RETURN_MS source).",
  },
  {
    workers: ["gateway"],
    names: ["ENDPOINT_IDLE_RETURN_SECONDS", "ENDPOINT_STANDING_RETURN_SECONDS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most ENDPOINT_STANDING_RETURN_SECONDS (${b})`),
    source: "The standing permit is what the idle return keeps; it goes back after the longer idle (ENDPOINT_STANDING_RETURN_SECONDS source).",
  },
  {
    workers: ["gateway"],
    names: ["ACCOUNT_VERSION_CHECK_MS", "ACCOUNT_KEY_LIST_MAX_AGE_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most ACCOUNT_KEY_LIST_MAX_AGE_MS (${b})`),
    source: "An active shard's background check renews the key list before it is too old for a key's admit (ACCOUNT_KEY_LIST_MAX_AGE_MS doc).",
  },
  {
    workers: ["gateway"],
    names: ["ACCOUNT_KEY_LIST_MAX_AGE_MS", "ACCOUNT_LEASE_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most ACCOUNT_LEASE_MS (${b})`),
    source: "Past the lease a shard admits nothing without the root, so a longer key-list age would change nothing (ACCOUNT_KEY_LIST_MAX_AGE_MS source).",
  },
  {
    workers: ["gateway"],
    names: ["ACCOUNT_STANDING_RETURN_MS", "ACCOUNT_LEASE_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most ACCOUNT_LEASE_MS (${b})`),
    source:
      "A standing allowance spares the first request after a pause a call to the root only while the shard's lease still runs; past the lease " +
      "that request asks the root anyway (ACCOUNT_STANDING_RETURN_MS source).",
  },
  {
    workers: ["gateway"],
    names: ["ANSWER_MARGIN_MS", "ACCOUNT_ADMIT_ATTEMPT_MS"],
    check: (a, b) => (a < b ? null : `${a} must be below ACCOUNT_ADMIT_ATTEMPT_MS (${b})`),
    source: "A shard answers by the attempt's wait less the margin: a margin as long as the wait leaves the shard no time to wait for its root.",
  },
  {
    workers: ["gateway"],
    names: ["LANE_BRIDGE_ANSWER_MARGIN_MS", "ACCOUNT_ADMIT_ATTEMPT_MS"],
    check: (a, b) => (a < b ? null : `${a} must be below ACCOUNT_ADMIT_ATTEMPT_MS (${b})`),
    source: "The lane tells the bridge the attempt's wait less the margin: a margin as long as the wait leaves the shard nothing to wait with.",
  },
  {
    workers: ["gateway"],
    names: ["ACCOUNT_ADMIT_ATTEMPT_MS", "ACCOUNT_ADMIT_BUDGET_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most ACCOUNT_ADMIT_BUDGET_MS (${b})`),
    source: "An attempt is part of the budget (ACCOUNT_ADMIT_ATTEMPT_MS source), as in today's server (deploy/runtime/compose.production.yaml:101-102).",
  },
  {
    workers: ["gateway"],
    names: ["ACCOUNT_HOLD_MARGIN_MS", "ACCOUNT_ADMIT_BUDGET_MS"],
    check: (a, b) => (a >= b ? null : `${a} must be at least ACCOUNT_ADMIT_BUDGET_MS (${b})`),
    source: "The margin covers the gateway's settlement retries, which run for up to the admission budget (ACCOUNT_HOLD_MARGIN_MS source).",
  },
  {
    workers: ["gateway"],
    names: ["ACCOUNT_HOLD_MARGIN_MS", "REQUEST_POST_BUDGET_MS"],
    check: (a, b) =>
      a >= b + WITHHELD_BUDGET_MS
        ? null
        : `${a} must be at least REQUEST_POST_BUDGET_MS (${b}) + WITHHELD_BUDGET_MS (${WITHHELD_BUDGET_MS}) (${b + WITHHELD_BUDGET_MS})`,
    source:
      "The hold margin covers both the foreground post-phase budget (REQUEST_POST_BUDGET_MS) and the background " +
      "settlement/withheld retry budget (WITHHELD_BUDGET_MS = 15,000 ms), so a late charge after the outer deadline " +
      "never lands after the hold expires.",
  },
  {
    workers: ["gateway"],
    names: ["PROJECTION_RETRY_MAX_MS", "PROJECTION_INTERVAL_MS"],
    check: (a, b) => (a >= b ? null : `${a} must be at least PROJECTION_INTERVAL_MS (${b})`),
    source: "The back-off starts at the projection interval and doubles; a cap below the interval would retry faster than a working shard sends.",
  },
  {
    workers: ["gateway"],
    names: ["ACCOUNT_ADMIT_BUDGET_MS", "CONTENT_TAIL_RESERVE_MS"],
    check: (a, b) => {
      const reserve = afterClientLeftFinalizeReserveMs(b);
      const maxBudget = AFTER_CLIENT_LEFT_MS - reserve;
      return a <= maxBudget
        ? null
        : `${a} plus post-disconnect finalize reserve (${reserve} ms from CONTENT_TAIL_RESERVE_MS ${b}) must be at most AFTER_CLIENT_LEFT_MS (${AFTER_CLIENT_LEFT_MS})`;
    },
    source:
      "Post-disconnect foreground settlement (ACCOUNT_ADMIT_BUDGET_MS) plus effective record reserve " +
      "(max(7 s, CONTENT_TAIL_RESERVE_MS)), 1 s clock skew, and 1 s slack must fit inside the platform's " +
      "30 s waitUntil cap (AFTER_CLIENT_LEFT_MS) so drain + settle + effectiveRecordReserve + skew < 30 s holds universally.",
  },
  {
    workers: ["gateway"],
    names: ["FREE_DISCONNECT_MIN_COUNT", "FREE_DISCONNECT_MIN_VOLUME"],
    check: (a, b) => (a <= b ? null : `${a} must be at most FREE_DISCONNECT_MIN_VOLUME (${b})`),
    source: "A key cannot record more qualifying free disconnects than total admitted requests before reaching minimum volume (CASE-05 B1).",
  },
  {
    workers: ["gateway"],
    names: ["CONFIG_CALL_TIMEOUT_MS", "CONFIG_ALERT_AGE_MS"],
    check: (a, b) => (3 * a <= b ? null : `three calls of ${a} must fit in CONFIG_ALERT_AGE_MS (${b})`),
    source:
      "One check asks up to three sources (@gray/snapshot SNAPSHOT_SOURCES), each for up to this long, the last at most twice CONFIG_HEDGE_MS " +
      "(at most this long, a cross check) after the first: it ends before the copy crosses the alert age, so replicas that hang never raise the " +
      "stale alert while ConfigDO answers (CONFIG_CALL_TIMEOUT_MS source). The alert age is at most CONFIG_MAX_AGE_MS, so the check also ends " +
      "before the refusal, which this bound kept before the owner's decision of 2026-10-18.",
  },
  {
    workers: ["gateway"],
    names: ["CONFIG_HEDGE_MS", "CONFIG_CALL_TIMEOUT_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most CONFIG_CALL_TIMEOUT_MS (${b})`),
    source: "A source not answered within its call timeout is given up and the next one asked at once: a hedge after that never comes.",
  },
  {
    workers: ["gateway"],
    names: ["CONFIG_HEDGE_MS", "REQUEST_PRE_BUDGET_MS"],
    check: (a, b) => (2 * a < b ? null : `twice ${a} must be less than REQUEST_PRE_BUDGET_MS (${b})`),
    source:
      "A check asks ConfigDO, its last source, twice CONFIG_HEDGE_MS after the first (docs/request-path-availability.md section 4.2, M4): a " +
      "request that waits for the check must see that call made within its budget, or a stalled region's replicas would refuse it with ConfigDO well.",
  },
  {
    workers: ["gateway", "jobs"],
    names: ["CONFIG_ALERT_AGE_MS", "CONFIG_MAX_AGE_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most CONFIG_MAX_AGE_MS (${b})`),
    source: "The alert says a copy is old while it is still served (CONFIG_ALERT_AGE_MS source); past CONFIG_MAX_AGE_MS nothing is served.",
  },
  {
    workers: ["gateway", "jobs"],
    names: ["CONFIG_ALERT_AGE_MS", "CONFIG_STALE_PAGE_AGE_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most CONFIG_STALE_PAGE_AGE_MS (${b})`),
    source: "Stale-snapshot paging (CONFIG_STALE_PAGE_AGE_MS) cannot fire earlier than the freshness mark (CONFIG_ALERT_AGE_MS).",
  },
  {
    workers: ["gateway", "jobs"],
    names: ["CONFIG_STALE_PAGE_AGE_MS", "CONFIG_MAX_AGE_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most CONFIG_MAX_AGE_MS (${b})`),
    source: "Stale-snapshot paging says a copy is old while it is still served; past CONFIG_MAX_AGE_MS nothing is served.",
  },
  {
    workers: ["gateway"],
    names: ["AFFINITY_ENTRIES_PER_WORKSPACE", "AFFINITY_WORKSPACES"],
    check: (a, b) => (a * b <= 163_840 ? null : `${a} entries for each of AFFINITY_WORKSPACES (${b}) are more than 163,840, a quarter of the isolate's memory`),
    source:
      "The isolate's session store at about 200 bytes an entry (the affinity map's, AFFINITY_ENTRIES_PER_WORKSPACE source) takes at most a " +
      "quarter of the isolate's 128 MB (C1): 163,840 entries, about 32 MB, beside the bodies a request holds (BODY_PARSE_MAX_BYTES, " +
      "BODY_RAW_MAX_BYTES sources).",
  },
  {
    workers: ["gateway"],
    names: ["LANE_FORM_MAX_BYTES", "LANE_FORM_HELD_MAX_BYTES"],
    check: (a, b) => (a <= b ? null : `${a} must be at most LANE_FORM_HELD_MAX_BYTES (${b})`),
    source:
      "A form that states its length takes that length of the forms' sum (workers/gateway/src/lane/standard-api.ts `readEntryBody`): " +
      "a bound above the sum would admit a form no entry, however idle, could hold.",
  },
  {
    workers: ["gateway"],
    names: ["BODY_PARSE_MAX_BYTES", "BODY_RAW_MAX_BYTES"],
    check: (a, b) => (a <= b ? null : `${a} must be at most BODY_RAW_MAX_BYTES (${b})`),
    source: "Tier A ends where tier B starts (docs/cloudflare-native.md section 3): a parse limit above the raw limit would leave no tier B.",
  },
  {
    workers: ["gateway"],
    names: ["ANSWER_PRIME_BYTES", "BODY_PARSE_MAX_BYTES"],
    check: (a, b) => (a <= b ? null : `${a} must be at most BODY_PARSE_MAX_BYTES (${b})`),
    source:
      "The bytes a non-streaming answer waits with before it starts are held whole, like a tier A body (ANSWER_PRIME_BYTES source). An answer can " +
      "still wait longer than that while the tool gate holds its first entry (a type that comes after the content, as a relay that sorts keys writes " +
      "it), while a call comes first, or while a top-level key that can make it an error is read; ANSWER_HELD_MAX_BYTES bounds that.",
  },
  {
    workers: ["gateway"],
    names: ["CONFIG_VERSION_CHECK_MS", "CONFIG_ALERT_AGE_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most CONFIG_ALERT_AGE_MS (${b})`),
    source:
      "The version check keeps a well-served copy confirmed before it crosses the alert age (CONFIG_VERSION_CHECK_MS source), and so before " +
      "the refusal (CONFIG_ALERT_AGE_MS is at most CONFIG_MAX_AGE_MS), the bound this check kept before the owner's decision of 2026-10-18.",
  },
  {
    workers: ["gateway"],
    names: ["ENDPOINT_ROOT_CALL_TIMEOUT_MS", "ENDPOINT_ACQUIRE_WAIT_MS"],
    check: (a, b) => (a < b ? null : `${a} must be below ENDPOINT_ACQUIRE_WAIT_MS (${b})`),
    source:
      "A shard waits for its root inside the gateway's wait for the permit; a root wait as long as the gateway's leaves no time for a warm " +
      "shard to answer, and every borrowed permit would arrive after the gateway gave up (ENDPOINT_ACQUIRE_WAIT_MS source). The shard also " +
      "ends the wait at the gateway's answerBy, which bounds a shard that started late (gateway.md section 14).",
  },
  {
    workers: ["gateway"],
    names: ["ENDPOINT_ROOT_FILE_REST_TIMEOUT_MS", "ENDPOINT_ROOT_CALL_TIMEOUT_MS"],
    check: (a, b) => (a >= b ? null : `${a} must be at least ENDPOINT_ROOT_CALL_TIMEOUT_MS (${b})`),
    source:
      "A foreground retry waits up to ENDPOINT_ROOT_CALL_TIMEOUT_MS on its own rest filing (`RestFilings.of`); a background fileRest " +
      "deadline below that would abort the filing before the foreground wait expires.",
  },
  {
    workers: ["gateway"],
    names: ["ENDPOINT_ROOT_FILE_REST_TIMEOUT_MS", "ENDPOINT_ROOT_DELIVERY_TIMEOUT_MS"],
    check: (a, b) => (a > 2 * b ? null : `${a} must be above twice ENDPOINT_ROOT_DELIVERY_TIMEOUT_MS (2 x ${b})`),
    source:
      "Background `fileRest -> EndpointRootDO.rest` tries at most twice (`retryOnceIfRetryable`), and each `rest` call runs an inner shard " +
      "fan-out bounded by ENDPOINT_ROOT_DELIVERY_TIMEOUT_MS; the outer deadline must stay strictly longer than two inner fan-outs while " +
      "fitting within Cloudflare's 30 s `waitUntil` ceiling (C3).",
  },
  {
    workers: ["gateway"],
    names: ["ENDPOINT_ROOT_STARTUP_ALARM_MIN_MS", "ENDPOINT_ROOT_STARTUP_ALARM_JITTER_MS"],
    check: (a, b) => (a + b <= 60_000 ? null : `${a} + ENDPOINT_ROOT_STARTUP_ALARM_JITTER_MS (${b}) must be at most 60000`),
    source:
      "Quiet endpoint routes refit their restored buffered-estimate window at most ENDPOINT_ROOT_STARTUP_ALARM_MIN_MS + " +
      "ENDPOINT_ROOT_STARTUP_ALARM_JITTER_MS after waking; capping their sum at 60 s keeps worst-case startup staleness bounded within " +
      "CONFIG_ALERT_AGE_MS's 60 s default.",
  },
  {
    workers: ["gateway"],
    names: ["ENDPOINT_RANKING_SWEEP_DEADLINE_MS", "ENDPOINT_RANKING_SWEEP_ATTEMPT_MS"],
    check: (a, b) => (a > 2 * b ? null : `${a} must be above twice ENDPOINT_RANKING_SWEEP_ATTEMPT_MS (2 x ${b})`),
    source:
      "`EndpointRankingDO.round()` runs up to two `rankingExport()` attempts per root (initial call plus one fresh-stub retry on " +
      "`durableObjectReset`), each bounded by ENDPOINT_RANKING_SWEEP_ATTEMPT_MS; the outer per-root deadline must stay strictly longer " +
      "than two inner attempts while fitting within Cloudflare's 30 s `waitUntil` ceiling (C3).",
  },
  {
    workers: ["gateway"],
    names: ["REST_RATE_MAX_SECONDS", "REST_QUOTA_MAX_SECONDS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most REST_QUOTA_MAX_SECONDS (${b}), a used-up allowance's longest rest`),
    source: "A rate limit, which passes sooner, rests no longer than a used-up allowance may (config/requests.rs `rests`).",
  },
  {
    workers: ["gateway"],
    names: ["REST_QUOTA_SECONDS", "REST_QUOTA_MAX_SECONDS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most REST_QUOTA_MAX_SECONDS (${b}), a used-up allowance's longest rest`),
    source: "A used-up allowance that states no reset rests no longer than one that does (config/requests.rs `rests`).",
  },
  {
    workers: ["gateway"],
    names: ["RETRY_BACKOFF_MS", "RETRY_BACKOFF_MAX_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most RETRY_BACKOFF_MAX_MS (${b})`),
    source: "The backoff starts at the first value and doubles up to the second (GRAY_RETRY_BACKOFF_MS must be at most GRAY_RETRY_BACKOFF_MAX_MS, config/requests.rs).",
  },
  {
    workers: ["gateway"],
    names: ["RETRY_TRANSIENT_COST", "RETRY_BUDGET_TOKENS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most RETRY_BUDGET_TOKENS (${b}): a retry that costs more than a full budget can never be paid`),
    source: "config/requests.rs `retries`: a retry that costs more than a full budget can never be paid.",
  },
  {
    workers: ["gateway"],
    names: ["RETRY_THROTTLED_COST", "RETRY_BUDGET_TOKENS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most RETRY_BUDGET_TOKENS (${b}): a retry that costs more than a full budget can never be paid`),
    source: "config/requests.rs `retries`: a retry that costs more than a full budget can never be paid.",
  },
  {
    workers: ["gateway"],
    names: ["UPSTREAM_ATTEMPT_SECONDS", "UPSTREAM_HEADER_MS"],
    check: (a, b) => (a === 0 || a * 1000 < b ? null : `${a} seconds must be below UPSTREAM_HEADER_MS (${b} ms): an attempt bound as long as the whole wait for an answer bounds nothing`),
    source: "GRAY_UPSTREAM_ATTEMPT_SECONDS must be less than GRAY_UPSTREAM_HEADER_SECONDS (config/requests.rs).",
  },
  {
    workers: ["gateway"],
    names: ["ENDPOINT_BREAKER_MIN_SAMPLES", "ENDPOINT_BREAKER_MAX_SAMPLES"],
    check: (a, b) => (a <= b ? null : `${a} must be at most ENDPOINT_BREAKER_MAX_SAMPLES (${b})`),
    source: "A rate needs its least count of samples kept; the server's EndpointRanker::new refuses max_samples_per_endpoint below minimum_samples (ranking.rs).",
  },
  {
    workers: ["gateway"],
    names: ["ENDPOINT_BREAKER_HALF_LIFE_SECONDS", "ENDPOINT_BREAKER_STALE_SECONDS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most ENDPOINT_BREAKER_STALE_SECONDS (${b})`),
    source: "The server's EndpointRanker::new refuses stale_after_ms below half_life_ms (ranking.rs).",
  },
  {
    workers: ["gateway"],
    names: ["ENDPOINT_PROBE_CEILING_SECONDS", "ENDPOINT_BREAKER_COOLDOWN_SECONDS"],
    check: (a, b) => (a + b <= 3600 ? null : `${a} plus ENDPOINT_BREAKER_COOLDOWN_SECONDS (${b}) must be at most 3600: a tripped route is probed within the hour`),
    source: "The probe ceiling and the cooldown together bound how long a tripped route waits for its first probe when no traffic can carry one.",
  },
  {
    workers: ["gateway"],
    names: ["ENDPOINT_RECOVERY_WAIT_MS", "ENDPOINT_PROBE_LEASE_SECONDS"],
    check: (a, b) => (a <= b * 1000 ? null : `${a} must be at most ENDPOINT_PROBE_LEASE_SECONDS (${b} s)`),
    source: "A probe's lease bounds how long it is out; the server's EndpointRanker::new refuses recovery_wait_ms above recovery_lease_ms (ranking.rs).",
  },
  {
    workers: ["gateway"],
    names: ["STREAM_KEEPALIVE_MS", "UPSTREAM_SILENCE_MS"],
    check: (a, b) => (a < b ? null : `${a} must be below UPSTREAM_SILENCE_MS (${b})`),
    source: "A keep-alive covers an upstream's silence; one no sooner than the silence limit would never be written before the stream fails.",
  },
  {
    workers: ["gateway"],
    names: ["VIDEO_POLL_MIN_MS", "VIDEO_POLL_INTERVAL_MS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most VIDEO_POLL_INTERVAL_MS (${b})`),
    source: "A job's next poll is due the interval after its last; a least time above it would leave due jobs unpolled for longer than the interval.",
  },
  {
    workers: ["gateway"],
    names: ["VIDEO_MISSING_GRACE_SECONDS", "VIDEO_JOB_TTL_SECONDS"],
    check: (a, b) => (a <= b ? null : `${a} must be at most VIDEO_JOB_TTL_SECONDS (${b})`),
    source: "A job the upstream no longer reports should fail as missing, which a grace period longer than the job's life never lets happen.",
  },
];

export const GATEWAY_TEXT_CROSS_CHECKS: readonly TextCrossCheck[] = [
];

export class ConfigError extends Error {
  readonly problems: readonly Problem[];
  constructor(worker: WorkerName, problems: readonly Problem[]) {
    super(`gray-${worker} configuration is invalid: ${problems.map((p) => `${p.name}: ${p.message}`).join("; ")}`);
    this.name = "ConfigError";
    this.problems = problems;
  }
}

/** Plain base-10 digits, leading zeros allowed, as the server reads a number (config/env.rs `plain_number`). */
const DECIMAL = /^[0-9]+$/;

export function parseSettingValue(row: SettingSpec, text: string): { ok: true; value: Value } | { ok: false; message: string } {
  if (row.type === "text") {
    const problem = row.textCheck ? row.textCheck(text) : "has no rule (a text row needs textCheck)";
    return problem === null ? { ok: true, value: text } : { ok: false, message: problem };
  }
  if (row.type === "enum") {
    return row.values?.includes(text) ? { ok: true, value: text } : { ok: false, message: row.refusal ?? `${JSON.stringify(text)} is not one of ${row.values?.join(", ")}` };
  }
  if (!DECIMAL.test(text)) return { ok: false, message: `${JSON.stringify(text)} is not a decimal integer` };
  const n = Number(text);
  if (!Number.isSafeInteger(n)) return { ok: false, message: `${text} is above the maximum ${Number.MAX_SAFE_INTEGER}` };
  if (row.min !== undefined && n < row.min) return { ok: false, message: `${n} is below the minimum ${row.min}` };
  if (row.max !== undefined && n > row.max) return { ok: false, message: `${n} is above the maximum ${row.max}` };
  const problem = row.check?.(n) ?? null;
  return problem === null ? { ok: true, value: n } : { ok: false, message: problem };
}

export function parseWorkerSettings(
  table: readonly SettingSpec[],
  crossChecks: readonly CrossCheck[],
  textCrossChecks: readonly TextCrossCheck[],
  worker: WorkerName,
  env: Readonly<Record<string, unknown>>,
  options?: { readonly lane?: boolean },
): { values: Record<string, Value>; problems: Problem[] } {
  const lane = options?.lane === true;
  const values: Record<string, Value> = {};
  const problems: Problem[] = [];
  const rows = table.filter((row) => row.workers.includes(worker));
  for (const row of rows) {
    const raw = env[row.name];
    if (raw !== undefined && typeof raw !== "string") {
      problems.push({ name: row.name, message: "must be a string" });
      continue;
    }
    const fallback = lane && row.laneDefault !== undefined ? row.laneDefault : row.default;
    const text = raw === undefined || raw === "" ? fallback : raw;
    if (text === undefined) {
      problems.push({ name: row.name, message: "required" });
      continue;
    }
    const parsed = parseSettingValue(row, text);
    if (parsed.ok) values[row.key] = parsed.value;
    else problems.push({ name: row.name, message: parsed.message });
  }
  const byName = new Map(rows.map((row) => [row.name, row.key]));
  for (const cross of crossChecks) {
    if (!cross.workers.includes(worker)) continue;
    const [a, b] = cross.names.map((name) => values[byName.get(name) ?? ""]);
    if (typeof a !== "number" || typeof b !== "number") continue;
    const problem = cross.check(a, b);
    if (problem !== null) problems.push({ name: cross.names[0], message: problem, names: cross.names });
  }
  for (const cross of textCrossChecks) {
    if (!cross.workers.includes(worker)) continue;
    const [a, b] = cross.names.map((name) => values[byName.get(name) ?? ""]);
    if (typeof a !== "string" || typeof b !== "string") continue;
    const problem = cross.check(a, b);
    if (problem !== null) problems.push({ name: cross.names[0], message: problem, names: cross.names });
  }
  return { values, problems };
}

export interface GatewayConfig {
  readonly deployEnv: DeployEnv;
  readonly accountShardCount: number;
  readonly accountShardTargetRps: number;
  readonly settleBatchMs: number;
  readonly accountAllowanceSeconds: number;
  readonly accountAllowanceMinMicroUsd: number;
  readonly accountLowWaterPercent: number;
  readonly accountIdleReturnMs: number;
  readonly accountStandingReturnMs: number;
  readonly accountVersionCheckMs: number;
  readonly accountLeaseMs: number;
  readonly accountKeyListMaxAgeMs: number;
  readonly accountClientKeyFallback: ClientKeyFallbackSetting;
  readonly accountLimitGrantPercent: number;
  readonly accountHoldMarginMs: number;
  readonly accountReplayCacheMs: number;
  readonly accountShardFloorMicroUsd: number;
  readonly accountRootCallTimeoutMs: number;
  readonly accountAdmitAttemptMs: number;
  readonly accountAdmitBudgetMs: number;
  /** REQUEST_PRE_BUDGET_MS, REQUEST_POST_BUDGET_MS: the request's two phase deadlines on Gray's own dependencies (gateway/src/budget.ts). */
  readonly requestPreBudgetMs: number;
  readonly requestPostBudgetMs: number;
  /** ANSWER_MARGIN_MS: how much before the gateway's wait ends a shard waiting on its root answers. */
  readonly answerMarginMs: number;
  /** ACCOUNT_MINUTE_CEILING_CHUNKS: the chunks of a key's minute share an account shard writes ahead (`countedUpTo`). */
  readonly accountMinuteCeilingChunks: number;
  readonly projectionIntervalMs: number;
  readonly projectionRetryMaxMs: number;
  readonly freeDisconnectWindowMs: number;
  readonly freeDisconnectCooldownMs: number;
  readonly freeDisconnectMinBytes: number;
  readonly freeDisconnectMinVolume: number;
  readonly freeDisconnectMinCount: number;
  readonly freeDisconnectRatioBps: number;
  readonly freeDisconnectLateMinCount: number;
  readonly freeDisconnectLateRatioBps: number;
  readonly endpointRootLocationHint: LocationHint;
  readonly streamTotalSeconds: number;
  readonly bodyParseMaxBytes: number;
  readonly bodyRawMaxBytes: number;
  /** AFFINITY_ENTRIES_PER_WORKSPACE, AFFINITY_WORKSPACES: the bounds of the isolate's session store (named for the cache affinity it replaced). */
  readonly affinityEntriesPerWorkspace: number;
  readonly affinityWorkspaces: number;
  readonly answerHeldMaxBytes: number;
  readonly answerPrimeBytes: number;
  readonly usageMissing: UsageMissingRule;
  readonly outputOverrun: OutputOverrunRule;
  readonly imageUsageUnsplit: ImageUsageUnsplit;
  readonly translationFallback: TranslationFallback;
  readonly requestBodyMs: number;
  readonly upstreamHeaderMs: number;
  readonly upstreamSilenceMs: number;
  readonly nonStreamTotalMs: number;
  readonly streamHeadersMs: number;
  /** LANE_SCHEDULER_PICK_MS (D109'): the lane's pick budget; each forward carries what is left of it as `budget_ms` (D122'). */
  readonly laneSchedulerPickMs: number;
  /** LANE_ROUTE_WARM_MS (M13): how long the lane keeps asking a route's shard to hold its standing permit as the route goes live. */
  readonly laneRouteWarmMs: number;
  /** LANE_BRIDGE_ANSWER_MARGIN_MS (M14): what of an admission attempt's wait the lane keeps for the way back from the bridge. */
  readonly laneBridgeAnswerMarginMs: number;
  /** LANE_STACK_POLL_MS (S28): a relay-stack lane's bridge poll and table re-push interval. */
  readonly laneStackPollMs: number;
  /** LANE_ENTRY_ROLE_POLL_MS (entry replicas, ER9 as revised): how often an entry replica reads its role through the bridge. */
  readonly laneEntryRolePollMs: number;
  /** LANE_FORM_MAX_BYTES (docs/design/standard-media-at-entry.md 2.3): the largest multipart form the entry holds for a standard API. */
  readonly laneFormMaxBytes: number;
  /** LANE_FORM_HELD_MAX_BYTES (docs/design/standard-media-at-entry.md 2.3, D4): the most the entry's process holds of forms at once. */
  readonly laneFormHeldMaxBytes: number;
  /** LANE_ENTRY_READY_BOUND_MS (entry replicas, §13 readiness): how long after its boot an entry's /readyz fails open. */
  readonly laneEntryReadyBoundMs: number;
  /** LANE_STACK_REPORT_MIN_MS (S42): the shortest interval between two stack.report calls carrying a change. */
  readonly laneStackReportMinMs: number;
  /** LANE_STACK_REPORT_HEARTBEAT_MS (S42): stack.report's interval when nothing changed. */
  readonly laneStackReportHeartbeatMs: number;
  /**
   * PEER_PROBE_MS, PEER_DOWN_MS, PEER_DOWN_MAX_MS, PEER_RECHECK_MS, PEER_RENEW_MS, PEER_CALL_MS (routing PR 9): an entry's peer
   * registry's probe interval, backoff, recheck of a refused peer, renewal lead and background call bound (lane `peer-client.ts`).
   */
  readonly peerProbeMs: number;
  readonly peerDownMs: number;
  readonly peerDownMaxMs: number;
  readonly peerRecheckMs: number;
  readonly peerRenewMs: number;
  readonly peerCallMs: number;
  /** PEER_FOLLOW_UP_MS (routing PR 9): the longest an entry asks a stack VM about an attempt the hop left unknown. */
  readonly peerFollowUpMs: number;
  /** LANE_POLICY_FUEL_PER_MS (F2 D128): the lane's policy sandbox throughput, for the policy step's budget. */
  readonly lanePolicyFuelPerMs: number;
  /** LANE_POLICY_OVERHEAD_MS (F2 D128): the fixed cost around one policy run, for the policy step's budget. */
  readonly lanePolicyOverheadMs: number;
  readonly streamKeepAliveMs: number;
  readonly streamClientStallMs: number;
  readonly configVersionCheckMs: number;
  readonly configMaxAgeMs: number;
  readonly configAlertAgeMs: number;
  readonly configStalePageAgeMs: number;
  readonly alertGroupMs: number;
  readonly platformFeeBps: number;
  readonly gatewayFallbackRegion: LocationHint;
  /** Where ConfigDO and the RoundDOs are created: gray-jobs' JOBS_LOCATION_HINT, which every caller passes. */
  readonly jobsLocationHint: LocationHint;
  /** The console's origin whose pages may call the model API cross-origin; "" for none (workers/gateway/src/cors.ts). */
  readonly consoleOrigin: string;
  /** LANE_ENTRY_PUBLIC_KEYS: the entries' bridge keys whose x-gray-entry-forward marks are accepted; "" for none. */
  readonly laneEntryPublicKeys: string;
  /** ENTRY_FORWARD_KEY_REQUIRE_V2: whether GET/HEAD /v1/key refuses verified v1 entry forward-marks (default off). */
  readonly entryForwardKeyRequireV2: EntryForwardKeyRequireV2;
  /** LANE_ENTRY_ORIGIN: the confidential entry's origin chat is forwarded to; "" to answer chat here. */
  readonly laneEntryOrigin: string;
  /** CLIENT_CONTENT_ORIGIN: where clients send model content; set, this Worker refuses it from them (410 served_at_lane); "" to serve it here. */
  readonly clientContentOrigin: string;
  readonly endpointReportMs: number;
  readonly endpointBreakerFailureThreshold: number;
  readonly endpointBreakerMinSamples: number;
  readonly endpointBreakerFailureRatePercent: number;
  readonly endpointBreakerHalfLifeSeconds: number;
  readonly endpointBreakerStaleSeconds: number;
  readonly endpointBreakerMaxSamples: number;
  readonly endpointBreakerCooldownSeconds: number;
  readonly endpointProbeCeilingSeconds: number;
  readonly endpointProbeLeaseSeconds: number;
  readonly endpointRecoverySuccesses: number;
  readonly endpointHealthSaveMs: number;
  readonly endpointHealthCheckpointMs: number;
  readonly endpointUnobservedWorkSeconds: number;
  readonly endpointPermitHeadroomPercent: number;
  readonly endpointIdleReturnSeconds: number;
  readonly endpointStandingReturnSeconds: number;
  readonly endpointShardTargetRps: number;
  readonly endpointShardMax: number;
  readonly endpointRootCallTimeoutMs: number;
  readonly endpointRootDeliveryTimeoutMs: number;
  readonly endpointRootFileRestTimeoutMs: number;
  readonly endpointRootStartupAlarmMinMs: number;
  readonly endpointRootStartupAlarmJitterMs: number;
  readonly endpointRankingSweepAttemptMs: number;
  readonly endpointRankingSweepDeadlineMs: number;
  readonly endpointAcquireWaitMs: number;
  readonly retryMaxAttempts: number;
  readonly retrySameOperator: number;
  readonly retrySecondOpinion: number;
  readonly retryBackoffMs: number;
  readonly retryBackoffMaxMs: number;
  readonly retryAfterMaxSeconds: number;
  readonly retryBudgetTokens: number;
  readonly retryTransientCost: number;
  readonly retryThrottledCost: number;
  readonly retryConcurrencyPercent: number;
  readonly retryConcurrencyMin: number;
  /** REST_*: how long a route that failed for a known cause is passed over (@gray/errors rests.ts). */
  readonly restRateMaxSeconds: number;
  readonly restQuotaSeconds: number;
  readonly restQuotaMaxSeconds: number;
  readonly restCreditSeconds: number;
  readonly restAuthSeconds: number;
  readonly restRestrictedSeconds: number;
  /** ERROR_TEXT_FALLBACK: whether a failure no code decides is read by its words (@gray/errors `readRest`). */
  readonly errorTextFallback: ErrorTextFallback;
  /** UPSTREAM_ATTEMPT_SECONDS; 0: no attempt bound. */
  readonly upstreamAttemptSeconds: number;
  readonly endpointRecoveryWaitMs: number;
  readonly trustRegexCompileMaxBytes: number;
  readonly trustSchemaCompileBudgetMs: number;
  readonly trustSchemaCacheSubschemas: number;
  readonly trustVerdictCacheKeyUnits: number;
  /** ISOLATE_TABLE_ENTRIES: each learned table of the gateway's isolate (gateway/src/tables.ts). */
  readonly isolateTableEntries: number;
  /** TRUST_POLICY: the tool gate's policy, JSON text. */
  readonly trustPolicy: string;
  readonly continuationBuckets: number;
  readonly continuationEarlierBuckets: string;
  readonly continuationCallTimeoutMs: number;
  /** TOOL_CALL_ID_MINTING. */
  readonly toolCallIdMinting: "off" | "on";
  readonly toolCallIdCacheBytes: number;
  readonly toolCallIdCallTimeoutMs: number;
  readonly mediaResponseBytes: number;
  /** LANE_PRIVATE_POOLS: whether a lane entry asks lane-bridge for private pools with its snapshot reads (`private_pools=1`). */
  readonly lanePrivatePools: "off" | "on";
  /** LANE_VIDEO_V25_WIRE: whether gateway/entry writers emit Video Protocol v2.5 fields on `video.put` / `video.update`. */
  readonly laneVideoV25Wire: "off" | "on" | "input_terms";
  /** LANE_FIDES_UPSTREAMS: whether a lane entry verifies, pins and sends to `fides-cvm/v1` attested upstreams. */
  readonly laneFidesUpstreams: "off" | "on" | "served";
  /** ROUTING_CONGESTION_MODE: isolate-local SoftCapacity congestion pricing switch (`off` by default everywhere). */
  readonly routingCongestionMode: RoutingCongestionMode;
  readonly videoPollIntervalMs: number;
  readonly videoPollMinMs: number;
  readonly videoJobTtlSeconds: number;
  readonly videoMissingPolls: number;
  readonly videoMissingGraceSeconds: number;
  readonly videoContentBytes: number;
  readonly videoContentHeadersMs: number;
  readonly videoContentIdleMs: number;
  readonly videoContentTotalMs: number;
  readonly configReplicasPerRegion: number;
  readonly configCallTimeoutMs: number;
  readonly configHedgeMs: number;
  readonly internalCallTimeoutMs: number;
  readonly contentIsolateMaxBytes: number;
  readonly contentPieceBytes: number;
  readonly contentPutTimeoutMs: number;
  readonly contentTailReserveMs: number;
  readonly indexSendRetryMs: number;
  readonly indexSendRetryMaxMs: number;
  readonly sinkSendTimeoutMs: number;
  readonly contentRequestBlockBytes: number;
  readonly contentDeflateLevel: number;
  /** CONTENT_RECIPIENT_KEYS, `kid:base64[,kid:base64]`; "" for none. */
  readonly contentRecipientKeys: string;
  /** DARK_POOL_COMMITMENT: whether the account root reserves private-pool commitments (`off` by default). */
  readonly darkPoolCommitment: DarkPoolMode;
  /** KEY_SOFT_CAP_TAIL_MICROUSD: the key spend limit soft cap's tail ceiling; 0 is the hard cap. */
  readonly keySoftCapTailMicrousd: number;
  /** KEY_SOFT_CAP_WORKSPACES: the workspaces the soft cap is on for (`*`, a list, or empty). */
  readonly keySoftCapWorkspaces: string;
  /** ACCOUNT_DISCOUNT_BALANCE_PERCENT: debt mode's discount room as a percent of what is left of the balance; 0 is none. */
  readonly accountDiscountBalancePercent: number;
  /** ACCOUNT_DISCOUNT_CAP_MICROUSD: the most debt mode's discount one workspace may have out; 0 is none. */
  readonly accountDiscountCapMicroUsd: number;
  /** ACCOUNT_WORKSPACE_MAX_CONCURRENT: default per-workspace concurrent in-flight hold cap (0 = disabled). */
  readonly accountWorkspaceMaxConcurrent: number;
  /** ACCOUNT_WORKSPACE_CONCURRENCY_OVERRIDES: optional CSV `workspaceId:limit` overrides. */
  readonly accountWorkspaceConcurrencyOverrides: string;
  /** ACCOUNT_WORKSPACE_MAX_RPM: default per-workspace admitted RPM cap across all keys (0 = disabled). */
  readonly accountWorkspaceMaxRpm: number;
  /** ACCOUNT_WORKSPACE_RPM_OVERRIDES: optional CSV `workspaceId:limit` overrides. */
  readonly accountWorkspaceRpmOverrides: string;
  /** DEBT_MODE: debt mode's switch. */
  readonly debtMode: DebtMode;
  /** DEBT_MODE_WORKSPACES: the workspaces debt mode is on for (`listsWorkspace`). */
  readonly debtModeWorkspaces: string;
}


export function parseGatewayConfig(env: Readonly<Record<string, unknown>>): GatewayConfig {
  const { values, problems } = parseWorkerSettings(GATEWAY_SETTINGS, GATEWAY_CROSS_CHECKS, GATEWAY_TEXT_CROSS_CHECKS, "gateway", env);
  if (problems.length > 0) throw new ConfigError("gateway", problems);
  return Object.freeze(values) as unknown as GatewayConfig;
}

/** Parses gateway configuration using each setting's `laneDefault` when unset or empty (confidential lane entry). */
export function parseLaneGatewayConfig(env: Readonly<Record<string, unknown>>): GatewayConfig {
  const { values, problems } = parseWorkerSettings(GATEWAY_SETTINGS, GATEWAY_CROSS_CHECKS, GATEWAY_TEXT_CROSS_CHECKS, "gateway", env, { lane: true });
  const continuationCallTimeoutMs = values.continuationCallTimeoutMs as number | undefined;
  const laneBridgeAnswerMarginMs = values.laneBridgeAnswerMarginMs as number | undefined;
  const requestPreBudgetMs = values.requestPreBudgetMs as number | undefined;
  if (
    continuationCallTimeoutMs !== undefined &&
    laneBridgeAnswerMarginMs !== undefined &&
    requestPreBudgetMs !== undefined &&
    continuationCallTimeoutMs + laneBridgeAnswerMarginMs > requestPreBudgetMs
  ) {
    problems.push({
      name: "CONTINUATION_CALL_TIMEOUT_MS",
      message: `${continuationCallTimeoutMs} + LANE_BRIDGE_ANSWER_MARGIN_MS (${laneBridgeAnswerMarginMs}) must be at most REQUEST_PRE_BUDGET_MS (${requestPreBudgetMs})`,
    });
  }
  if (problems.length > 0) throw new ConfigError("gateway", problems);
  return Object.freeze(values) as unknown as GatewayConfig;
}

const gatewayCache = new WeakMap<object, GatewayConfig>();
const laneGatewayCache = new WeakMap<object, GatewayConfig>();

/** `parseGatewayConfig`, once per env object (an isolate, or a Durable Object's env). Frozen. */
export function gatewayConfig(env: object): GatewayConfig {
  let cfg = gatewayCache.get(env);
  if (!cfg) {
    cfg = parseGatewayConfig(env as Readonly<Record<string, unknown>>);
    gatewayCache.set(env, cfg);
  }
  return cfg;
}

/** `parseLaneGatewayConfig`, once per env object (the confidential lane entry's env). Frozen. */
export function laneGatewayConfig(env: object): GatewayConfig {
  let cfg = laneGatewayCache.get(env);
  if (!cfg) {
    cfg = parseLaneGatewayConfig(env as Readonly<Record<string, unknown>>);
    laneGatewayCache.set(env, cfg);
  }
  return cfg;
}
