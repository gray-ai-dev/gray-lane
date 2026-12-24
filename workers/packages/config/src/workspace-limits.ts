/**
 * Per-workspace inference concurrency and RPM bounds, env override CSV parsing, and the 15-second
 * SNAPSHOT_KV live override codec (`workspace-limits:v1`).
 *
 * Pure, dependency-free TypeScript shared by `gray-credit-api` (`AccountShardDO`), `gray-lane-bridge`,
 * `gray-gateway`, and `gray-console` Ops API so every tier enforces one canonical schema and precedence:
 *   1. KV per-workspace override (`concurrencyOverrides[ws]` / `rpmOverrides[ws]`)
 *   2. KV global override (`maxConcurrent` / `maxRpm`)
 *   3. Env per-workspace override (`ACCOUNT_WORKSPACE_*_OVERRIDES`)
 *   4. Env global default (`ACCOUNT_WORKSPACE_MAX_CONCURRENT` / `ACCOUNT_WORKSPACE_MAX_RPM`)
 */

/** KV key inside SNAPSHOT_KV holding the live emergency workspace-limits override document. */
export const WORKSPACE_LIMITS_KV_KEY = "workspace-limits:v1";

/** Isolate cache TTL for SNAPSHOT_KV `workspace-limits:v1` reads (<= 15 s emergency dial-down). */
export const WORKSPACE_LIMITS_CACHE_TTL_MS = 15_000;

/** Short backoff cache TTL on KV read error/timeout/corrupt JSON so inference fails open without hammering KV. */
export const WORKSPACE_LIMITS_ERROR_CACHE_TTL_MS = 5_000;

/** Maximum time an isolate waits on a single SNAPSHOT_KV read before failing open to env defaults. */
export const WORKSPACE_LIMITS_KV_READ_MS = 500;

/** Inclusive bounds for positive workspace concurrency limits. */
export const WORKSPACE_MAX_CONCURRENT_MIN = 1;
export const WORKSPACE_MAX_CONCURRENT_MAX = 1_000;

/** Inclusive bounds for positive workspace RPM limits. */
export const WORKSPACE_MAX_RPM_MIN = 1;
export const WORKSPACE_MAX_RPM_MAX = 10_000;

/** Maximum per-workspace override entries accepted in a single KV document or env CSV. */
export const WORKSPACE_LIMITS_MAX_OVERRIDES = 256;

/** Retry-After duration (ms) returned when a workspace hits its concurrent in-flight hold cap. */
export const WORKSPACE_CONCURRENCY_RETRY_AFTER_MS = 2_000;

const WORKSPACE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const DECIMAL_INT_RE = /^[0-9]+$/;

const OVERRIDE_DOC_KEYS: ReadonlySet<string> = new Set([
  "maxConcurrent",
  "maxRpm",
  "concurrencyOverrides",
  "rpmOverrides",
  "updatedAt",
  "updatedBy",
]);

const ADMIT_LIMITS_KEYS: ReadonlySet<string> = new Set(["maxConcurrent", "maxRpm"]);

export type WorkspaceLimitSource = "kv" | "env";

/** Canonical JSON document stored at `SNAPSHOT_KV` key `workspace-limits:v1`. */
export interface WorkspaceLimitsOverride {
  readonly maxConcurrent?: number;
  readonly maxRpm?: number;
  readonly concurrencyOverrides?: Readonly<Record<string, number>>;
  readonly rpmOverrides?: Readonly<Record<string, number>>;
  readonly updatedAt?: string;
  readonly updatedBy?: string;
}

/** Narrow per-workspace override forwarded on `AdmitInput` from `lane-bridge` / `gateway` to `AccountShardDO`. */
export interface AdmitWorkspaceLimits {
  readonly maxConcurrent?: number;
  readonly maxRpm?: number;
}

export interface EnvWorkspaceLimits {
  readonly maxConcurrent: number;
  readonly concurrencyOverrides: Readonly<Record<string, number>>;
  readonly maxRpm: number;
  readonly rpmOverrides: Readonly<Record<string, number>>;
}

export interface EffectiveWorkspaceLimits {
  /** 0 disables enforcement; positive integer enforces the cap. */
  readonly maxConcurrent: number;
  readonly concurrentSource: WorkspaceLimitSource;
  /** 0 disables enforcement; positive integer enforces the cap. */
  readonly maxRpm: number;
  readonly rpmSource: WorkspaceLimitSource;
}

export type ParseResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: string };

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function parseBoundedInt(value: unknown, field: string, min: number, max: number): ParseResult<number> {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    return { ok: false, error: `${field} must be an integer between ${min} and ${max}` };
  }
  if (value < min || value > max) {
    return { ok: false, error: `${field} must be between ${min} and ${max}` };
  }
  return { ok: true, value };
}

const FORBIDDEN_MAP_KEYS: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);

/** Why a map key is not a workspace id, or null. */
export function workspaceIdProblem(id: string): string | null {
  return FORBIDDEN_MAP_KEYS.has(id) || !WORKSPACE_ID_RE.test(id) ? "is not a valid workspace id" : null;
}

function parseOverrideMap(value: unknown, field: string, min: number, max: number): ParseResult<Readonly<Record<string, number>>> {
  if (!isPlainObject(value)) return { ok: false, error: `${field} must be a JSON object` };
  const keys = Object.keys(value);
  if (keys.length > WORKSPACE_LIMITS_MAX_OVERRIDES) {
    return { ok: false, error: `${field} may list at most ${WORKSPACE_LIMITS_MAX_OVERRIDES} workspaces` };
  }
  const out: Record<string, number> = Object.create(null);
  for (const key of keys) {
    const problem = workspaceIdProblem(key);
    if (problem !== null) return { ok: false, error: `${field}.${key} ${problem}` };
    const parsed = parseBoundedInt(value[key], `${field}.${key}`, min, max);
    if (!parsed.ok) return parsed;
    out[key] = parsed.value;
  }
  return { ok: true, value: out };
}

/** Validates a parsed KV override document strictly (rejects unknown keys, 0/negative/out-of-range values, and bad IDs). */
export function parseWorkspaceLimitsOverride(raw: unknown): ParseResult<WorkspaceLimitsOverride> {
  if (!isPlainObject(raw)) return { ok: false, error: "workspace limits override must be a JSON object" };
  for (const key of Object.keys(raw)) {
    if (!OVERRIDE_DOC_KEYS.has(key)) return { ok: false, error: `unknown field ${JSON.stringify(key)}` };
  }
  const out: {
    maxConcurrent?: number;
    maxRpm?: number;
    concurrencyOverrides?: Readonly<Record<string, number>>;
    rpmOverrides?: Readonly<Record<string, number>>;
    updatedAt?: string;
    updatedBy?: string;
  } = {};

  if (raw.maxConcurrent !== undefined) {
    const parsed = parseBoundedInt(raw.maxConcurrent, "maxConcurrent", WORKSPACE_MAX_CONCURRENT_MIN, WORKSPACE_MAX_CONCURRENT_MAX);
    if (!parsed.ok) return parsed;
    out.maxConcurrent = parsed.value;
  }
  if (raw.maxRpm !== undefined) {
    const parsed = parseBoundedInt(raw.maxRpm, "maxRpm", WORKSPACE_MAX_RPM_MIN, WORKSPACE_MAX_RPM_MAX);
    if (!parsed.ok) return parsed;
    out.maxRpm = parsed.value;
  }
  if (raw.concurrencyOverrides !== undefined) {
    const parsed = parseOverrideMap(raw.concurrencyOverrides, "concurrencyOverrides", WORKSPACE_MAX_CONCURRENT_MIN, WORKSPACE_MAX_CONCURRENT_MAX);
    if (!parsed.ok) return parsed;
    out.concurrencyOverrides = parsed.value;
  }
  if (raw.rpmOverrides !== undefined) {
    const parsed = parseOverrideMap(raw.rpmOverrides, "rpmOverrides", WORKSPACE_MAX_RPM_MIN, WORKSPACE_MAX_RPM_MAX);
    if (!parsed.ok) return parsed;
    out.rpmOverrides = parsed.value;
  }
  if (raw.updatedAt !== undefined) {
    if (typeof raw.updatedAt !== "string" || raw.updatedAt.trim() === "" || raw.updatedAt.length > 64) {
      return { ok: false, error: "updatedAt must be a non-empty string of at most 64 characters" };
    }
    out.updatedAt = raw.updatedAt;
  }
  if (raw.updatedBy !== undefined) {
    if (typeof raw.updatedBy !== "string" || raw.updatedBy.trim() === "" || raw.updatedBy.length > 128) {
      return { ok: false, error: "updatedBy must be a non-empty string of at most 128 characters" };
    }
    out.updatedBy = raw.updatedBy;
  }
  return { ok: true, value: out };
}

/** Validates the narrow per-request `AdmitInput.workspaceLimits` object defensively inside `AccountShardDO`. */
export function parseAdmitWorkspaceLimits(raw: unknown): ParseResult<AdmitWorkspaceLimits> {
  if (!isPlainObject(raw)) return { ok: false, error: "workspaceLimits must be an object" };
  for (const key of Object.keys(raw)) {
    if (!ADMIT_LIMITS_KEYS.has(key)) return { ok: false, error: `workspaceLimits.${key} is not allowed` };
  }
  const out: { maxConcurrent?: number; maxRpm?: number } = {};
  if (raw.maxConcurrent !== undefined) {
    const parsed = parseBoundedInt(raw.maxConcurrent, "workspaceLimits.maxConcurrent", WORKSPACE_MAX_CONCURRENT_MIN, WORKSPACE_MAX_CONCURRENT_MAX);
    if (!parsed.ok) return parsed;
    out.maxConcurrent = parsed.value;
  }
  if (raw.maxRpm !== undefined) {
    const parsed = parseBoundedInt(raw.maxRpm, "workspaceLimits.maxRpm", WORKSPACE_MAX_RPM_MIN, WORKSPACE_MAX_RPM_MAX);
    if (!parsed.ok) return parsed;
    out.maxRpm = parsed.value;
  }
  return { ok: true, value: out };
}

/**
 * Parses an env CSV override string (`""` or `"ws_1:32,ws_2:64"`) into a null-prototype lookup map.
 * Rejects duplicate workspace IDs, malformed entries, and out-of-range integers.
 */
export function parseWorkspaceLimitOverridesCsv(text: string, min: number, max: number): ParseResult<Readonly<Record<string, number>>> {
  const trimmed = text.trim();
  const out: Record<string, number> = Object.create(null);
  if (trimmed === "") return { ok: true, value: out };
  const parts = trimmed.split(",");
  if (parts.length > WORKSPACE_LIMITS_MAX_OVERRIDES) {
    return { ok: false, error: `lists ${parts.length} entries; at most ${WORKSPACE_LIMITS_MAX_OVERRIDES}` };
  }
  for (const part of parts) {
    const item = part.trim();
    if (item === "") return { ok: false, error: "contains an empty entry" };
    const sep = item.lastIndexOf(":");
    if (sep <= 0 || sep === item.length - 1) {
      return { ok: false, error: `entry ${JSON.stringify(item)} must have the form workspaceId:limit` };
    }
    const workspaceId = item.slice(0, sep).trim();
    const limitText = item.slice(sep + 1).trim();
    if (FORBIDDEN_MAP_KEYS.has(workspaceId) || !WORKSPACE_ID_RE.test(workspaceId)) {
      return { ok: false, error: `invalid workspace id ${JSON.stringify(workspaceId)}` };
    }
    if (Object.hasOwn(out, workspaceId)) {
      return { ok: false, error: `lists workspace ${JSON.stringify(workspaceId)} more than once` };
    }
    if (!DECIMAL_INT_RE.test(limitText)) {
      return { ok: false, error: `limit for ${JSON.stringify(workspaceId)} must be an integer between ${min} and ${max}` };
    }
    const limit = Number(limitText);
    if (!Number.isSafeInteger(limit) || limit < min || limit > max) {
      return { ok: false, error: `limit for ${JSON.stringify(workspaceId)} must be between ${min} and ${max}` };
    }
    out[workspaceId] = limit;
  }
  return { ok: true, value: out };
}

/** `@gray/config` textCheck validator for `ACCOUNT_WORKSPACE_CONCURRENCY_OVERRIDES`. */
export function workspaceConcurrencyOverridesProblem(text: string): string | null {
  const parsed = parseWorkspaceLimitOverridesCsv(text, WORKSPACE_MAX_CONCURRENT_MIN, WORKSPACE_MAX_CONCURRENT_MAX);
  return parsed.ok ? null : parsed.error;
}

/** `@gray/config` textCheck validator for `ACCOUNT_WORKSPACE_RPM_OVERRIDES`. */
export function workspaceRpmOverridesProblem(text: string): string | null {
  const parsed = parseWorkspaceLimitOverridesCsv(text, WORKSPACE_MAX_RPM_MIN, WORKSPACE_MAX_RPM_MAX);
  return parsed.ok ? null : parsed.error;
}

/**
 * Extracts the narrow per-workspace KV override for `workspaceId` (`concurrencyOverrides[ws] ?? maxConcurrent`
 * and `rpmOverrides[ws] ?? maxRpm`), returning `undefined` when KV overrides neither field.
 */
export function resolveAdmitWorkspaceLimits(
  doc: WorkspaceLimitsOverride | null | undefined,
  workspaceId: string,
): AdmitWorkspaceLimits | undefined {
  if (!doc) return undefined;
  const maxConcurrent =
    doc.concurrencyOverrides !== undefined && Object.hasOwn(doc.concurrencyOverrides, workspaceId)
      ? doc.concurrencyOverrides[workspaceId]
      : doc.maxConcurrent;
  const maxRpm =
    doc.rpmOverrides !== undefined && Object.hasOwn(doc.rpmOverrides, workspaceId)
      ? doc.rpmOverrides[workspaceId]
      : doc.maxRpm;
  if (maxConcurrent === undefined && maxRpm === undefined) return undefined;
  return {
    ...(maxConcurrent === undefined ? {} : { maxConcurrent }),
    ...(maxRpm === undefined ? {} : { maxRpm }),
  };
}

/**
 * Computes effective workspace limits with strict 4-tier precedence:
 *   KV per-workspace override -> KV global override -> env per-workspace override -> env global default.
 * Because `kv` has already resolved KV per-workspace over KV global via `resolveAdmitWorkspaceLimits`,
 * any defined field on `kv` takes precedence over env per-workspace and env global defaults.
 */
export function resolveEffectiveWorkspaceLimits(
  workspaceId: string,
  env: EnvWorkspaceLimits,
  kv?: AdmitWorkspaceLimits,
): EffectiveWorkspaceLimits {
  let maxConcurrent: number;
  let concurrentSource: WorkspaceLimitSource;
  if (kv?.maxConcurrent !== undefined) {
    maxConcurrent = kv.maxConcurrent;
    concurrentSource = "kv";
  } else if (Object.hasOwn(env.concurrencyOverrides, workspaceId)) {
    maxConcurrent = env.concurrencyOverrides[workspaceId]!;
    concurrentSource = "env";
  } else {
    maxConcurrent = env.maxConcurrent;
    concurrentSource = "env";
  }

  let maxRpm: number;
  let rpmSource: WorkspaceLimitSource;
  if (kv?.maxRpm !== undefined) {
    maxRpm = kv.maxRpm;
    rpmSource = "kv";
  } else if (Object.hasOwn(env.rpmOverrides, workspaceId)) {
    maxRpm = env.rpmOverrides[workspaceId]!;
    rpmSource = "env";
  } else {
    maxRpm = env.maxRpm;
    rpmSource = "env";
  }

  return { maxConcurrent, concurrentSource, maxRpm, rpmSource };
}

/** Minimal KV reader surface needed by `WorkspaceLimitsCache` (compatible with Cloudflare `KVNamespace`). */
export interface WorkspaceLimitsKvReader {
  get(key: string, type: "text"): Promise<string | null>;
}

export interface KvOverrideCacheOptions {
  /** JSON parser injected by the caller (Workers pass `parsePlain` from `@gray/json`). */
  readonly parseJson: (text: string) => unknown;
  readonly ttlMs?: number;
  readonly errorTtlMs?: number;
  readonly readTimeoutMs?: number;
  readonly clock?: () => number;
  readonly onError?: (reason: "corrupt" | "read_failed" | "timeout", message: string) => void;
}

/**
 * Isolate-local 15-second TTL cache over one operator document in `SNAPSHOT_KV`.
 *
 * Each stale read executes inside the caller's own `IoContext` (never shares an in-flight KV promise across
 * workerd requests) and fails open to `null` (no override) on missing key, corrupt JSON, timeout, or KV error.
 */
export class KvOverrideCache<T> {
  private readonly key: string;
  private readonly parse: (raw: unknown) => ParseResult<T>;
  private readonly parseJson: (text: string) => unknown;
  private readonly ttlMs: number;
  private readonly errorTtlMs: number;
  private readonly readTimeoutMs: number;
  private readonly clock: () => number;
  private readonly onError?: KvOverrideCacheOptions["onError"];
  private cached: T | null = null;
  private expiresAt = -Infinity;
  private failed = false;

  constructor(key: string, parse: (raw: unknown) => ParseResult<T>, options: KvOverrideCacheOptions) {
    this.key = key;
    this.parse = parse;
    this.parseJson = options.parseJson;
    this.ttlMs = options.ttlMs ?? WORKSPACE_LIMITS_CACHE_TTL_MS;
    this.errorTtlMs = options.errorTtlMs ?? WORKSPACE_LIMITS_ERROR_CACHE_TTL_MS;
    this.readTimeoutMs = options.readTimeoutMs ?? WORKSPACE_LIMITS_KV_READ_MS;
    this.clock = options.clock ?? Date.now;
    this.onError = options.onError;
  }

  /** The document, or null when there is none or it cannot be read. */
  async read(kv: WorkspaceLimitsKvReader | undefined): Promise<T | null> {
    const answer = await this.readOrFail(kv);
    return answer.ok ? answer.value : null;
  }

  /** The document (null: there is none), or `ok: false` when it cannot be read, for a caller that then keeps what it had. */
  async readOrFail(kv: WorkspaceLimitsKvReader | undefined): Promise<{ readonly ok: true; readonly value: T | null } | { readonly ok: false }> {
    if (kv === undefined) return { ok: true, value: null };
    const value = await this.refreshed(kv);
    return this.failed ? { ok: false } : { ok: true, value };
  }

  private async refreshed(kv: WorkspaceLimitsKvReader): Promise<T | null> {
    const now = this.clock();
    if (now < this.expiresAt) return this.cached;

    this.failed = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const text = await Promise.race<string | null>([
        kv.get(this.key, "text"),
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error("kv_read_timeout")), this.readTimeoutMs);
        }),
      ]);
      if (text === null) {
        this.cached = null;
        this.expiresAt = this.clock() + this.ttlMs;
        return null;
      }
      let raw: unknown;
      try {
        raw = this.parseJson(text);
      } catch {
        this.fail();
        this.onError?.("corrupt", "malformed JSON");
        return null;
      }
      const parsed = this.parse(raw);
      if (!parsed.ok) {
        this.fail();
        this.onError?.("corrupt", parsed.error);
        return null;
      }
      this.cached = parsed.value;
      this.expiresAt = this.clock() + this.ttlMs;
      return parsed.value;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.fail();
      this.onError?.(message === "kv_read_timeout" ? "timeout" : "read_failed", message);
      return null;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  private fail(): void {
    this.cached = null;
    this.failed = true;
    this.expiresAt = this.clock() + this.errorTtlMs;
  }

  /** Clears cached state (tests only). */
  reset(): void {
    this.cached = null;
    this.failed = false;
    this.expiresAt = -Infinity;
  }
}

/** The cache over `workspace-limits:v1`: a missing or unreadable document leaves the env defaults. */
export class WorkspaceLimitsCache extends KvOverrideCache<WorkspaceLimitsOverride> {
  constructor(options: KvOverrideCacheOptions) {
    super(WORKSPACE_LIMITS_KV_KEY, parseWorkspaceLimitsOverride, options);
  }
}
