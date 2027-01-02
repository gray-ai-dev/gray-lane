/**
 * Per-bucket workspace limits: a coarse group of models, each with its own concurrency and requests per minute under the
 * workspace's total (`workspace-limits.ts`). Shared by the account shard, which counts, the lane bridge and the gateway,
 * which resolve the numbers, gray-jobs, which puts each model in its bucket, and the console's Ops API.
 *
 * The admission carries the bucket and never the model: the shard and its logs know one of four words.
 */
import {
  isPlainObject,
  KvOverrideCache,
  parseBoundedInt,
  WORKSPACE_CONCURRENCY_RETRY_AFTER_MS,
  WORKSPACE_LIMITS_MAX_OVERRIDES,
  WORKSPACE_MAX_CONCURRENT_MAX,
  WORKSPACE_MAX_CONCURRENT_MIN,
  WORKSPACE_MAX_RPM_MAX,
  WORKSPACE_MAX_RPM_MIN,
  workspaceIdProblem,
  type EffectiveWorkspaceLimits,
  type KvOverrideCacheOptions,
  type ParseResult,
} from "./workspace-limits.ts";

/** Every bucket. `cvm`: a model with a relay route. `open_source`: any other text model. The media ones go by protocol. */
export const LIMIT_BUCKETS = ["cvm", "open_source", "image", "video"] as const;
export type LimitBucket = (typeof LIMIT_BUCKETS)[number];

/** The buckets a model can be put in; `image` and `video` follow the protocol of the request. */
export const MODEL_LIMIT_BUCKETS = ["cvm", "open_source"] as const satisfies readonly LimitBucket[];
export type ModelLimitBucket = (typeof MODEL_LIMIT_BUCKETS)[number];

/** Which limit a `key_rate_limit` refusal hit. Absent from a shard older than the buckets. */
export const LIMIT_REASONS = ["key_rate", "workspace_rate", "workspace_concurrency", "bucket_rate", "bucket_concurrency"] as const;
export type LimitReason = (typeof LIMIT_REASONS)[number];

/**
 * KV key inside SNAPSHOT_KV of the bucket numbers. A document of its own: `workspace-limits:v1` is parsed strictly, so a
 * reader older than a field added there would drop the whole document and enforce the env defaults.
 */
export const WORKSPACE_BUCKET_LIMITS_KV_KEY = "workspace-bucket-limits:v1";

/** Retry-After (ms) when the video bucket is full: a slot opens when a job ends, not within seconds. */
export const VIDEO_CONCURRENCY_RETRY_AFTER_MS = 30_000;

/** Most models an operator may move to another bucket. */
export const MODEL_BUCKETS_MAX = 256;

export interface BucketLimits {
  readonly maxConcurrent?: number;
  readonly maxRpm?: number;
}

export type BucketLimitsMap = Readonly<Partial<Record<LimitBucket, BucketLimits>>>;

/** Canonical JSON document stored at `SNAPSHOT_KV` key `workspace-bucket-limits:v1`. */
export interface WorkspaceBucketLimitsOverride {
  readonly buckets?: BucketLimitsMap;
  readonly workspaces?: Readonly<Record<string, BucketLimitsMap>>;
  /** Models an operator puts in a bucket other than the one derived from their routes; read by gray-jobs. */
  readonly modelBuckets?: Readonly<Record<string, ModelLimitBucket>>;
  readonly updatedAt?: string;
  readonly updatedBy?: string;
}

export function isLimitBucket(value: unknown): value is LimitBucket {
  return (LIMIT_BUCKETS as readonly unknown[]).includes(value);
}

export function isModelLimitBucket(value: unknown): value is ModelLimitBucket {
  return (MODEL_LIMIT_BUCKETS as readonly unknown[]).includes(value);
}

/**
 * The bucket an admission counts in. A hold with a lifetime of its own is a video job, and the only admission that asks
 * for one: it counts as `video` whether or not the entry names a bucket, so an entry older than the buckets cannot let
 * videos fill the workspace's room for chat. Any other admission without a bucket, or with one this build does not
 * know, has none, and only the workspace's total applies to it.
 */
export function admittedBucket(input: { readonly bucket?: unknown; readonly lifetimeMs?: number | null }): LimitBucket | null {
  if (input.lifetimeMs !== undefined && input.lifetimeMs !== null) return "video";
  return isLimitBucket(input.bucket) ? input.bucket : null;
}

function parseLimits(raw: unknown, field: string, strict: boolean): ParseResult<BucketLimits> {
  if (!isPlainObject(raw)) return { ok: false, error: `${field} must be an object` };
  if (strict) {
    for (const key of Object.keys(raw)) {
      if (key !== "maxConcurrent" && key !== "maxRpm") return { ok: false, error: `${field}.${key} is not allowed` };
    }
  }
  const out: { maxConcurrent?: number; maxRpm?: number } = {};
  if (raw.maxConcurrent !== undefined) {
    const parsed = parseBoundedInt(raw.maxConcurrent, `${field}.maxConcurrent`, WORKSPACE_MAX_CONCURRENT_MIN, WORKSPACE_MAX_CONCURRENT_MAX);
    if (!parsed.ok) return parsed;
    out.maxConcurrent = parsed.value;
  }
  if (raw.maxRpm !== undefined) {
    const parsed = parseBoundedInt(raw.maxRpm, `${field}.maxRpm`, WORKSPACE_MAX_RPM_MIN, WORKSPACE_MAX_RPM_MAX);
    if (!parsed.ok) return parsed;
    out.maxRpm = parsed.value;
  }
  return { ok: true, value: out };
}

/** The numbers an admission brings for its own bucket. Members this build does not know are ignored, so a newer caller is still served. */
export function parseAdmitBucketLimits(raw: unknown): ParseResult<BucketLimits> {
  return parseLimits(raw, "bucketLimits", false);
}

function parseBucketMap(raw: unknown, field: string): ParseResult<BucketLimitsMap> {
  if (!isPlainObject(raw)) return { ok: false, error: `${field} must be a JSON object` };
  const out: Partial<Record<LimitBucket, BucketLimits>> = {};
  for (const [bucket, value] of Object.entries(raw)) {
    if (!isLimitBucket(bucket)) return { ok: false, error: `${field}.${bucket} is not a bucket` };
    const parsed = parseLimits(value, `${field}.${bucket}`, true);
    if (!parsed.ok) return parsed;
    out[bucket] = parsed.value;
  }
  return { ok: true, value: out };
}

const MODEL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$/;
const DOC_KEYS: ReadonlySet<string> = new Set(["buckets", "workspaces", "modelBuckets", "updatedAt", "updatedBy"]);

/** Validates a parsed KV document strictly: an operator's typo is refused, never half applied. */
export function parseWorkspaceBucketLimits(raw: unknown): ParseResult<WorkspaceBucketLimitsOverride> {
  if (!isPlainObject(raw)) return { ok: false, error: "workspace bucket limits must be a JSON object" };
  for (const key of Object.keys(raw)) {
    if (!DOC_KEYS.has(key)) return { ok: false, error: `unknown field ${JSON.stringify(key)}` };
  }
  const out: { -readonly [K in keyof WorkspaceBucketLimitsOverride]: WorkspaceBucketLimitsOverride[K] } = {};
  if (raw.buckets !== undefined) {
    const parsed = parseBucketMap(raw.buckets, "buckets");
    if (!parsed.ok) return parsed;
    out.buckets = parsed.value;
  }
  if (raw.workspaces !== undefined) {
    if (!isPlainObject(raw.workspaces)) return { ok: false, error: "workspaces must be a JSON object" };
    const entries = Object.entries(raw.workspaces);
    if (entries.length > WORKSPACE_LIMITS_MAX_OVERRIDES) return { ok: false, error: `workspaces may list at most ${WORKSPACE_LIMITS_MAX_OVERRIDES} workspaces` };
    const map: Record<string, BucketLimitsMap> = Object.create(null);
    for (const [id, value] of entries) {
      const problem = workspaceIdProblem(id);
      if (problem !== null) return { ok: false, error: `workspaces.${id} ${problem}` };
      const parsed = parseBucketMap(value, `workspaces.${id}`);
      if (!parsed.ok) return parsed;
      map[id] = parsed.value;
    }
    out.workspaces = map;
  }
  if (raw.modelBuckets !== undefined) {
    if (!isPlainObject(raw.modelBuckets)) return { ok: false, error: "modelBuckets must be a JSON object" };
    const entries = Object.entries(raw.modelBuckets);
    if (entries.length > MODEL_BUCKETS_MAX) return { ok: false, error: `modelBuckets may list at most ${MODEL_BUCKETS_MAX} models` };
    const map: Record<string, ModelLimitBucket> = Object.create(null);
    for (const [model, bucket] of entries) {
      if (model === "constructor" || model === "prototype" || !MODEL_ID_RE.test(model)) return { ok: false, error: `modelBuckets.${model} is not a valid model id` };
      if (!isModelLimitBucket(bucket)) return { ok: false, error: `modelBuckets.${model} must be one of ${MODEL_LIMIT_BUCKETS.join(", ")}` };
      map[model] = bucket;
    }
    out.modelBuckets = map;
  }
  for (const [field, max] of [["updatedAt", 64], ["updatedBy", 128]] as const) {
    const value = raw[field];
    if (value === undefined) continue;
    if (typeof value !== "string" || value.trim() === "" || value.length > max) return { ok: false, error: `${field} must be a non-empty string of at most ${max} characters` };
    out[field] = value;
  }
  return { ok: true, value: out };
}

/** The numbers of one bucket for one workspace: the workspace's own, then the global ones, each number by itself. Undefined: no bucket limit. */
export function resolveBucketLimits(doc: WorkspaceBucketLimitsOverride | null | undefined, workspaceId: string, bucket: LimitBucket | null): BucketLimits | undefined {
  if (!doc || bucket === null) return undefined;
  const own = doc.workspaces !== undefined && Object.hasOwn(doc.workspaces, workspaceId) ? doc.workspaces[workspaceId]?.[bucket] : undefined;
  const all = doc.buckets?.[bucket];
  const maxConcurrent = own?.maxConcurrent ?? all?.maxConcurrent;
  const maxRpm = own?.maxRpm ?? all?.maxRpm;
  if (maxConcurrent === undefined && maxRpm === undefined) return undefined;
  return { ...(maxConcurrent === undefined ? {} : { maxConcurrent }), ...(maxRpm === undefined ? {} : { maxRpm }) };
}

/** What a shard counts for one admission: all of the workspace, and the admission's bucket. */
export interface LimitUse {
  readonly open: number;
  readonly bucketOpen: number;
  readonly minute: number;
  readonly bucketMinute: number;
}

export interface LimitHit {
  readonly reason: Exclude<LimitReason, "key_rate">;
  readonly limit: number;
  readonly used: number;
}

/**
 * The first workspace limit an admission would pass, or null: the total's open requests, the bucket's, then the total's
 * minute, the bucket's. `counts`: whether the admission takes a unit of the minute (a request takes one, at its first
 * admission); one that takes none is not refused for a full minute. A total of 0 is off.
 */
export function workspaceLimitHit(total: Pick<EffectiveWorkspaceLimits, "maxConcurrent" | "maxRpm">, bucket: BucketLimits | undefined, use: LimitUse, counts: boolean): LimitHit | null {
  if (total.maxConcurrent > 0 && use.open >= total.maxConcurrent) return { reason: "workspace_concurrency", limit: total.maxConcurrent, used: use.open };
  if (bucket?.maxConcurrent !== undefined && use.bucketOpen >= bucket.maxConcurrent) return { reason: "bucket_concurrency", limit: bucket.maxConcurrent, used: use.bucketOpen };
  if (!counts) return null;
  if (total.maxRpm > 0 && use.minute >= total.maxRpm) return { reason: "workspace_rate", limit: total.maxRpm, used: use.minute };
  if (bucket?.maxRpm !== undefined && use.bucketMinute >= bucket.maxRpm) return { reason: "bucket_rate", limit: bucket.maxRpm, used: use.bucketMinute };
  return null;
}

/** How long a refusal for open requests asks the client to wait. */
export function concurrencyRetryAfterMs(reason: LimitReason, bucket: LimitBucket | null): number {
  return reason === "bucket_concurrency" && bucket === "video" ? VIDEO_CONCURRENCY_RETRY_AFTER_MS : WORKSPACE_CONCURRENCY_RETRY_AFTER_MS;
}

/**
 * The bucket of a request for `model` under `protocol`, from the snapshot's table (`Snapshot.limitBuckets`): media by the
 * protocol, any other by the model. It is the admitted model's, whichever route serves it. Undefined for a model the table
 * does not list and for a snapshot without one: only the workspace's total applies.
 */
export function requestBucket(protocol: string, model: string, table: Readonly<Record<string, string>> | undefined): LimitBucket | undefined {
  if (protocol === "open_ai_videos") return "video";
  if (protocol === "open_ai_image_generations" || protocol === "open_ai_image_edits") return "image";
  const bucket = table !== undefined && Object.hasOwn(table, model) ? table[model] : undefined;
  return isModelLimitBucket(bucket) ? bucket : undefined;
}

/** Isolate-local cache over `workspace-bucket-limits:v1`, with the times and the fail-open rule of `WorkspaceLimitsCache`. */
export class WorkspaceBucketLimitsCache extends KvOverrideCache<WorkspaceBucketLimitsOverride> {
  constructor(options: KvOverrideCacheOptions) {
    super(WORKSPACE_BUCKET_LIMITS_KV_KEY, parseWorkspaceBucketLimits, options);
  }
}
