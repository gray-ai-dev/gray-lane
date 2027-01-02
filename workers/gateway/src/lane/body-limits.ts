import { ApiError, CLIENT_RETRY_AFTER_MAX_SECONDS } from "@gray/errors";
import { BodyScanTrapError, type BodyScanTrapStage, type FusedBodyScan } from "@gray/json";
import { WasmBodyScanner, hasBodyScanner } from "@gray/json/body-scan";
import { requestLimit } from "@gray/limits";
import type { Protocol } from "@gray/protocol";
import type { BodyLimits } from "../body.ts";
import type { AnswerShare, JsonPoolReserve, LargeBodyLimits } from "../retained.ts";
import { JsonValueCount } from "./json-values.ts";
import {
  LANE_BODY_RAW_MAX_BYTES,
  PEER_DEFAULT_MAX_BODY_BYTES,
  parseObservedRelayMaxBodyBytes,
  parsePeerMaxBodyBytes,
} from "./peer-model.ts";
import { placeLargeBody, type LargeBodyBlock, type LargeBodyWait } from "./large-body-line.ts";

export { LANE_BODY_RAW_MAX_BYTES, PEER_DEFAULT_MAX_BODY_BYTES, parseObservedRelayMaxBodyBytes, parsePeerMaxBodyBytes };

/**
 * How large a request body the confidential lane takes, in one place: the cap a lane reads a body up to,
 * the WASM relay-policy ceiling (4 MiB), the per-peer stack ceiling (default 4 MiB, negotiated up to 32 MiB),
 * and the isolate-wide JSON / large-body concurrency guards. A leaf module: the request path, the count path,
 * the peer routes and the stack code read it, and it imports nothing of theirs.
 */

const MIB = 1024 * 1024;

/**
 * Default / legacy stack peer ceiling (4 MiB, matching `@gray/relay-policy` `LANE_BODY_MAX_BYTES`, older peers that
 * omit `max_body_bytes`, the least an `X-Gray-Max-Body-Bytes` counts as, and the hold on a relay that refused a larger
 * body with 413; a relay that sends no header takes the VM's own cap, `stackAdvertisedMaxBodyBytes`). Kept equal to
 * `LANE_BODY_MAX_BYTES` (`test/lane-hooks/stack-rewrite.test.ts`).
 */
export const STACK_BODY_MAX_BYTES = PEER_DEFAULT_MAX_BODY_BYTES;

/**
 * Hard ceiling for WASM `relay-policy` evaluation on sealed-credential `lane_relay` routes (4 MiB, matching
 * `@gray/relay-policy` `LANE_BODY_MAX_BYTES`). Requests larger than this skip sealed-credential `lane_relay`
 * candidates before invoking synchronous `wasmi`.
 */
export const LANE_POLICY_BODY_MAX_BYTES = STACK_BODY_MAX_BYTES;

/** Minimum valid `BODY_RAW_MAX_BYTES` / `BODY_PARSE_MAX_BYTES` configuration value (1 MiB, `@gray/config`). */
export const LANE_BODY_RAW_MIN_BYTES = 1 * MIB;

/** Maximum valid `BODY_RAW_MAX_BYTES` configuration value in `@gray/config` (64 MiB; lane clamps to 32 MiB). */
export const CONFIG_BODY_RAW_MAX_BYTES = 64 * MIB;

/** Maximum `count_tokens` request body on CF Workers (`gw.gray.ai`, bounded by the 64 MiB isolate JSON pool). */
export const CF_COUNT_TOKENS_MAX_BYTES = 32 * MIB;

/**
 * Isolate-wide held JSON request-body cap on a 128 MiB CF Worker isolate (64 MiB), one pool for every body the Worker
 * reads (model requests and `count_tokens`). It leaves
 * the isolate room to parse them (m0/memory.md), and a body of unknown length up to the default BODY_RAW_MAX_BYTES (24 MiB)
 * still fits its join (twice its length, body.ts) when it is alone.
 */
export const CF_JSON_HELD_MAX_BYTES = 64 * MIB;

/**
 * How long a client's body may go without a byte before its read ends with 408 `request_body_timeout` (15 s), on every
 * path that reads one. REQUEST_BODY_MS (up to 10 min) bounds the whole upload and this bounds each stall in it: it cuts a
 * connection that stopped, not a slow one, since every byte starts it again. An agent client sends a body it already
 * holds; a 15 s pause in one is a stalled connection. A slow drip that keeps a large-body slot is bounded by
 * LARGE_BODY_PROGRESS instead. This, SLOW_BODY_MS and LARGE_BODY_PROGRESS count the time the isolate runs (body.ts
 * `afterRunning`), at most BODY_BUSY_MAX_MS longer by the clock.
 */
export const BODY_IDLE_MS = 15_000;

/** The stall bound of a body read whose whole budget is `waitMs`: BODY_IDLE_MS, never longer than the whole. */
export function bodyIdleMs(waitMs: number): number {
  return Math.min(BODY_IDLE_MS, waitMs);
}

/**
 * What a stack VM advertises it takes (`max_body_bytes` on `/v1/peer/hello` and `/healthz`): its own cap, the lane's raw
 * cap and egress's `-max-body-bytes` when known (the compose's body profile), lowered by the relay's
 * `X-Gray-Max-Body-Bytes` when the relay sent one. A relay that sends none takes the VM's cap (ruled 2026-12-14: the
 * header is an optional lower override; before, an absent header meant 4 MiB).
 */
export function stackAdvertisedMaxBodyBytes(input: { readonly bodyMaxBytes: number; readonly egressMaxBodyBytes: number | null; readonly observedRelayMaxBodyBytes: number | null }): number {
  const own = input.egressMaxBodyBytes === null ? input.bodyMaxBytes : Math.min(input.bodyMaxBytes, input.egressMaxBodyBytes);
  return input.observedRelayMaxBodyBytes === null ? own : Math.min(own, input.observedRelayMaxBodyBytes);
}

/** Threshold above which held JSON bodies consume a bounded large-body concurrency slot (>4 MiB). */
export const LARGE_BODY_THRESHOLD_BYTES = 4 * MIB;

/**
 * The progress a read must make while it holds a large-body slot (body.ts `readBody`). The slots are few and shared by
 * the whole isolate (LANE_LARGE_BODY_MAX_CONCURRENT, CF_LARGE_BODY_MAX_CONCURRENT), so a read keeps one only while its
 * bytes come in at MIN_BYTES_PER_SECOND or faster: from `graceMs` after it took the slot, a check every `everyMs` needs at
 * least that rate over the time since `graceMs`, or the read ends with 408 `request_body_timeout` (whose message asks a
 * slow connection to send a smaller body) and the slot goes back. A body that keeps the floor is in by `graceMs` plus its
 * length at the floor (one check later at most), and REQUEST_BODY_MS still caps it.
 *
 * 32 KiB/s is about 256 kbit/s: at it a 5 MiB body is in within 30 + 160 s, and a 32 MiB one would take 1,024 s, so on
 * a link that slow REQUEST_BODY_MS (600 s) is the bound a 32 MiB body meets first, as before. A 1 Mbit/s uplink (about
 * 122 KiB/s) sends 32 MiB in about 270 s, far ahead of the floor. The first check is 45 s after the read took the slot.
 */
export const LARGE_BODY_PROGRESS = { graceMs: 30_000, everyMs: 15_000, minBytesPerSecond: 32 * 1024 } as const;

/**
 * How long a body may take to arrive before it counts as slow: 10 s. A 4 MiB body is in by then at 3.4 Mbit/s, and an
 * agent client sends one it already holds. A slow body is not refused for being slow; it only shares the slow bodies'
 * part of its pool (`slowBodyLimits`), whatever its size.
 */
export const SLOW_BODY_MS = 10_000;

/** The part of a pool all slow bodies may hold together: half, so bodies that arrive always have the other half. */
export const SLOW_BODY_POOL_SHARE = 0.5;

/** The part of a pool one workspace's slow bodies may hold together, of the JSON pool (16 MiB at an entry) and of the forms' (64 MiB). */
export const SLOW_BODY_OWNER_SHARE = { json: 0.125, form: 0.25 } as const;

/** `BodyLimits.slow` for a body read against `pooledBytes`. */
export function slowBodyLimits(share: Pick<AnswerShare, "slowRead">, pool: "json" | "form", pooledBytes: number, owner?: string): NonNullable<BodyLimits["slow"]> {
  return { afterMs: SLOW_BODY_MS, open: () => share.slowRead(pool, owner, Math.floor(pooledBytes * SLOW_BODY_POOL_SHARE), Math.floor(pooledBytes * SLOW_BODY_OWNER_SHARE[pool])) };
}

/**
 * Retry-After seconds of every `gateway_capacity` of the memory Gray holds requests in: the 503 when large-body
 * concurrency is saturated and the 429 when the memory budget of requests in flight cannot hold one now
 * ({@link gatewayMemoryCapacityError}). Both free as soon as a request in flight is handed on or ends.
 */
export const LARGE_BODY_RETRY_AFTER_SECONDS = 2;

/**
 * Maximum concurrent >4 MiB held JSON bodies per confidential entry CVM isolate, when the entry's compose sets no
 * `LANE_LARGE_BODY_MAX_CONCURRENT`, as deploy/tee/compose.yaml does not. An entry with wide limits sets 8
 * (deploy/tee/app-compose.mjs `ENTRY_WIDE_BODIES`, which holds egress to the same number). A relay stack VM takes no such
 * setting.
 */
export const LANE_LARGE_BODY_MAX_CONCURRENT = 4;

/** The most `LANE_LARGE_BODY_MAX_CONCURRENT` may be: egress's own bound on `-large-body-max-concurrent` (deploy/tee/egress/config.go). */
export const LANE_LARGE_BODY_MAX_CONCURRENT_MAX = 64;

/**
 * Maximum concurrent >4 MiB held JSON bodies per confidential stack VM isolate: as many as two entries send it
 * (LANE_LARGE_BODY_MAX_CONCURRENT each; it is 16 once they take eight), and egress's own default there (deploy/tee/egress/config.go
 * stackLargeBodyMaxConcurrent), since a stack compose names neither. Their bytes stay under STACK_JSON_HELD_MAX_BYTES: eight of 16 MiB, four of 32.
 */
export const STACK_LARGE_BODY_MAX_CONCURRENT = 8;

/** Maximum concurrent >4 MiB held JSON bodies per 128 MiB CF Worker isolate (`count_tokens` & Tier B). */
export const CF_LARGE_BODY_MAX_CONCURRENT = 2;

/** Header sent by partner relays advertising their maximum supported request body size in bytes. */
export const RELAY_MAX_BODY_BYTES_HEADER = "x-gray-max-body-bytes";

/** The `limit_source` of a 413 for a body past what the lane holds: the VM's, not the provider API's. */
export const VM_BODY_LIMIT_SOURCE = "the maximum request body size accepted by this API endpoint";

/**
 * The label a route too small for the body is passed over with: the stop of a 413 `request_body_limit`, which
 * the request ends with when no other route is left (@gray/errors `stopOfSkip`).
 */
export const STACK_OVER_LIMIT_SKIP = "request_body_limit" as const;

/**
 * The largest raw (Tier A + Tier B) body a lane reads of one request in `protocol`, held whole without spool:
 * the API's own limit within the lane's configured raw body cap (`LaneDeps.timing.bodyMaxBytes`).
 */
export function laneRawBodyCap(protocol: Protocol, laneBodyRawMaxBytes: number): number {
  return Math.min(Number(requestLimit(protocol)), laneBodyRawMaxBytes);
}

/**
 * Whether a stack route (or peer with `limitBytes`) cannot take a body: its base bytes (the client's, or their
 * zero-retention expansion) or, when known, the bytes the peer hop carries (`hopLen`) exceed `limitBytes`
 * (defaults to `STACK_BODY_MAX_BYTES`, 4 MiB).
 */
export function overStackBody(baseLen: number, hopLen: number | null = null, limitBytes: number = STACK_BODY_MAX_BYTES): boolean {
  return baseLen > limitBytes || (hopLen !== null && hopLen > limitBytes);
}

const UNSIGNED_INT_ENV = /^[0-9]+$/;

/**
 * Resolves the lane's raw Tier B body ceiling from `env.BODY_RAW_MAX_BYTES` and `parseMaxBytes`:
 * - When `BODY_RAW_MAX_BYTES` is unset or empty, defaults to `min(32 MiB, max(parseMaxBytes, 4 MiB))` so
 *   existing composes keep their 4 MiB ceiling until they explicitly opt into `BODY_RAW_MAX_BYTES=33554432`.
 * - When set, validates strictly (integer in `[1 MiB, 64 MiB]` and `>= parseMaxBytes`, recording a boot
 *   problem on invalid/non-positive/out-of-range values) and clamps the effective lane ceiling to `32 MiB`.
 */
export function resolveLaneBodyRawMaxBytes(
  env: Readonly<Record<string, unknown>>,
  parseMaxBytes: number,
  problems: string[],
): number {
  const fallback = Math.min(LANE_BODY_RAW_MAX_BYTES, Math.max(parseMaxBytes, STACK_BODY_MAX_BYTES));
  const raw = env.BODY_RAW_MAX_BYTES;
  if (raw === undefined || raw === null) return fallback;
  if (typeof raw !== "string") {
    problems.push("BODY_RAW_MAX_BYTES must be an integer string in [1048576, 67108864]");
    return fallback;
  }
  const trimmed = raw.trim();
  if (trimmed === "") return fallback;
  if (!UNSIGNED_INT_ENV.test(trimmed)) {
    problems.push("BODY_RAW_MAX_BYTES must be a positive integer");
    return fallback;
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < LANE_BODY_RAW_MIN_BYTES || parsed > CONFIG_BODY_RAW_MAX_BYTES) {
    problems.push(`BODY_RAW_MAX_BYTES must be between ${LANE_BODY_RAW_MIN_BYTES} and ${CONFIG_BODY_RAW_MAX_BYTES}`);
    return fallback;
  }
  if (parsed < parseMaxBytes) {
    problems.push("BODY_RAW_MAX_BYTES must be >= BODY_PARSE_MAX_BYTES");
    return fallback;
  }
  return Math.min(parsed, LANE_BODY_RAW_MAX_BYTES);
}

/**
 * Resolves the CF Worker (`run.lane === null`) `count_tokens` body cap from the dedicated
 * `env.CF_COUNT_TOKENS_MAX_BYTES` var (completely decoupled from `env.BODY_RAW_MAX_BYTES`):
 * - When `CF_COUNT_TOKENS_MAX_BYTES` is unset, whitespace-empty, non-integer, `< parseMaxBytes`, or outside
 *   `[1 MiB, 64 MiB]`, fails closed strictly to `parseMaxBytes` (`cfg.bodyParseMaxBytes`, 4 MiB).
 * - When explicitly set and valid, clamps to `min(parsed, CF_COUNT_TOKENS_MAX_BYTES)` (32 MiB).
 */
export function resolveCfCountTokensMaxBytes(
  env: Readonly<Record<string, unknown>>,
  parseMaxBytes: number,
): number {
  const raw = env.CF_COUNT_TOKENS_MAX_BYTES;
  if (raw === undefined || raw === null) return parseMaxBytes;
  if (typeof raw !== "string") return parseMaxBytes;
  const trimmed = raw.trim();
  if (trimmed === "" || !UNSIGNED_INT_ENV.test(trimmed)) return parseMaxBytes;
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < LANE_BODY_RAW_MIN_BYTES || parsed > CONFIG_BODY_RAW_MAX_BYTES || parsed < parseMaxBytes) {
    return parseMaxBytes;
  }
  return Math.min(CF_COUNT_TOKENS_MAX_BYTES, parsed);
}

/**
 * Effective `count_tokens` body cap for `protocol` on CF Workers (`run.lane === null`):
 * uses `configuredBytes` (resolved from explicit `CF_COUNT_TOKENS_MAX_BYTES`), defaulting to `parseMaxBytes` (4 MiB).
 */
export function cfCountTokensBodyCap(
  protocol: Protocol,
  parseMaxBytes: number,
  configuredBytes?: number,
): number {
  const bound = configuredBytes === undefined ? parseMaxBytes : Math.min(CF_COUNT_TOKENS_MAX_BYTES, Math.max(parseMaxBytes, configuredBytes));
  return Math.min(Number(requestLimit(protocol)), bound);
}

/**
 * 429 `gateway_capacity` (`limit_source: gateway_memory`): the memory budget of requests in flight cannot hold this one
 * now (a body, a form, an answer, the tool-call ids it opens, egress's in-flight body budget). The one place such a
 * refusal is built, so every one carries the same `retry-after` as the 503 below: the room comes back as soon as one
 * request in flight is handed on or ends. Gray's limit, free, no route blamed.
 */
export function gatewayMemoryCapacityError(): ApiError {
  return new ApiError(429, "gateway_capacity").withRetryAfter(BigInt(LARGE_BODY_RETRY_AFTER_SECONDS)).withMeta("limit_source", "gateway_memory");
}

/** 503 `gateway_capacity` with `Retry-After` returned when concurrent >4 MiB large-body admission is saturated. */
export function largeBodyCapacityError(): ApiError {
  return new ApiError(503, "gateway_capacity")
    .withRetryAfter(BigInt(LARGE_BODY_RETRY_AFTER_SECONDS))
    .withMeta("limit_source", "gateway_large_body_concurrency")
    .withMessage("Gray is currently handling the maximum number of concurrent large request bodies (>4 MiB). Retry shortly.");
}

/**
 * peerlink refused the hop's stream (deploy/tee/peerlink README "Answers"). `peer_session_full`: every session of the
 * boot at its stream cap, or the VM's accept backlog full. `peer_session_refused` (a peerlink before it sent
 * `peer_session_full`, or the rest): the entry's per-session stream cap was
 * full (`-max-streams-per-session`, 512 a session, two sessions to a VM), the VM's accept backlog was full, or the VM's
 * lane did not take the local connection within `-stream-open-timeout`. Load at the hop, or the VM refusing for its own
 * state: the request goes to the next peer or route, and with none left the client gets the stack's capacity (503,
 * Retry-After). It never rests the peer, since resting a healthy stack VM under load turns its load into "no route" for
 * every request (2026-12-10). A VM whose lane never answers is not rested by it either, as `usable` already
 * let it back on this code; its other dials (attestation, probes) still rest it.
 */
/** peerlink's own word for its stream caps (every session of the boot full, or the VM's accept backlog full). */
export const PEER_SESSION_FULL_CODE = "peer_session_full";
export const PEER_CAPACITY_CODES: ReadonlySet<string> = new Set([PEER_SESSION_FULL_CODE, "peer_session_refused"]);

/**
 * 503 `gateway_capacity` (`limit_source: stack_capacity`) with `Retry-After` returned when a stack VM refuses
 * a request for capacity (`503 peer_overloaded`, `dialed: false`) and no other candidate route remains.
 * Invalid or absent `retryAfterSeconds` falls back to {@link LARGE_BODY_RETRY_AFTER_SECONDS}, and excessive
 * values are capped at `CLIENT_RETRY_AFTER_MAX_SECONDS`.
 */
export function stackPeerCapacityError(retryAfterSeconds?: number): ApiError {
  const seconds =
    retryAfterSeconds !== undefined && Number.isFinite(retryAfterSeconds) && retryAfterSeconds >= 1
      ? Math.min(Math.ceil(retryAfterSeconds), CLIENT_RETRY_AFTER_MAX_SECONDS)
      : LARGE_BODY_RETRY_AFTER_SECONDS;
  return new ApiError(503, "gateway_capacity")
    .withRetryAfter(BigInt(seconds))
    .withMeta("limit_source", "stack_capacity");
}

/** Which limit refused a large-body slot: the isolate's slots all held, or the workspace's slots still reading. */
export type LargeBodyRefusal = "isolate_full" | "workspace_reading";

/**
 * How many of an isolate's `maxConcurrent` large-body slots one workspace may hold with bodies still being read: half,
 * at least one (2 of an entry's 4, 1 of a Worker isolate's 2). A slot whose body is in no longer counts, so a workspace
 * whose uploads finish can have as many large requests waiting on upstreams as the isolate has slots. The other half stays
 * open to every other workspace.
 */
export function largeBodyOwnerReadingMax(maxConcurrent: number): number {
  return Math.max(1, Math.floor(maxConcurrent / 2));
}

/**
 * Builds a `BodyLimits.largeBody` gate backed by `share.acquireLargeBody(maxConcurrent)`. With `owner`, a slot also
 * counts against that owner's slots still reading (`largeBodyOwnerReadingMax`) until its body is in (`read`).
 */
export function largeBodyGate(
  share: Pick<AnswerShare, "acquireLargeBody" | "releaseLargeBody" | "largeBodyRead" | "largeBodyRefusal">,
  maxConcurrent: number,
  /** Hears each refusal with the limit that refused it, for the refusal's log line (`warnLargeBodyConcurrencyRejected`). */
  onReject?: (reason: LargeBodyRefusal) => void,
  owner?: string,
): {
  readonly thresholdBytes: number;
  readonly acquire: () => boolean;
  readonly release: () => void;
  readonly read: () => void;
  readonly error: () => ApiError;
  readonly progress: typeof LARGE_BODY_PROGRESS;
} {
  const reading = owner === undefined ? undefined : { owner, max: largeBodyOwnerReadingMax(maxConcurrent) };
  return {
    thresholdBytes: LARGE_BODY_THRESHOLD_BYTES,
    progress: LARGE_BODY_PROGRESS,
    acquire: () => {
      const ok = share.acquireLargeBody(maxConcurrent, reading);
      if (!ok) onReject?.(share.largeBodyRefusal(maxConcurrent, reading) ?? "isolate_full");
      return ok;
    },
    release: () => share.releaseLargeBody(),
    read: () => share.largeBodyRead(),
    error: largeBodyCapacityError,
  };
}

/** Default fraction of `pooledBytes` any single workspace may hold concurrently (`64 MiB` of `256 MiB`, GW-12). */
export const ENTRY_FORM_OWNER_SHARE = 0.25;

/** Single-workspace concurrent multipart form cap for `pooledBytes` (`LANE_FORM_HELD_MAX_BYTES`) and `formBytes` (`LANE_FORM_MAX_BYTES`). */
export function entryFormOwnerMaxBytes(pooledBytes: number, formBytes: number): number {
  return Math.min(pooledBytes, Math.max(formBytes, Math.floor(pooledBytes * ENTRY_FORM_OWNER_SHARE)));
}

/**
 * Total concurrent in-flight JSON request body bytes an entry isolate holds when its compose sets no
 * `LANE_JSON_HELD_MAX_BYTES`: 128 MiB, the `ENTRY_OTHER_BODY_BYTES` that `deploy/tee/app-compose.mjs` keeps at egress beside
 * the 256 MiB multipart form pool. Sized for a machine with 4 GiB and together with the pool of parsed size
 * (LANE_JSON_PARSED_HELD_MAX_BYTES): raise neither without a measurement on the machine that runs it. An entry with wide limits
 * sets 256 MiB and 320 MiB.
 */
export const LANE_JSON_HELD_MAX_BYTES = 128 * 1024 * 1024;
/** The most the setting may be; the least is the default. */
export const LANE_JSON_HELD_MAX_BYTES_MAX = 512 * MIB;

/**
 * Total concurrent in-flight JSON request body bytes a relay-stack VM isolate holds. What bounds it is egress's stack
 * budget (`-stack-max-bytes`, 320 MiB in the 32 MiB body profile), which holds each body twice until the vendor answers:
 * as registered, and as the relay sends it on. 128 MiB of bodies are 256 MiB there and leave 64 MiB for headers and
 * answers. An answer that finds no room there is cut after the vendor gave it, so this pool refuses a body first.
 */
export const STACK_JSON_HELD_MAX_BYTES = 128 * 1024 * 1024;

/** Maximum fraction of the entry isolate's JSON request-body pool any single workspace may hold concurrently (64 MiB of 128 MiB; stack VMs enforce only the total pool). */
export const LANE_JSON_OWNER_SHARE = 0.5;

/**
 * The part of an entry's pools of held JSON kept for workspaces that hold little of them, and what such a workspace holds
 * at most, the new body included: of the parsed pool 16 MiB of 160 MiB and 4 MiB; of the raw bytes, when the pool is larger
 * than LANE_JSON_AS_ARRIVED_BYTES, 25.6 MiB of 256 MiB and 6.4 MiB.
 */
export const LANE_JSON_RESERVE_SHARE = 0.1;
export const LANE_JSON_RESERVE_OWNER_SHARE = 0.025;

/**
 * What an entry's bodies above 4 MiB may take of a JSON pool larger than LANE_JSON_AS_ARRIVED_BYTES together: three quarters
 * (192 MiB of 256 MiB). There they reserve what they state before it arrives; the other quarter is for smaller bodies, 16 of
 * 4 MiB or 64 of 1 MiB. One customer's large bodies take the same share of its own part (96 MiB of 128 MiB).
 */
export const LANE_JSON_LARGE_SHARE = 0.75;

/**
 * Up to here every body in an entry's pool of raw bytes holds what has come of it, and nothing is set aside. What a pool has
 * above this is where the reserve and LANE_JSON_LARGE_SHARE take from, and a large body in such a pool has the room for what
 * it states from its start. deploy/tee/release (`largeBodyLineProblem`) reads this line.
 */
export const LANE_JSON_AS_ARRIVED_BYTES = 128 * MIB;
/** The least a pool above LANE_JSON_AS_ARRIVED_BYTES may be: the shares are made for one of this size or more. */
export const LANE_JSON_SHARED_LEAST_BYTES = 256 * MIB;

function laneJsonReserve(pooledBytes: number): JsonPoolReserve {
  return { bytes: Math.floor(pooledBytes * LANE_JSON_RESERVE_SHARE), ownerBytes: Math.floor(pooledBytes * LANE_JSON_RESERVE_OWNER_SHARE) };
}

/** The reserve of an entry's raw bytes; undefined for a pool that sets nothing aside (LANE_JSON_AS_ARRIVED_BYTES). */
function laneRawReserve(pooledBytes: number, unsharedBytes: number): JsonPoolReserve | undefined {
  const { bytes, ownerBytes } = laneJsonReserve(pooledBytes);
  const above = Math.min(bytes, pooledBytes - unsharedBytes);
  return above > 0 ? { bytes: above, ownerBytes } : undefined;
}

/** What bodies above 4 MiB may take of `bytes`, of which the first `unshared` are set aside for nobody. */
function largeShareOf(bytes: number, unshared: number): number {
  return Math.max(Math.floor(bytes * LANE_JSON_LARGE_SHARE), Math.min(bytes, unshared));
}

/**
 * What one value of a held JSON body counts as once parsed (`JsonValueCount`, `jsonTextValues`), beside its strings' own
 * text. A weight, not a measurement: the three bounds below leave room for the values that take more and for the trees a
 * translation or a continuation adds.
 */
export const JSON_VALUE_PARSED_BYTES = 48;

/**
 * Parsed size of the JSON request bodies a lane isolate holds at once, beside the bound on their raw bytes, when its compose
 * sets no `LANE_JSON_PARSED_HELD_MAX_BYTES`: 160 MiB, about 3.5 million values. The raw bound of the pool comes first for
 * bodies with 43 bytes or more to a value, that of one workspace with 39. Of 374 agent sessions counted (2026-12-24) nine in ten have 61 or more, one in a hundred less than 33, and none
 * less than 26.
 */
export const LANE_JSON_PARSED_HELD_MAX_BYTES = 160 * MIB;
export const LANE_JSON_PARSED_HELD_MAX_BYTES_MAX = 640 * MIB;

/** Parsed size of one JSON request body on the lane: 64 MiB, about 1.4 million values. More is a 413 before anything is parsed. */
export const LANE_JSON_PARSED_MAX_BYTES = 64 * MIB;

/** The three bounds of held JSON's parsed size: the isolate's, one workspace's part of it and one body's. */
export interface JsonParsedBounds {
  readonly pooledBytes: number;
  readonly ownerMaxBytes: number;
  readonly bodyBytes: number;
  readonly reserve?: JsonPoolReserve;
}

/** Resolved global and per-owner JSON request-body pool bounds for a confidential lane isolate. */
export interface LaneJsonPoolBounds {
  readonly pooledBytes: number;
  readonly ownerMaxBytes: number;
  readonly reserve?: JsonPoolReserve;
  /** The same bounds for the bodies' parsed size, and one body's own. Absent on the CF Worker. */
  readonly parsed?: JsonParsedBounds;
}

const parsedBounds = (pooledBytes: number): JsonParsedBounds => ({
  pooledBytes,
  ownerMaxBytes: pooledBytes * LANE_JSON_OWNER_SHARE,
  bodyBytes: LANE_JSON_PARSED_MAX_BYTES,
  reserve: laneJsonReserve(pooledBytes),
});

/** `JsonParsedBounds` of a lane isolate whose compose sets no pool of its own. */
export const LANE_JSON_PARSED_BOUNDS = parsedBounds(LANE_JSON_PARSED_HELD_MAX_BYTES);

/**
 * Which limit refused a JSON body: of the bytes held, the isolate's pool or the workspace's part of it; of their parsed
 * size, the same two and one body's own, the only one a retry does not get past.
 */
export type JsonBodyRefusal = "json_pool_full" | "workspace_json_full" | "json_parsed_pool_full" | "workspace_json_parsed_full" | "json_parsed_body_limit";

/**
 * Counts the request's held JSON at `bytes` once parsed: null when it fits, else the refusal, with nothing moved. 413 above
 * one body's bound, 429 when the pool or `owner`'s part of it has no room. `onReject` hears a refusal with its limit.
 */
export function holdJsonParsed(
  share: Pick<AnswerShare, "holdJsonParsed" | "jsonParsedRefusal">,
  bytes: number,
  owner: string | undefined,
  bounds: JsonParsedBounds,
  onReject?: (reason: JsonBodyRefusal) => void,
): ApiError | null {
  if (bytes > bounds.bodyBytes) {
    onReject?.("json_parsed_body_limit");
    return jsonMembersTooLarge(bounds.bodyBytes);
  }
  const ownerLimit = owner === undefined ? undefined : bounds.ownerMaxBytes;
  const refusal = share.jsonParsedRefusal(bytes, bounds.pooledBytes, owner, ownerLimit, bounds.reserve);
  if (refusal === null && share.holdJsonParsed(bytes, bounds.pooledBytes, owner, ownerLimit, bounds.reserve)) return null;
  if (refusal !== null) onReject?.(refusal);
  return gatewayMemoryCapacityError();
}

/** An entry's three limits as its compose states them; one it does not state is the default. */
export interface EntryBodySettings {
  readonly largeBodyMaxConcurrent?: number;
  readonly jsonBodyHeldMaxBytes?: number;
  readonly jsonParsedHeldMaxBytes?: number;
}

/** What does not fit together in an entry's limits, for the boot to refuse. `bodyMaxBytes` is its largest body. */
export function entryBodySettingsProblems(settings: EntryBodySettings, bodyMaxBytes: number): string[] {
  const slots = settings.largeBodyMaxConcurrent ?? LANE_LARGE_BODY_MAX_CONCURRENT;
  const held = settings.jsonBodyHeldMaxBytes ?? LANE_JSON_HELD_MAX_BYTES;
  const parsed = settings.jsonParsedHeldMaxBytes ?? LANE_JSON_PARSED_HELD_MAX_BYTES;
  const problems: string[] = [];
  if (held > LANE_JSON_AS_ARRIVED_BYTES && held < LANE_JSON_SHARED_LEAST_BYTES) problems.push(`LANE_JSON_HELD_MAX_BYTES ${held} is between ${LANE_JSON_AS_ARRIVED_BYTES} and ${LANE_JSON_SHARED_LEAST_BYTES}: a larger pool has at least the second`);
  if (slots * bodyMaxBytes > held) problems.push(`LANE_JSON_HELD_MAX_BYTES ${held} is below the ${slots} bodies of ${bodyMaxBytes} bytes that LANE_LARGE_BODY_MAX_CONCURRENT lets in at once`);
  // The ratio the two were sized with, about 43 bytes of JSON to a value.
  if (parsed * LANE_JSON_HELD_MAX_BYTES !== held * LANE_JSON_PARSED_HELD_MAX_BYTES) problems.push(`LANE_JSON_PARSED_HELD_MAX_BYTES ${parsed} is not five quarters of LANE_JSON_HELD_MAX_BYTES ${held}: the two are raised together`);
  return problems;
}

/** 413 `request_body_limit` (`limit_source: gateway_memory`): the JSON of one request would take more than `limit` bytes to hold. */
export function jsonMembersTooLarge(limit: number): ApiError {
  return new ApiError(413, "request_body_limit")
    .withMessage(`The request body's JSON members exceed the ${limit}-byte limit Gray holds of one request. Send a smaller request.`)
    .withMeta("limit_bytes", BigInt(limit))
    .withMeta("limit_source", "gateway_memory");
}

/** Single-owner concurrent JSON request-body cap for `pooledBytes`. */
export function laneJsonOwnerMaxBytes(pooledBytes: number): number {
  return Math.max(1, Math.min(pooledBytes, Math.floor(pooledBytes * LANE_JSON_OWNER_SHARE)));
}

/** The bounds of held JSON's parsed size for a pool of `heldMaxBytes`, the default's without one. */
export function laneJsonParsedBounds(heldMaxBytes?: number): JsonParsedBounds {
  return heldMaxBytes === undefined ? LANE_JSON_PARSED_BOUNDS : parsedBounds(heldMaxBytes);
}

/** Global and per-owner JSON request-body pool bounds for an entry (`stack = false`) or stack VM (`stack = true`). */
export function laneJsonPoolBounds(
  stack: boolean,
  overridePooledBytes?: number,
  parsedHeldMaxBytes?: number,
  unsharedBytes: number = LANE_JSON_AS_ARRIVED_BYTES,
): LaneJsonPoolBounds {
  const pooledBytes = overridePooledBytes ?? (stack ? STACK_JSON_HELD_MAX_BYTES : LANE_JSON_HELD_MAX_BYTES);
  const reserve = stack ? undefined : laneRawReserve(pooledBytes, unsharedBytes);
  return {
    pooledBytes,
    ownerMaxBytes: laneJsonOwnerMaxBytes(pooledBytes),
    // A stack VM's bodies are all the entries': it knows no workspace to keep room for.
    ...(reserve === undefined ? {} : { reserve }),
    parsed: laneJsonParsedBounds(parsedHeldMaxBytes),
  };
}

/** Monotonic read-time reservation handle for one confidential-lane JSON request body. */
export interface LaneJsonReservation {
  /** Passed to `readBody` as `limits.reserve`: grows reservation monotonically and fails closed when capped. */
  readonly reserve: (needed: number, transient?: number) => boolean;
  /**
   * Passed to `readBody` as `limits.weigh`: holds what the body read so far counts as once parsed, and refuses it with 413
   * when it is above one body's bound, 429 when the pool or the workspace's part of it has no room, or 500 fail-closed
   * when the fused WASM body scanner traps or is unavailable on the lane.
   */
  readonly weigh: (chunk: Uint8Array) => ApiError | null;
  /**
   * Present when the fused single-pass WASM body scanner is active for this reservation: finalizes the streaming scan
   * over the held `bytes` and returns `FusedBodyScan` (`valueCount`, `mayHoldHandles`, `scanKeys` facts, top-level
   * layout). Throws `BodyScanTrapError` fail-closed if WASM was missing, trapped, or violated its ABI contract.
   */
  readonly finishScan?: (bytes: Uint8Array) => FusedBodyScan;
  /** Shrinks or updates reservation to the exact retained byte count once `readBody` finishes. */
  readonly settle: (finalBytes: number) => boolean;
  /** Immediately releases any reserved JSON body bytes for this request. */
  readonly release: () => void;
}

/**
 * Creates a monotonic JSON request-body reservation backed by `share.holdJsonBody`. `onReject` hears each refusal with the
 * limit that refused it, for the refusal's log line (`warnJsonBodyRejected`).
 */
export function laneJsonBodyReservation(
  share: Pick<AnswerShare, "holdJsonBody" | "holdJsonParsed" | "releaseJsonBody" | "jsonBodyRefusal" | "jsonParsedRefusal">,
  bounds: LaneJsonPoolBounds,
  owner?: string,
  onReject?: (reason: JsonBodyRefusal) => void,
  options?: {
    readonly requireWasm?: boolean;
    readonly heldMax?: number;
    readonly layoutMaxBytes?: number;
    readonly onTrap?: (stage: BodyScanTrapStage) => void;
  },
): LaneJsonReservation {
  let reserved = 0;
  const ownerLimit = owner === undefined ? undefined : bounds.ownerMaxBytes;
  const useWasm = options?.requireWasm === true || (bounds.parsed !== undefined && hasBodyScanner());
  let wasmScanner: WasmBodyScanner | null = null;
  let wasmFailed: BodyScanTrapError | null = null;
  let trapNotified = false;
  const notifyTrap = (stage: BodyScanTrapStage): void => {
    if (trapNotified) return;
    trapNotified = true;
    options?.onTrap?.(stage);
  };
  if (useWasm) {
    try {
      wasmScanner = new WasmBodyScanner({
        ...(options?.heldMax === undefined ? {} : { heldMax: options.heldMax }),
        ...(options?.layoutMaxBytes === undefined ? {} : { layoutMaxBytes: options.layoutMaxBytes }),
      });
    } catch (error) {
      wasmFailed = error instanceof BodyScanTrapError ? error : new BodyScanTrapError("json-body-scan init failed", "init");
      notifyTrap(wasmFailed.stage);
    }
  }
  const jsCount = useWasm ? null : new JsonValueCount();
  const hold = (bytes: number, transient = 0): boolean => {
    const refusal = onReject === undefined ? null : share.jsonBodyRefusal(bytes, bounds.pooledBytes, owner, ownerLimit, { transient, reserve: bounds.reserve });
    if (share.holdJsonBody(bytes, bounds.pooledBytes, owner, ownerLimit, { transient, reserve: bounds.reserve })) return true;
    if (refusal !== null) onReject?.(refusal);
    return false;
  };
  return {
    weigh(chunk: Uint8Array): ApiError | null {
      if (useWasm) {
        if (wasmFailed !== null || wasmScanner === null) return new ApiError(500, "internal_error");
        let count: number;
        try {
          count = wasmScanner.push(chunk);
        } catch (error) {
          wasmFailed = error instanceof BodyScanTrapError ? error : new BodyScanTrapError("json-body-scan push failed", "push");
          wasmScanner.release();
          wasmScanner = null;
          notifyTrap(wasmFailed.stage);
          return new ApiError(500, "internal_error");
        }
        return bounds.parsed === undefined ? null : holdJsonParsed(share, count * JSON_VALUE_PARSED_BYTES, owner, bounds.parsed, onReject);
      }
      return bounds.parsed === undefined ? null : holdJsonParsed(share, jsCount!.push(chunk) * JSON_VALUE_PARSED_BYTES, owner, bounds.parsed, onReject);
    },
    ...(useWasm
      ? {
          finishScan(bytes: Uint8Array): FusedBodyScan {
            if (wasmFailed !== null) throw wasmFailed;
            const scanner = wasmScanner;
            if (scanner === null) {
              const err = new BodyScanTrapError("json-body-scan scanner is unavailable", "finish");
              notifyTrap(err.stage);
              throw err;
            }
            wasmScanner = null;
            try {
              return scanner.finish(bytes);
            } catch (error) {
              wasmFailed = error instanceof BodyScanTrapError ? error : new BodyScanTrapError("json-body-scan finish failed", "finish");
              notifyTrap(wasmFailed.stage);
              throw wasmFailed;
            } finally {
              scanner.release();
            }
          },
        }
      : {}),
    reserve(needed: number, transient = 0): boolean {
      const target = Math.max(reserved, needed);
      if (!hold(target, transient)) return false;
      reserved = target;
      return true;
    },
    settle(finalBytes: number): boolean {
      if (!hold(finalBytes)) return false;
      reserved = finalBytes;
      return true;
    },
    release(): void {
      reserved = 0;
      if (wasmScanner !== null) {
        wasmScanner.release();
        wasmScanner = null;
      }
      share.releaseJsonBody();
    },
  };
}

/** Where an intake reads a model request's body: a confidential lane isolate, a stack VM when it serves a relay (`LaneDeps`). */
export interface IntakeLane {
  readonly stackConfig?: { readonly relayId: string | null };
  readonly timing: EntryBodySettings;
}

/** One body read's budget: its JSON reservation (settle or release it after the read) and its part of `readBody`'s limits. */
export interface IntakeBodyBudget {
  readonly json: LaneJsonReservation;
  readonly limits: {
    readonly reserve: (needed: number, transient?: number) => boolean;
    readonly weigh: (chunk: Uint8Array) => ApiError | null;
    readonly largeBody: ReturnType<typeof largeBodyGate> & { readonly place?: (declaredBytes: number) => Promise<ApiError | null>; readonly placeHolds?: boolean };
    readonly idleMs: number;
    readonly slow: NonNullable<BodyLimits["slow"]>;
  };
}

/**
 * The budget a model request's body is read under (the generation APIs and `count_tokens`), the same rules wherever it
 * is read: its bytes held against the isolate's JSON pool as they arrive, a bounded number of bodies above 4 MiB at once
 * (at most half of them still reading for one workspace, `largeBodyOwnerReadingMax`),
 * and BODY_IDLE_MS between bytes. On a lane isolate (`lane`) the pool is the lane's, with the per-workspace share at an
 * entry; on the CF Worker (`null`) it is CF_JSON_HELD_MAX_BYTES, which one body alone always fits.
 *
 * With `wait`, an entry's body above 4 MiB with a stated length waits for its slot and its bytes before it is read
 * (large-body-line.ts), and in a pool above LANE_JSON_AS_ARRIVED_BYTES has the room for all
 * of its bytes from its start, so it is not refused halfway. An entry's
 * large bodies take three quarters of a pool above LANE_JSON_AS_ARRIVED_BYTES at most (`LANE_JSON_LARGE_SHARE`); the rest is
 * always there for the others.
 * A stack VM and the CF Worker refuse at once.
 */
export function intakeBodyBudget(
  share: Pick<AnswerShare, "holdJsonBody" | "holdJsonParsed" | "releaseJsonBody" | "jsonBodyRefusal" | "jsonParsedRefusal" | "slowRead" | "acquireLargeBody" | "releaseLargeBody" | "largeBodyRead" | "largeBodyRefusal" | "largeBodyBlock" | "countLargeBody" | "largeBodyLine" | "countLargeBodyRefusal">,
  input: {
    readonly lane: IntakeLane | null;
    readonly owner: string;
    readonly waitMs: number;
    /** The CF Worker's large-body slots (`GatewayDeps.largeBodyMaxConcurrent`); CF_LARGE_BODY_MAX_CONCURRENT when absent. */
    readonly workerLargeBodyMaxConcurrent?: number;
    readonly onLargeBodyRejected?: (reason: LargeBodyRefusal) => void;
    readonly onJsonBodyRejected?: (reason: JsonBodyRefusal) => void;
    /** Maximum cumulative body bytes for which top-level layout spans are retained (`0` disables layout collection). */
    readonly layoutMaxBytes?: number;
    readonly onBodyScanTrapped?: (stage: BodyScanTrapStage) => void;
    readonly wait?: LargeBodyWait;
    /** LANE_JSON_AS_ARRIVED_BYTES; tests of the shares with a small pool set it to 0. */
    readonly unsharedBytes?: number;
  },
): IntakeBodyBudget {
  const lane = input.lane;
  const stack = (lane?.stackConfig?.relayId ?? null) !== null;
  const unshared = input.unsharedBytes ?? LANE_JSON_AS_ARRIVED_BYTES;
  const bounds: LaneJsonPoolBounds = lane === null ? { pooledBytes: CF_JSON_HELD_MAX_BYTES, ownerMaxBytes: CF_JSON_HELD_MAX_BYTES } : laneJsonPoolBounds(stack, lane.timing.jsonBodyHeldMaxBytes, lane.timing.jsonParsedHeldMaxBytes, unshared);
  const maxLarge =
    lane === null
      ? (input.workerLargeBodyMaxConcurrent ?? CF_LARGE_BODY_MAX_CONCURRENT)
      : (lane.timing.largeBodyMaxConcurrent ?? (stack ? STACK_LARGE_BODY_MAX_CONCURRENT : LANE_LARGE_BODY_MAX_CONCURRENT));
  const json = laneJsonBodyReservation(share, bounds, input.owner, input.onJsonBodyRejected, {
    requireWasm: lane !== null,
    ...(input.layoutMaxBytes === undefined ? {} : { layoutMaxBytes: input.layoutMaxBytes }),
    ...(input.onBodyScanTrapped === undefined ? {} : { onTrap: input.onBodyScanTrapped }),
  });
  const gate = largeBodyGate(share, maxLarge, input.onLargeBodyRejected, input.owner);
  const { wait } = input;
  const largeBytes = largeShareOf(bounds.pooledBytes, unshared);
  const limits: LargeBodyLimits = { owner: input.owner, slots: Math.floor(maxLarge), ownerReading: largeBodyOwnerReadingMax(maxLarge), pooledBytes: bounds.pooledBytes - (bounds.reserve?.bytes ?? 0), largeBytes, ownerBytes: bounds.ownerMaxBytes, ownerLargeBytes: largeShareOf(bounds.ownerMaxBytes, laneJsonOwnerMaxBytes(unshared)) };
  const refuse = (block: LargeBodyBlock): ApiError => {
    if (block === "json_pool_full" || block === "workspace_json_full") {
      input.onJsonBodyRejected?.(block);
      return gatewayMemoryCapacityError();
    }
    if (block === "isolate_full") share.countLargeBodyRefusal();
    input.onLargeBodyRejected?.(block);
    return largeBodyCapacityError();
  };
  // Room for what a large body states, from its start; else it holds its bytes as they come.
  const placeHolds = bounds.pooledBytes > unshared;
  const place = (bytes: number): Promise<ApiError | null> =>
    placeLargeBody(share.largeBodyLine, { owner: input.owner, blocked: () => share.largeBodyBlock(bytes, limits) }, wait!, {
      mayWait: limits.slots >= 1 && bytes <= Math.min(largeBytes, limits.ownerLargeBytes),
      start: () => {
        if (!gate.acquire()) return gate.error();
        if (share.countLargeBody(limits) === null && (!placeHolds || json.reserve(bytes))) return null;
        gate.release();
        return gatewayMemoryCapacityError();
      },
      refuse,
      left: () => new ApiError(499, "client_cancelled"),
    });
  // A body without a stated length takes its slot when it grows past 4 MiB, and counts among the large ones from then on.
  let noRoom = false;
  const acquire = (): boolean => {
    if (!gate.acquire()) return false;
    const full = share.countLargeBody(limits);
    if (full === null) return true;
    gate.release();
    input.onJsonBodyRejected?.(full);
    noRoom = true;
    return false;
  };
  const error = (): ApiError => (noRoom ? gatewayMemoryCapacityError() : gate.error());
  const largeBody = wait === undefined || lane === null || stack ? gate : { ...gate, acquire, error, place, placeHolds };
  return { json, limits: { reserve: json.reserve, weigh: json.weigh, largeBody, idleMs: bodyIdleMs(input.waitMs), slow: slowBodyLimits(share, "json", bounds.pooledBytes, input.owner) } };
}
