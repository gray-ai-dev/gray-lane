import { parsePlain } from "@gray/json";
import { PRIVATE_POOLS_SNAPSHOT_MAX_BYTES } from "./rate-overlay-constants.ts";
import type { PrivatePoolOverlay } from "./rate-overlay.ts";
import { contentDigest, type Snapshot, type SnapshotContent } from "./snapshot.ts";

/**
 * A snapshot in Durable Object storage: one row may hold at most 2 MB (C20,
 * developers.cloudflare.com/durable-objects/platform/limits/), so ConfigDO and its replicas write the
 * snapshot's JSON as chunks of at most half that, as @gray/account sizes its batch rows
 * (BATCH_MAX_BYTES).
 */
export const CHUNK_MAX_BYTES = 1_000_000;

/**
 * The most a snapshot may be: a Durable Object RPC message holds at most 32 MiB (Workers RPC limits,
 * developers.cloudflare.com/workers/runtime-apis/rpc/, read 2026-10-17); half of it leaves room for the
 * structured clone's own overhead. ConfigDO refuses to publish a larger one and alerts.
 */
export const SNAPSHOT_MAX_BYTES = 16 * 1024 * 1024;

/**
 * Early-warning byte threshold (12 MiB, 75% of SNAPSHOT_MAX_BYTES): ConfigDO pages operators once per
 * pressure incident while still publishing the snapshot, before the hard ceiling is crossed.
 */
export const SNAPSHOT_WARN_BYTES = 12 * 1024 * 1024;

/**
 * How long a permanently revoked key stays in the snapshot's SQL read (15 minutes = 900,000 ms).
 *
 * Narrowed from AccountRootDO's `REVOKED_KEY_MEMORY_MS` (6 h + 60 s): AccountRootDO keeps the full
 * 6 h + 60 s memory window so any gateway holding a stale snapshot up to `CONFIG_MAX_AGE_MS` is still
 * refused by the shard/root. After 15 minutes a revoked key leaves the snapshot (while staying revoked
 * in PostgreSQL and in `AccountRootDO.revoked_keys`), answering `401 invalid_api_key` instead of
 * `401 api_key_revoked` and bounding revoked-key bloat in the serialized snapshot.
 */
export const SNAPSHOT_REVOKED_KEY_WINDOW_MS = 15 * 60 * 1000;

export interface SnapshotSizeLimits {
  readonly warnBytes?: number;
  readonly maxBytes?: number;
  readonly privatePoolsMaxBytes?: number;
  /** The byte bound of `poolRoutes` and `poolCapacities` together (`POOL_ROUTES_SNAPSHOT_MAX_BYTES`). */
  readonly poolRoutesMaxBytes?: number;
}

/** Maximum UTF-8 byte size of the serialized `poolRoutes` and `poolCapacities` of a snapshot together (1 MiB). */
export const POOL_ROUTES_SNAPSHOT_MAX_BYTES = 1024 * 1024;

/** Opaque per-workspace key counts for size-pressure diagnostics (never carries token hashes or PII). */
export interface SnapshotTopWorkspace {
  readonly workspaceId: string;
  readonly keys: number;
  readonly revokedKeys: number;
}

/**
 * What the size budget dropped of a candidate whose reserved section (`poolRoutes` + `poolCapacities`) passed its bound:
 * the section's bytes and bound, how many reserved routes and capacities went, and the groups they were reserved for
 * (opaque pool ids, sorted). No member, supplier, endpoint or model is named. The public part was budgeted without them.
 */
export interface ReservedSectionDropped {
  readonly bytes: number;
  readonly maxBytes: number;
  readonly routes: number;
  readonly capacities: number;
  readonly poolIds: readonly string[];
}

/**
 * What the size budget did to a candidate whose `privatePools` passed its bound but fits as paused stubs: each pool kept
 * as its id, name and members alone, paused, so its members are refused 503 `private_pool_unavailable` and never routed
 * publicly. The section's bytes before and after, the bound, and the pools' opaque ids; no member is named here.
 */
export interface PrivatePoolsStubbed {
  readonly bytes: number;
  readonly stubBytes: number;
  readonly maxBytes: number;
  readonly poolIds: readonly string[];
  /** How many stubbed pools have members, and how many memberships they hold: the requests refused meanwhile. */
  readonly poolsWithMembers: number;
  readonly members: number;
}

/**
 * `privatePools` past three quarters of their bound (`PRIVATE_POOLS_PRESSURE_RATIO`): the section's bytes, its bound and
 * how many pools it holds; no id. The warning before stubs (`privatePoolsStubbed`) and, past them, a whole-snapshot
 * refusal that stops revocations, so that refusal is never the first sign.
 */
export interface PrivatePoolsPressure {
  readonly bytes: number;
  readonly maxBytes: number;
  readonly pools: number;
}

/** The share of the `privatePools` bound past which the size budget warns (`privatePoolsPressure`), in quarters: 3 of 4. */
export const PRIVATE_POOLS_PRESSURE_QUARTERS = 3;

export type SnapshotSizeOutcome = SnapshotSizeBudget & {
  /** Present while `privatePools` take more than three quarters of their bound, before any stubbing. */
  readonly privatePoolsPressure?: PrivatePoolsPressure;
  /** Present when the reserved section passed its bound and was dropped before the rest was budgeted. */
  readonly reservedDropped?: ReservedSectionDropped;
  /** Present when `privatePools` passed its bound and was published as paused stubs. */
  readonly privatePoolsStubbed?: PrivatePoolsStubbed;
};

type SnapshotSizeBudget =
  | {
      readonly kind: "ok";
      readonly snapshot: Snapshot;
      readonly bytes: Uint8Array;
      readonly rawByteLength: number;
      readonly warnBytes: number;
      readonly maxBytes: number;
      readonly totalKeys: number;
      readonly revokedKeys: number;
    }
  | {
      readonly kind: "warn";
      readonly snapshot: Snapshot;
      readonly bytes: Uint8Array;
      readonly rawByteLength: number;
      readonly warnBytes: number;
      readonly maxBytes: number;
      readonly totalKeys: number;
      readonly revokedKeys: number;
      readonly topWorkspaces: readonly SnapshotTopWorkspace[];
    }
  | {
      readonly kind: "shed_revoked";
      readonly snapshot: Snapshot;
      readonly bytes: Uint8Array;
      readonly rawByteLength: number;
      readonly finalByteLength: number;
      readonly shedRevokedKeys: number;
      readonly warnBytes: number;
      readonly maxBytes: number;
      readonly totalKeys: number;
      readonly topWorkspaces: readonly SnapshotTopWorkspace[];
    }
  | {
      readonly kind: "exceeded";
      readonly rawByteLength: number;
      readonly afterShedByteLength: number;
      readonly shedRevokedKeys: number;
      readonly warnBytes: number;
      readonly maxBytes: number;
      readonly totalKeys: number;
      readonly revokedKeys: number;
      readonly topWorkspaces: readonly SnapshotTopWorkspace[];
      readonly privatePoolsBytes?: number;
      readonly privatePoolsMaxBytes?: number;
    };

const TOP_WORKSPACES_LIMIT = 5;

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function encodeSnapshot(snapshot: Snapshot): Uint8Array {
  return ENCODER.encode(JSON.stringify(snapshot));
}

export function decodeSnapshot(bytes: Uint8Array): Snapshot {
  return parsePlain(DECODER.decode(bytes)) as Snapshot;
}

function isSheddableRevokedKey(key: Snapshot["keys"][number]): boolean {
  return key.revoked && key.role !== "viewer";
}

function topWorkspacesOf(keys: Snapshot["keys"]): SnapshotTopWorkspace[] {
  const counts = new Map<string, { keys: number; revokedKeys: number }>();
  for (const k of keys) {
    const entry = counts.get(k.workspaceId);
    const revokedInc = isSheddableRevokedKey(k) ? 1 : 0;
    if (entry === undefined) counts.set(k.workspaceId, { keys: 1, revokedKeys: revokedInc });
    else {
      entry.keys++;
      entry.revokedKeys += revokedInc;
    }
  }
  return [...counts.entries()]
    .map(([workspaceId, c]): SnapshotTopWorkspace => ({ workspaceId, keys: c.keys, revokedKeys: c.revokedKeys }))
    .sort((a, b) => b.keys - a.keys || (a.workspaceId < b.workspaceId ? -1 : a.workspaceId > b.workspaceId ? 1 : 0))
    .slice(0, TOP_WORKSPACES_LIMIT);
}

/**
 * Pure zero-I/O size circuit breaker for a candidate snapshot (`budgetOf`), the reserved section first: a reserved
 * section (`poolRoutes` + `poolCapacities`) past `poolRoutesMaxBytes` is dropped from the candidate, its digest computed
 * again, and the public part budgeted alone, with what went in `reservedDropped`. A pool section that grew too large
 * must never stop the public snapshot: its new keys and, above all, its revocations would stop reaching the gateways.
 * Pool members then find no reserved route and are refused 503 `private_pool_unavailable` (gateway serve-model.ts),
 * never served by a public route.
 */
export function enforceSnapshotSizeBudget(snapshot: Snapshot, limits?: SnapshotSizeLimits): SnapshotSizeOutcome {
  const poolRoutesMaxBytes = limits?.poolRoutesMaxBytes ?? POOL_ROUTES_SNAPSHOT_MAX_BYTES;
  if (!Number.isSafeInteger(poolRoutesMaxBytes) || poolRoutesMaxBytes < 1) {
    throw new RangeError(`invalid poolRoutesMaxBytes limit: ${String(poolRoutesMaxBytes)} (require positive safe integer)`);
  }
  const privatePoolsMaxBytes = limits?.privatePoolsMaxBytes ?? PRIVATE_POOLS_SNAPSHOT_MAX_BYTES;
  if (!Number.isSafeInteger(privatePoolsMaxBytes) || privatePoolsMaxBytes < 1) {
    throw new RangeError(`invalid privatePoolsMaxBytes limit: ${String(privatePoolsMaxBytes)} (require positive safe integer)`);
  }
  let current = snapshot;
  let reservedDropped: ReservedSectionDropped | undefined;
  const reservedBytes = reservedSectionBytes(current);
  if (reservedBytes !== 0 && !(reservedBytes > 0 && reservedBytes <= poolRoutesMaxBytes)) {
    const { poolRoutes = [], poolCapacities = [], ...rest } = current;
    current = withContentDigest(rest);
    reservedDropped = {
      bytes: Math.max(0, reservedBytes),
      maxBytes: poolRoutesMaxBytes,
      routes: poolRoutes.length,
      capacities: poolCapacities.length,
      poolIds: [...new Set(poolRoutes.flatMap((r) => (typeof r.reservedFor === "string" ? [r.reservedFor] : [])))].sort(),
    };
  }
  // `privatePools` past its bound: published as paused stubs when they fit, so members are refused, never routed
  // publicly, while the public snapshot (its keys and revocations) still goes out. Stubs that do not fit either leave the
  // section as it is, and `budgetOf` refuses the whole candidate, as before (fail closed: without the pools a member's
  // request would be served publicly).
  let privatePoolsStubbed: PrivatePoolsStubbed | undefined;
  const pools = current.privatePools;
  const poolsBytes = pools === undefined || pools.length === 0 ? 0 : jsonBytes(pools);
  const privatePoolsPressure: PrivatePoolsPressure | undefined =
    pools !== undefined && (poolsBytes < 0 || poolsBytes * 4 > privatePoolsMaxBytes * PRIVATE_POOLS_PRESSURE_QUARTERS)
      ? { bytes: Math.max(0, poolsBytes), maxBytes: privatePoolsMaxBytes, pools: pools.length }
      : undefined;
  if (pools !== undefined && poolsBytes !== 0 && !(poolsBytes > 0 && poolsBytes <= privatePoolsMaxBytes)) {
    const stubs = privatePoolStubs(pools);
    const stubBytes = jsonBytes(stubs);
    if (stubBytes > 0 && stubBytes <= privatePoolsMaxBytes) {
      current = withContentDigest({ ...current, privatePools: stubs });
      privatePoolsStubbed = {
        bytes: Math.max(0, poolsBytes),
        stubBytes,
        maxBytes: privatePoolsMaxBytes,
        poolIds: stubs.map((p) => p.id).sort(),
        poolsWithMembers: stubs.filter((p) => p.memberWorkspaces.length > 0).length,
        members: stubs.reduce((sum, p) => sum + p.memberWorkspaces.length, 0),
      };
    }
  }
  return {
    ...budgetOf(current, limits),
    ...(reservedDropped === undefined ? {} : { reservedDropped }),
    ...(privatePoolsStubbed === undefined ? {} : { privatePoolsStubbed }),
    ...(privatePoolsPressure === undefined ? {} : { privatePoolsPressure }),
  };
}

/**
 * Each pool as the size budget publishes it when `privatePools` pass their bound: its id, name and members, paused, no
 * overlay, tariff or coverage, marked `stub` (`enforceSnapshotSizeBudget`). Its coverage is unknown, so its members are
 * refused for every model no other pool covers: routing them publicly could change their price and privacy. The part of
 * a pool that can still force a whole-snapshot refusal.
 */
export function privatePoolStubs(pools: readonly PrivatePoolOverlay[]): PrivatePoolOverlay[] {
  return pools.map((p) => ({ id: p.id, name: p.name, status: "paused", feeBps: 0, routeOverlays: [], memberWorkspaces: p.memberWorkspaces, stub: true }));
}

/** The UTF-8 bytes of `pools`' stubs as the snapshot carries them (`privatePoolStubs`); -1 when they cannot be written. */
export function privatePoolsStubBytes(pools: readonly PrivatePoolOverlay[]): number {
  return jsonBytes(privatePoolStubs(pools));
}

/**
 * Whether `pools`' stubs take more than half of the `privatePools` bound (`maxBytes`): the write-time member limit. A
 * pool membership that would cross it is refused before it is written (gray-console ops `grantDarkPoolMembership`), so
 * the stubs keep half the bound as headroom and the whole-snapshot refusal is never reached by members alone. An
 * unreadable size is past it (fail closed).
 */
export function privatePoolsMemberLimitReached(pools: readonly PrivatePoolOverlay[], maxBytes: number = PRIVATE_POOLS_SNAPSHOT_MAX_BYTES): boolean {
  const bytes = privatePoolsStubBytes(pools);
  return bytes < 0 || bytes * 2 > maxBytes;
}

/** `snapshot` with its digest computed again from its content (`contentDigest`), as a rebuild would. */
function withContentDigest(snapshot: Snapshot): Snapshot {
  const { version, digest: _digest, builtAt, ...content } = snapshot;
  return { ...content, version, digest: contentDigest(content), builtAt };
}

/** The UTF-8 bytes of `value` as JSON; -1 when it cannot be written. */
function jsonBytes(value: unknown): number {
  try {
    const text = JSON.stringify(value);
    return typeof text === "string" ? ENCODER.encode(text).byteLength : -1;
  } catch {
    return -1;
  }
}

/**
 * The rest of the size budget (`enforceSnapshotSizeBudget`), on the candidate without an oversized reserved section:
 * - `<= warnBytes`: publishes as-is (`kind: "ok"`).
 * - `warnBytes < bytes <= maxBytes`: publishes as-is and reports pressure diagnostics (`kind: "warn"`).
 * - `> maxBytes`: sheds permanently revoked non-viewer keys (`!(k.revoked && k.role !== "viewer")`),
 *   recomputes `contentDigest`, and publishes the reduced snapshot when it fits (`kind: "shed_revoked"`).
 *   Active keys, `disabled` keys, and `role === "viewer"` keys are never shed.
 * - Still `> maxBytes` (or zero sheddable revoked keys): refuses publication (`kind: "exceeded"`).
 */
function budgetOf(snapshot: Snapshot, limits?: SnapshotSizeLimits): SnapshotSizeBudget {
  const warnBytes = limits?.warnBytes ?? SNAPSHOT_WARN_BYTES;
  const maxBytes = limits?.maxBytes ?? SNAPSHOT_MAX_BYTES;
  const privatePoolsMaxBytes = limits?.privatePoolsMaxBytes ?? PRIVATE_POOLS_SNAPSHOT_MAX_BYTES;
  if (!Number.isFinite(warnBytes) || !Number.isFinite(maxBytes) || warnBytes <= 0 || maxBytes <= 0 || warnBytes >= maxBytes) {
    throw new RangeError(`invalid snapshot size limits: warnBytes=${warnBytes}, maxBytes=${maxBytes} (require 0 < warnBytes < maxBytes)`);
  }
  if (!Number.isSafeInteger(privatePoolsMaxBytes) || privatePoolsMaxBytes < 1) {
    throw new RangeError(`invalid privatePoolsMaxBytes limit: ${String(privatePoolsMaxBytes)} (require positive safe integer)`);
  }
  const rawBytes = encodeSnapshot(snapshot);
  const rawByteLength = rawBytes.byteLength;
  const totalKeys = snapshot.keys.length;
  let revokedKeys = 0;
  for (const k of snapshot.keys) {
    if (isSheddableRevokedKey(k)) revokedKeys++;
  }

  // Enforce the per-section byte bound on `privatePools` independently of the total 16 MiB
  // snapshot ceiling. Shedding revoked keys cannot shrink `privatePools`, so fail closed immediately.
  if (snapshot.privatePools !== undefined && snapshot.privatePools.length > 0) {
    let privatePoolsBytes = -1;
    try {
      const serialized = JSON.stringify(snapshot.privatePools);
      if (typeof serialized === "string") {
        privatePoolsBytes = ENCODER.encode(serialized).byteLength;
      }
    } catch {
      privatePoolsBytes = -1;
    }
    if (privatePoolsBytes < 0 || privatePoolsBytes > privatePoolsMaxBytes) {
      return {
        kind: "exceeded",
        rawByteLength,
        afterShedByteLength: rawByteLength,
        shedRevokedKeys: 0,
        warnBytes,
        maxBytes,
        totalKeys,
        revokedKeys,
        topWorkspaces: topWorkspacesOf(snapshot.keys),
        privatePoolsBytes: Math.max(0, privatePoolsBytes),
        privatePoolsMaxBytes,
      };
    }
  }

  if (rawByteLength <= warnBytes) {
    return { kind: "ok", snapshot, bytes: rawBytes, rawByteLength, warnBytes, maxBytes, totalKeys, revokedKeys };
  }

  const topWorkspaces = topWorkspacesOf(snapshot.keys);

  if (rawByteLength <= maxBytes) {
    return { kind: "warn", snapshot, bytes: rawBytes, rawByteLength, warnBytes, maxBytes, totalKeys, revokedKeys, topWorkspaces };
  }

  if (revokedKeys === 0) {
    return {
      kind: "exceeded",
      rawByteLength,
      afterShedByteLength: rawByteLength,
      shedRevokedKeys: 0,
      warnBytes,
      maxBytes,
      totalKeys,
      revokedKeys,
      topWorkspaces,
    };
  }

  const { version, digest: _digest, builtAt, ...content } = snapshot;
  const keptKeys = snapshot.keys.filter((k) => !isSheddableRevokedKey(k));
  const shedCount = totalKeys - keptKeys.length;
  const shedContent: SnapshotContent = { ...content, keys: keptKeys };
  const shedDigest = contentDigest(shedContent);
  const shedSnapshot: Snapshot = { ...shedContent, version, digest: shedDigest, builtAt };
  const shedBytes = encodeSnapshot(shedSnapshot);

  if (shedCount > 0 && shedBytes.byteLength <= maxBytes) {
    return {
      kind: "shed_revoked",
      snapshot: shedSnapshot,
      bytes: shedBytes,
      rawByteLength,
      finalByteLength: shedBytes.byteLength,
      shedRevokedKeys: shedCount,
      warnBytes,
      maxBytes,
      totalKeys: shedSnapshot.keys.length,
      topWorkspaces,
    };
  }

  return {
    kind: "exceeded",
    rawByteLength,
    afterShedByteLength: shedBytes.byteLength,
    shedRevokedKeys: shedCount,
    warnBytes,
    maxBytes,
    totalKeys,
    revokedKeys,
    topWorkspaces,
  };
}

/** `bytes` in chunks of at most CHUNK_MAX_BYTES (the chunks are bytes; they are joined before decoding). */
export function chunks(bytes: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (let at = 0; at < bytes.byteLength; at += CHUNK_MAX_BYTES) out.push(bytes.slice(at, at + CHUNK_MAX_BYTES));
  return out.length > 0 ? out : [new Uint8Array(0)];
}

export function join(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.byteLength, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.byteLength;
  }
  return out;
}

/** The UTF-8 bytes of `poolRoutes` and `poolCapacities` serialized; 0 when both are absent or empty, -1 when unreadable. */
export function reservedSectionBytes(snapshot: Pick<Snapshot, "poolRoutes" | "poolCapacities">): number {
  const routes = snapshot.poolRoutes ?? [];
  const caps = snapshot.poolCapacities ?? [];
  if (routes.length === 0 && caps.length === 0) return 0;
  try {
    return ENCODER.encode(JSON.stringify(routes)).byteLength + ENCODER.encode(JSON.stringify(caps)).byteLength;
  } catch {
    return -1;
  }
}

/**
 * The alert line for a reserved section the size budget dropped (`SnapshotSizeOutcome.reservedDropped`), said once
 * when it starts and not again until a build keeps the section: `said` is whether it was said for the current run of
 * drops. Counts and opaque pool ids only. Returns the next `said` and the line to write, or null.
 */
export function reservedDropAlert(said: boolean, dropped: ReservedSectionDropped | undefined): { readonly said: boolean; readonly line: Readonly<Record<string, unknown>> | null } {
  if (dropped === undefined) return { said: false, line: null };
  if (said) return { said: true, line: null };
  return {
    said: true,
    line: {
      level: "alert",
      event: "snapshot_pool_routes_dropped",
      pool_routes_bytes: dropped.bytes,
      pool_routes_max_bytes: dropped.maxBytes,
      pool_routes: dropped.routes,
      pool_capacities: dropped.capacities,
      pool_ids: [...dropped.poolIds],
    },
  };
}

/**
 * The alert line for `privatePools` the size budget published as paused stubs (`SnapshotSizeOutcome.privatePoolsStubbed`),
 * said once when it starts and not again until a build publishes the pools whole: every member of every pool is
 * refused meanwhile. Byte counts, how many stubbed pools have members and how many memberships they hold, and opaque
 * pool ids only. Returns the next `said` and the line to write, or null.
 */
export function privatePoolsStubAlert(said: boolean, stubbed: PrivatePoolsStubbed | undefined): { readonly said: boolean; readonly line: Readonly<Record<string, unknown>> | null } {
  if (stubbed === undefined) return { said: false, line: null };
  if (said) return { said: true, line: null };
  return {
    said: true,
    line: {
      level: "alert",
      event: "snapshot_private_pools_stubbed",
      private_pools_bytes: stubbed.bytes,
      private_pools_stub_bytes: stubbed.stubBytes,
      private_pools_max_bytes: stubbed.maxBytes,
      pool_ids: [...stubbed.poolIds],
      pools_with_members: stubbed.poolsWithMembers,
      members: stubbed.members,
    },
  };
}

/**
 * The early warning for `privatePools` past three quarters of their bound (`SnapshotSizeOutcome.privatePoolsPressure`):
 * said once when the section crosses the line and not again until a build finds it under the line. Bytes, the bound and
 * the pool count only. Returns the next `said` and the line to write, or null.
 */
export function privatePoolsPressureAlert(said: boolean, pressure: PrivatePoolsPressure | undefined): { readonly said: boolean; readonly line: Readonly<Record<string, unknown>> | null } {
  if (pressure === undefined) return { said: false, line: null };
  if (said) return { said: true, line: null };
  return {
    said: true,
    line: { level: "alert", event: "snapshot_private_pools_high", private_pools_bytes: pressure.bytes, private_pools_max_bytes: pressure.maxBytes, private_pools: pressure.pools },
  };
}
