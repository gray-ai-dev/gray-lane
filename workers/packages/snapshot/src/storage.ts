import { parsePlain } from "@gray/json";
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
}

/** Opaque per-workspace key counts for size-pressure diagnostics (never carries token hashes or PII). */
export interface SnapshotTopWorkspace {
  readonly workspaceId: string;
  readonly keys: number;
  readonly revokedKeys: number;
}

export type SnapshotSizeOutcome =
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
 * Pure zero-I/O size circuit breaker for a candidate snapshot:
 * - `<= warnBytes`: publishes as-is (`kind: "ok"`).
 * - `warnBytes < bytes <= maxBytes`: publishes as-is and reports pressure diagnostics (`kind: "warn"`).
 * - `> maxBytes`: sheds permanently revoked non-viewer keys (`!(k.revoked && k.role !== "viewer")`),
 *   recomputes `contentDigest`, and publishes the reduced snapshot when it fits (`kind: "shed_revoked"`).
 *   Active keys, `disabled` keys, and `role === "viewer"` keys are never shed.
 * - Still `> maxBytes` (or zero sheddable revoked keys): refuses publication (`kind: "exceeded"`).
 */
export function enforceSnapshotSizeBudget(snapshot: Snapshot, limits?: SnapshotSizeLimits): SnapshotSizeOutcome {
  const warnBytes = limits?.warnBytes ?? SNAPSHOT_WARN_BYTES;
  const maxBytes = limits?.maxBytes ?? SNAPSHOT_MAX_BYTES;
  if (!Number.isFinite(warnBytes) || !Number.isFinite(maxBytes) || warnBytes <= 0 || maxBytes <= 0 || warnBytes >= maxBytes) {
    throw new RangeError(`invalid snapshot size limits: warnBytes=${warnBytes}, maxBytes=${maxBytes} (require 0 < warnBytes < maxBytes)`);
  }

  const rawBytes = encodeSnapshot(snapshot);
  const rawByteLength = rawBytes.byteLength;
  const totalKeys = snapshot.keys.length;
  let revokedKeys = 0;
  for (const k of snapshot.keys) {
    if (isSheddableRevokedKey(k)) revokedKeys++;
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
