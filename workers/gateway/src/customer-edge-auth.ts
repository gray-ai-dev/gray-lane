import type { GatewayConfig } from "@gray/config/gateway";
import { ApiError } from "@gray/errors";
import { LANE_BRIDGE_SHA256_PATTERN } from "@gray/lane-wire";
import type { ClockTimers } from "@gray/snapshot";
import { hasQueryCredentials, keyHash, keyRefusal, presentedKey, type KeyScheme } from "./auth.ts";
import { checkStaleKey, type KeyLookup, type KeyRevocationCheck } from "./key-lookup.ts";
import { laneEntryRequired } from "./lane/run-common.ts";
import type { Outbound } from "./outbound.ts";
import { type GatewaySnapshot, type KeyRecord, type SnapshotCache, type SnapshotSource, snapshotTiming } from "./snapshot.ts";

/**
 * Canonical customer edge authentication state machine for every customer-credentialed route in
 * `workers/gateway/src/` (inference, standard media APIs, video routes, count_tokens, model listings,
 * `/v1/key`, receipt recall, and debug-grant routes).
 *
 * Every caller passes through the same ordered gates:
 *   1. Reject URL query credentials (`?key=`, `?api_key=`) before any header or snapshot work.
 *   2. Extract the presented key header (`Authorization: Bearer`, `x-api-key`, `x-goog-api-key`).
 *   3. Read the isolate snapshot (confirming once on an unknown key) and enforce `keyRefusal`
 *      (`viewer`, `revoked`, `disabled`, `expired`).
 *   4. Reject direct customer calls to a relay stack VM (`lane_entry_required`) when `stackRelayId` is set.
 *   5. Run any route-specific post-snapshot gate (`beforeStaleCheck`, e.g. `GET /v1/key` dedicated rate limit)
 *      so abusive traffic is capped before touching `AccountRootDO` during a stale snapshot.
 *   6. Apply the explicit `stalePolicy`:
 *      - `shard_admitted`: routes followed by `AccountShardDO` admission (`admit()` / `countKeyRate`) keep
 *        relying on the shard during a Postgres outage so workspace traffic is not funneled into a single
 *        `AccountRootDO`.
 *      - `root_verified`: routes without subsequent shard admission (listings, `/v1/key`, `count_tokens`,
 *        video job reads, receipt recall, debug grants) require a non-optional `keyRevoked` check and bounded
 *        `timeoutMs` deadline and run `checkStaleKey` whenever `snapshot.stale === true` BEFORE returning
 *        `authorized`.
 *
 * Enforced mechanically by `scripts/ratchet-gateway-edge-auth.mjs`.
 */

/** Catalog message for `query_credentials_unsupported`, shared with ACI receipt/debug error rendering. */
export const QUERY_CREDENTIALS_UNSUPPORTED_MESSAGE =
  "API keys in the URL (`?key=`) are refused because URLs are logged. Send the key in a header: `x-goog-api-key: <key>` or `Authorization: Bearer <key>`.";

export type CustomerEdgeAuthStage = "query_credentials" | "auth";

export type CustomerEdgeAuthRefusal =
  | "missing"
  | "malformed"
  | "unavailable"
  | "unknown"
  | "revoked"
  | "frozen"
  | "disabled"
  | "expired"
  | "viewer"
  | "lane_entry_required";

export type CustomerEdgeStalePolicy =
  /**
   * Route reaches `AccountShardDO` (`admit()` or `countKeyRate`), which refuses revoked keys before any
   * upstream call without funneling workspace traffic through the single `AccountRootDO` during an outage.
   */
  | { readonly kind: "shard_admitted" }
  /**
   * Route does not reach `AccountShardDO` before answering or reading stored state: whenever the snapshot is
   * stale (`> CONFIG_ALERT_AGE_MS`), `checkStaleKey` runs against `AccountRootDO` with a required `keyRevoked`
   * callback and bounded `timeoutMs` deadline (fail-closed `503 auth_snapshot_expired`).
   */
  | {
      readonly kind: "root_verified";
      readonly keyRevoked: KeyRevocationCheck;
      readonly timeoutMs: number;
      readonly event: string;
    };

export interface CustomerEdgeAuthAuthorized {
  readonly kind: "authorized";
  readonly key: KeyRecord;
  readonly tokenHash: string;
  readonly scheme: KeyScheme;
  readonly snapshot: GatewaySnapshot;
  readonly stale: boolean;
  readonly staleVerified: boolean;
  readonly gapMs: number | null | undefined;
}

export interface CustomerEdgeAuthAnonymous {
  readonly kind: "anonymous";
  readonly snapshot: GatewaySnapshot | null;
  readonly gapMs: number | null | undefined;
}

export interface CustomerEdgeAuthRefused {
  readonly kind: "refused";
  readonly error: ApiError;
  readonly stage: CustomerEdgeAuthStage;
  /** Request-log `auth_result` value, or null on `query_credentials` / route post-snapshot gate refusals. */
  readonly authResult: CustomerEdgeAuthRefusal | null;
  readonly scheme: KeyScheme | null;
  readonly snapshot: GatewaySnapshot | null;
  readonly refusedKey: KeyRecord | null;
  readonly tokenHash: string | null;
  readonly gapMs: number | null | undefined;
}

export type CustomerEdgeAuthRequired = CustomerEdgeAuthAuthorized | CustomerEdgeAuthRefused;
export type CustomerEdgeAuthOptional = CustomerEdgeAuthAuthorized | CustomerEdgeAuthAnonymous | CustomerEdgeAuthRefused;

export interface CustomerEdgeAuthInput {
  readonly url: URL;
  readonly headers: Headers;
  readonly cfg: GatewayConfig;
  readonly snapshots: SnapshotCache;
  readonly source: SnapshotSource;
  readonly background: (p: Promise<unknown>) => void;
  readonly outbound: Outbound;
  /**
   * Coupled clock + timers pair for snapshot waits, key expiry checks, and stale-key deadlines.
   * Omitted in production (uses `gatewayNow` and the platform/held snapshot timers). Forwarding timers
   * without the matching `now()` clock is impossible by type.
   */
  readonly clockTimers?: ClockTimers;
  /** Explicit stale-snapshot revocation policy (`shard_admitted` vs `root_verified`). */
  readonly stalePolicy: CustomerEdgeStalePolicy;
  /** Request start timestamp used when confirming an unknown key (defaults to `clock()`). */
  readonly startedAt?: number;
  /** Remaining pre-phase budget in ms for snapshot read, confirm, and bounded stale root check. */
  readonly waitBudgetMs?: () => number;
  /** Relay stack VM id when serving inside a relay stack VM; non-null refuses direct customer keys. */
  readonly stackRelayId?: string | null;
  /**
   * Optional per-key gate run after snapshot auth and BEFORE any stale `AccountRootDO` call (used by
   * `GET /v1/key` so `KEY_STATUS_LIMIT` bounds `AccountRootDO` reads during a stale snapshot).
   */
  readonly beforeStaleCheck?: (key: KeyRecord) => Promise<ApiError | null>;
  /** Confidential entry container logs are readable outside the VM (`public_logs`): omit raw error messages. */
  readonly lane?: boolean;
  /** Optional client request signal: stops waiting for snapshot/confirm/stale-key checks when the client disconnects. */
  readonly signal?: AbortSignal;
  /**
   * Verified lowercase 64-hex API key SHA-256 bound by a `v2` `x-gray-entry-forward` mark (`entry-forward.ts`
   * `takeEntryMark`), used by `GET /v1/key` when forwarded without plaintext `Authorization`. Never populated from an
   * untrusted header.
   */
  readonly verifiedKeySha256?: string | null;
}

export interface VerifyStaleKeyInput {
  readonly key: KeyRecord;
  readonly snapshot: GatewaySnapshot;
  readonly stale: boolean;
  readonly keyRevoked: KeyRevocationCheck;
  readonly timeoutMs: number;
  readonly event: string;
  readonly outbound: Outbound;
  /** Coupled clock + timers pair for bounded stale-key revocation checks; omitted in production. */
  readonly clockTimers?: ClockTimers;
  readonly lane?: boolean;
}

function authResultForKeyRefusal(error: ApiError): CustomerEdgeAuthRefusal {
  switch (error.code) {
    case "api_key_owner_viewer":
      return "viewer";
    case "api_key_revoked":
      return "revoked";
    case "card_keys_frozen":
      return "frozen";
    case "api_key_disabled":
      return "disabled";
    case "api_key_expired":
      return "expired";
    default:
      return "unknown";
  }
}

/**
 * Runs the bounded stale-snapshot root revocation check (`checkStaleKey`) for a conditional sub-path
 * (such as `apis/video.ts` `replayEntryVideo` under `Idempotency-Key`) whose parent route uses
 * `shard_admitted` for non-replay traffic. Returns `null` if fresh or active, else a 401/503 `ApiError`.
 */
export async function verifyStaleKey(input: VerifyStaleKeyInput): Promise<ApiError | null> {
  if (!input.stale) return null;
  const lookup: KeyLookup = {
    outbound: input.outbound,
    timeoutMs: input.timeoutMs,
    ...(input.clockTimers === undefined ? {} : { clockTimers: input.clockTimers }),
    ...(input.lane === true ? { lane: true } : {}),
  };
  try {
    await checkStaleKey({ key: input.key, snapshot: input.snapshot, stale: true }, input.keyRevoked, lookup, input.event);
    return null;
  } catch (error) {
    return error instanceof ApiError ? error : new ApiError(503, "auth_snapshot_expired").withRetryAfter(2n);
  }
}

async function runCustomerEdgeAuth(input: CustomerEdgeAuthInput, optional: boolean): Promise<CustomerEdgeAuthOptional> {
  const aborted = (): boolean => input.signal?.aborted === true;
  const cancelled = (scheme: KeyScheme | null, snapshot: GatewaySnapshot | null, gapMs: number | null | undefined): CustomerEdgeAuthRefused => ({
    kind: "refused",
    error: new ApiError(499, "client_cancelled"),
    stage: "auth",
    authResult: null,
    scheme,
    snapshot,
    refusedKey: null,
    tokenHash: null,
    gapMs,
  });
  if (aborted()) return cancelled(null, null, undefined);

  // 1. Query credentials leak through URL logs (`preflight`).
  if (hasQueryCredentials(input.url)) {
    return {
      kind: "refused",
      error: new ApiError(400, "query_credentials_unsupported"),
      stage: "query_credentials",
      authResult: null,
      scheme: null,
      snapshot: null,
      refusedKey: null,
      tokenHash: null,
      gapMs: undefined,
    };
  }

  // 2. Presented key header (or verified key hash bound by a `v2` entry forward mark).
  const verifiedHash =
    input.verifiedKeySha256 !== undefined && input.verifiedKeySha256 !== null && LANE_BRIDGE_SHA256_PATTERN.test(input.verifiedKeySha256)
      ? input.verifiedKeySha256
      : null;
  const presented = verifiedHash !== null ? null : presentedKey(input.headers);
  const clock = input.clockTimers === undefined ? Date.now : () => input.clockTimers!.now();
  const baseTiming = snapshotTiming(input.cfg, { lane: input.lane === true, ...(input.signal === undefined ? {} : { signal: input.signal }) });
  const timing = input.clockTimers === undefined ? baseTiming : { ...baseTiming, timers: input.clockTimers };
  const arrivedAt = clock();
  const run = <T>(call: () => Promise<T>) => input.outbound.run(call);
  const left = input.waitBudgetMs ?? (() => arrivedAt + timing.waitMs - clock());

  if (presented instanceof ApiError) {
    if (optional && presented.code === "missing_api_key") {
      const read = await input.snapshots.read(input.source, timing, arrivedAt, input.background, run, left());
      if (aborted()) return cancelled(null, read.ok ? read.snapshot : null, read.ok ? read.gapMs : undefined);
      return { kind: "anonymous", snapshot: read.ok ? read.snapshot : null, gapMs: read.ok ? read.gapMs : undefined };
    }
    return {
      kind: "refused",
      error: presented,
      stage: "auth",
      authResult: presented.code === "missing_api_key" ? "missing" : "malformed",
      scheme: null,
      snapshot: null,
      refusedKey: null,
      tokenHash: null,
      gapMs: undefined,
    };
  }

  const scheme: KeyScheme = presented !== null ? presented.scheme : "x-gray-key-sha256";

  // 3. Snapshot read, confirm on unknown key, and key-state refusal.
  const read = await input.snapshots.read(input.source, timing, arrivedAt, input.background, run, left());
  if (aborted()) return cancelled(scheme, read.ok ? read.snapshot : null, read.ok ? read.gapMs : undefined);
  if (!read.ok) {
    return {
      kind: "refused",
      error: new ApiError(503, "auth_snapshot_expired").withRetryAfter(2n),
      stage: "auth",
      authResult: "unavailable",
      scheme,
      snapshot: null,
      refusedKey: null,
      tokenHash: null,
      gapMs: undefined,
    };
  }
  const gapMs = read.gapMs;
  let snapshot = read.snapshot;
  let stale = read.stale;
  const tokenHash = verifiedHash ?? (await keyHash(presented!.token));
  let key: KeyRecord | undefined = snapshot.keys[tokenHash];
  if (key === undefined) {
    const confirmed = await input.snapshots.confirm(input.source, timing, input.startedAt ?? arrivedAt, input.background, run, left());
    if (aborted()) return cancelled(scheme, confirmed.ok ? confirmed.snapshot : snapshot, gapMs);
    if (confirmed.ok) {
      snapshot = confirmed.snapshot;
      stale = confirmed.stale;
      key = snapshot.keys[tokenHash];
    }
  }
  if (key === undefined) {
    return {
      kind: "refused",
      error: new ApiError(401, "invalid_api_key"),
      stage: "auth",
      authResult: "unknown",
      scheme,
      snapshot,
      refusedKey: null,
      tokenHash,
      gapMs,
    };
  }

  const keyRefused = keyRefusal(key, Math.floor(clock() / 1000), snapshot.frozenWorkspaces?.has(key.workspaceId) === true);
  if (keyRefused !== null) {
    return {
      kind: "refused",
      error: keyRefused,
      stage: "auth",
      authResult: authResultForKeyRefusal(keyRefused),
      scheme,
      snapshot,
      refusedKey: key,
      tokenHash,
      gapMs,
    };
  }

  // 4. A relay's stack VM never serves a customer key directly; customers go through an entry.
  if ((input.stackRelayId ?? null) !== null) {
    return {
      kind: "refused",
      error: laneEntryRequired(),
      stage: "auth",
      authResult: "lane_entry_required",
      scheme,
      snapshot,
      refusedKey: key,
      tokenHash,
      gapMs,
    };
  }

  // 5. Optional route-level per-key gate (e.g. `GET /v1/key` dedicated rate limit) before stale root calls.
  if (input.beforeStaleCheck !== undefined) {
    const gateError = await input.beforeStaleCheck(key);
    if (gateError !== null) {
      return {
        kind: "refused",
        error: gateError,
        stage: "auth",
        authResult: null,
        scheme,
        snapshot,
        refusedKey: key,
        tokenHash,
        gapMs,
      };
    }
  }

  // 6. Explicit stale-snapshot policy: `root_verified` unconditionally runs bounded `checkStaleKey` before
  // returning `authorized`; `shard_admitted` relies on subsequent `AccountShardDO` admission / `countKeyRate`.
  if (aborted()) return cancelled(scheme, snapshot, gapMs);
  let staleVerified = false;
  if (stale && input.stalePolicy.kind === "root_verified") {
    const timeoutMs = input.waitBudgetMs === undefined ? input.stalePolicy.timeoutMs : Math.min(input.stalePolicy.timeoutMs, left());
    const lookup: KeyLookup = {
      outbound: input.outbound,
      timeoutMs,
      ...(input.clockTimers === undefined ? {} : { clockTimers: input.clockTimers }),
      ...(input.lane === true ? { lane: true } : {}),
    };
    try {
      await checkStaleKey({ key, snapshot, stale: true }, input.stalePolicy.keyRevoked, lookup, input.stalePolicy.event);
      staleVerified = true;
    } catch (error) {
      const refused = error instanceof ApiError ? error : new ApiError(503, "auth_snapshot_expired").withRetryAfter(2n);
      const revoked = refused.code === "api_key_revoked";
      return {
        kind: "refused",
        error: refused,
        stage: "auth",
        authResult: revoked ? "revoked" : "unavailable",
        scheme,
        snapshot,
        refusedKey: revoked ? key : null,
        tokenHash,
        gapMs,
      };
    }
  }

  return {
    kind: "authorized",
    key,
    tokenHash,
    scheme,
    snapshot,
    stale,
    staleVerified,
    gapMs,
  };
}

/** Authenticates a customer request where a usable API key is required. */
export async function authenticateCustomerEdge(input: CustomerEdgeAuthInput): Promise<CustomerEdgeAuthRequired> {
  const outcome = await runCustomerEdgeAuth(input, false);
  // `optional: false` never produces `anonymous`.
  return outcome as CustomerEdgeAuthRequired;
}

/** Authenticates a customer request where an API key is optional (public model listings). */
export function authenticateOptionalCustomerEdge(input: CustomerEdgeAuthInput): Promise<CustomerEdgeAuthOptional> {
  return runCustomerEdgeAuth(input, true);
}
