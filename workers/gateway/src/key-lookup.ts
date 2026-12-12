import type { Region } from "@gray/account";
import { retryOnceIfRetryable } from "@gray/config/gateway";
import { emitStructuredLog } from "@gray/config/wide-log";
import { ApiError } from "@gray/errors";
import { within, type ClockTimers } from "@gray/snapshot";
import { workspaceHome } from "./account.ts";
import { gatewayNow } from "./clock.ts";
import type { Outbound } from "./outbound.ts";
import type { GatewaySnapshot, KeyRecord } from "./snapshot.ts";

/** Context needed by `checkStaleKey` to call the account root within a bounded deadline and log failures safely. */
export interface KeyLookup {
  readonly outbound: Outbound;
  readonly timeoutMs: number;
  /** Coupled clock + timers pair so callers can never forward timers without the matching `now()` clock. */
  readonly clockTimers?: ClockTimers;
  /** Confidential entry container logs are readable outside the VM (`public_logs`): omit raw error messages. */
  readonly lane?: boolean;
}

export type Looked =
  /** No key presented, where none is needed: the copy, or null when none can be read. */
  | { readonly key: null; readonly snapshot: GatewaySnapshot | null; readonly stale: false }
  /** A usable key; `stale`: the copy is past CONFIG_ALERT_AGE_MS, so a revocation may be missing from it. */
  | { readonly key: KeyRecord; readonly snapshot: GatewaySnapshot; readonly stale: boolean };

/** Real-time revocation check against a workspace's account root (direct DO binding or over the lane bridge). */
export type KeyRevocationCheck = (workspace: string, home: Region, keyId: string) => Promise<boolean>;

/**
 * While the isolate snapshot is past CONFIG_ALERT_AGE_MS (the database away, the copy served for up to
 * CONFIG_MAX_AGE_MS), a revocation may be missing from it, so routes without subsequent shard admission ask
 * the key's account root, which hears of revocations directly, within `d.timeoutMs`. Throws 401
 * `api_key_revoked` for a key it says is revoked, and 503 `auth_snapshot_expired` when the budget is spent,
 * the call times out, or it fails (fail-closed: a key that cannot be checked). `event`: the log line of a
 * root that did not answer.
 *
 * Called exclusively by `customer-edge-auth.ts` so no customer route can look up a key and forget to
 * check `stale`.
 */
export async function checkStaleKey(looked: Looked, keyRevoked: KeyRevocationCheck, d: KeyLookup, event: string): Promise<void> {
  const key = looked.key;
  if (key === null || !looked.stale) return;
  if (d.timeoutMs <= 0) {
    const line = d.lane === true ? { level: "error", event, code: "budget_exhausted" } : { level: "error", event, message: "stale key check budget exhausted" };
    emitStructuredLog(line, { stream: "error" });
    throw new ApiError(503, "auth_snapshot_expired").withRetryAfter(2n);
  }
  const clock = d.clockTimers === undefined ? gatewayNow : () => d.clockTimers!.now();
  const deadline = clock() + d.timeoutMs;
  let revoked: boolean;
  try {
    const home = workspaceHome(looked.snapshot, key.workspaceId);
    revoked = await retryOnceIfRetryable(
      () => {
        const left = Math.max(1, deadline - clock());
        return within(
          d.outbound.run(() => keyRevoked(key.workspaceId, home, key.keyId)),
          left,
          "the account root key check",
          d.clockTimers,
        );
      },
      () => deadline - clock(),
    );
  } catch (error) {
    const line =
      d.lane === true
        ? { level: "error", event, code: error instanceof Error ? error.name : "error" }
        : { level: "error", event, message: error instanceof Error ? error.message : String(error) };
    emitStructuredLog(line, { stream: "error" });
    throw new ApiError(503, "auth_snapshot_expired").withRetryAfter(2n);
  }
  if (revoked) throw new ApiError(401, "api_key_revoked");
}
