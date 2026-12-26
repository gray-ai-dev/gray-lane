import type { Region, ShardAddress, ShardLocator, ShardRpc } from "@gray/account";
import {
  isLocationHint,
  admittedBucket,
  resolveAdmitWorkspaceLimits,
  resolveBucketLimits,
  WorkspaceBucketLimitsCache,
  WorkspaceLimitsCache,
  type KvOverrideCacheOptions,
} from "@gray/config/gateway";
import { emitStructuredLog } from "@gray/config/wide-log";
import { ApiError } from "@gray/errors";
import { parsePlain } from "@gray/json";
import type { GatewayEnv } from "./env.ts";
import type { KeyRevocationCheck } from "./key-lookup.ts";

/** A cache's options: a document of SNAPSHOT_KV that cannot be read is said as `event`, and its limits do not apply. */
function limitsCacheOptions(event: string): KvOverrideCacheOptions {
  return {
    parseJson: parsePlain,
    onError: (reason, message) => {
      emitStructuredLog({ level: "warn", event, worker: "gateway", reason, message }, { stream: "warn" });
    },
  };
}

const workspaceLimitsCache = new WorkspaceLimitsCache(limitsCacheOptions("workspace_limits_kv_read_failed"));
/** The same for `workspace-bucket-limits:v1`: unreadable, only the workspace's total applies. */
const bucketLimitsCache = new WorkspaceBucketLimitsCache(limitsCacheOptions("workspace_bucket_limits_kv_read_failed"));

/** Resets the isolate's 15-second workspace-limits KV cache (tests only). */
export function resetGatewayWorkspaceLimitsCache(): void {
  workspaceLimitsCache.reset();
  bucketLimitsCache.reset();
}

/**
 * The gateway's way to its account shards: routes through `gray-credit-api`'s narrow
 * `AccountRuntimeEntrypoint` (`ACCOUNT_RUNTIME`, LED-34), which creates each shard stub with
 * `{ locationHint: address.region }` (C51). Reads optional `SNAPSHOT_KV` `workspace-limits:v1`
 * (15 s isolate TTL, fail-open) so live emergency dial-downs apply without redeploying.
 */
export function accountShards(env: Pick<GatewayEnv, "ACCOUNT_RUNTIME" | "SNAPSHOT_KV">): ShardLocator {
  return (address: ShardAddress): ShardRpc => ({
    admit: async (input) => {
      const [doc, bucketDoc] = await Promise.all([workspaceLimitsCache.read(env.SNAPSHOT_KV), bucketLimitsCache.read(env.SNAPSHOT_KV)]);
      const workspaceLimits = resolveAdmitWorkspaceLimits(doc, address.workspace);
      const bucketLimits = resolveBucketLimits(bucketDoc, address.workspace, admittedBucket(input));
      return await env.ACCOUNT_RUNTIME.admit(address, {
        ...input,
        ...(workspaceLimits === undefined ? {} : { workspaceLimits }),
        ...(bucketLimits === undefined ? {} : { bucketLimits }),
      });
    },
    count: async (input) => await env.ACCOUNT_RUNTIME.count(address, input),
    settle: async (input) => await env.ACCOUNT_RUNTIME.settle(address, input),
    release: async (input) => await env.ACCOUNT_RUNTIME.release(address, input),
  });
}

/**
 * A workspace's home region, from the snapshot's workspace row (@gray/snapshot `SnapshotContent.workspaces`,
 * control_workspaces.home_region: the region of the request that made the workspace). Every key's workspace
 * has a row; a snapshot without one (written by gray-jobs before the rows travelled with it, until its next
 * rebuild) answers 503 like an admission that could not be made, rather than guess where the root is.
 */
export function workspaceHome(snapshot: { readonly workspaces: Readonly<Record<string, { readonly home: string }>> }, workspace: string): Region {
  const home = snapshot.workspaces[workspace]?.home;
  if (!isLocationHint(home)) throw new ApiError(503, "billing_admission_unavailable").withRetryAfter(2n);
  return home;
}

/**
 * Read-only `keyRevoked` check via `gray-credit-api`'s narrow `AccountRuntimeEntrypoint` for the main
 * gateway's stale-snapshot revocation path (`checkStaleKey`, LED-34).
 */
export function accountRootKeyCheck(env: Pick<GatewayEnv, "ACCOUNT_RUNTIME">): KeyRevocationCheck {
  return async (workspace, home, keyId) => await env.ACCOUNT_RUNTIME.keyRevoked(workspace, home, keyId);
}
