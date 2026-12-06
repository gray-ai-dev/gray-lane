import type { Region, ShardAddress, ShardLocator, ShardRpc } from "@gray/account";
import { isLocationHint } from "@gray/config/gateway";
import { ApiError } from "@gray/errors";
import type { GatewayEnv } from "./env.ts";
import type { KeyRevocationCheck } from "./key-lookup.ts";

/**
 * The gateway's way to its account shards: routes through `gray-credit-api`'s narrow
 * `AccountRuntimeEntrypoint` (`ACCOUNT_RUNTIME`, LED-34), which creates each shard stub with
 * `{ locationHint: address.region }` (C51). For `admitWithRetry`, `settleWithRetry` and
 * `releaseWithRetry` of @gray/account.
 */
export function accountShards(env: Pick<GatewayEnv, "ACCOUNT_RUNTIME">): ShardLocator {
  return (address: ShardAddress): ShardRpc => ({
    admit: async (input) => await env.ACCOUNT_RUNTIME.admit(address, input),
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
