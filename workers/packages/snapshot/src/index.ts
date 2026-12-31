/**
 * @gray/snapshot: the key, route and offer snapshot (docs/cloudflare-native.md section 4.1,
 * docs/cloudflare-native/jobs.md). gray-jobs' ConfigDO builds it from PostgreSQL every
 * CONFIG_REBUILD_MS and versions it by content; regional ConfigReplicaDO copies serve it; a gateway
 * isolate caches it (`SnapshotCache`) and checks the version every CONFIG_VERSION_CHECK_MS. It is used only
 * to find a key's workspace and to rank routes; money and revocation are decided by the account
 * shards, capacity by the endpoint roots.
 *
 * Pure code, no `cloudflare:*` import.
 */

export const PACKAGE = "@gray/snapshot";

export * from "./accepted-clients.ts";
export * from "./account-clients.ts";
export * from "./age.ts";
export * from "./availability.ts";
export * from "./cache.ts";
export * from "./capabilities.ts";
export * from "./control.ts";
export * from "./count-paths.ts";
export * from "./declining.ts";
export * from "./endpoint-route.ts";
export * from "./evidence.ts";
export * from "./expiry.ts";
export * from "./facts.ts";
export * from "./sampling.ts";
export * from "./gateway.ts";
export * from "./image-gate.ts";
export * from "./keys.ts";
export * from "./limit-buckets.ts";
export * from "./offer-facts.ts";
export * from "./offers.ts";
export * from "./rate-overlay.ts";
export * from "./rests.ts";
export * from "./signed.ts";
export * from "./snapshot.ts";
export * from "./storage.ts";
export * from "./stored.ts";
export * from "./time-windows.ts";
export * from "./verified-host.ts";

// What gray-jobs and gray-console use around the snapshot they write: its values come from
// `@gray/snapshot/publisher`, so that a bundle that only reads the snapshot (the lane's) does not
// load it. Its types stay here.
export type * from "./credential.ts";
export type * from "./debt.ts";
// The gateway reads the breaker beside the snapshot (debt.ts has no imports, so the lane bundle loads nothing more).
export { DEBT_MODE_STALE_MS, debtBreakerRead, parseDebtModeView } from "./debt.ts";
export type * from "./model-check-keys.ts";
export type * from "./publish.ts";
export type * from "./reference-catalog.ts";
export type * from "./writer.ts";
