import { ID_PATTERN, shardName as accountShardName, type ShardAddress } from "@gray/account";
import { rootName as endpointRootName, shardName as endpointShardName, type ShardIdentity } from "@gray/endpoint";
import { BridgeWireError } from "./error.ts";

/**
 * The bridge's op vocabulary, its HTTP shape and its target address (design v2 section D, M26).
 *
 * Every op is one signed call: the op, the target and the request target are all in the canonical
 * string (signing.ts), so a call signed for `account.admit` at one shard can never be replayed as
 * `account.settle`, nor at another shard, nor at another path.
 *
 * The target is the object the call is addressed to, spelled the way the Durable Object is named:
 * `workspace/region/index` for an account shard, `endpoint/region/index` for an endpoint shard, and
 * a fixed name for the two singleton targets (the snapshot writer and the records sinks). The
 * bridge makes exactly the same call `workers/gateway/src/account.ts` and `endpoints.ts` make, so
 * the address (not `request.cf`) decides the object's location (review section 4, last point).
 *
 * `stack.config` (S28, package E) reads a relay stack's configuration metadata for the entry in the VM, and
 * `stack.proxy_checks` reports and fetches the proxy checks the VM runs; both end at the console, which holds the
 * control plane's tables (stack.ts). Account health (S41-S44, package H) adds `stack.rules` (the cooling rules and the
 * entries to restore, stack-rules.ts), `stack.report` (the VM's live state, stack-report.ts) and `stack.tests` (account
 * tests, stack-tests.ts), which end there too, and so does `stack.debug_shares` (the requests customers authorized for
 * debugging at the relay, metadata only: stack-debug.ts, docs/design/relay-debug-sharing.md). `stack.vault.get` and
 * `stack.vault.put` read and write Gray's ciphertext copy of the VM's sealed records, with a compare-and-swap on the
 * version (stack-vault.ts, docs/design/relay-no-always-on-host.md §3.1 and 13.4). `stack.vault.share_nonce` and
 * `stack.vault.share` release Gray's share of the record keys (H5) to a VM whose TDX quote the bridge verified.
 * `stack.instance` tells a relay stack VM whether it is its relay's serving instance or a draining one during a
 * rollout (stack-instance.ts, 13.4, P7).
 *
 * `endpoint.release_retry` and `endpoint.probe_answered` are ops too (bridge-2): both are
 * best-effort in the gateway (each failure is swallowed, `endpoints.ts` `releaseRetry` /
 * `probeAnswered`), but leaving them out kept a retry place and a gate pass held until their
 * `until` (up to about 10 s longer for a recovery that asks again), so the lane forwards them and
 * keeps the main lane's healing time.
 *
 * `endpoint.warm` (docs/request-path-availability.md M13) makes a lane route's shard in the lane's region hold its standing
 * permit before the route's first request: the lane calls it when a route goes live (its boot, a new route, a relay's
 * credentials) and every half standing return. A bridge of a release before it answers it as an unknown path, and the
 * lane serves as before.
 *
 * `endpoint.file_rest` (r16, workers/lane-bridge IMPLEMENTATION_NOTES.md "Routing like the main gateway") files a failure
 * rest at one endpoint root, as the gateway's rests.ts `fileRest` calls each root a rest covers: one call per root, best
 * effort. Its target is the root's Durable Object name (`endpointRootTarget`). A bridge of a release before it answers an
 * unknown path, and the lane's attempt rests nothing there, as before r16.
 *
 * `release.lists` and `attest.collateral` (docs/confidential-lane-stack-routing.md section 4.2) are the two reads a lane VM
 * makes in the background to verify a peer VM: the environment's signed release lists and Intel's DCAP collateral
 * (background.ts). Neither is on a request path, and neither ends at an object: the bridge reads the lists' public origin
 * and Intel PCS (or a PCCS).
 *
 * `attest.gpu_collateral` (gpu-collateral.ts) is an entry's read of NVIDIA's GPU collateral (RIMs and OCSP answers) for a
 * `fides-cvm/v1` machine it verifies. It is an entry's only, and the bridge reads two fixed NVIDIA addresses.
 *
 * `lane.acme_failed` (lane-acme.ts) is a lane VM's report that its boot's certificate order failed: the bridge writes it
 * to its log for operators and keeps nothing. Its target is the app (`lane/<app id>`).
 *
 * `lane.alert` (lane-alert.ts) is one alert line of a lane VM, of a closed list: the bridge says it again in its own log,
 * which the alert router reads. Its target is `alerts`. A bridge of a release before it answers an unknown path, and the
 * line is then only in the VM's log, as before.
 *
 * `ticket.use` (ticket.ts; docs/model-authenticity-workflow.md, "Probes are not billed", decided 2026-11-04) uses a
 * model-check ticket's one-time id in the lane VMs' one record of them, a `LaneNonceDO` of the bridge's own (decided
 * 2026-11-05): the last check before a lane serves a request as a model check. Its target is `model-check-tickets`.
 *
 * `acme.challenge` (acme-challenge.ts; docs/design/entry-replicas.md ER5) sets or clears one DNS-01 challenge value for
 * an entry's certificate order: the bridge writes the `_acme-challenge` TXT record, since no DNS credential is inside
 * the CVM (D45). Only an entry's key may call it, and its target is the record's name (`acme/<name>`).
 *
 * `entry.role` (entry-role.ts; docs/design/entry-replicas.md ER9 as revised) reads an entry replica's role, `serving` or
 * `draining`, from the console: the release tool drains a replica before it updates that replica's VM. Only an entry's
 * key may call it, and its target is the replica (`entry/<index>`).
 *
 * `endpoint.credential` (endpoint-credential.ts; docs/design/lane-provider-routes.md section 3.2) gives an entry one
 * provider endpoint's API key, sealed by the console to an X25519 key the entry made for that request. Only an entry's
 * key may call it, and its target is the endpoint (`endpoint-credential/<endpoint id>`).
 *
 * `video.put`, `video.get`, `video.update` and `video.due` (video-jobs.ts; docs/design/standard-media-at-entry.md section
 * 2.7) keep the entry's video jobs: one record per job, which holds no content, in an object of the bridge's own named
 * by Gray's job id (target `video/<job id>`), and the environment's one due index of open jobs, their next poll and
 * their lease (target `video-due`). Only an entry's key may call them.
 *
 * `continuation.pin` and `continuation.bind` (continuation.ts) read and write which endpoint issued a Responses reply,
 * by the hash of its id, so a request that continues it goes back to that endpoint from any lane VM that admits
 * requests. The rows are in objects of the bridge's own, and the target is the workspace (`continuation/<workspace id>`).
 *
 * `receipts.put` and `receipts.get` (receipts.ts; docs/design/persisted-receipts.md section 4) write and read the entry's
 * sealed receipt objects in the bridge's R2 bucket, by names the bridge cannot map back to a receipt. Only an entry's key
 * may call them, and their target is `receipts`.
 *
 * `debt.mode` (debt-mode.ts; docs/holds-debt-mode.md 3.4) reads debt mode's breaker from the region's ConfigReplicaDO for
 * a lane VM that admits requests, which has no replica binding of its own. Its target is `debt-mode`. A bridge of a
 * release before it answers an unknown path, and the lane holds every request for its worst case, as before.
 *
 * `account.raise` (account.ts; docs/holds-raise.md) raises the bound of a hold `account.admit` took, at its token's
 * shard. An entry calls it only for a hold it took while the bridge said it serves the op
 * (`LANE_BRIDGE_READS_HOLD_RAISE_HEADER`).
 */
export const BRIDGE_OPS = [
  "account.admit",
  "account.count",
  "account.raise",
  "account.settle",
  "account.release",
  "account.keyRevoked",
  "endpoint.acquire",
  "endpoint.release",
  "endpoint.release_retry",
  "endpoint.note",
  "endpoint.probe_answered",
  "endpoint.reserve_retry",
  "endpoint.warm",
  "endpoint.file_rest",
  "snapshot.current",
  "scheduler.forward",
  "records.index",
  "records.events",
  "records.points",
  "records.service_events",
  "stack.config",
  "stack.proxy_checks",
  "stack.rules",
  "stack.report",
  "stack.tests",
  "stack.debug_shares",
  "stack.vault.get",
  "stack.vault.put",
  "stack.vault.share_nonce",
  "stack.vault.share",
  "stack.instance",
  "release.lists",
  "attest.collateral",
  "attest.gpu_collateral",
  "lane.acme_failed",
  "lane.alert",
  "ticket.use",
  "acme.challenge",
  "entry.role",
  "entry.stack_keys",
  "endpoint.credential",
  "video.put",
  "video.get",
  "video.update",
  "video.due",
  "continuation.pin",
  "continuation.bind",
  "receipts.put",
  "receipts.get",
  "debt.mode",
  "sessions.put",
  "sessions.get",
  "evidence.put",
  "evidence.get",
  "attested.floor_advance",
  "attested.allowlist_advance",
  "attested.floor_read",
  "attested.floor_lift_quarantine",
] as const;

export type BridgeOp = (typeof BRIDGE_OPS)[number];

/** The HTTP method of each op. Only the snapshot read is a GET; its parameters are in the signed path. */
export const BRIDGE_METHODS: Readonly<Record<BridgeOp, "GET" | "POST">> = Object.freeze({
  "account.admit": "POST",
  "account.count": "POST",
  "account.raise": "POST",
  "account.settle": "POST",
  "account.release": "POST",
  "account.keyRevoked": "POST",
  "endpoint.acquire": "POST",
  "endpoint.release": "POST",
  "endpoint.release_retry": "POST",
  "endpoint.note": "POST",
  "endpoint.probe_answered": "POST",
  "endpoint.reserve_retry": "POST",
  "endpoint.warm": "POST",
  "endpoint.file_rest": "POST",
  "snapshot.current": "GET",
  "scheduler.forward": "POST",
  "records.index": "POST",
  "records.events": "POST",
  "records.points": "POST",
  "records.service_events": "POST",
  "stack.config": "POST",
  "stack.proxy_checks": "POST",
  "stack.rules": "POST",
  "stack.report": "POST",
  "stack.tests": "POST",
  "stack.debug_shares": "POST",
  "stack.vault.get": "POST",
  "stack.vault.put": "POST",
  "stack.vault.share_nonce": "POST",
  "stack.vault.share": "POST",
  "stack.instance": "POST",
  "release.lists": "POST",
  "attest.collateral": "POST",
  "attest.gpu_collateral": "POST",
  "lane.acme_failed": "POST",
  "lane.alert": "POST",
  "ticket.use": "POST",
  "acme.challenge": "POST",
  "entry.role": "POST",
  "entry.stack_keys": "POST",
  "endpoint.credential": "POST",
  "video.put": "POST",
  "video.get": "POST",
  "video.update": "POST",
  "video.due": "POST",
  "continuation.pin": "POST",
  "continuation.bind": "POST",
  "receipts.put": "POST",
  "receipts.get": "POST",
  "debt.mode": "POST",
  "sessions.put": "POST",
  "sessions.get": "POST",
  "evidence.put": "POST",
  "evidence.get": "POST",
  "attested.floor_advance": "POST",
  "attested.allowlist_advance": "POST",
  "attested.floor_read": "POST",
  "attested.floor_lift_quarantine": "POST",
});

/** The base request target of each op; the snapshot read appends its two parameters (snapshot.ts). */
export const BRIDGE_PATHS: Readonly<Record<BridgeOp, string>> = Object.freeze({
  "account.admit": "/v1/lane-bridge/account/admit",
  "account.count": "/v1/lane-bridge/account/count",
  "account.raise": "/v1/lane-bridge/account/raise",
  "account.settle": "/v1/lane-bridge/account/settle",
  "account.release": "/v1/lane-bridge/account/release",
  "account.keyRevoked": "/v1/lane-bridge/account/key-revoked",
  "endpoint.acquire": "/v1/lane-bridge/endpoint/acquire",
  "endpoint.release": "/v1/lane-bridge/endpoint/release",
  "endpoint.release_retry": "/v1/lane-bridge/endpoint/release-retry",
  "endpoint.note": "/v1/lane-bridge/endpoint/note",
  "endpoint.probe_answered": "/v1/lane-bridge/endpoint/probe-answered",
  "endpoint.reserve_retry": "/v1/lane-bridge/endpoint/reserve-retry",
  "endpoint.warm": "/v1/lane-bridge/endpoint/warm",
  "endpoint.file_rest": "/v1/lane-bridge/endpoint/file-rest",
  "snapshot.current": "/v1/lane-bridge/snapshot/current",
  "scheduler.forward": "/v1/lane-bridge/scheduler/forward",
  "records.index": "/v1/lane-bridge/records/index",
  "records.events": "/v1/lane-bridge/records/events",
  "records.points": "/v1/lane-bridge/records/points",
  "records.service_events": "/v1/lane-bridge/records/service-events",
  "stack.config": "/v1/lane-bridge/stack/config",
  "stack.proxy_checks": "/v1/lane-bridge/stack/proxy-checks",
  "stack.rules": "/v1/lane-bridge/stack/rules",
  "stack.report": "/v1/lane-bridge/stack/report",
  "stack.tests": "/v1/lane-bridge/stack/tests",
  "stack.debug_shares": "/v1/lane-bridge/stack/debug-shares",
  "stack.vault.get": "/v1/lane-bridge/stack/vault/get",
  "stack.vault.put": "/v1/lane-bridge/stack/vault/put",
  "stack.vault.share_nonce": "/v1/lane-bridge/stack/vault/share-nonce",
  "stack.vault.share": "/v1/lane-bridge/stack/vault/share",
  "stack.instance": "/v1/lane-bridge/stack/instance",
  "release.lists": "/v1/lane-bridge/release/lists",
  "attest.collateral": "/v1/lane-bridge/attest/collateral",
  "attest.gpu_collateral": "/v1/lane-bridge/attest/gpu-collateral",
  "lane.acme_failed": "/v1/lane-bridge/lane/acme-failed",
  "lane.alert": "/v1/lane-bridge/lane/alert",
  "ticket.use": "/v1/lane-bridge/ticket/use",
  "acme.challenge": "/v1/lane-bridge/acme/challenge",
  "entry.role": "/v1/lane-bridge/entry/role",
  "entry.stack_keys": "/v1/lane-bridge/entry/stack-keys",
  "endpoint.credential": "/v1/lane-bridge/endpoint/credential",
  "video.put": "/v1/lane-bridge/video/put",
  "video.get": "/v1/lane-bridge/video/get",
  "video.update": "/v1/lane-bridge/video/update",
  "video.due": "/v1/lane-bridge/video/due",
  "continuation.pin": "/v1/lane-bridge/continuation/pin",
  "continuation.bind": "/v1/lane-bridge/continuation/bind",
  "receipts.put": "/v1/lane-bridge/receipts/put",
  "receipts.get": "/v1/lane-bridge/receipts/get",
  "debt.mode": "/v1/lane-bridge/debt/mode",
  "sessions.put": "/v1/lane-bridge/sessions/put",
  "sessions.get": "/v1/lane-bridge/sessions/get",
  "evidence.put": "/v1/lane-bridge/evidence/put",
  "evidence.get": "/v1/lane-bridge/evidence/get",
  "attested.floor_advance": "/v1/lane-bridge/attested/floor-advance",
  "attested.allowlist_advance": "/v1/lane-bridge/attested/allowlist-advance",
  "attested.floor_read": "/v1/lane-bridge/attested/floor-read",
  "attested.floor_lift_quarantine": "/v1/lane-bridge/attested/floor-lift-quarantine",
});

/**
 * The target of one `scheduler.forward` call: the relay whose scheduler answers, namespaced so a
 * relay id cannot read as another kind of target in the canonical string (`gray-lane-bridge-v1`).
 */
export const SCHEDULER_TARGET_PREFIX = "scheduler/";

/** `scheduler/<relay_id>`, the target a `scheduler.forward` call signs. */
export function schedulerTarget(relayId: string): string {
  const target = `${SCHEDULER_TARGET_PREFIX}${relayId}`;
  if (!BRIDGE_LINE_PATTERN.test(target)) throw new BridgeWireError("invalid_target", null, "a relay id is 1-512 printable ASCII characters without spaces, which a target can carry");
  return target;
}

/** The snapshot writer's name (`CONFIG_NAME` in workers/gateway/src/snapshot.ts and gray-jobs). */
export const SNAPSHOT_TARGET = "config";
/** The one target the records ops name: they all end at Gray's sinks (or its log), not at a DO. */
export const RECORDS_TARGET = "records";

/**
 * A target (or any other line of the canonical string): printable ASCII, no space, at most 512
 * characters. A newline in a field would let one part of a signed string be read as another.
 */
export const BRIDGE_LINE_PATTERN = /^[\u0021-\u007e]{1,512}$/;

/** Whether `value` is one of the bridge's ops. */
export function isBridgeOp(value: unknown): value is BridgeOp {
  return typeof value === "string" && (BRIDGE_OPS as readonly string[]).includes(value);
}

/** `value` as a bridge op, or a throw. */
export function bridgeOpOf(value: unknown): BridgeOp {
  if (!isBridgeOp(value)) throw new BridgeWireError("not_a_bridge_op", null, `${String(value)} is not a bridge op`);
  return value;
}

/** The account shard's Durable Object name (`@gray/account`'s `shardName`, the name the gateway uses). */
export function accountTarget(shard: ShardAddress): string {
  return accountShardName(shard);
}

/** The account root's Durable Object name (the workspace id, as the gateway's `accountRoot` names it): `account.keyRevoked`'s target. */
export function accountRootTarget(workspace: string): string {
  if (!ID_PATTERN.test(workspace) || !BRIDGE_LINE_PATTERN.test(workspace)) {
    throw new BridgeWireError("invalid_target", null, "a workspace id is 1-128 characters of [A-Za-z0-9_.:-]");
  }
  return workspace;
}

/** The endpoint shard's Durable Object name (`@gray/endpoint`'s `shardName`, the name the gateway uses). */
export function endpointTarget(shard: ShardIdentity): string {
  return endpointShardName(shard);
}

/** The endpoint root's Durable Object name (`@gray/endpoint`'s `rootName`, the gateway's `endpointRootStub`): `endpoint.file_rest`'s target. */
export function endpointRootTarget(endpointId: string): string {
  return endpointRootName(endpointId);
}

/** One signed call: what the op is, where it goes, and the request target the signature covers. */
export interface BridgeCall {
  readonly op: BridgeOp;
  readonly target: string;
  readonly method: "GET" | "POST";
  /** The request target: the path, and for `snapshot.current` its query. */
  readonly path: string;
}

/**
 * The call of `op` at `target`. `path` defaults to the op's own; a caller that appends parameters
 * (the snapshot read) passes the full target, which must start with the op's path so that a signed
 * path cannot be turned into another op's.
 */
export function bridgeCall(op: BridgeOp, target: string, path: string = BRIDGE_PATHS[op]): BridgeCall {
  if (!BRIDGE_LINE_PATTERN.test(target)) throw new BridgeWireError("invalid_target", null, "a target is 1-512 printable ASCII characters without spaces");
  const base = BRIDGE_PATHS[op];
  if (!BRIDGE_LINE_PATTERN.test(path) || !path.startsWith(base)) {
    // D27/VBF-3: never interpolate the request target into the message. It can carry an
    // unauthenticated caller's bytes (the snapshot query), and this throw may reach a log.
    throw new BridgeWireError("invalid_path", null, `a request target is not under the path of ${op} (${base})`);
  }
  return { op, target, method: BRIDGE_METHODS[op], path };
}
