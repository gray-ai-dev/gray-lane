/**
 * @gray/lane-wire: the wire contract of Gray's lane bridge (design v2 section D), shared by the two
 * sides of every bridge call — the gateway in the dstack CVM (`workers/gateway/src/lane/remote/`)
 * and the Cloudflare bridge Worker (`workers/lane-bridge`) — so neither can drift from the other.
 *
 * What is here:
 * - **Ops** (`ops.ts`): `account.admit|count|raise|settle|release|keyRevoked`, `endpoint.acquire|release|note|reserveRetry`,
 *   `snapshot.current`, `scheduler.forward`, `records.index|events|points|service_events`, `stack.config`,
 *   `stack.proxy_checks`, `stack.rules`, `stack.report`, `stack.tests`, `stack.debug_shares`, `stack.vault.get|put` (Gray's
 *   ciphertext copy of a VM's sealed records, stack-vault.ts), `stack.vault.share_nonce|share` (Gray's share of the
 *   record keys, H5), `stack.instance` (a VM's serving or draining role in a rollout, stack-instance.ts), `release.lists`, `attest.collateral`, with
 *   `lane.acme_failed`, `lane.alert` (a VM's alert line for the alert router, lane-alert.ts), `ticket.use` (a model-check ticket's one-time id, ticket.ts) and `acme.challenge` (an entry's DNS-01 challenge value, acme-challenge.ts) and `entry.role` (an entry replica's serving or draining role, entry-role.ts) and `endpoint.credential` (a provider endpoint's key sealed to the entry's one-time key, endpoint-credential.ts) and `video.put|get|update|due` (the entry's video job records and their due index, video-jobs.ts) and `continuation.pin|bind` (which endpoint issued a Responses reply, by the hash of its id, continuation.ts) and `receipts.put|get` (the entry's sealed receipt objects in R2, receipts.ts) and `evidence.put|get` (what an entry kept of a fides-cvm/v1 verification, in R2, fides-evidence.ts) and `debt.mode` (debt mode's breaker reading, debt-mode.ts), with their paths, methods and target addresses; a relay stack's account-health words are the closed lists of
 *   `stack-health.ts` (S34); the two background reads a lane VM verifies a peer with are `background.ts`'s.
 * - **The peer hop** (`peer.ts`): the entry's signed envelope to a relay's stack VM, the stack VM's `head`/`data`/`end`
 *   frames and refusals, and the late-facts answer (docs/confidential-lane-stack-routing.md section 4.5); `peer-debug.ts`
 *   is its debug hop (docs/design/relay-debug-sharing.md). Not a bridge
 *   op: both ends are lanes, and egress carries the bytes.
 * - **Documents** (`account.ts`, `endpoint.ts`, `snapshot.ts`, `records.ts`): zod schemas over
 *   `@gray/json`, every integer a `bigint` (ints.ts), written by `toJsonString` and read by
 *   `parseSerde`, and the converters to and from the Durable Object / gateway types (the only place
 *   a `bigint` and a JS `number` meet).
 * - **Signing** (`signing.ts`): the canonical string `gray-lane-bridge-v1` (domain, op, target,
 *   method, path, timestamp, nonce, body SHA-256), Ed25519 through `@gray/attest`, the header family,
 *   the timestamp window and nonce rule as documented constants, and the in-memory replay window
 *   the bridge's durable nonce table must match.
 * - **The read rule** (`wire.ts`): a body that is too large, not UTF-8, not JSON or not the op's
 *   document **throws** (`BridgeWireError`); only a well-formed answer becomes a result (B6).
 * - **The lane's closed records** (`allow.ts`): `ReleaseInput.detail` and `SettleInput.meta` as
 *   allow-lists, with projections that drop everything else before a document leaves the CVM (M13).
 *
 * Pure code: no `cloudflare:*` import, no I/O, no clock, no randomness beyond `bridgeNonce`'s own
 * argument. It runs in Node and in workerd. `IMPLEMENTATION_NOTES.md` records the decisions, the
 * deviations from design v1 and what is not done.
 */

export * from "./error.ts";
export * from "./ints.ts";
export * from "./ops.ts";
export * from "./signing.ts";
export * from "./forward-mark.ts";
export * from "./nonce-objects.ts";
export * from "./allow.ts";
export * from "./account.ts";
export * from "./endpoint.ts";
export * from "./snapshot.ts";
export * from "./scheduler.ts";
export * from "./records.ts";
export * from "./client-class.ts";
export * from "./stack.ts";
export * from "./stack-client-headers.ts";
export * from "./stack-high-risk-betas.ts";
export * from "./stack-health.ts";
export * from "./stack-login-health.ts";
// Database and per-model input constructors have a restricted entry in ./stack-supply.
export {
  accountStateFor, accountStateOf, credentialEndingMs, credentialStateOf, isModelWindow, pausedSignIn, renewalInFlight, renewalOverdue,
  renewedInVm, renewedInVmNow, renewedInVmVersion,
  CREDENTIAL_EXPIRING_LEAD_MS, EXPIRING_WITHIN_MS, FAILING_MIN_ATTEMPTS, FAILING_WINDOW_MS, FAILURE_CLASSES,
  NO_ATTEMPTS, PROXY_FAILING_MIN, PROXY_FAILING_WINDOW_MS, RENEWAL_OVERDUE_SHARE, RENEWED_IN_VM_GRACE_MS,
  STACK_UNSERVING_STATES,
  type AccountState, type AttemptCounts, type CredentialState, type StateInput,
} from "./stack-account-state.ts";
export * from "./stack-rules.ts";
export * from "./stack-report.ts";
export * from "./stack-tests.ts";
export * from "./stack-debug.ts";
export * from "./stack-vault.ts";
export * from "./stack-instance.ts";
export * from "./stack-trace.ts";
export * from "./background.ts";
export * from "./gpu-collateral.ts";
export * from "./lane-acme.ts";
export * from "./lane-alert.ts";
export * from "./acme-challenge.ts";
export * from "./entry-role.ts";
export * from "./entry-stack-keys.ts";
export * from "./endpoint-credential.ts";
export * from "./video-jobs.ts";
export * from "./continuation.ts";
export * from "./receipts.ts";
export * from "./attested-decision.ts";
export * from "./attested-sessions.ts";
export * from "./fides-evidence.ts";
export * from "./attested-floor.ts";
export * from "./ticket.ts";
export * from "./debt-mode.ts";
export * from "./peer.ts";
export * from "./not-dialed.ts";
export * from "./peer-debug.ts";
export * from "./wire.ts";
