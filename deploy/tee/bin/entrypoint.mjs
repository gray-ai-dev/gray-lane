#!/usr/bin/env node
// The entrypoint of the gray-lane image: read the app id, wait for the egress sidecar's socket, have
// gray-acme issue this boot's TLS certificate (D133), render workerd's config, then run workerd.
//
// What it renders, and why each value lives where it does (deploy/tee/IMPLEMENTATION_NOTES.md §3):
//
// - /etc/lane/build.env is written at image build time (deploy/tee/build.sh): the source commit the
//   image was built from. It cannot be known before the build, so it cannot be in a committed config.
// - The container's environment carries the deployment identity that is not the subject
//   (not_after, TEE type, timeouts, the bridge URL and the guest agent socket). D47: the keyset
//   subject is NOT a compose literal; this file reads the app id from the guest agent's v1 Info RPC
//   at boot and sets KEYSET_SUBJECT to `dstack:app-id:<app_id>`. A host-set KEYSET_SUBJECT changes
//   nothing, and a boot that cannot read the app id fails loudly. None of this is a request secret;
//   the compose file that sets the rest is part of the measured app-compose (deploy/tee/app-compose.mjs).
// - LANE_BRIDGE_KEY_SEED comes from the dstack encrypted env (D17). It is rendered into the workerd
//   config on the tmpfs and never printed: the log lines below name values, never this one.
// - D133: the TLS key and certificate are new on every boot. This file runs gray-acme (the image's
//   /usr/local/bin/gray-acme) inside this container before workerd binds 443; it generates the key in
//   memory and writes the pair only to ACME_KEY_DIR, the lane-only /run/lane tmpfs, so no other
//   container or compose can read it and it is gone when the container stops. A gray-acme failure
//   stops the boot: the lane never serves without a certificate issued for this boot. gray-acme runs
//   only after the cheap refusals, the guest agent's app id and the egress socket, so a boot that
//   would fail anyway does not spend a certificate order. It gets only its own settings (TLS_DOMAIN,
//   ACME_*, LEGO_*), never the bridge seed, and answers the challenge on the lane's own LISTEN_ADDRESS
//   (ACME_TLS_ALPN_ADDRESS), so in the relay-stack layout it never listens on relay_in.
// - D133, the order budget: every start of this container orders a certificate, so this file, not
//   Docker's restart policy, restarts workerd when it exits (`superviseWorkerd`): with Docker's own
//   backoff, in this container, from the same rendered config and this boot's key, with no new order.
//   It gives up (the container exits, and its next start orders again) only after GIVE_UP_EXITS exits
//   within GIVE_UP_WINDOW_MS, and never sooner than GIVE_UP_WINDOW_MS after this boot's order; a failed
//   gray-acme run holds ISSUE_FAILURE_HOLD_MS after its start before the container exits. Why these
//   numbers: deploy/tee/IMPLEMENTATION_NOTES.md D133.
// - A failed gray-acme run is reported to the bridge before the hold (`lane.acme_failed`, @gray/lane-wire
//   lane-acme.ts), so the reason reaches the bridge's Workers Logs even where this container's log stays in the VM
//   (Phala `public_logs` off; the entry's is on since 2026-11-12): gray-acme's lines, which
//   carry no key material, token or EAB value, read from its stderr and passed through to this process's, are
//   grouped by CA, cut to the wire's bounds, cleaned of the EAB values and the bridge seed once more, and sent as
//   one call signed with the bridge key the way the lane's Worker signs every bridge call (`gray-lane-bridge-v1`).
//   A report that cannot be sent is one log line; it never changes what the boot does.
// - The TLS SPKI is computed here, from the leaf certificate gray-acme just wrote, because the key
//   and the certificate exist only inside the CVM and only for this boot. `crypto.X509Certificate`
//   and `publicKey.export({ format: "der", type: "spki" })` are Node's own X.509 and key encoders;
//   nothing here parses DER by hand.
// - In the relay-stack layout (docs/confidential-lane-supply-implementation.md S52, S54, S55) the guest
//   agent's v0 Info answer also carries the boot's event log. Pre-launch measured who the boot serves
//   (`gray-stack-identity`) and the image the relay chose for it (`gray-relay-image`, signed by the relay's
//   key) before its seal; this file reads both, checks the relay's signature, refuses a LANE_STACK_RELAY_ID that
//   differs from the identity and any TLS_DOMAIN (docs/design/relay-outbound-only.md §3.9: the stack VM has no
//   public name, so its identity names none and its keyset's TLS key is bound to no domain), and passes the image to the entry as
//   LANE_STACK_RELAY_IMAGE. A stack compose without a LANE_KEY_ID literal (S54) gets `app-<app id>-<key>`, the
//   bridge key id this VM's own: the app's id, as KEYSET_SUBJECT is derived (D47), and the first 16 hex digits of the
//   bridge key's Ed25519 public key, so two instances of one app (an image rollout's, docs/design/relay-zero-downtime.md)
//   never share a key id and neither replaces the other's key on the console's list.
// - P2c-2 (docs/design/relay-no-always-on-host.md H9): a relay stack app on an on-chain KMS names that KMS in its
//   measured compose (LANE_KMS_URL). This process then keeps the KMS lease (kms-lease.mjs): it asks the KMS for the app
//   key again every 10 minutes and pushes each change of the lease to the lane Worker on a unix socket of its own
//   tmpfs, which workerd serves on the Worker's `kmsLease` entrypoint; the Worker serves the relay's accounts only
//   while the lease serves. Without LANE_KMS_URL (a phase-1 app) nothing of it is rendered or run.
// - P2e (docs/design/relay-no-always-on-host.md §3.1, 13.11): the same app keeps the relay's vault on the data disk
//   (/var/lib/gray-persist/relay, bound into lane by the stack layout for an app with LANE_KMS_URL). workerd has no disk,
//   so this process serves it (vault-disk.mjs) on a second unix socket of its own tmpfs, which workerd binds as the
//   external service LANE_VAULT_DISK: the Worker reads the record and writes each new version through it (atomic, fsynced,
//   never a version the disk has seen). A phase-1 app renders and runs none of it.
// - P2d (the same docs, §3.5): a phase-2 app's pre-launch takes the image from the sealed boot box and measures
//   `gray-relay-image` v2 (the relay-signed designation, no nonce), or the empty slot (`image: null`) when no boot box
//   opened; `stackBoot` reads v2 in a phase-2 app only, and an empty slot renders LANE_STACK_EMPTY_SLOT for the Worker.
//
// - docs/design/entry-replicas.md ER2: an entry may be one of several replicas of its app. The measured compose then
//   carries the replicas' name pattern (TLS_REPLICA_DOMAIN_PATTERN, one `{n}`), and the instance's encrypted env its
//   index (LANE_REPLICA, 1 to 16), which is not measured: every replica runs the same measured compose, and a caller
//   pins a name's key by attestation, never by the name. This file renders the replica's name from the two and gives
//   it to the Worker as TLS_REPLICA_DOMAIN, whose keyset then names it beside TLS_DOMAIN. Without an index nothing of
//   it is rendered: the boot is a single entry, as before, and its certificate is ordered for TLS_DOMAIN alone by
//   tls-alpn-01.
// - docs/design/entry-replicas.md ER5: an entry replica's certificate names TLS_DOMAIN and its replica name, and is
//   validated by dns-01, since the CA's tls-alpn-01 connection for the shared name would land on any replica. gray-acme
//   gets the replica name (TLS_REPLICA_DOMAIN) and a unix socket (ACME_DNS01_SOCKET, on this container's /run/lane
//   tmpfs, 0600) that this process serves for the length of the gray-acme run only (`serveAcmeDns01`): lego's httpreq
//   provider posts each challenge value's present and cleanup there, and this process sends it on as the signed
//   bridge call `acme.challenge`, so the bridge writes the `_acme-challenge` TXT record. gray-acme still holds no bridge
//   seed and no DNS credential (D45, EI2).
// - docs/design/entry-replicas.md ER9 as the replicas' operating spec revised it ("Drain, revised 2026-11-17 evening",
//   "Review fixes, 2026-11-17 night"): an entry replica is stopped by workerd's own SIGTERM drain, and the Worker drives
//   it. This process serves a unix socket on the lane-only /run/lane tmpfs (ENTRY_STOP_SOCKET_NAME, 0600) with one
//   route, `POST /stop`, which workerd reaches as the external service ENTRY_STOP (a replica's boot only): the Worker
//   calls it on a `stopping` written during its boot. It sends workerd SIGTERM once (idempotent), restarts it never,
//   and sends SIGKILL ENTRY_STOP_KILL_MS later if workerd still runs. Once workerd has exited it answers 443 itself with
//   this boot's certificate (`serveStopped`): 503 `stopped` on `/healthz`, 503 `entry_stopped` elsewhere, until the CVM
//   is updated or restarted. The process does not exit on its own then: the container's `restart: unless-stopped`
//   would start it again, and every start orders a certificate (D133). A single entry runs none of it.
//
// The entrypoint refuses to start when a value is missing or malformed, and when a placeholder
// survives rendering. It also fails closed if gray-egress never creates its socket: a lane that starts
// workerd with no egress path would answer every request with a transport failure, which is worse than
// not starting (E1 §2).
//
// Paths are overridable so the host e2e (deploy/tee/e2e/lane-e2e.mjs) can run this same file outside
// an image.
import { spawn } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, randomBytes, sign as signMessage, verify as verifySignature, X509Certificate } from "node:crypto";
import { createServer as createHttpServer, request as httpRequest } from "node:http";
import { createServer as createHttpsServer, request as httpsRequest } from "node:https";
import { isIPv4 } from "node:net";
import { createInterface } from "node:readline";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync, writeSync } from "node:fs";
import { uptime as osUptime } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defaultMonoNow, kmsLeaseInputsFromInfo, kmsLeaseSettings, startKmsLease } from "./kms-lease.mjs";
import { startVaultDisk, VAULT_DIR } from "./vault-disk.mjs";

/** What a rendered value may contain: no quote, no backslash, no newline, no `__` sequence. */
const SAFE = /^[A-Za-z0-9._:/@+=,*\[\]-]*$/;
const SEED = /^[0-9a-f]{64}$/;
/** The lane relay id form (`@gray/control` LANE_RELAY_ID_PATTERN; app-compose.mjs `RELAY_ID`). */
const RELAY_ID = /^[A-Za-z0-9_.:-]{1,128}$/;
/** A lower-case DNS name of at least two labels (an entry name in LANE_PEER_ENTRIES). */
const DNS_NAME = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** docs/design/entry-replicas.md ER2: where a replica's index goes in the measured name pattern, and the index's bound. */
const REPLICA_PLACEHOLDER = "{n}";
export const REPLICA_MAX = 16;
/** The relay-stack layout's settings (S23, S28): the compose sets all three or none. */
const STACK_NAMES = Object.freeze(["LANE_STACK_RELAY_ID", "LANE_STACK_CONFIG_LISTEN", "LANE_STACK_RELAY_ADDRESS"]);
/**
 * Routing PR 9 (docs/confidential-lane-stack-routing.md sections 4.3, 4.6): the environment's release-list public keys,
 * both or neither. With them a stack lane is in backend mode, and a default lane may be an entry (LANE_PEERS).
 */
const RELEASE_KEY_NAMES = Object.freeze(["LANE_RELEASE_PUBLIC_KEY", "LANE_RELEASE_FRESHNESS_PUBLIC_KEY"]);
const RELEASE_KEY = /^[0-9a-f]{64}$/;
/**
 * An entry's peer tunables (@gray/config's PEER_* rows, which hold their defaults and bounds); a compose may set them in
 * the default layout only, and the gateway's config refuses a value outside a row's bounds at boot.
 */
export const PEER_TUNABLE_NAMES = Object.freeze(["PEER_PROBE_MS", "PEER_DOWN_MS", "PEER_DOWN_MAX_MS", "PEER_RECHECK_MS", "PEER_RENEW_MS", "PEER_CALL_MS", "PEER_FOLLOW_UP_MS"]);

/** dstack's runtime event type (cc-eventlog `DSTACK_RUNTIME_EVENT_TYPE`); RTMR3 is index 3. */
const RUNTIME_EVENT_TYPE = 0x08000001;
/** S52: the runtime events a sealed stack boot has after `system-ready`, in this order. */
const STACK_BOOT_EVENTS = Object.freeze(["gray-stack-identity", "gray-relay-image", "gray-prelaunch-sealed"]);
const SEALED_PAYLOAD = "gray-prelaunch-sealed-v1";
/** P2d: what the relay signs for a phase-2 designation (`@gray/relay-connector/vault` DESIGNATION_DOMAIN). */
const DESIGNATION_DOMAIN = "gray-relay-designation/v1";
/** S51: `<registry host[:port]>/<repository>@sha256:<64 hex>` (@gray/lane-verify `STACK_RELAY_IMAGE_PATTERN`). */
const RELAY_IMAGE = /^((?:[a-z0-9][a-z0-9-]*\.)+[a-z0-9-]*[a-z0-9](?::[0-9]{1,5})?|[a-z0-9][a-z0-9.-]*:[0-9]{1,5}|localhost)\/([a-z0-9][a-z0-9._/-]*)@sha256:([0-9a-f]{64})$/;

/**
 * D133: Docker's restart backoff (moby v26.1.5 restartmanager/restartmanager.go:13-15,66-79), which
 * `superviseWorkerd` applies to workerd inside this container instead of letting Docker restart the
 * container: 100 ms before the first restart, doubled after each exit up to 60 s, and back to 100 ms
 * after a run of 10 s or more.
 */
export const RESTART_BACKOFF_FIRST_MS = 100;
export const RESTART_BACKOFF_MAX_MS = 60_000;
export const RESTART_BACKOFF_RESET_MS = 10_000;
/**
 * D133: the supervisor gives up after this many workerd exits within GIVE_UP_WINDOW_MS: the tenth exit
 * is where Docker's backoff above stops doubling (100 ms x 2^9 = 51.2 s; the next is capped at 60 s), so
 * restarting in place is no longer recovering anything.
 */
export const GIVE_UP_EXITS = 10;
/**
 * D133: and never sooner than this after this boot's certificate order. A container start orders one
 * certificate per CA tried, so a lane whose workerd keeps failing orders at most twice an hour: Google
 * Trust Services allows 100 new orders per hour per Google Cloud project, shared by every lane in the
 * project (docs.cloud.google.com/certificate-manager/docs/quotas), so 50 lanes can loop at once.
 */
export const GIVE_UP_WINDOW_MS = 30 * 60_000;
/**
 * D133: how long after its start a failed gray-acme run (exit 1, or a signal) holds the container before
 * it exits; a refused configuration (exit 2) contacted no CA and does not wait. One retry per 5 minutes
 * is at most 12 orders an hour per CA; the relay-stack isolation check's 10-minute wait covers this hold
 * and a second run (compose.stack.yaml).
 */
export const ISSUE_FAILURE_HOLD_MS = 5 * 60_000;
/** Defect #9: supervisor liveness socket name on the lane-only tmpfs (/run/lane/liveness.sock). */
export const LIVENESS_SOCKET_NAME = "liveness.sock";
/**
 * Defect #9: supervisor liveness watchdog defaults.
 *
 * The watchdog probes `GET /livez` on the local plain-HTTP Unix socket (`liveness` entrypoint on the
 * same `lane` V8 isolate; answers immediately before `boot()` with zero I/O). The default per-step
 * policy CPU cap in `deploy/tee/compose.yaml` is `LANE_POLICY_STEP_MS: "1500"` (1.5 s); 60 s
 * continuous unresponsiveness leaves 40x margin over a single policy step while recovering a wedged
 * isolate in ~1 minute instead of stalling indefinitely.
 */
export const WORKERD_LIVENESS_INTERVAL_MS = 10_000;
export const WORKERD_LIVENESS_TIMEOUT_MS = 5_000;
export const WORKERD_LIVENESS_UNRESPONSIVE_MS = 60_000;
export const WORKERD_LIVENESS_KILL_GRACE_MS = 2_000;
/** External SIGTERM/SIGINT escalation to SIGKILL if a wedged workerd ignores SIGTERM. */
export const WORKERD_STOP_KILL_GRACE_MS = 8_000;
/** Internal stdout progress marker consumed by `passWorkerdOutput` (never forwarded to container logs). */
export const LANE_PROGRESS_LINE_PREFIX = "__lane_progress__ ";
const LANE_PROGRESS_LINE_PATTERN = /^__lane_progress__ \d+$/;
/** Minimum remaining validity on this boot's ACME certificate to reuse it in-place across give-up restarts (D133). */
export const CERT_REUSE_MIN_REMAINING_MS = 24 * 60 * 60 * 1_000;

/** A boot failure: the CLI wrapper prints `lane: <message>` and exits 1 (tests run this in-process). */
class LaneError extends Error {}

function fail(message) {
  throw new LaneError(message);
}

function buildEnv(path) {
  const values = {};
  if (!existsSync(path)) return values;
  for (const line of readFileSync(path, "utf8").split("\n")) {
    if (line === "" || line.startsWith("#")) continue;
    const at = line.indexOf("=");
    if (at <= 0) continue;
    values[line.slice(0, at)] = line.slice(at + 1);
  }
  return values;
}

function fromEnvironment(env, name, fallback) {
  const value = env[name];
  if (value === undefined || value === "") {
    if (fallback === undefined) fail(`${name} is not set`);
    return fallback;
  }
  return value;
}

/** The SPKI digest of the leaf certificate: SHA-256 over the DER of its SubjectPublicKeyInfo (§3.1). */
function spkiSha256(certificatePemPath) {
  const pem = readFileSync(certificatePemPath, "utf8");
  const certificate = new X509Certificate(pem);
  const spki = certificate.publicKey.export({ type: "spki", format: "der" });
  return createHash("sha256").update(spki).digest("hex");
}

/**
 * The guest agent's v1 Info answer and its app id (D47). The guest agent serves the internal surface
 * on its Unix socket with `/v1` mounted (dstack v0.6.1 guest-agent/src/server.rs, mount_internal),
 * and `InfoResponse.app_id` is a 20-byte value encoded as lower-case hex (prpc's serde helper;
 * dstack v0.6.1 vmm/src/app/mr_config.rs:146-155 requires 20 bytes). This is the same socket the
 * lane's Worker uses for `POST /v1/Attest`.
 *
 * `path` is `/v1/Info` for the app id. A relay-stack boot also reads the v0 `/Info` (S52): dstack v0.6.1's v1
 * `InfoResponse` carries no `tcb_info` and no event log by design (guest-agent/rpc/proto/agent_rpc_v1.proto,
 * "Identity"), while the frozen v0 `AppInfo.tcb_info` on the internal socket still holds the event log
 * (guest-agent/src/rpc_service.rs `get_info`: hidden only on the external listener).
 */
function guestInfo(socketPath, timeoutMs, path = "/v1/Info") {
  return new Promise((resolve, reject) => {
    const body = "{}";
    const request = httpRequest({
      socketPath,
      path,
      method: "POST",
      headers: { host: "localhost", "content-type": "application/json", "content-length": Buffer.byteLength(body) },
      timeout: timeoutMs,
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        if (response.statusCode !== 200) {
          reject(new Error(`POST ${path} answered ${response.statusCode}: ${text.slice(0, 200)}`));
          return;
        }
        let value;
        try {
          value = JSON.parse(text);
        } catch {
          reject(new Error(`POST ${path} did not answer JSON: ${text.slice(0, 200)}`));
          return;
        }
        const appId = value !== null && typeof value === "object" ? value.app_id : undefined;
        if (typeof appId !== "string" || !/^[0-9a-f]{40}$/.test(appId)) {
          reject(new Error(`POST ${path} returned no 20-byte lower-case hex app_id`));
          return;
        }
        resolve({ appId, info: value });
      });
      response.on("error", reject);
    });
    request.on("timeout", () => request.destroy(new Error(`POST ${path} on unix:${socketPath} timed out after ${timeoutMs} ms`)));
    request.on("error", reject);
    request.end(body);
  });
}

/**
 * One S52 payload: the hex of a UTF-8 JSON object with exactly `members`, every one a string. Pre-launch
 * writes it with `jq -cS` (compact, keys sorted), and only that form is read: the text must be what
 * JSON.stringify writes for its parsed object with sorted keys, so a duplicate key, extra whitespace or
 * another order is refused rather than read the way JSON.parse happens to read it. Null otherwise.
 */
function stackPayload(hex, members) {
  if (typeof hex !== "string" || !/^([0-9a-f]{2})*$/.test(hex)) return null;
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.from(hex, "hex"));
  } catch {
    return null;
  }
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    return null;
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) return null;
  const keys = Object.keys(value).sort();
  if (keys.join(",") !== [...members].sort().join(",")) return null;
  if (keys.some((key) => typeof value[key] !== "string")) return null;
  if (JSON.stringify(Object.fromEntries(keys.map((key) => [key, value[key]]))) !== text) return null;
  return value;
}

/**
 * P2d: a phase-2 `gray-relay-image` payload (docs/design/relay-no-always-on-host.md §3.5), or null. Pre-launch writes it with
 * `jq -cSj` from the boot box's designation: `{image, image_sig, issued_ms, previous, relay_id, seq}` (strings, two safe
 * integers, `previous` a string or null), or for the empty slot `{image: null, relay_id, seq: 0}`. As `stackPayload`, only
 * the form JSON.stringify writes for the parsed object with sorted keys is read.
 */
function stackImagePayloadV2(hex) {
  if (typeof hex !== "string" || !/^([0-9a-f]{2})*$/.test(hex)) return null;
  let text;
  let value;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.from(hex, "hex"));
    value = JSON.parse(text);
  } catch {
    return null;
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) return null;
  const keys = Object.keys(value).sort();
  if (JSON.stringify(Object.fromEntries(keys.map((key) => [key, value[key]]))) !== text) return null;
  const relayId = value.relay_id;
  if (typeof relayId !== "string" || !RELAY_ID.test(relayId)) return null;
  if (keys.join(",") === "image,relay_id,seq") {
    return value.image === null && value.seq === 0 ? { relayId, image: null, seq: 0 } : null;
  }
  if (keys.join(",") !== "image,image_sig,issued_ms,previous,relay_id,seq") return null;
  const { image, image_sig: imageSig, issued_ms: issuedMs, previous, seq } = value;
  const isImage = (text) => typeof text === "string" && text.length <= 512 && RELAY_IMAGE.test(text);
  if (!isImage(image) || !(previous === null || isImage(previous)) || typeof imageSig !== "string" || !/^[0-9a-f]{128}$/.test(imageSig)) return null;
  if (!Number.isSafeInteger(seq) || seq < 1 || !Number.isSafeInteger(issuedMs) || issuedMs < 0) return null;
  return { relayId, image, imageSig, issuedMs, previous, seq };
}

/** P2d: the designation's signed bytes, `gray-relay-designation/v1\n` ‖ JCS (sorted keys; checked strings, safe integers, null). */
function designationMessage(claim) {
  const jcs = JSON.stringify({ image: claim.image, issued_ms: claim.issuedMs, previous: claim.previous, relay_id: claim.relayId, seq: claim.seq });
  return Buffer.from(`${DESIGNATION_DOMAIN}\n${jcs}`, "utf8");
}

/** An https origin written as its own origin (@gray/lane-verify `isStackTokenUrl`). */
function isTokenUrl(text) {
  if (!URL.canParse(text)) return false;
  const url = new URL(text);
  return url.protocol === "https:" && url.origin === text;
}

/**
 * S52: the identity and the relay image this boot measured, from the guest agent's v0 Info answer (its
 * `tcb_info` is JSON text whose `event_log` holds the RTMR3 events). After the one runtime `system-ready`
 * there must be exactly `gray-stack-identity`, `gray-relay-image`, `gray-prelaunch-sealed`, each payload in
 * its S52 form, the two relay ids equal, and `image_sig` the identity key's Ed25519 signature over
 * `gray-relay-image/v1\n<nonce>\n<image>`. The guest agent is this CVM's own, so its log is read as it
 * is; a party that relies on the image checks the quote (gray-lane-verify, gray-relay's intake). Every
 * refusal names the rule, never a value from the log.
 *
 * P2d: a phase-2 app (`phase2`, its measured compose names LANE_KMS_URL) has the v2 image event instead, and only it:
 * the designation and its signature (`image_sig` over `gray-relay-designation/v1\n` ‖ the designation's JCS, with the
 * identity's key), or the empty slot (`image: null`, `seq: 0`), which answers `image: null`. A v1 event in a phase-2 app,
 * or a v2 event in a phase-1 app, is refused: pre-launch picks the path by the same compose literal.
 */
function stackBoot(info, phase2 = false) {
  const tcbText = info !== null && typeof info === "object" ? info.tcb_info : undefined;
  if (typeof tcbText !== "string" || tcbText === "") fail("the guest agent's Info answer carries no tcb_info: a relay-stack boot reads its relay image from the event log (S52)");
  let tcb;
  try {
    tcb = JSON.parse(tcbText);
  } catch {
    fail("the guest agent's tcb_info is not JSON");
  }
  let events = tcb !== null && typeof tcb === "object" ? tcb.event_log : undefined;
  if (typeof events === "string") {
    try {
      events = JSON.parse(events);
    } catch {
      fail("the guest agent's event log is not JSON");
    }
  }
  if (!Array.isArray(events) || !events.every((event) => event !== null && typeof event === "object" && !Array.isArray(event))) fail("the guest agent's event log is not an array of events");
  const runtime = (event) => event.imr === 3 && event.event_type === RUNTIME_EVENT_TYPE;
  const ready = events.filter((event) => runtime(event) && event.event === "system-ready");
  if (ready.length !== 1) fail("the event log has no single system-ready event");
  const after = events.slice(events.indexOf(ready[0]) + 1);
  if (after.length !== STACK_BOOT_EVENTS.length || !after.every((event, index) => runtime(event) && event.event === STACK_BOOT_EVENTS[index])) {
    fail(`the runtime events after system-ready are not ${STACK_BOOT_EVENTS.join(", ")}: pre-launch did not measure this boot's relay identity and image (S52)`);
  }
  // docs/design/relay-outbound-only.md §3.9: this image's pre-launch measures no TLS name (stack release B). An identity
  // with `tls_domain` comes from an earlier release's pre-launch, which never runs beside this image: refused.
  const identity = stackPayload(after[0].event_payload, ["public_key", "relay_id", "token_url"]);
  if (identity === null || !RELAY_ID.test(identity.relay_id) || !/^[0-9a-f]{64}$/.test(identity.public_key) || !isTokenUrl(identity.token_url)) {
    fail("the gray-stack-identity payload is not {public_key, relay_id, token_url} in their forms (S52, relay-outbound-only §3.9)");
  }
  const sealed = after[2].event_payload;
  if (typeof sealed !== "string" || sealed !== Buffer.from(SEALED_PAYLOAD, "utf8").toString("hex")) fail(`the gray-prelaunch-sealed payload is not ${SEALED_PAYLOAD}`);
  // Node's own Ed25519 (the raw key as a JWK): nothing here builds a DER key by hand.
  const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: Buffer.from(identity.public_key, "hex").toString("base64url") }, format: "jwk" });
  if (phase2) {
    const claim = stackImagePayloadV2(after[1].event_payload);
    if (claim === null) {
      fail("the gray-relay-image payload is not v2's {image, image_sig, issued_ms, previous, relay_id, seq} or the empty slot's {image: null, relay_id, seq: 0} in their forms (P2d)");
    }
    if (claim.relayId !== identity.relay_id) fail("the gray-relay-image event names another relay than gray-stack-identity (S52)");
    if (claim.image !== null && !verifySignature(null, designationMessage(claim), key, Buffer.from(claim.imageSig, "hex"))) {
      fail("the gray-relay-image designation's signature does not verify with the gray-stack-identity key (P2d)");
    }
    return { relayId: identity.relay_id, image: claim.image, publicKey: identity.public_key, seq: claim.seq, previous: claim.image === null ? null : claim.previous };
  }
  const image = stackPayload(after[1].event_payload, ["image", "image_sig", "nonce", "relay_id"]);
  if (image === null || image.image.length > 512 || !RELAY_IMAGE.test(image.image) || !/^[0-9a-f]{128}$/.test(image.image_sig)
    || !/^([0-9a-f]{2}){16,64}$/.test(image.nonce) || !RELAY_ID.test(image.relay_id)) {
    fail("the gray-relay-image payload is not {image, image_sig, nonce, relay_id} in their forms (S52)");
  }
  if (image.relay_id !== identity.relay_id) fail("the gray-relay-image event names another relay than gray-stack-identity (S52)");
  const message = Buffer.from(`gray-relay-image/v1\n${image.nonce}\n${image.image}`, "utf8");
  if (!verifySignature(null, message, key, Buffer.from(image.image_sig, "hex"))) {
    fail("the gray-relay-image signature does not verify with the gray-stack-identity key (S52)");
  }
  return { relayId: identity.relay_id, image: image.image, publicKey: identity.public_key };
}

/** The external service's address and certificate host from the bridge URL (https, no path). */
function bridgeOf(urlText) {
  let url;
  try {
    url = new URL(urlText);
  } catch {
    fail("LANE_BRIDGE_URL is not a URL");
  }
  if (url.protocol !== "https:") fail("LANE_BRIDGE_URL must be https");
  if (url.username !== "" || url.password !== "" || url.pathname !== "/" || url.search !== "" || url.hash !== "") {
    fail("LANE_BRIDGE_URL must be an https origin with no user, path, query or fragment");
  }
  if (url.hostname === "") fail("LANE_BRIDGE_URL names no host");
  const certificateHost = url.hostname.replace(/^\[|\]$/g, "");
  const port = url.port === "" ? "443" : url.port;
  const address = url.hostname.startsWith("[") ? `${url.hostname}:${port}` : `${url.hostname}:${port}`;
  return { address, certificateHost };
}

/**
 * S2/S3: one IPv4 address (Node's `isIPv4`) and a port, never a wildcard: `*` or 0.0.0.0 would also
 * listen on lane's other networks.
 */
function ipv4Port(name, value) {
  const at = value.lastIndexOf(":");
  const host = value.slice(0, at);
  const port = value.slice(at + 1);
  if (at < 0 || !isIPv4(host) || host === "0.0.0.0" || !/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535) {
    fail(`${name} is an IPv4 address and port, not a wildcard`);
  }
  return value;
}

/**
 * The relay-stack layout (docs/confidential-lane-supply-implementation.md S2, S23, S28), or null for the
 * default layout. compose.stack.yaml sets three literals on lane: the relay id (x-gray-relay's), the
 * address the relay config is served on (lane's relay_in address, 8081) and the relay container's
 * address (relay_in, 3000). All three or none: one without the others would leave the relay without
 * its config or the entry without its relay. It also sets the stack's tunable LANE_STACK_POLL_MS
 * (@gray/config), passed to workerd as it is, like the gateway vars below: an empty binding is unset,
 * and the gateway's config refuses a value outside the row's bounds at boot.
 */
function stackLayout(env) {
  const set = STACK_NAMES.filter((name) => env[name] !== undefined && env[name] !== "");
  const pollMs = env.LANE_STACK_POLL_MS ?? "";
  if (set.length === 0) {
    if (pollMs !== "") fail("LANE_STACK_POLL_MS is set without the relay-stack layout's LANE_STACK_RELAY_ID, LANE_STACK_CONFIG_LISTEN and LANE_STACK_RELAY_ADDRESS");
    return null;
  }
  if (set.length !== STACK_NAMES.length) fail(`the relay-stack layout sets ${STACK_NAMES.join(", ")} together; this boot has only ${set.join(", ")}`);
  if (!RELAY_ID.test(env.LANE_STACK_RELAY_ID)) fail("LANE_STACK_RELAY_ID is 1-128 characters of A-Z a-z 0-9 _ . : -");
  if (!/^([1-9][0-9]*)?$/.test(pollMs)) fail("LANE_STACK_POLL_MS is a whole number of milliseconds");
  return {
    relayId: env.LANE_STACK_RELAY_ID,
    pollMs,
    configListen: ipv4Port("LANE_STACK_CONFIG_LISTEN", env.LANE_STACK_CONFIG_LISTEN),
    relayAddress: ipv4Port("LANE_STACK_RELAY_ADDRESS", env.LANE_STACK_RELAY_ADDRESS),
  };
}

/**
 * The three template fragments of the stack layout; all empty in the default layout, so its rendered
 * config is byte for byte the template's own text with the other values in place. Exported for the
 * host e2e's own renderers (deploy/tee/e2e/lane-e2e.mjs, and the relay-stack harness
 * deploy/tee/e2e/stack-e2e.mjs, which renders the stack layout with a plain-HTTP fake bridge), so no
 * renderer can drift from these fragments.
 */
export function stackFragments(stack) {
  if (stack === null) return { STACK_SERVICES: "", STACK_BINDINGS: "", STACK_SOCKETS: "" };
  // The fragments carry their own comments, so the template's text (and the default layout's rendered
  // config) has nothing of the stack layout but the three placeholders.
  const services = [
    "",
    "",
    "    # S23 (relay-stack layout): the relay's container on relay_in, plain HTTP (the network is internal",
    "    # and the container has no TLS). Bound as RELAY; the entry's stack request path calls it.",
    '    ( name = "relay",',
    "      external = (",
    `        address = "${stack.relayAddress}",`,
    "        http = ()",
    "      )",
    "    ),",
  ];
  const bindings = [
    "",
    "          # S23/S28: the relay's container, the relay this VM serves (its measured identity's relay_id, S54), and",
    "          # the stack's bridge poll interval (@gray/config LANE_STACK_POLL_MS; empty is its default).",
    '          ( name = "RELAY", service = "relay" ),',
    `          ( name = "LANE_STACK_RELAY_ID", text = "${stack.relayId}" ),`,
    `          ( name = "LANE_STACK_POLL_MS", text = "${stack.pollMs ?? ""}" ),`,
    "          # S52/S55: the image the relay chose for this boot, as pre-launch measured it (gray-relay-image).",
    `          ( name = "LANE_STACK_RELAY_IMAGE", text = "${stack.relayImage ?? ""}" ),`,
    // P2d: a phase-2 boot with no boot box to open runs the empty slot (gray-relay-image v2 with `image: null`); the
    // Worker then starts without a relay image. Rendered only then, so every other boot's config is as before.
    ...(stack.emptySlot === true
      ? ["          # P2d: no relay image this boot (gray-relay-image v2 `image: null`): the relay's slot runs gray-idle.", '          ( name = "LANE_STACK_EMPTY_SLOT", text = "1" ),']
      : []),
    // P7: the image the measured designation replaced (gray-relay-image v2 `previous`), when it names one; rendered only
    // then, so every other boot's config is as before.
    ...(typeof stack.relayPrevious === "string" && stack.relayPrevious !== stack.relayImage
      ? ["          # P7: the image the relay's designation replaced; the vault seals each version for it too (rollback).", `          ( name = "LANE_STACK_RELAY_PREVIOUS", text = "${stack.relayPrevious}" ),`]
      : []),
    "          # docs/design/relay-debug-sharing.md: the relay key the boot measured (gray-stack-identity), which gray-relay's",
    "          # debug fetch is checked against: never a key Gray's snapshot serves.",
    `          ( name = "LANE_STACK_RELAY_KEY", text = "${stack.relayKey ?? ""}" ),`,
  ];
  const sockets = [
    ",",
    "    # S28: the relay config listener, plain HTTP on lane's relay_in address only, bound to the",
    "    # `relayConfig` entrypoint (GET /v1/relay/config and .../version, 404 for every other path); the",
    "    # 443 socket's default entrypoint is not reachable from it.",
    '    ( name = "relay-config",',
    `      address = "${stack.configListen}",`,
    "      http = (),",
    '      service = ( name = "lane", entrypoint = "relayConfig" )',
    "    )",
  ];
  return { STACK_SERVICES: services.join("\n"), STACK_BINDINGS: bindings.join("\n"), STACK_SOCKETS: sockets.join("\n") };
}

/**
 * Routing PR 9's settings (docs/confidential-lane-stack-routing.md sections 4.3–4.6), or null when the compose sets
 * none: the release-list public keys (both or neither, 64 lower-case hex, two different keys: D134), LANE_PEERS
 * (`true`, `false` or unset; `true` needs both keys) and the entry's PEER_* tunables (whole milliseconds). The
 * relay-stack layout may carry the keys (its backend mode) but neither LANE_PEERS nor a PEER_* setting: a stack VM is
 * never an entry. app-compose.mjs's gate holds the measured compose to the same rules; this is the boot's own check.
 */
export function peerLayout(env, stack) {
  const flag = env.LANE_PEERS ?? "";
  if (!["", "true", "false"].includes(flag)) fail("LANE_PEERS is true or false");
  const [release, freshness] = RELEASE_KEY_NAMES.map((name) => env[name] ?? "");
  const tunnelTicketPublicKey = env.LANE_TUNNEL_TICKET_PUBLIC_KEY ?? "";
  const tunables = PEER_TUNABLE_NAMES.filter((name) => (env[name] ?? "") !== "");
  if (stack !== null && flag !== "") fail("LANE_PEERS is set in the relay-stack layout: a relay stack VM is never an entry");
  if (stack !== null && tunnelTicketPublicKey !== "") fail("LANE_TUNNEL_TICKET_PUBLIC_KEY is an entry's setting, never set in the relay-stack layout");
  const privatePools = env.LANE_PRIVATE_POOLS ?? "";
  if (stack !== null && privatePools !== "") fail("LANE_PRIVATE_POOLS is an entry's setting, never set in the relay-stack layout");
  if (!["", "on", "off"].includes(privatePools)) fail("LANE_PRIVATE_POOLS is on or off");
  const routingCongestionMode = env.ROUTING_CONGESTION_MODE ?? "";
  if (stack !== null && routingCongestionMode !== "") fail("ROUTING_CONGESTION_MODE is an entry's setting, never set in the relay-stack layout");
  if (!["", "off", "redraw_only", "all"].includes(routingCongestionMode)) fail("ROUTING_CONGESTION_MODE is off, redraw_only, or all");
  const videoV25Wire = env.LANE_VIDEO_V25_WIRE ?? "";
  if (stack !== null && videoV25Wire !== "") fail("LANE_VIDEO_V25_WIRE is an entry's setting, never set in the relay-stack layout");
  if (!["", "off", "on", "input_terms"].includes(videoV25Wire)) fail("LANE_VIDEO_V25_WIRE is off, on or input_terms");
  const fidesUpstreams = env.LANE_FIDES_UPSTREAMS ?? "";
  if (stack !== null && fidesUpstreams !== "") fail("LANE_FIDES_UPSTREAMS is an entry's setting, never set in the relay-stack layout");
  if (!["", "off", "on", "served"].includes(fidesUpstreams)) fail("LANE_FIDES_UPSTREAMS is off, on or served");
  if (stack !== null && tunables.length > 0) fail(`${tunables.join(", ")} ${tunables.length === 1 ? "is an entry's setting" : "are an entry's settings"}, never set in the relay-stack layout`);
  if (release !== "" || freshness !== "") {
    if (!RELEASE_KEY.test(release) || !RELEASE_KEY.test(freshness)) fail(`${RELEASE_KEY_NAMES.join(" and ")} are both set, each 64 lower-case hex (the environment's release and freshness public keys)`);
    if (release === freshness) fail("LANE_RELEASE_FRESHNESS_PUBLIC_KEY is LANE_RELEASE_PUBLIC_KEY; the freshness key is a key of its own (D134)");
  }
  if (tunnelTicketPublicKey !== "") {
    if (!RELEASE_KEY.test(tunnelTicketPublicKey)) fail("LANE_TUNNEL_TICKET_PUBLIC_KEY is 64 lower-case hex (dedicated Ed25519 tunnel ticket public key)");
    if (tunnelTicketPublicKey === release || tunnelTicketPublicKey === freshness) fail("LANE_TUNNEL_TICKET_PUBLIC_KEY must be a dedicated key distinct from the release and freshness keys");
  }
  if (flag === "true" && release === "") fail(`LANE_PEERS is true without ${RELEASE_KEY_NAMES.join(" and ")}: an entry verifies the stack list with them`);
  for (const name of tunables) if (!/^[1-9][0-9]*$/.test(env[name])) fail(`${name} is a whole number of milliseconds`);
  if (flag === "" && release === "" && tunnelTicketPublicKey === "" && privatePools === "" && routingCongestionMode === "" && videoV25Wire === "" && fidesUpstreams === "" && tunables.length === 0) return null;
  return {
    peers: flag,
    releasePublicKey: release,
    releaseFreshnessPublicKey: freshness,
    ...(tunnelTicketPublicKey === "" ? {} : { tunnelTicketPublicKey }),
    ...(privatePools === "" ? {} : { privatePools }),
    ...(routingCongestionMode === "" ? {} : { routingCongestionMode }),
    ...(videoV25Wire === "" ? {} : { videoV25Wire }),
    ...(fidesUpstreams === "" ? {} : { fidesUpstreams }),
    tunables: Object.fromEntries(tunables.map((name) => [name, env[name]])),
  };
}

/**
 * The template fragment of routing PR 9's bindings: empty when the compose sets none of them (null), so a boot without
 * them renders the template's own text. Exported for the host e2e's renderers, as `stackFragments` is.
 */
export function peerFragments(peers) {
  if (peers === null) return { PEER_BINDINGS: "" };
  const lines = [
    "",
    "",
    "          # Routing PR 9: the environment's release-list public keys (an entry verifies the stack list, a stack VM",
    "          # the default list), whether this default-layout lane is an entry, and the entry's PEER_* tunables",
    "          # (@gray/config; an unset one is the row's default).",
  ];
  const text = (name, value) => `          ( name = "${name}", text = "${value}" ),`;
  if (peers.peers !== "") lines.push(text("LANE_PEERS", peers.peers));
  if (peers.releasePublicKey !== "") lines.push(text("LANE_RELEASE_PUBLIC_KEY", peers.releasePublicKey), text("LANE_RELEASE_FRESHNESS_PUBLIC_KEY", peers.releaseFreshnessPublicKey));
  if (typeof peers.tunnelTicketPublicKey === "string" && peers.tunnelTicketPublicKey !== "") lines.push(text("LANE_TUNNEL_TICKET_PUBLIC_KEY", peers.tunnelTicketPublicKey));
  if (typeof peers.privatePools === "string" && peers.privatePools !== "") lines.push(text("LANE_PRIVATE_POOLS", peers.privatePools));
  if (typeof peers.routingCongestionMode === "string" && peers.routingCongestionMode !== "") lines.push(text("ROUTING_CONGESTION_MODE", peers.routingCongestionMode));
  if (typeof peers.videoV25Wire === "string" && peers.videoV25Wire !== "") lines.push(text("LANE_VIDEO_V25_WIRE", peers.videoV25Wire));
  if (typeof peers.fidesUpstreams === "string" && peers.fidesUpstreams !== "") lines.push(text("LANE_FIDES_UPSTREAMS", peers.fidesUpstreams));
  for (const [name, value] of Object.entries(peers.tunables)) lines.push(text(name, value));
  return { PEER_BINDINGS: lines.join("\n") };
}

/**
 * docs/design/one-address.md: the entry's forward to the API Worker, or null when the compose sets neither of its
 * literals. `API_ORIGIN` (app-compose.mjs `--api-origin`) is an https origin written as one, where the entry forwards
 * the paths that carry no model content (the key's status and the setup routes) and no other; the entrypoint renders it
 * as the `api` external service (HTTPS verified against the browser roots for its host, as the bridge is) and the API
 * binding. `LANE_API_FORWARD_PUBLIC_KEY`
 * (`--api-forward-public-key`) is `<key id>:<64 lowercase hex>`, the key of the API Worker's forward mark. Neither is
 * set in the relay-stack layout: only the entry forwards to and from the API Worker. app-compose.mjs's gate holds the
 * measured compose to the same rules; this is the boot's own check.
 */
export function apiForwardLayout(env, stack) {
  const origin = env.API_ORIGIN ?? "";
  const key = env.LANE_API_FORWARD_PUBLIC_KEY ?? "";
  if (origin === "" && key === "") return null;
  if (stack !== null) fail("API_ORIGIN and LANE_API_FORWARD_PUBLIC_KEY are an entry's settings, never set in the relay-stack layout");
  let address = null;
  let certificateHost = null;
  if (origin !== "") {
    let url;
    try {
      url = new URL(origin);
    } catch {
      fail("API_ORIGIN is not a URL");
    }
    if (url.protocol !== "https:" || url.origin !== origin) fail("API_ORIGIN is an https origin written as scheme://host[:port]");
    if (url.hostname.endsWith(".invalid") || !SAFE.test(origin)) fail("API_ORIGIN names a host this entry can dial");
    certificateHost = url.hostname.replace(/^\[|\]$/g, "");
    address = `${url.hostname}:${url.port === "" ? "443" : url.port}`;
  }
  if (key !== "" && !/^[A-Za-z0-9._-]{1,64}:[0-9a-f]{64}$/.test(key)) fail("LANE_API_FORWARD_PUBLIC_KEY is one <key id>:<64 lowercase hex> (the API Worker's forward key)");
  return { origin, key, address, certificateHost };
}

/**
 * The template fragments of the entry's forward to the API Worker: the `api` external service and the bindings, empty
 * when the compose sets neither literal (null), so such a boot renders the template's own text. Exported for the host
 * e2e's renderers, as `stackFragments` is.
 */
export function apiForwardFragments(api) {
  if (api === null) return { API_BINDINGS: "", API_SERVICES: "" };
  const lines = [
    "",
    "",
    "          # docs/design/one-address.md: the API Worker the entry forwards every path it does not serve to, and the key",
    "          # of the API Worker's forward mark (both literals of the measured compose).",
  ];
  if (api.origin !== "") lines.push('          ( name = "API", service = "api" ),', `          ( name = "API_ORIGIN", text = "${api.origin}" ),`);
  if (api.key !== "") lines.push(`          ( name = "LANE_API_FORWARD_PUBLIC_KEY", text = "${api.key}" ),`);
  if (api.origin === "") return { API_BINDINGS: lines.join("\n"), API_SERVICES: "" };
  const services = [
    "    # docs/design/one-address.md: the API Worker. TLS is verified against the browser roots and the certificate must",
    "    # authenticate the API's host, as the bridge's; only the paths the entry forwards reach it.",
    '    ( name = "api",',
    "      external = (",
    `        address = "${api.address}",`,
    "        https = (",
    "          options = (),",
    "          tlsOptions = (",
    "            trustBrowserCas = true",
    "          ),",
    `          certificateHost = "${api.certificateHost}"`,
    "        )",
    "      )",
    "    ),",
  ];
  // The template's placeholder starts the guest agent's comment line: the service and a blank line go before it, and a
  // boot without API_ORIGIN renders the template's own text.
  return { API_BINDINGS: lines.join("\n"), API_SERVICES: `${services.join("\n")}\n\n` };
}

/** How many entries one machine holds at most. */
export const ENTRY_SETS_MAX = 3;

/**
 * Which of a machine's entries this is, or null on a machine with one. All three settings are literals of the measured
 * compose, the same in each of the machine's entries but for the offset: LANE_ENTRY_SETS, how many entries a machine
 * holds; LANE_REPLICA_STRIDE, how many machines there are; LANE_REPLICA_OFFSET, this entry's place times the stride. The
 * machine's own number (LANE_REPLICA, from the encrypted env) is at most the stride, so no two entries of any two machines
 * are the same replica. `index` is this entry's.
 */
export function entrySet(env, stack) {
  const sets = env.LANE_ENTRY_SETS ?? "";
  const stride = env.LANE_REPLICA_STRIDE ?? "";
  const offset = env.LANE_REPLICA_OFFSET ?? "";
  if (sets === "" && stride === "" && offset === "") return null;
  if (stack !== null) fail("LANE_ENTRY_SETS, LANE_REPLICA_STRIDE and LANE_REPLICA_OFFSET are an entry's settings, never set in the relay-stack layout");
  if (sets === "" || stride === "" || offset === "") fail("LANE_ENTRY_SETS, LANE_REPLICA_STRIDE and LANE_REPLICA_OFFSET are set together or not at all");
  if (!/^[1-9]$/.test(sets) || Number(sets) < 2 || Number(sets) > ENTRY_SETS_MAX) fail(`LANE_ENTRY_SETS is the entries of one machine, 2 to ${ENTRY_SETS_MAX}`);
  if (!/^[1-9]$/.test(stride)) fail("LANE_REPLICA_STRIDE is the number of machines, 1 to 9");
  if (!/^(0|[1-9][0-9]?)$/.test(offset) || Number(offset) % Number(stride) !== 0 || Number(offset) >= Number(sets) * Number(stride)) {
    fail("LANE_REPLICA_OFFSET is this entry's place on its machine (from 0) times LANE_REPLICA_STRIDE");
  }
  const machine = env.LANE_REPLICA ?? "";
  if (!/^[1-9]$/.test(machine) || Number(machine) > Number(stride)) fail("LANE_REPLICA is this machine's number, from 1 to LANE_REPLICA_STRIDE, on a machine with several entries");
  return { sets: Number(sets), index: Number(machine) + Number(offset) };
}

/**
 * docs/design/entry-replicas.md ER2, EI3, EI4: this boot's replica name, or null for a single entry. The pattern
 * (TLS_REPLICA_DOMAIN_PATTERN) is a literal of the measured compose and holds `{n}` exactly once; the index
 * (LANE_REPLICA) is the instance's own, from the encrypted env, a whole number from 1 to REPLICA_MAX. No index is a
 * single entry, whether or not the compose carries a pattern. An index needs the pattern and the shared name
 * (TLS_DOMAIN) it stands beside, and renders a DNS name that is not the shared name. The relay-stack layout carries
 * neither: a stack VM is never an entry and has no public name. app-compose.mjs's gate holds the measured compose to
 * the same pattern rules; this is the boot's own check.
 *
 * On a machine with several entries the instance's index is the machine's, and each entry adds its own measured offset
 * (`entrySet`): machine 1 of two with two entries holds replicas 1 and 3, machine 2 holds 2 and 4.
 */
export function replicaLayout(env, stack) {
  const pattern = env.TLS_REPLICA_DOMAIN_PATTERN ?? "";
  const set = entrySet(env, stack);
  const index = set === null ? (env.LANE_REPLICA ?? "") : String(set.index);
  if (stack !== null && (pattern !== "" || index !== "")) {
    fail("TLS_REPLICA_DOMAIN_PATTERN and LANE_REPLICA are an entry's settings, never set in the relay-stack layout: a stack VM has no public name (relay-outbound-only §3.9)");
  }
  if (pattern !== "" && pattern.split(REPLICA_PLACEHOLDER).length !== 2) fail(`TLS_REPLICA_DOMAIN_PATTERN holds ${REPLICA_PLACEHOLDER} exactly once, where a replica's index goes`);
  if (index === "") return null;
  if (pattern === "") fail("LANE_REPLICA is set without TLS_REPLICA_DOMAIN_PATTERN: a replica's index needs the measured name pattern it renders");
  if (!/^[1-9][0-9]?$/.test(index) || Number(index) > REPLICA_MAX) fail(`LANE_REPLICA is a replica's index, a whole number from 1 to ${REPLICA_MAX}`);
  const shared = env.TLS_DOMAIN ?? "";
  if (shared === "") fail("LANE_REPLICA is set without TLS_DOMAIN: a replica's name stands beside the shared name");
  const domain = pattern.replace(REPLICA_PLACEHOLDER, index);
  if (!DNS_NAME.test(domain)) fail("TLS_REPLICA_DOMAIN_PATTERN does not render a lower-case DNS name for this replica's index");
  if (domain === shared) fail("TLS_REPLICA_DOMAIN_PATTERN renders TLS_DOMAIN for this replica's index: a replica's name is a name of its own");
  return set === null ? { index, domain } : { index, domain, sets: set.sets };
}

/**
 * The template fragments of an entry replica: its bindings and (ER9 as revised) the stop socket's external service; empty
 * without one (null), so a single entry renders the template's own text. Exported for the host e2e's renderers, as `stackFragments` is.
 */
export function replicaFragments(replica, stopSocket = null) {
  if (replica === null) return { REPLICA_BINDINGS: "", REPLICA_SERVICES: "" };
  if (stopSocket === null || !stopSocket.startsWith("/") || !SAFE.test(stopSocket)) fail("an entry replica's stop socket is an absolute path a workerd config string can carry");
  const lines = [
    "",
    "          # docs/design/entry-replicas.md ER2: this entry replica's own name, rendered from the measured pattern and the",
    "          # instance's index. The keyset names it beside TLS_DOMAIN, and every answer names its origin.",
    `          ( name = "TLS_REPLICA_DOMAIN", text = "${replica.domain}" ),`,
    "          # docs/design/entry-replicas.md ER9 as revised: the index the replica reads its role by (entry.role) and",
    "          # /healthz names; not measured, as the name it renders is not.",
    `          ( name = "LANE_REPLICA", text = "${replica.index}" ),`,
    ...(replica.sets === undefined
      ? []
      : ["          # How many entries share this machine (LANE_ENTRY_SETS): what one machine may do in all is divided by it.", `          ( name = "LANE_ENTRY_SETS", text = "${replica.sets}" ),`]),
    "          # ER9 as revised: this process's stop socket, which the Worker calls once its role says stopping.",
    '          ( name = "ENTRY_STOP", service = "entry-stop" ),',
  ];
  const services = [
    "    # docs/design/entry-replicas.md ER9 as revised: the entrypoint's stop socket on the lane-only tmpfs: POST /stop sends",
    "    # workerd SIGTERM once, so its own drain stops the replica.",
    '    ( name = "entry-stop",',
    "      external = (",
    `        address = "unix:${stopSocket}",`,
    "        http = ()",
    "      )",
    "    ),",
    "",
  ];
  return { REPLICA_BINDINGS: lines.join("\n"), REPLICA_SERVICES: services.join("\n") };
}

/** Unified multi-label certifiable DNS check (matches app-compose TLS_HOST, gateway entry.ts, and gray-acme). */
function isCertifiableDnsName(name) {
  return DNS_NAME.test(name) && !name.endsWith(".invalid");
}

/**
 * Multi-SAN extra TLS domains for an entry (TLS_EXTRA_DOMAINS and TLS_EXTRA_REPLICA_DOMAIN_PATTERNS): static
 * lower-case multi-label DNS names and/or replica patterns each holding `{n}` once, rendered with LANE_REPLICA.
 * Every rendered name is a certifiable lower-case DNS name (no whitespace, no `.invalid`) distinct from TLS_DOMAIN,
 * TLS_REPLICA_DOMAIN, and every other extra name, and total SANs per entry cannot exceed ACME_NAMES_MAX (32).
 * Refused in the relay-stack layout (a stack VM has no public name); TLS_EXTRA_REPLICA_DOMAIN_PATTERNS is refused
 * without LANE_REPLICA. Returns [] when neither setting is set.
 */
export function extraTlsLayout(env, stack, replica) {
  const rawDomains = env.TLS_EXTRA_DOMAINS ?? "";
  const rawPatterns = env.TLS_EXTRA_REPLICA_DOMAIN_PATTERNS ?? "";
  if (stack !== null && (rawDomains !== "" || rawPatterns !== "")) {
    fail("TLS_EXTRA_DOMAINS and TLS_EXTRA_REPLICA_DOMAIN_PATTERNS are an entry's settings, never set in the relay-stack layout: a stack VM has no public name (relay-outbound-only §3.9)");
  }
  if (rawDomains === "" && rawPatterns === "") return [];
  const shared = env.TLS_DOMAIN ?? "";
  if (shared === "") fail("TLS_EXTRA_DOMAINS and TLS_EXTRA_REPLICA_DOMAIN_PATTERNS require TLS_DOMAIN: extra names stand beside the shared name");
  const seen = new Set([shared]);
  if (replica !== null) seen.add(replica.domain);
  const extraDomains = [];
  if (rawDomains !== "") {
    for (const name of rawDomains.split(",")) {
      if (name === "") fail("TLS_EXTRA_DOMAINS has an empty entry");
      if (!isCertifiableDnsName(name)) fail(`TLS_EXTRA_DOMAINS entry ${name} is not a lower-case DNS name`);
      if (name === shared) fail("TLS_EXTRA_DOMAINS must not repeat TLS_DOMAIN: extra names are distinct from the shared name");
      if (replica !== null && name === replica.domain) fail("TLS_EXTRA_DOMAINS must not repeat TLS_REPLICA_DOMAIN: extra names are distinct from the replica name");
      if (seen.has(name)) fail(`TLS_EXTRA_DOMAINS lists ${name} more than once`);
      seen.add(name);
      extraDomains.push(name);
    }
  }
  if (rawPatterns !== "") {
    const patterns = rawPatterns.split(",");
    for (const pattern of patterns) {
      if (pattern === "") fail("TLS_EXTRA_REPLICA_DOMAIN_PATTERNS has an empty entry");
      if (pattern.split(REPLICA_PLACEHOLDER).length !== 2) {
        fail(`TLS_EXTRA_REPLICA_DOMAIN_PATTERNS entries hold ${REPLICA_PLACEHOLDER} exactly once, where a replica's index goes`);
      }
    }
    if (replica === null) {
      fail("TLS_EXTRA_REPLICA_DOMAIN_PATTERNS is set without LANE_REPLICA: extra replica domain patterns need a replica's index");
    }
    for (const pattern of patterns) {
      const domain = pattern.replace(REPLICA_PLACEHOLDER, replica.index);
      if (!isCertifiableDnsName(domain)) fail("TLS_EXTRA_REPLICA_DOMAIN_PATTERNS does not render a lower-case DNS name for this replica's index");
      if (domain === shared) fail("TLS_EXTRA_REPLICA_DOMAIN_PATTERNS renders TLS_DOMAIN for this replica's index: extra names are distinct from the shared name");
      if (domain === replica.domain) fail("TLS_EXTRA_REPLICA_DOMAIN_PATTERNS renders TLS_REPLICA_DOMAIN for this replica's index: extra names are distinct from the replica name");
      if (seen.has(domain)) fail(`TLS_EXTRA_REPLICA_DOMAIN_PATTERNS renders duplicate extra domain ${domain} for this replica's index`);
      seen.add(domain);
      extraDomains.push(domain);
    }
  }
  const totalNames = 1 + (replica === null ? 0 : 1) + extraDomains.length;
  if (totalNames > ACME_NAMES_MAX) {
    fail(`certificate requests ${totalNames} DNS names, exceeding ACME_NAMES_MAX (${ACME_NAMES_MAX})`);
  }
  return extraDomains;
}

/**
 * The template fragment for multi-SAN extra domains: binds TLS_EXTRA_DOMAINS only when non-empty so boots without
 * extra domains render the template byte-for-byte identically. Exported for the host e2e's renderers.
 */
export function extraTlsFragments(extraDomains) {
  if (!Array.isArray(extraDomains) || extraDomains.length === 0) return { EXTRA_TLS_BINDINGS: "" };
  const joined = extraDomains.join(",");
  if (!SAFE.test(joined)) fail("TLS_EXTRA_DOMAINS holds characters a workerd config string cannot carry");
  const lines = [
    "          # Multi-SAN extra domains attested beside TLS_DOMAIN.",
    `          ( name = "TLS_EXTRA_DOMAINS", text = "${joined}" ),`,
    "",
  ];
  return { EXTRA_TLS_BINDINGS: lines.join("\n") };
}

/**
 * docs/design/relay-outbound-only.md §3.2, §3.8: the lane's peerlink, or null when the compose names none. Both layouts
 * run gray-peerlink in its own container and share its unix socket with the lane (`PEERLINK_SOCKET`, an absolute path
 * on the socket's volume); the lane reaches it as the workerd `external` service `peerlink`, bound as `PEERLINK`. The
 * entry's lane serves the attach and tunnel routes through it (when LANE_PEERS is "true"); a stack VM's lane attests
 * its entries and hands peerlink their pins. `LANE_PEER_ENTRIES` (the stack layout only, and required there) is the
 * image's default entry list, comma-separated names, for a boot before the bridge's `stack.entries` (§3.2).
 */
export function peerlinkLayout(env, stack) {
  const socket = env.PEERLINK_SOCKET ?? "";
  const entries = env.LANE_PEER_ENTRIES ?? "";
  if (socket === "") {
    if (entries !== "") fail("LANE_PEER_ENTRIES is set without PEERLINK_SOCKET: a stack VM dials its entries through peerlink");
    return null;
  }
  if (!socket.startsWith("/") || !SAFE.test(socket)) fail("PEERLINK_SOCKET is an absolute path a workerd config string can carry");
  if (stack === null && entries !== "") fail("LANE_PEER_ENTRIES is set in the default layout: only a stack VM dials entries");
  if (stack !== null) {
    const names = entries.split(",");
    if (entries === "" || names.some((name) => !DNS_NAME.test(name))) fail("LANE_PEER_ENTRIES is one or more lower-case DNS names, comma-separated (the environment's entry)");
  }
  return { socket, entries };
}

/**
 * The template fragments of the lane's peerlink: empty when the compose names none (null), so such a boot renders the
 * template's own text. Exported for the host e2e's renderers, as `stackFragments` is.
 */
export function peerlinkFragments(link) {
  if (link === null) return { PEERLINK_SERVICES: "", PEERLINK_BINDINGS: "" };
  const services = [
    "",
    "",
    "    # relay-outbound-only §3.2/§3.8: gray-peerlink on its unix socket (its own container; the socket's volume is",
    "    # shared with the lane only, and on an entry with egress). Plain HTTP: every stream it carries is TLS that ends",
    "    # elsewhere.",
    '    ( name = "peerlink",',
    "      external = (",
    `        address = "unix:${link.socket}",`,
    "        http = ()",
    "      )",
    "    ),",
  ];
  const bindings = ["", "", "          # relay-outbound-only §3: the lane's peerlink.", '          ( name = "PEERLINK", service = "peerlink" ),'];
  if (link.entries !== "") {
    bindings.push("          # §3.2: the entries this stack VM dials until the bridge's stack.entries names them.", `          ( name = "LANE_PEER_ENTRIES", text = "${link.entries}" ),`);
  }
  return { PEERLINK_SERVICES: services.join("\n"), PEERLINK_BINDINGS: bindings.join("\n") };
}

/**
 * P2c-2 (docs/design/relay-no-always-on-host.md H9, 13.11): the KMS lease, or null when the measured compose names no
 * KMS to re-check. `LANE_KMS_URL` is a lane literal of the measured compose (app-compose.mjs `--kms-url`), which the
 * provisioner renders only for an app on an on-chain KMS: the relay's contract decides there whether the KMS gives
 * this app its keys, so the VM asks again every 10 minutes (kms-lease.mjs). Unset, the boot is a phase-1 one (Phala's
 * own KMS, the relay's host) and renders and runs exactly as before. Only a relay stack VM holds a relay's
 * accounts, so the default layout refuses it. The URL is checked here only for its form; `kmsAppKeyCheck` pins the
 * KMS's certificate to the measured key provider whatever the URL names.
 */
export function kmsLeaseLayout(env, stack) {
  const url = env.LANE_KMS_URL ?? "";
  if (url === "") return null;
  if (stack === null) fail("LANE_KMS_URL is set in the default layout: only a relay stack VM keeps a KMS lease");
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    fail("LANE_KMS_URL is not a URL");
  }
  if (parsed.protocol !== "https:" || parsed.hostname === "" || parsed.username !== "" || parsed.password !== "" || parsed.search !== "" || parsed.hash !== "") {
    fail("LANE_KMS_URL is https://<host>[:port][/path] without credentials, query or fragment (the KMS of the measured key provider)");
  }
  return { kmsUrl: url };
}

/**
 * P2c-2: the template fragments of the KMS lease: a socket on the lane-only tmpfs bound to the Worker's `kmsLease`
 * entrypoint, which the supervisor pushes the lease's state to (kms-lease.mjs `startKmsLease`), and the binding that
 * tells the Worker a lease gates the relay's accounts. Each placeholder starts a line of its own in the template, so
 * both are empty for null and a phase-1 boot renders exactly the text it rendered before. Exported for the host e2e's
 * renderers, as `stackFragments` is.
 */
export function kmsLeaseFragments(lease, socketPath) {
  if (lease === null) return { KMS_LEASE_BINDINGS: "", KMS_LEASE_SOCKETS: "" };
  if (!socketPath.startsWith("/") || !SAFE.test(socketPath)) fail("the KMS lease socket is an absolute path a workerd config string can carry");
  const bindings = [
    "          # P2c-2 (docs/design/relay-no-always-on-host.md H9): the relay's accounts are served only while the KMS lease the",
    "          # supervisor keeps serves; its state arrives on the kms-lease socket below.",
    '          ( name = "LANE_KMS_LEASE", text = "required" ),',
    "",
  ];
  const sockets = [
    "    # P2c-2: the supervisor's pushes of the KMS lease's state, on the lane container's own tmpfs (nothing else mounts",
    "    # it), bound to the `kmsLease` entrypoint (PUT /v1/lane/kms-lease, 404 for every other path).",
    '  , ( name = "kms-lease",',
    `      address = "unix:${socketPath}",`,
    "      http = (),",
    '      service = ( name = "lane", entrypoint = "kmsLease" )',
    "    )",
    "",
  ];
  return { KMS_LEASE_BINDINGS: bindings.join("\n"), KMS_LEASE_SOCKETS: sockets.join("\n") };
}

/**
 * Defect #9: the supervisor's local plain-HTTP liveness listener on the lane container's own tmpfs
 * (`unix:/run/lane/liveness.sock`), bound to the Worker's `liveness` entrypoint (`GET /livez`).
 * Empty for null/empty so host e2e harnesses that render `config.capnp` without the supervisor do
 * not create an unused socket.
 */
export function livenessFragments(socketPath) {
  if (socketPath === null || socketPath === undefined || socketPath === "") return { LIVENESS_SOCKETS: "" };
  if (!socketPath.startsWith("/") || !SAFE.test(socketPath)) fail("the liveness socket is an absolute path a workerd config string can carry");
  const sockets = [
    ",",
    "    # Defect #9: supervisor liveness socket on the lane container's own tmpfs (plain HTTP, no TLS",
    "    # chain, unreachable from any network), bound to the `liveness` entrypoint (GET /livez).",
    '    ( name = "liveness",',
    `      address = "unix:${socketPath}",`,
    "      http = (),",
    '      service = ( name = "lane", entrypoint = "liveness" )',
    "    )",
  ];
  return { LIVENESS_SOCKETS: sockets.join("\n") };
}

/**
 * P2e: the template fragments of the relay's vault for a lease app (the vault exists exactly when the lease does): the
 * external service on the supervisor's vault-disk socket (vault-disk.mjs `startVaultDisk`) and the Worker's binding to
 * it. Both are empty for null, and each placeholder sits where the template had an empty line or a line's start, so a
 * phase-1 boot renders exactly the text it rendered before. Exported for the host e2e's renderers.
 */
export function vaultDiskFragments(lease, socketPath) {
  if (lease === null) return { VAULT_DISK_SERVICES: "", VAULT_DISK_BINDINGS: "" };
  if (!socketPath.startsWith("/") || !SAFE.test(socketPath)) fail("the vault disk socket is an absolute path a workerd config string can carry");
  const services = [
    "    # P2e (docs/design/relay-no-always-on-host.md §3.1): the relay's vault on the data disk, served by the supervisor",
    "    # (vault-disk.mjs) on the lane container's own tmpfs: GET and PUT /v1/lane/vault, plain HTTP.",
    '    ( name = "vault-disk",',
    "      external = (",
    `        address = "unix:${socketPath}",`,
    "        http = ()",
    "      )",
    "    ),",
    "",
  ];
  const bindings = [
    "          # P2e: the relay's vault disk (the supervisor's socket above); the Worker writes every version of the vault there.",
    '          ( name = "LANE_VAULT_DISK", service = "vault-disk" ),',
    "",
    "",
  ];
  return { VAULT_DISK_SERVICES: services.join("\n"), VAULT_DISK_BINDINGS: bindings.join("\n") };
}

/** Wait until the egress service has created its socket; fail closed after the deadline. */
async function waitForEgress(path, deadlineMs, now, sleep) {
  const started = now();
  for (;;) {
    try {
      if (statSync(path).isSocket()) return;
    } catch {
      // not created yet
    }
    if (now() - started >= deadlineMs) fail(`the egress socket ${path} did not appear within ${deadlineMs} ms: refusing to start with no egress path`);
    await sleep(100);
  }
}

function defaultSleep(ms) {
  return new Promise((resolveWait) => setTimeout(resolveWait, ms));
}

/**
 * The entry's container log is readable outside the VM (owner, 2026-11-23: Phala Cloud's log reader;
 * deploy/tee/IMPLEMENTATION_NOTES.md §9.1), so no client's address may reach it. Two programs this entrypoint runs
 * print one that no setting of theirs turns off: workerd ends the line of a TLS handshake that failed with
 * `clientId = <address>:<port>` (kj/compat/tls.c++), and gray-acme's TLS-ALPN-01 listener (lego's, with net/http's
 * default error log) prints `http: TLS handshake error from <address>:<port>` for a client that reaches 443 while it
 * listens. Their lines go on with every IPv4 address and every bracketed IPv6 address, with its port, as `[address]`.
 */
const ADDRESS = /\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*\](?::\d{1,5})?|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g;

/** One line of workerd's or gray-acme's output without the addresses in it (`ADDRESS`). */
export function withoutAddresses(line) {
  return line.replace(ADDRESS, "[address]");
}

/** How long the entrypoint waits, once workerd has exited for good, for its last output before it exits itself. */
export const WORKERD_CLOSE_WAIT_MS = 2_000;

/** Defect #9: interval at which `passWorkerdOutput` emits a `lane_log_dropped` summary while dropping. */
export const WORKERD_LOG_DROP_REPORT_MS = 10_000;

/** How the entrypoint starts workerd: stdin as its own, stdout and stderr through `passWorkerdOutput`. */
export const WORKERD_STDIO = Object.freeze(["inherit", "pipe", "pipe"]);

const KNOWN_LOG_LEVELS = new Set(["debug", "info", "warn", "error", "alert"]);

/**
 * Extract a structured log line's canonical level bucket (`debug`, `info`, `warn`, `error`, `alert`),
 * or `other` for plain-text workerd/kj lines or unrecognized JSON shapes. Never throws.
 */
function classifyLogLevel(line) {
  if (line.length === 0 || line.charCodeAt(0) !== 0x7b /* '{' */) return "other";
  try {
    const parsed = JSON.parse(line);
    if (parsed !== null && typeof parsed === "object" && typeof parsed.level === "string") {
      const level = parsed.level.toLowerCase();
      if (KNOWN_LOG_LEVELS.has(level)) return level;
    }
  } catch {
    // Plain-text or truncated line.
  }
  return "other";
}

/**
 * Defect #9: forward workerd's stdout and stderr, line by line, on to `stdout` and `stderr` without
 * addresses (`withoutAddresses`), NEVER pausing the child's pipe readers.
 *
 * If the container's stdout/stderr consumer stalls and `output.write()` returns `false`, pausing
 * the child's readline stream would fill the 64 KiB kernel pipe and block workerd's logging threads
 * (freezing the whole process, listener included). Instead, while `output` is backpressured we keep
 * draining the child pipe and drop incoming lines, counting drops per level (including any line
 * whose `output.write()` throws synchronously). A structured `lane_log_dropped` summary (total +
 * `by_level`) is emitted every `dropReportIntervalMs` (default 10 s) while dropping, on `drain`
 * recovery, and unconditionally on stream close (child exit), with at most one `drain` listener
 * attached per backpressure episode.
 *
 * On stream close, the exit summary is written synchronously with `writeSync` whenever `output` is
 * backed by an unbuffered numeric fd, and otherwise queued via `output.write(..., cb)` so callers
 * awaiting the returned `{ flushed }` promise (bounded by `WORKERD_CLOSE_WAIT_MS` in the CLI
 * wrapper) do not lose buffered drop summaries at `process.exit()`.
 */
export function passWorkerdOutput(
  child,
  {
    stdout = process.stdout,
    stderr = process.stderr,
    dropReportIntervalMs = WORKERD_LOG_DROP_REPORT_MS,
    setIntervalFn = setInterval,
    clearIntervalFn = clearInterval,
    writeSyncFn = writeSync,
    onProgress = null,
  } = {},
) {
  /** @type {Promise<void>[]} */
  const streamFlushed = [];
  for (const [streamName, input, output] of [
    ["stdout", child.stdout, stdout],
    ["stderr", child.stderr, stderr],
  ]) {
    if (input === undefined || input === null) continue;
    /** @type {() => void} */
    let resolveStreamFlushed = () => {};
    streamFlushed.push(new Promise((resolveWait) => {
      resolveStreamFlushed = resolveWait;
    }));
    const reader = createInterface({ input, crlfDelay: Infinity });
    let backpressured = false;
    let droppedTotal = 0;
    /** @type {Record<string, number>} */
    let droppedByLevel = {};
    let reportTimer = null;

    const clearReportTimer = () => {
      if (reportTimer !== null) {
        clearIntervalFn(reportTimer);
        reportTimer = null;
      }
    };

    const ensureReportTimer = () => {
      if (reportTimer !== null || !(dropReportIntervalMs > 0)) return;
      reportTimer = setIntervalFn(() => {
        if (droppedTotal > 0) emitDropSummary("interval");
        else if (!backpressured) clearReportTimer();
      }, dropReportIntervalMs);
      if (reportTimer !== null && typeof reportTimer === "object" && typeof reportTimer.unref === "function") {
        reportTimer.unref();
      }
    };

    const recordDrop = (line) => {
      droppedTotal += 1;
      const level = classifyLogLevel(line);
      droppedByLevel[level] = (droppedByLevel[level] ?? 0) + 1;
      ensureReportTimer();
    };

    const detachEvent = (event, listener) => {
      if (typeof output.off === "function") output.off(event, listener);
      else if (typeof output.removeListener === "function") output.removeListener(event, listener);
    };

    const writeExitPayload = (payload, onSettled) => {
      /** @type {string | Buffer} */
      let remaining = payload;
      // Fast path: when output has a numeric fd and no pending userspace buffer, deliver the exit
      // summary synchronously before process.exit() so it never depends on async stream flushing.
      if (
        typeof output.fd === "number"
        && (output.writableLength ?? 0) === 0
        && output.writableNeedDrain !== true
      ) {
        const buf = Buffer.from(payload, "utf8");
        let offset = 0;
        let wouldBlock = false;
        while (offset < buf.length) {
          try {
            const written = writeSyncFn(output.fd, buf, offset, buf.length - offset);
            if (!(written > 0)) {
              wouldBlock = true;
              break;
            }
            offset += written;
          } catch (err) {
            const code = err !== null && typeof err === "object" ? err.code : undefined;
            if (code === "EAGAIN" || code === "EWOULDBLOCK") {
              wouldBlock = true;
              break;
            }
            onSettled();
            return;
          }
        }
        if (offset === buf.length) {
          onSettled();
          return;
        }
        if (wouldBlock) {
          remaining = buf.subarray(offset);
        }
      }

      // Async Writable path (backpressured pipe with queued userspace bytes, EAGAIN, or non-fd
      // Writable): queue behind existing chunks and resolve only once the write callback fires
      // (or the stream closes/errors), bounded by WORKERD_CLOSE_WAIT_MS in the CLI wrapper.
      if (typeof output.writable === "boolean") {
        if (output.destroyed === true || output.writableEnded === true) {
          onSettled();
          return;
        }
        let settled = false;
        const settle = () => {
          if (settled) return;
          settled = true;
          detachEvent("close", settle);
          detachEvent("error", settle);
          onSettled();
        };
        if (typeof output.once === "function") {
          output.once("close", settle);
          output.once("error", settle);
        }
        try {
          output.write(remaining, () => settle());
        } catch {
          settle();
        }
        return;
      }

      // Minimal test mock without Node Writable semantics.
      try {
        output.write(typeof remaining === "string" ? remaining : remaining.toString("utf8"));
      } catch {
        // Destination closed (e.g., EPIPE during shutdown); ignore.
      }
      onSettled();
    };

    const waitPendingDrain = (onSettled) => {
      if (
        typeof output.writable !== "boolean"
        || output.destroyed === true
        || output.writableEnded === true
        || ((output.writableLength ?? 0) === 0 && output.writableNeedDrain !== true)
      ) {
        onSettled();
        return;
      }
      let settled = false;
      const settle = () => {
        if (settled) return;
        settled = true;
        detachEvent("drain", settle);
        detachEvent("close", settle);
        detachEvent("error", settle);
        onSettled();
      };
      if (typeof output.once === "function") {
        output.once("drain", settle);
        output.once("close", settle);
        output.once("error", settle);
      } else {
        settle();
      }
    };

    const emitDropSummary = (reason, onSettled) => {
      if (droppedTotal === 0) {
        onSettled?.();
        return;
      }
      const summary = JSON.stringify({
        level: "warn",
        event: "lane_log_dropped",
        stream: streamName,
        dropped: droppedTotal,
        by_level: droppedByLevel,
        reason,
      });
      droppedTotal = 0;
      droppedByLevel = {};
      if (reason === "exit") {
        writeExitPayload(`${summary}\n`, onSettled ?? (() => {}));
        return;
      }
      try {
        const ok = output.write(`${summary}\n`);
        if (!ok && !backpressured) {
          backpressured = true;
          attachDrain();
          ensureReportTimer();
        }
      } catch {
        // Destination closed (e.g., EPIPE during shutdown); ignore.
      }
      onSettled?.();
    };

    const onDrain = () => {
      backpressured = false;
      clearReportTimer();
      if (droppedTotal > 0) emitDropSummary("drained");
    };

    const attachDrain = () => {
      if (typeof output.once === "function") output.once("drain", onDrain);
    };

    const detachDrain = () => {
      detachEvent("drain", onDrain);
    };

    reader.on("line", (line) => {
      // Internal request-completion progress marker from entry.ts: record progress for the
      // liveness watchdog even while downstream logs are backpressured, and strip it from
      // container logs. Ordinary stdout/stderr lines (e.g. timer-driven alerts) do NOT count.
      if (LANE_PROGRESS_LINE_PATTERN.test(line)) {
        onProgress?.();
        return;
      }
      if (backpressured) {
        recordDrop(line);
        return;
      }
      let ok = true;
      try {
        ok = output.write(`${withoutAddresses(line)}\n`);
      } catch {
        // Line did not reach the destination; count it as dropped alongside entering backpressure.
        recordDrop(line);
        ok = false;
      }
      if (!ok) {
        backpressured = true;
        attachDrain();
        ensureReportTimer();
      }
    });

    reader.on("close", () => {
      clearReportTimer();
      detachDrain();
      backpressured = false;
      if (droppedTotal > 0) emitDropSummary("exit", resolveStreamFlushed);
      else waitPendingDrain(resolveStreamFlushed);
    });
  }
  return { flushed: Promise.all(streamFlushed).then(() => undefined) };
}

/**
 * D133: run gray-acme and wait for its exit status and its stderr lines, bounded by an outer deadline strictly longer
 * than the sum of gray-acme's inner per-name DNS-01 and per-CA timeouts (`acmeRunTimeoutMs`). Each line goes on to this
 * process's stderr as it arrives, without addresses (`withoutAddresses`); the lines are what a failed run reports
 * (`acmeReport`). A child without a stderr stream (a test's fake) has no lines.
 */
function runAcme(spawnProcess, command, env, error, { timeoutMs, killGraceMs = ACME_KILL_GRACE_MS } = {}) {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawnProcess(command, [], { stdio: ["ignore", "inherit", "pipe"], env });
    const lines = [];
    let exited = null;
    let closed = child.stderr === undefined || child.stderr === null;
    let timedOut = false;
    let deadlineTimer = null;
    let killTimer = null;
    const clearTimers = () => {
      if (deadlineTimer !== null) {
        clearTimeout(deadlineTimer);
        deadlineTimer = null;
      }
      if (killTimer !== null) {
        clearTimeout(killTimer);
        killTimer = null;
      }
    };
    const settle = () => {
      if (exited !== null && closed) {
        clearTimers();
        resolveRun({ ...exited, lines, timedOut });
      }
    };
    if (typeof timeoutMs === "number" && Number.isFinite(timeoutMs) && timeoutMs > 0) {
      deadlineTimer = setTimeout(() => {
        if (exited !== null) return;
        timedOut = true;
        error(`lane: ${command} exceeded its ${Math.ceil(timeoutMs / 1000)} s outer deadline; sending SIGTERM`);
        child.kill?.("SIGTERM");
        killTimer = setTimeout(() => {
          if (exited !== null) return;
          error(`lane: ${command} still running after SIGTERM; sending SIGKILL`);
          child.kill?.("SIGKILL");
        }, killGraceMs);
      }, timeoutMs);
    }
    if (!closed) {
      const reader = createInterface({ input: child.stderr, crlfDelay: Infinity });
      reader.on("line", (raw) => {
        const line = withoutAddresses(raw);
        error(line);
        lines.push(line);
        // gray-acme prints a few dozen lines; the report keeps far fewer, so a runaway child cannot grow this.
        if (lines.length > ACME_LINES_KEPT) lines.splice(0, lines.length - ACME_LINES_KEPT);
      });
      reader.on("close", () => {
        closed = true;
        settle();
      });
    }
    child.on("error", (thrown) => {
      clearTimers();
      rejectRun(thrown);
    });
    child.on("exit", (code, signal) => {
      exited = { code, signal };
      settle();
    });
  });
}

/** How many of gray-acme's last stderr lines the entrypoint keeps for a report. */
const ACME_LINES_KEPT = 400;

/**
 * The bounds of `@gray/lane-wire`'s `lane.acme_failed` document (lane-acme.ts `ACME_REPORT_MAX_*`): CAs, a reason's
 * characters, detail lines per CA (the first ones: the CA's own state comes before lego's lines), other lines (the
 * last ones: the run's summary is last), one line's characters.
 */
const REPORT_MAX_CAS = 4;
const REPORT_MAX_REASON = 2048;
const REPORT_MAX_LINES = 16;
const REPORT_MAX_LINE = 512;
const REPORT_CA_HOST = /^[A-Za-z0-9.:[\]-]{1,261}$/;
const REPORT_DOMAIN = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const BRIDGE_KEY_ID = /^[A-Za-z0-9._-]{1,64}$/;

/** One line as the wire takes it: no control character, at most `max` UTF-16 units, no half of a surrogate pair. */
function reportLine(text, max) {
  let line = text.replace(/[\u0000-\u001f\u007f]/g, " ").trim();
  if (line.length > max) {
    line = line.slice(0, max);
    if (/[\ud800-\udbff]$/.test(line)) line = line.slice(0, -1);
  }
  return line;
}

/**
 * The `lane.acme_failed` document of one failed gray-acme run: who and when, how it ended, and its stderr lines, each
 * `secrets` value replaced first (the EAB values and the bridge seed; gray-acme never prints them, and this makes sure).
 * `gray-acme: ca=<host> failed: <reason>` starts a CA, `gray-acme: ca=<host> detail: <line>` adds to it, and every
 * other line is `other`. Exported for the tests.
 */
export function acmeReport({ appId, domain, composeHash, attemptMs, exitCode, signal, lines, secrets }) {
  const hidden = secrets.filter((secret) => typeof secret === "string" && secret.length >= 4);
  const cas = [];
  const other = [];
  for (const raw of lines) {
    let text = raw;
    for (const secret of hidden) text = text.split(secret).join("[redacted]");
    let parsedKind = null;
    let parsedCa = null;
    let parsedBody = null;
    if (text.startsWith("{")) {
      try {
        const obj = JSON.parse(text);
        if (obj && typeof obj === "object" && obj.service === "gray-acme" && typeof obj.ca === "string" && REPORT_CA_HOST.test(obj.ca)) {
          if (obj.event === "acme_ca_failed" && typeof obj.error === "string") {
            parsedKind = "failed";
            parsedCa = obj.ca;
            parsedBody = obj.error;
          } else if (obj.event === "acme_ca_detail" && typeof obj.detail === "string") {
            parsedKind = "detail";
            parsedCa = obj.ca;
            parsedBody = obj.detail;
          }
        }
      } catch {}
    }
    if (parsedKind === null) {
      const match = /^gray-acme: ca=(\S+) (failed|detail): (.*)$/.exec(text);
      if (match !== null && REPORT_CA_HOST.test(match[1])) {
        parsedKind = match[2];
        parsedCa = match[1];
        parsedBody = match[3];
      }
    }
    if (parsedCa !== null && parsedKind === "failed") {
      if (cas.length < REPORT_MAX_CAS) cas.push({ ca: parsedCa, reason: reportLine(parsedBody, REPORT_MAX_REASON) || "(no reason)", details: [] });
      continue;
    }
    const entry = parsedCa === null ? undefined : cas.findLast((each) => each.ca === parsedCa);
    if (entry !== undefined) {
      const line = reportLine(parsedBody, REPORT_MAX_LINE);
      if (line !== "" && entry.details.length < REPORT_MAX_LINES) entry.details.push(line);
      continue;
    }
    const line = reportLine(text, REPORT_MAX_LINE);
    if (line !== "") other.push(line);
  }
  return {
    app_id: appId,
    domain: REPORT_DOMAIN.test(domain) && domain.length <= 253 ? domain : "",
    compose_hash: typeof composeHash === "string" && /^[0-9a-f]{64}$/.test(composeHash) ? composeHash : null,
    attempt_ms: attemptMs,
    exit_code: exitCode,
    signal: typeof signal === "string" && /^SIG[A-Z0-9]{1,12}$/.test(signal) ? signal : null,
    cas,
    other: other.slice(-REPORT_MAX_LINES),
  };
}

/** RFC 8410's PKCS#8 wrapping of a 32-byte Ed25519 seed (`@gray/attest` `ed25519Pkcs8`), the form Node imports it in. */
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

/**
 * A relay-stack VM's bridge key id: `app-<app id>-<the first 16 hex digits of the bridge key's Ed25519 public key>`
 * (`@gray/control/stack-provision` `stackBridgeKeyId`, which the provisioner installs the key under before the VM
 * exists). Without a seed (a `local` host test), `app-<app id>`.
 */
export function stackBridgeKeyId(appId, seed) {
  if (seed === "") return `app-${appId}`;
  const privateKey = createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seed, "hex")]), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32);
  return `app-${appId}-${publicKey.toString("hex").slice(0, 16)}`;
}

/**
 * The headers of one signed bridge call (`@gray/lane-wire` signing.ts): the canonical string `gray-lane-bridge-v1`, op,
 * target, method, path, timestamp, nonce and the body's SHA-256, one per line, signed with the bridge key's seed.
 */
function bridgeHeaders({ op, target, path, body, keyId, seed, timestampMs, nonce }) {
  const bodySha256 = createHash("sha256").update(body).digest("hex");
  const message = ["gray-lane-bridge-v1", op, target, "POST", path, String(timestampMs), nonce, bodySha256].join("\n");
  const key = createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seed, "hex")]), format: "der", type: "pkcs8" });
  return {
    "content-type": "application/json",
    "x-gray-api-version": "2",
    "x-gray-key-id": keyId,
    "x-gray-timestamp": String(timestampMs),
    "x-gray-nonce": nonce,
    "x-gray-signature": signMessage(null, Buffer.from(message, "utf8"), key).toString("hex"),
  };
}

/** How long a report may take: it delays the hold's start, never the hold's end (the hold is dated from the order). */
const REPORT_TIMEOUT_MS = 15_000;

/** The default `postBridge`: one https POST, its status and the first KiB of its answer, within `timeoutMs`. */
function postBridgeHttps(url, headers, body, timeoutMs = REPORT_TIMEOUT_MS) {
  return new Promise((resolvePost, rejectPost) => {
    const request = httpsRequest(url, { method: "POST", headers: { ...headers, "content-length": String(body.byteLength) }, timeout: timeoutMs }, (response) => {
      const chunks = [];
      let size = 0;
      response.on("data", (chunk) => {
        if (size < 1024) chunks.push(chunk);
        size += chunk.length;
      });
      response.on("end", () => resolvePost({ status: response.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8").slice(0, 1024) }));
      response.on("error", rejectPost);
    });
    request.on("timeout", () => request.destroy(new Error(`no answer within ${timeoutMs} ms`)));
    request.on("error", rejectPost);
    request.end(body);
  });
}

/**
 * Send one failed run's report and say what came of it in one line. A lane without a bridge seed (`local`) or with a
 * key id the wire cannot carry sends none. Never throws: the boot fails the same way whatever the bridge answers.
 */
async function reportAcmeFailure({ bridgeUrl, keyId, seed, document, postBridge, wallNow, log, error }) {
  if (seed === "") {
    log("lane: no bridge seed: the failed certificate order is not reported to the bridge");
    return;
  }
  if (!BRIDGE_KEY_ID.test(keyId)) {
    error("lane: LANE_KEY_ID is not a bridge key id: the failed certificate order is not reported to the bridge");
    return;
  }
  const op = "lane.acme_failed";
  const path = "/v1/lane-bridge/lane/acme-failed";
  const body = Buffer.from(JSON.stringify(document), "utf8");
  try {
    const headers = bridgeHeaders({ op, target: `lane/${document.app_id}`, path, body, keyId, seed, timestampMs: wallNow(), nonce: randomBytes(16).toString("hex") });
    const answer = await postBridge(new URL(path, bridgeUrl).toString(), headers, body);
    if (answer.status === 200) log(`lane: reported the failed certificate order to the bridge (${document.cas.length} CA reason(s))`);
    else error(`lane: the bridge refused the failed certificate order's report: ${answer.status} ${reportLine(answer.text, 300)}`);
  } catch (thrown) {
    error(`lane: could not report the failed certificate order to the bridge: ${thrown instanceof Error ? thrown.message : String(thrown)}`);
  }
}

/**
 * docs/design/entry-replicas.md ER5: where this process serves gray-acme's dns-01 calls, beside the rendered config on
 * the lane-only /run/lane tmpfs (D63), so no other container reaches it.
 */
export const ACME_DNS01_SOCKET_NAME = "acme-dns01.sock";
/** A dns-01 value: the base64url of a SHA-256 digest, 43 characters (RFC 8555 section 8.4; @gray/lane-wire acme-challenge.ts). */
const ACME_CHALLENGE_VALUE = /^[A-Za-z0-9_-]{43}$/;
/** lego's httpreq body is `{"fqdn","value"}`: a name of at most 253 characters and the value. */
const ACME_DNS01_BODY_MAX = 1024;
/**
 * The bound on one `acme.challenge` call: the VM's bound on one bridge call (@gray/lane-wire `LANE_BRIDGE_CALL_MS`,
 * 20 s); the bridge answers within its op budget 2 s under it (lane-bridge acme-challenge.ts `ACME_CHALLENGE_BUDGET_MS`).
 * gray-acme's httpreq client waits 30 s (deploy/tee/acme/issuer.go `dns01CallTimeout`), so it reads this answer.
 */
export const ACME_CHALLENGE_CALL_MS = 20_000;
/** Maximum total DNS SANs an entry certificate may request, matching @gray/lane-wire ACME_NAMES_MAX (32). */
export const ACME_NAMES_MAX = 32;
/** Paired ACME outer/inner timeout budgets: outer deadline is strictly longer than the sum of inner waits. */
export const ACME_DNS01_CALL_MS = 30_000;
export const ACME_DNS01_PROPAGATION_WAIT_MS = 120_000;
export const ACME_CA_ORDER_OVERHEAD_MS = 90_000;
/** On a machine with several entries: how long gray-acme waits, at each CA, for another entry's run to be done with the account (acme/account_lock.go `accountLockWait`). */
export const ACME_ACCOUNT_WAIT_MS = 120_000;
export const ACME_DEFAULT_CA_COUNT = 2;
export const ACME_RUN_GRACE_MS = 30_000;
export const ACME_KILL_GRACE_MS = 5_000;

/** Number of CAs gray-acme will attempt for this boot (ACME_DIRECTORY_URLS, ACME_DIRECTORY_URL, or the 2 defaults). */
export function acmeCaCount(env) {
  const list = (env.ACME_DIRECTORY_URLS ?? "").trim();
  if (list !== "") return Math.max(1, list.split(",").filter((entry) => entry.trim() !== "").length);
  const single = (env.ACME_DIRECTORY_URL ?? "").trim();
  if (single !== "") return 1;
  return ACME_DEFAULT_CA_COUNT;
}

/**
 * Outer deadline for one gray-acme run, strictly greater than the sum of inner per-name DNS-01 present/cleanup calls,
 * propagation wait, and per-CA validation overhead across all configured CAs; with `shared`, the machine's other entries
 * use the same account, and the wait for it at each CA is in it too.
 */
export function acmeRunTimeoutMs(nameCount, caCount = ACME_DEFAULT_CA_COUNT, dns01 = true, shared = false) {
  const names = Math.max(1, Math.trunc(nameCount));
  const cas = Math.max(1, Math.trunc(caCount));
  const perCaInnerMs = dns01
    ? ACME_DNS01_PROPAGATION_WAIT_MS + (2 * names * ACME_DNS01_CALL_MS) + ACME_CA_ORDER_OVERHEAD_MS
    : ACME_CA_ORDER_OVERHEAD_MS + 60_000;
  return cas * (perCaInnerMs + (shared ? ACME_ACCOUNT_WAIT_MS : 0)) + ACME_RUN_GRACE_MS;
}
/** A bridge error code as the wire spells it (`@gray/lane-wire` error codes: lower-case words and underscores). */
const BRIDGE_ERROR_CODE = /^[a-z0-9_]{1,64}$/;

/** One JSON answer to gray-acme. */
function answerAcme(response, status, value) {
  const body = JSON.stringify(value);
  response.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(body) });
  response.end(body);
}

/** The bridge's error code in a refused call's answer (`{ok: false, error: {code}}`), or `bridge_<status>`. */
function bridgeErrorCode(answer) {
  try {
    const value = JSON.parse(answer.text);
    const code = value !== null && typeof value === "object" && value.error !== null && typeof value.error === "object" ? value.error.code : undefined;
    if (typeof code === "string" && BRIDGE_ERROR_CODE.test(code)) return code;
  } catch {
    // not JSON: the status names it
  }
  return `bridge_${answer.status}`;
}

/**
 * docs/design/entry-replicas.md ER5: serve gray-acme's dns-01 calls on the unix socket `socketPath` until `close()`.
 * lego's httpreq provider posts `{fqdn, value}` to `/present` and `/cleanup` (lego v5.6.0
 * providers/dns/httpreq/httpreq.go:37-40,134-145,165-176). Each is checked before anything is sent: the name must be
 * `_acme-challenge.` and one of `names` (this boot's shared and replica names), with or without the root's dot, in
 * any case; the value 43 characters of base64url. Then it goes on as one signed bridge call `acme.challenge`, target
 * `acme/<name>`, signed as `lane.acme_failed` is. The answer to gray-acme is 200 when the bridge answered 200, and
 * otherwise an error status whose body names the bridge's code (`{"error": code}`), never a key, a signature or the
 * bridge's own text. `acme_not_configured` adds a line saying the environment's bridge has no DNS settings.
 *
 * Why a unix socket: gray-acme runs in this container, and its HTTP client dials the socket by path
 * (deploy/tee/acme/issuer.go `dns01Provider`), so nothing listens on any address, and the socket is 0600 on a tmpfs
 * no other container mounts. Exported for the tests.
 */
export async function serveAcmeDns01({ socketPath, names, bridgeUrl, keyId, seed, postBridge, wallNow, log, error }) {
  const allowed = new Map(names.map((name) => [`_acme-challenge.${name}`, name]));
  const server = createHttpServer((request, response) => {
    const action = request.method === "POST" && (request.url === "/present" || request.url === "/cleanup") ? request.url.slice(1) : null;
    if (action === null) {
      request.resume();
      answerAcme(response, 404, { error: "not_found" });
      return;
    }
    const chunks = [];
    let size = 0;
    request.on("data", (chunk) => {
      size += chunk.length;
      if (size <= ACME_DNS01_BODY_MAX) chunks.push(chunk);
    });
    request.on("error", () => response.destroy());
    request.on("end", () => {
      void (async () => {
        if (size > ACME_DNS01_BODY_MAX) {
          answerAcme(response, 413, { error: "too_large" });
          return;
        }
        let document;
        try {
          document = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        } catch {
          document = null;
        }
        const keys = document !== null && typeof document === "object" && !Array.isArray(document) ? Object.keys(document).sort().join(",") : "";
        if (keys !== "fqdn,value" || typeof document.fqdn !== "string" || typeof document.value !== "string") {
          answerAcme(response, 400, { error: "bad_request" });
          return;
        }
        const name = (document.fqdn.endsWith(".") ? document.fqdn.slice(0, -1) : document.fqdn).toLowerCase();
        if (!allowed.has(name)) {
          error(`lane: refused a dns-01 ${action} for a name that is not this boot's (${reportLine(name, 260)}): only _acme-challenge. and ${names.join(" or ")}`);
          answerAcme(response, 403, { error: "name_not_allowed" });
          return;
        }
        if (!ACME_CHALLENGE_VALUE.test(document.value)) {
          error(`lane: refused a dns-01 ${action} for ${name}: the value is not 43 characters of base64url`);
          answerAcme(response, 400, { error: "bad_value" });
          return;
        }
        if (seed === "" || !BRIDGE_KEY_ID.test(keyId)) {
          error(`lane: dns-01 ${action} for ${name}: no bridge key to sign it with`);
          answerAcme(response, 503, { error: "no_bridge_key" });
          return;
        }
        const op = "acme.challenge";
        const path = "/v1/lane-bridge/acme/challenge";
        const body = Buffer.from(JSON.stringify({ action, fqdn: name, value: document.value }), "utf8");
        let answer;
        try {
          const headers = bridgeHeaders({ op, target: `acme/${name}`, path, body, keyId, seed, timestampMs: wallNow(), nonce: randomBytes(16).toString("hex") });
          answer = await postBridge(new URL(path, bridgeUrl).toString(), headers, body, ACME_CHALLENGE_CALL_MS);
        } catch (thrown) {
          error(`lane: dns-01 ${action} for ${name}: the bridge was not reached: ${reportLine(thrown instanceof Error ? thrown.message : String(thrown), 300)}`);
          answerAcme(response, 502, { error: "bridge_unreachable" });
          return;
        }
        if (answer.status === 200) {
          let changed = null;
          try {
            const value = JSON.parse(answer.text);
            if (value !== null && typeof value === "object" && typeof value.changed === "boolean") changed = value.changed;
          } catch {
            // the status is the answer
          }
          log(`lane: dns-01 ${action} for ${name}: done${changed === null ? "" : changed ? " (changed)" : " (unchanged)"}`);
          answerAcme(response, 200, { done: true });
          return;
        }
        const code = bridgeErrorCode(answer);
        if (code === "acme_not_configured") {
          error(`lane: dns-01 ${action} for ${name}: this environment's lane bridge has no DNS settings (acme_not_configured: LANE_BRIDGE_ACME_ZONE_ID, LANE_BRIDGE_ACME_NAMES and LANE_BRIDGE_ACME_DNS_TOKEN are unset), so an entry replica cannot order its certificate`);
          answerAcme(response, 502, { error: code, detail: "the environment's lane bridge has no DNS settings" });
          return;
        }
        error(`lane: dns-01 ${action} for ${name}: the bridge answered ${answer.status} ${code}`);
        answerAcme(response, 502, { error: code });
      })().catch(() => response.destroy());
    });
  });
  rmSync(socketPath, { force: true });
  await new Promise((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(socketPath, () => {
      server.off("error", rejectListen);
      resolveListen();
    });
  });
  chmodSync(socketPath, 0o600);
  let closed = false;
  return {
    async close() {
      if (closed) return;
      closed = true;
      server.closeAllConnections?.();
      await new Promise((resolveClose) => server.close(() => resolveClose()));
      rmSync(socketPath, { force: true });
    },
  };
}

/**
 * The longest a replica's stop waits for workerd's SIGTERM drain before SIGKILL: the default of PROVISION_DRAIN_MAX_MS
 * (workers/provisioner/src/config.ts, 15 min), the bound on a stack VM's drain the replicas' stop takes over
 * (docs/design/relay-zero-downtime.md §2).
 */
export const ENTRY_STOP_KILL_MS = 15 * 60_000;
/** ER9 as revised: the stop socket's name, beside the rendered config on the lane-only /run/lane tmpfs (D63). */
export const ENTRY_STOP_SOCKET_NAME = "entry-stop.sock";

/**
 * ER9 as revised: an entry replica's stop. `stop()` sends the running workerd (`workerd()`, null between runs) SIGTERM
 * the first time and does nothing after (idempotent); from then `stopping` is true, so the supervisor restarts nothing,
 * and SIGKILL follows `killMs` later if that workerd still runs (`done` resolves true then). Exported for the tests,
 * which give it a fake clock.
 */
export function entryStopper({ workerd, killMs = ENTRY_STOP_KILL_MS, sleep = defaultSleep, log = console.log, error = console.error }) {
  let stopping = false;
  let done = Promise.resolve(false);
  return {
    get stopping() {
      return stopping;
    },
    get done() {
      return done;
    },
    stop() {
      if (stopping) return;
      stopping = true;
      const child = workerd();
      if (child === null) {
        log("lane: entry replica: stop asked while workerd is not running: it is not started again");
        return;
      }
      log(`lane: entry replica: stop: SIGTERM to workerd (its drain ends each in-flight answer, then exits); SIGKILL in ${killMs / 60_000} min if it still runs`);
      child.kill("SIGTERM");
      done = (async () => {
        await sleep(killMs);
        if (workerd() !== child) return false;
        error(`lane: entry replica: workerd still runs ${killMs / 60_000} min after SIGTERM: SIGKILL`);
        child.kill("SIGKILL");
        return true;
      })();
    },
  };
}

/** One JSON answer on a local socket. */
function answerJson(response, status, value) {
  const body = JSON.stringify(value);
  response.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(body) });
  response.end(body);
}

/**
 * ER9 as revised: serve the stop socket at `socketPath` (0600) until `close()`: `POST /stop` calls `onStop()` and
 * answers 200 `{"stop":"sent"}`, whatever came before (idempotent); 503 while no stop is wired yet (`onStop` null: the
 * wrapper attaches it as workerd starts); any other path 404, any other method 405. Only workerd reaches it (the
 * external service ENTRY_STOP). Exported for the tests.
 */
export async function serveEntryStop({ socketPath }) {
  let onStop = null;
  rmSync(socketPath, { force: true });
  const server = createHttpServer((request, response) => {
    request.resume();
    const path = (request.url ?? "/").split("?")[0];
    if (path !== "/stop") return answerJson(response, 404, { error: "not_found" });
    if (request.method !== "POST") return answerJson(response, 405, { error: "method_not_allowed" });
    if (onStop === null) return answerJson(response, 503, { error: "stop_unavailable" });
    onStop();
    answerJson(response, 200, { stop: "sent" });
  });
  await new Promise((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(socketPath, () => {
      server.off("error", rejectListen);
      resolveListen();
    });
  });
  chmodSync(socketPath, 0o600);
  return {
    attach(handler) {
      onStop = handler;
    },
    close() {
      return new Promise((resolveClose) => server.close(() => resolveClose()));
    },
  };
}

/**
 * A stopped replica's answer to one request (ER9 as revised, "Review fixes, 2026-11-17 night"): 503 on its health route
 * with `status: "stopped"` (the release tool reads the body whatever the code), 503 `entry_stopped` elsewhere.
 */
export function stoppedAnswer(method, path, replica) {
  if (method === "GET" && path === "/healthz") {
    return { status: 503, body: { status: "stopped", replica: { index: replica.index, origin: replica.origin, role: "stopping", in_flight: 0 } } };
  }
  return { status: 503, body: { error: { code: "entry_stopped" } } };
}

/** `*:443` or `<host>:<port>` as `{host, port}`; `*` is every address (host undefined). */
function listenTarget(address) {
  const at = address.lastIndexOf(":");
  const host = address.slice(0, at);
  const port = Number(address.slice(at + 1));
  if (at < 1 || !Number.isInteger(port) || port < 0 || port > 65_535) throw new Error(`LISTEN_ADDRESS ${address} is not <host>:<port>`);
  return { host: host === "*" ? undefined : host.replace(/^\[|\]$/g, ""), port };
}

/**
 * ER9 as revised: once a stopped replica's workerd has exited, answer its listen address with this boot's certificate
 * and key until the process is stopped: `GET /healthz` (any query) 503 `stopped`, anything else 503 `entry_stopped`,
 * each answer closing its connection. Resolves with the listening server. The lane binds 443 as gray-acme and workerd
 * do (the compose: root, no capabilities, Docker's unprivileged port start of 0). Exported for the tests.
 */
export function serveStopped({ listenAddress, certificate, privateKey, replica, createServer = createHttpsServer }) {
  const { host, port } = listenTarget(listenAddress);
  const server = createServer({ cert: readFileSync(certificate), key: readFileSync(privateKey) }, (request, response) => {
    const path = (request.url ?? "/").split("?")[0];
    const { status, body } = stoppedAnswer(request.method ?? "GET", path, replica);
    const text = JSON.stringify(body);
    response.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(text), "cache-control": "no-store", connection: "close" });
    response.end(text);
    request.resume();
  });
  return new Promise((resolveServer, rejectServer) => {
    server.once("error", rejectServer);
    server.listen({ host, port }, () => {
      server.off("error", rejectServer);
      resolveServer(server);
    });
  });
}

/**
 * D133: gray-acme's environment: its own settings and lego's (`TLS_DOMAIN`, `ACME_*`, `LEGO_*`, and Go's
 * root-store overrides), never the rest of the lane's (the bridge seed is not its business). The
 * challenge listener is the lane's own LISTEN_ADDRESS, whatever the environment says.
 *
 * docs/design/entry-replicas.md ER5: an entry replica's run also gets its replica name (TLS_REPLICA_DOMAIN, rendered
 * here, never a host value) and the socket this process serves for it (ACME_DNS01_SOCKET), and gray-acme orders both
 * names by dns-01. A single entry's run gets neither, whatever the environment says, and orders TLS_DOMAIN alone by
 * tls-alpn-01. Exported for the tests.
 */
export function acmeEnvironment(env, listenAddress, dns01 = null) {
  const out = {};
  for (const [name, value] of Object.entries(env)) {
    if (value === undefined) continue;
    if (name === "TLS_DOMAIN" || name === "SSL_CERT_FILE" || name === "SSL_CERT_DIR" || name.startsWith("ACME_") || name.startsWith("LEGO_")) {
      out[name] = value;
    }
  }
  out.ACME_TLS_ALPN_ADDRESS = listenAddress;
  delete out.ACME_DNS01_SOCKET;
  if (dns01 !== null) {
    if (typeof dns01.replicaDomain === "string" && dns01.replicaDomain !== "") out.TLS_REPLICA_DOMAIN = dns01.replicaDomain;
    if (Array.isArray(dns01.extraDomains) && dns01.extraDomains.length > 0) out.TLS_EXTRA_DOMAINS = dns01.extraDomains.join(",");
    out.ACME_DNS01_SOCKET = dns01.socketPath;
  }
  return out;
}

/** The first exit or spawn error of a child, as `{ code, signal }` (an error is `{ code: null, signal: null, error }`). */
function exitOf(child) {
  return new Promise((resolveExit) => {
    let settled = false;
    const settle = (result) => {
      if (settled) return;
      settled = true;
      resolveExit(result);
    };
    child.on("exit", (code, signal) => settle({ code, signal }));
    child.on("error", (thrown) => settle({ code: null, signal: null, error: thrown }));
  });
}

/**
 * Defect #9: probe workerd's container-local plain-HTTP liveness socket (`GET /livez` on the
 * `liveness` entrypoint of the `lane` V8 isolate). Resolves true iff workerd responds HTTP 200
 * within `timeoutMs`; never throws and uses no TLS/cert chain.
 */
export function probeWorkerdLiveness({ socketPath, timeoutMs = WORKERD_LIVENESS_TIMEOUT_MS, request = httpRequest }) {
  return new Promise((resolveProbe) => {
    let settled = false;
    const finish = (alive) => {
      if (settled) return;
      settled = true;
      resolveProbe(alive);
    };
    let req;
    try {
      req = request({ socketPath, path: "/livez", method: "GET", headers: { connection: "close" } }, (res) => {
        const alive = res.statusCode === 200;
        res.resume();
        res.on("end", () => finish(alive));
        res.on("close", () => finish(alive));
        res.on("error", () => finish(false));
      });
    } catch {
      finish(false);
      return;
    }
    req.setTimeout(timeoutMs, () => {
      req.destroy();
      finish(false);
    });
    req.on("error", () => finish(false));
    req.end();
  });
}

function waitWatchdog(ms, signal, sleep) {
  if (signal.aborted) return Promise.resolve(false);
  if (sleep === defaultSleep) {
    return new Promise((resolveWait) => {
      const onAbort = () => {
        clearTimeout(timer);
        resolveWait(false);
      };
      const timer = setTimeout(() => {
        signal.removeEventListener("abort", onAbort);
        resolveWait(true);
      }, ms);
      timer.unref?.();
      signal.addEventListener("abort", onAbort, { once: true });
    });
  }
  return new Promise((resolveWait) => {
    let settled = false;
    const finish = (woke) => {
      if (settled) return;
      settled = true;
      signal.removeEventListener("abort", onAbort);
      resolveWait(woke);
    };
    const onAbort = () => finish(false);
    signal.addEventListener("abort", onAbort, { once: true });
    Promise.resolve(sleep(ms)).then(
      () => finish(true),
      () => finish(false),
    );
  });
}

async function watchWorkerdLiveness({
  child,
  started,
  stopped,
  now,
  sleep,
  error,
  probe,
  lastProgressAt = null,
  probeIntervalMs,
  unresponsiveMs,
  killGraceMs,
  signal,
}) {
  let lastAliveAt = started;
  let lastSlowProgressWarnAt = null;
  while (!signal.aborted && !stopped()) {
    const waited = await waitWatchdog(probeIntervalMs, signal, sleep);
    if (!waited || signal.aborted || stopped()) return;
    let alive = false;
    try {
      alive = Boolean(await probe());
    } catch {
      alive = false;
    }
    if (signal.aborted || stopped()) return;
    const checkedAt = now();
    if (alive) {
      lastAliveAt = checkedAt;
      lastSlowProgressWarnAt = null;
      continue;
    }
    const unresponsiveFor = checkedAt - lastAliveAt;
    if (unresponsiveFor < unresponsiveMs) continue;
    if (lastProgressAt !== null) {
      const noProgressFor = checkedAt - lastProgressAt();
      if (noProgressFor < unresponsiveMs) {
        if (lastSlowProgressWarnAt === null || checkedAt - lastSlowProgressWarnAt >= unresponsiveMs) {
          lastSlowProgressWarnAt = checkedAt;
          error(JSON.stringify({
            level: "warn",
            event: "lane_liveness_slow_progress",
            livez_unresponsive_ms: Math.round(unresponsiveFor),
            last_progress_age_ms: Math.round(noProgressFor),
          }));
        }
        continue;
      }
    }
    const progressSuffix = lastProgressAt === null ? "" : ` (no request progress for ${Math.round(checkedAt - lastProgressAt())} ms)`;
    error(`lane: workerd unresponsive to liveness probe for ${Math.round(unresponsiveFor)} ms; sending SIGTERM (SIGKILL after ${killGraceMs} ms)${progressSuffix}`);
    try {
      child.kill("SIGTERM");
    } catch {
      // Child already exited; exitOf(child) handles supervision.
      return;
    }
    const graceWaited = await waitWatchdog(killGraceMs, signal, sleep);
    if (!graceWaited || signal.aborted || stopped()) return;
    error(`lane: workerd did not exit within ${killGraceMs} ms after watchdog SIGTERM; sending SIGKILL`);
    try {
      child.kill("SIGKILL");
    } catch {
      // Child exited just before SIGKILL.
    }
    return;
  }
}

/**
 * D133: run workerd until a requested stop, restarting it in this container when it exits on its own.
 * The key and certificate stay on this container's /run/lane tmpfs and the rendered config names them,
 * so a restart serves the same attested keyset's certificate and orders nothing; only a container start
 * orders a certificate. The delay before each restart is Docker's restart backoff
 * (RESTART_BACKOFF_*). It gives up, and resolves 1 so the container exits, when workerd has exited
 * GIVE_UP_EXITS times within the last GIVE_UP_WINDOW_MS and that window has passed since this boot's
 * order (`orderedAt`), EXCEPT when `certValidUntilMs` indicates this boot's public ACME certificate
 * still has more than `CERT_REUSE_MIN_REMAINING_MS` (24 h) of validity left (and workerd did not fail
 * to spawn): in that case it emits a `lane_workerd_give_up_cert_reused` alert and keeps restarting
 * workerd in-place at capped `RESTART_BACKOFF_MAX_MS` (60 s) so a crash/kill loop cannot exhaust
 * ACME quotas while the boot's certificate is still valid. A requested stop (`stopped()` true when
 * the child exits) resolves 0.
 *
 * All elapsed-time checks (runtime, give-up window, and optional liveness watchdog) use the monotonic
 * clock (`now = defaultMonoNow`) so NTP/wall-clock jumps never distort restart backoff or liveness.
 */
export async function superviseWorkerd({
  first,
  restart,
  orderedAt,
  stopped,
  now = defaultMonoNow,
  wallNow = Date.now,
  sleep = defaultSleep,
  error = console.error,
  probe = null,
  lastProgressAt = null,
  certValidUntilMs = null,
  probeIntervalMs = WORKERD_LIVENESS_INTERVAL_MS,
  unresponsiveMs = WORKERD_LIVENESS_UNRESPONSIVE_MS,
  killGraceMs = WORKERD_LIVENESS_KILL_GRACE_MS,
}) {
  const exits = [];
  let child = first;
  let started = now();
  let backoff = 0;
  for (;;) {
    let watchAbort = null;
    let watchDone = null;
    if (probe !== null) {
      watchAbort = new AbortController();
      watchDone = watchWorkerdLiveness({
        child,
        started,
        stopped,
        now,
        sleep,
        error,
        probe,
        lastProgressAt,
        probeIntervalMs,
        unresponsiveMs,
        killGraceMs,
        signal: watchAbort.signal,
      });
    }
    const { code, signal, error: thrown } = await exitOf(child);
    if (watchAbort !== null) watchAbort.abort();
    if (watchDone !== null) await watchDone;
    if (stopped()) return 0;
    const at = now();
    const ran = at - started;
    exits.push(at);
    while (exits.length > 0 && exits[0] <= at - GIVE_UP_WINDOW_MS) exits.shift();
    const how = thrown !== undefined ? `could not run (${thrown instanceof Error ? thrown.message : String(thrown)})` : `exited ${signal ?? code}`;
    if (exits.length >= GIVE_UP_EXITS && at - orderedAt >= GIVE_UP_WINDOW_MS) {
      const certRemainingMs = certValidUntilMs === null ? null : certValidUntilMs - wallNow();
      if (thrown === undefined && certRemainingMs !== null && certRemainingMs > CERT_REUSE_MIN_REMAINING_MS) {
        error(JSON.stringify({
          level: "alert",
          event: "lane_workerd_give_up_cert_reused",
          exits_in_window: exits.length,
          window_ms: GIVE_UP_WINDOW_MS,
          cert_remaining_hours: Math.floor(certRemainingMs / (60 * 60 * 1_000)),
          backoff_ms: RESTART_BACKOFF_MAX_MS,
        }));
        backoff = RESTART_BACKOFF_MAX_MS;
        await sleep(backoff);
        if (stopped()) return 0;
        child = restart();
        started = now();
        continue;
      }
      error(`lane: workerd ${how} after ${ran} ms, ${exits.length} exits within ${GIVE_UP_WINDOW_MS / 60_000} minutes: giving up; the container's next start orders a new certificate (D133)`);
      return 1;
    }
    // moby's restartmanager: a run of 10 s or more resets the backoff; otherwise it doubles, capped.
    if (ran >= RESTART_BACKOFF_RESET_MS) backoff = 0;
    backoff = backoff === 0 ? RESTART_BACKOFF_FIRST_MS : Math.min(backoff * 2, RESTART_BACKOFF_MAX_MS);
    error(`lane: workerd ${how} after ${ran} ms (${exits.length} exits within ${GIVE_UP_WINDOW_MS / 60_000} minutes); restarting it in ${backoff} ms with this boot's certificate (D133)`);
    await sleep(backoff);
    if (stopped()) return 0;
    child = restart();
    started = now();
  }
}

/** Where workerd listens behind the client front: the container's loopback, which nothing outside it reaches. */
export const CLIENT_FRONT_WORKERD = "127.0.0.1:8443";

/**
 * The client front (gray-peerlink's `front` role, deploy/tee/peerlink/front.go): null while LANE_CLIENT_FRONT is absent or
 * `off`, and workerd then listens for clients itself, as before. `on`: the front takes `listenAddress`, and workerd
 * listens behind it, so a client that closes its connection normally aborts its request at once. `observe`: the front
 * stands there too, passes everything on unchanged, and counts the clients `on` would cut off though they still wait for
 * their answer. An entry's setting alone: a stack VM's requests arrive through its own peerlink.
 */
export function clientFrontLayout(env, stack, listenAddress) {
  const flag = env.LANE_CLIENT_FRONT ?? "";
  if (!["", "on", "off", "observe"].includes(flag)) fail("LANE_CLIENT_FRONT is on, off or observe");
  if (stack !== null && flag !== "") fail("LANE_CLIENT_FRONT is an entry's setting, never set in the relay-stack layout");
  return flag === "on" || flag === "observe" ? { listen: listenAddress, to: CLIENT_FRONT_WORKERD, observe: flag === "observe" } : null;
}

/**
 * Keeps the client front running until `stop`, which the CLI wrapper calls once workerd has exited for good, so the
 * answers a drain ends still reach their clients. No client reaches workerd without it, so it starts again whenever it
 * exits, after workerd's own backoff (RESTART_BACKOFF_*), and never gives up.
 */
export function superviseClientFront({ start, now = defaultMonoNow, sleep = defaultSleep, error = console.error }) {
  let stopping = false;
  let child = null;
  let exited = Promise.resolve();
  void (async () => {
    let backoff = 0;
    while (!stopping) {
      const started = now();
      child = start();
      const exit = exitOf(child);
      exited = exit;
      const { code, signal, error: thrown } = await exit;
      if (stopping) return;
      const ran = now() - started;
      if (ran >= RESTART_BACKOFF_RESET_MS) backoff = 0;
      backoff = backoff === 0 ? RESTART_BACKOFF_FIRST_MS : Math.min(backoff * 2, RESTART_BACKOFF_MAX_MS);
      const how = thrown !== undefined ? `could not run (${thrown instanceof Error ? thrown.message : String(thrown)})` : `exited ${signal ?? code}`;
      error(`lane: the client front ${how} after ${ran} ms; restarting it in ${backoff} ms`);
      await sleep(backoff);
    }
  })();
  return {
    async stop() {
      stopping = true;
      child?.kill("SIGTERM");
      await exited;
    },
  };
}

/** How often an entry says what its workerd and its machine used of the processor. */
export const CPU_REPORT_MS = 60_000;
/** Linux counts processor time in ticks of a hundredth of a second (USER_HZ), on every architecture the image runs on. */
const TICK_MS = 10;

/** utime and stime of a /proc/<pid>/stat or /proc/<pid>/task/<tid>/stat line, in ms. The name before them may hold spaces and parentheses. */
function ticksOf(stat) {
  const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
  return (Number(fields[11]) + Number(fields[12])) * TICK_MS;
}

/**
 * What process `pid` and the machine have used of the processor since each began, in ms: the process, each of its threads, the
 * machine's cores together, and how many they are (/proc/stat is the machine's own in a container). Null where /proc has
 * no answer: the process is gone, or this is no Linux.
 */
export function cpuReading(pid, { readText = (path) => readFileSync(path, "utf8"), list = readdirSync } = {}) {
  try {
    const threads = new Map();
    for (const tid of list(`/proc/${pid}/task`)) {
      try {
        threads.set(tid, ticksOf(readText(`/proc/${pid}/task/${tid}/stat`)));
      } catch {
        // It ended since the list was read.
      }
    }
    const lines = readText("/proc/stat").split("\n");
    // user nice system idle iowait irq softirq steal: all but idle and iowait.
    const [user, nice, system, , , irq, softirq, steal] = lines[0].trim().split(/\s+/).slice(1).map(Number);
    return {
      pid,
      workerdMs: ticksOf(readText(`/proc/${pid}/stat`)),
      threads,
      machineMs: (user + nice + system + irq + softirq + steal) * TICK_MS,
      cores: lines.filter((line) => /^cpu\d/.test(line)).length,
    };
  } catch {
    return null;
  }
}

/**
 * The line of two readings `ms` apart, or null where they cannot be compared (one is missing, or workerd was started again
 * between them). Shares are percents of one core: the Worker runs on one thread, so `busiest_thread_pct` near 100 is an
 * entry that is full, whatever the machine's other cores do.
 */
export function cpuLine(before, after, ms) {
  if (before === null || after === null || before.pid !== after.pid || !(ms > 0)) return null;
  const pct = (used) => Math.round((100 * used) / ms);
  let busiest = 0;
  for (const [tid, used] of after.threads) busiest = Math.max(busiest, used - (before.threads.get(tid) ?? 0));
  return {
    level: "info",
    event: "lane_cpu",
    seconds: Math.round(ms / 1_000),
    workerd_pct: pct(after.workerdMs - before.workerdMs),
    busiest_thread_pct: pct(busiest),
    machine_pct: pct(after.machineMs - before.machineMs),
    cores: after.cores,
  };
}

/** Logs `cpuLine` every CPU_REPORT_MS for the process `pid()` names, null while none runs. Returns what stops it; it keeps no process alive. */
export function reportCpu({ pid, log = console.log, now = defaultMonoNow, read = cpuReading, every = setInterval }) {
  const take = () => {
    const running = pid();
    return { at: now(), reading: running === null ? null : read(running) };
  };
  let last = take();
  const timer = every(() => {
    const next = take();
    const line = cpuLine(last.reading, next.reading, next.at - last.at);
    last = next;
    if (line !== null) log(JSON.stringify(line));
  }, CPU_REPORT_MS);
  timer.unref?.();
  return () => clearInterval(timer);
}

/** The least total memory of a machine whose entry may have the wide limits of large bodies: `tdx.large` has 8 GiB, `tdx.medium` 4. */
export const WIDE_BODIES_MEMORY_BYTES = 7 * 1024 ** 3;

/** The machine's total memory in bytes, as /proc/meminfo has it (a container sees the machine's own), or why it was not read. */
export function machineMemory(readMeminfo = () => readFileSync("/proc/meminfo", "utf8")) {
  try {
    const kb = /^MemTotal:\s+(\d+) kB$/m.exec(readMeminfo())?.[1];
    return kb === undefined ? "/proc/meminfo names no MemTotal" : Number(kb) * 1024;
  } catch (thrown) {
    return `/proc/meminfo was not read (${thrown?.code ?? thrown})`;
  }
}

/**
 * Why a machine of `memory` (`machineMemory`) must not start with the compose's limits of large bodies, or null: those above
 * the defaults (4 bodies above 4 MiB, 128 MiB of JSON; workers/gateway/src/lane/body-limits.ts) need
 * WIDE_BODIES_MEMORY_BYTES.
 */
export function wideBodiesProblem(env, memory) {
  const above = [["LANE_LARGE_BODY_MAX_CONCURRENT", 4], ["LANE_JSON_HELD_MAX_BYTES", 128 * 1024 ** 2], ["LANE_JSON_PARSED_HELD_MAX_BYTES", 160 * 1024 ** 2]]
    .filter(([name, most]) => (env[name] ?? "") !== "" && !(Number(env[name]) <= most))
    .map(([name]) => `${name} ${env[name]}`);
  if (above.length === 0 || memory >= WIDE_BODIES_MEMORY_BYTES) return null;
  return `${above.join(", ")}: limits of large bodies above the defaults need a machine with ${WIDE_BODIES_MEMORY_BYTES} bytes of memory (tdx.large); ${typeof memory === "number" ? `this one has ${memory}` : memory}`;
}

/**
 * Render workerd's boot config and start workerd. Exported so the deploy-tee tests run the real
 * entrypoint in-process (D95): the CLI wrapper below supplies the process defaults and owns the
 * process lifetime, while `now`, `sleep`, `spawnAcme`, `spawnWorker` and `workerdOutput` (where workerd's output goes
 * on to) are injection seams for deterministic tests. Resolves with the started workerd child, the function that starts it again,
 * and when this boot's certificate order began (D133: what `superviseWorkerd` needs).
 */
export async function main({
  env = process.env,
  log = console.log,
  error = console.error,
  now = defaultMonoNow,
  sleep = defaultSleep,
  spawnAcme = spawn,
  spawnWorker = spawn,
  spawnFront = spawn,
  workerdOutput = { stdout: process.stdout, stderr: process.stderr },
  postBridge = postBridgeHttps,
  wallNow = Date.now,
  monoNow = defaultMonoNow,
  uptime = osUptime,
  startLease = startKmsLease,
  startDisk = startVaultDisk,
  vaultDir = VAULT_DIR,
  acmeTimeoutMs = undefined,
  acmeKillGraceMs = ACME_KILL_GRACE_MS,
  readMeminfo = undefined,
} = {}) {
  const memory = machineMemory(readMeminfo);
  log(`lane: machine memory: ${typeof memory === "number" ? `${memory} bytes` : memory}`);
  const tooSmall = wideBodiesProblem(env, memory);
  if (tooSmall !== null) fail(tooSmall);
  const templatePath = env.LANE_TEMPLATE ?? "/srv/lane/config.capnp";
  // D63: the rendered config carries the bridge seed, so it lives on the lane-only /run/lane tmpfs,
  // never on the /run/gray volume the egress sidecar also mounts.
  const renderedPath = env.LANE_RENDERED ?? "/run/lane/config.capnp";
  const buildEnvPath = env.LANE_BUILD_ENV ?? "/etc/lane/build.env";
  const workerd = env.LANE_WORKERD ?? "workerd";

  const build = buildEnv(buildEnvPath);
  const deployEnv = fromEnvironment(env, "DEPLOY_ENV");
  if (!["local", "testnet", "production"].includes(deployEnv)) fail("DEPLOY_ENV is local, testnet or production");
  // D133: gray-acme writes this boot's pair to ACME_KEY_DIR (the measured compose fixes it at
  // /run/lane/tls). LANE_TLS_CERT, LANE_TLS_KEY and LANE_ACME are host-test seams only: the compose
  // gate refuses all three in the measured compose (app-compose.mjs FORBIDDEN_ENV_NAMES).
  const keyDir = fromEnvironment(env, "ACME_KEY_DIR", "/run/lane/tls");
  const certificate = fromEnvironment(env, "LANE_TLS_CERT", join(keyDir, "fullchain.pem"));
  const privateKey = fromEnvironment(env, "LANE_TLS_KEY", join(keyDir, "privkey.pem"));
  const acme = fromEnvironment(env, "LANE_ACME", "/usr/local/bin/gray-acme");

  const bridgeUrl = fromEnvironment(env, "LANE_BRIDGE_URL");
  const bridge = bridgeOf(bridgeUrl);
  const seed = fromEnvironment(env, "LANE_BRIDGE_KEY_SEED", "");
  if (seed === "") {
    // D5/D17: a deployed lane has no anonymous bridge mode; `local` may omit the seed for a host test
    // that builds its own config, but this image always gets one from the encrypted env.
    if (deployEnv !== "local") fail("LANE_BRIDGE_KEY_SEED is not set: a deployed lane needs the provisioned bridge key");
  } else if (!SEED.test(seed)) {
    fail("LANE_BRIDGE_KEY_SEED is 32 bytes as 64 lower-case hex");
  }

  const keysetNotAfter = fromEnvironment(env, "KEYSET_NOT_AFTER");
  if (!/^(0|[1-9][0-9]*)$/.test(keysetNotAfter)) fail("KEYSET_NOT_AFTER is a u64 of Unix seconds");

  const egressSocket = fromEnvironment(env, "EGRESS_SOCKET", "/run/gray/egress.sock");
  if (!egressSocket.startsWith("/")) fail("EGRESS_SOCKET is an absolute path");
  const stack = stackLayout(env);
  const replica = replicaLayout(env, stack);
  const extraDomains = extraTlsLayout(env, stack, replica);
  const api = apiForwardLayout(env, stack);
  const peers = peerLayout(env, stack);
  const peerlink = peerlinkLayout(env, stack);
  for (const name of ["LANE_LARGE_BODY_MAX_CONCURRENT", "LANE_JSON_HELD_MAX_BYTES", "LANE_JSON_PARSED_HELD_MAX_BYTES"]) {
    if (stack !== null && (env[name] ?? "") !== "") fail(`${name} is an entry's setting, never set in the relay-stack layout`);
  }
  const kmsLease = kmsLeaseLayout(env, stack);
  // P2c-2: the lease's tunables are read before anything runs, so a bad value stops the boot here (kmsLeaseSettings).
  let kmsLeaseTuning = null;
  if (kmsLease !== null) {
    try {
      kmsLeaseTuning = kmsLeaseSettings(env);
    } catch (thrown) {
      fail(thrown instanceof Error ? thrown.message : String(thrown));
    }
  }

  // D47: the app id is read from the guest agent at boot, before anything is rendered. There is no
  // default and no environment override: a boot that cannot read it must not serve a keyset whose
  // subject Gray's release tooling cannot tie to the quote.
  const guestSocket = fromEnvironment(env, "GUEST_AGENT_SOCKET", "/var/run/dstack.sock");
  if (!guestSocket.startsWith("/")) fail("GUEST_AGENT_SOCKET is an absolute path");
  const guestTimeout = Number(fromEnvironment(env, "GUEST_AGENT_TIMEOUT_MS", "5000"));
  if (!Number.isInteger(guestTimeout) || guestTimeout <= 0) fail("GUEST_AGENT_TIMEOUT_MS is a positive integer");
  let appId;
  let info;
  try {
    ({ appId, info } = await guestInfo(guestSocket, guestTimeout));
  } catch (thrown) {
    fail(`cannot read the app id from the guest agent at unix:${guestSocket} (POST /v1/Info): ${thrown instanceof Error ? thrown.message : String(thrown)}`);
  }
  // S52/S54: a stack boot serves the relay its identity event names and tells the entry the image the relay chose.
  // The compose's relay id is the measured one (S54 interpolates it from the encrypted env pre-launch measured); one
  // that differs from the event stops the boot. relay-outbound-only §3.9: the VM has no public name, so the stack
  // compose sets no TLS_DOMAIN and the keyset's TLS key is bound to no domain (the entry's channel and gray-relay's
  // tunnel accept only such a key); a TLS_DOMAIN here stops the boot.
  if (stack !== null) {
    let v0Info;
    try {
      ({ info: v0Info } = await guestInfo(guestSocket, guestTimeout, "/Info"));
    } catch (thrown) {
      fail(`cannot read this boot's event log from the guest agent at unix:${guestSocket} (POST /Info): ${thrown instanceof Error ? thrown.message : String(thrown)}`);
    }
    const boot = stackBoot(v0Info, kmsLease !== null);
    if ((env.TLS_DOMAIN ?? "") !== "") fail("TLS_DOMAIN is set in the relay-stack layout: a stack VM has no public name, and its TLS key is bound to no domain (relay-outbound-only §3.9)");
    if (stack.relayId !== boot.relayId) fail("LANE_STACK_RELAY_ID is not the gray-stack-identity event's relay_id (S54)");
    stack.relayImage = boot.image;
    stack.relayKey = boot.publicKey;
    stack.emptySlot = boot.image === null;
    // P7: the image the designation replaced, so the vault also seals for it (a rollback opens it); phase 2 only.
    stack.relayPrevious = boot.previous ?? null;
  }
  // P2c-2: the re-check's inputs are the guest agent's own (vm_config and the measured key provider's CA, from the same
  // v1 Info answer as the app id): a lease app that cannot read them does not serve.
  let kmsLeaseInputs = null;
  if (kmsLease !== null) {
    try {
      kmsLeaseInputs = kmsLeaseInputsFromInfo(info);
    } catch (thrown) {
      fail(`cannot read the KMS lease's inputs from the guest agent's Info: ${thrown instanceof Error ? thrown.message : String(thrown)}`);
    }
  }

  // D133: everything rendered but the certificate's SPKI is read and checked before gray-acme runs, so
  // a boot that would refuse its configuration does not spend a certificate order on it.
  // D19: TLS_SPKI_SHA256 is computed from this boot's certificate below and is never read from the
  // environment. A host that sets it (or a test) changes nothing; the compose allowlist does not even
  // include the name.
  const listenAddress = fromEnvironment(env, "LISTEN_ADDRESS", "*:443");
  const clientFront = clientFrontLayout(env, stack, listenAddress);
  const bodyParseMaxBytes = fromEnvironment(env, "BODY_PARSE_MAX_BYTES", "4194304");
  const values = {
    DEPLOY_ENV: deployEnv,
    TEE_TYPE: fromEnvironment(env, "TEE_TYPE", "tdx"),
    KEYSET_SUBJECT: `dstack:app-id:${appId}`,
    KEYSET_NOT_AFTER: keysetNotAfter,
    LANE_BOOTED_AT_MS: String(Math.floor(wallNow())),
    TLS_DOMAIN: fromEnvironment(env, "TLS_DOMAIN", ""),
    GUEST_AGENT_URL: fromEnvironment(env, "GUEST_AGENT_URL", "http://guest-agent"),
    GUEST_AGENT_TIMEOUT_MS: fromEnvironment(env, "GUEST_AGENT_TIMEOUT_MS", "5000"),
    LANE_BRIDGE_URL: bridgeUrl,
    LANE_BRIDGE_ADDRESS: bridge.address,
    LANE_BRIDGE_HOST: bridge.certificateHost,
    LANE_BRIDGE_EXTRA_TRUST: "",
    // S54: a stack compose without the literal gets this VM's own bridge key id: the app's, as KEYSET_SUBJECT above, and
    // its bridge key's (docs/design/relay-zero-downtime.md: one key id per instance of the app).
    LANE_KEY_ID: stack !== null && (env.LANE_KEY_ID ?? "") === "" ? stackBridgeKeyId(appId, seed) : fromEnvironment(env, "LANE_KEY_ID"),
    // D56/D11: no default and no compose literal; an empty text binding is absent to the gateway,
    // which then generates a random receipt key id per boot.
    LANE_RECEIPT_KEY_ID: env.LANE_RECEIPT_KEY_ID ?? "",
    LANE_BRIDGE_KEY_SEED: seed,
    GATEWAY_FALLBACK_REGION: fromEnvironment(env, "GATEWAY_FALLBACK_REGION", "wnam"),
    // The console the entry's error help links name, and the one origin whose pages may read its answers: the compose
    // literal (app-compose.mjs --console-origin, environments.json console_url). No default here: an empty binding is
    // unset to `@gray/config`, and the errors then name the entry's own origin.
    CONSOLE_ORIGIN: env.CONSOLE_ORIGIN ?? "",
    BODY_PARSE_MAX_BYTES: bodyParseMaxBytes,
    // Optional tier-B raw body cap: defaults to BODY_PARSE_MAX_BYTES when unset so existing composes
    // without BODY_RAW_MAX_BYTES keep their exact effective cap and @gray/config cross-check invariant.
    BODY_RAW_MAX_BYTES: fromEnvironment(env, "BODY_RAW_MAX_BYTES", bodyParseMaxBytes),
    // The entry's compose literals (app-compose.mjs --lane-large-bodies): the bodies above 4 MiB it holds at once, and its
    // pools of held JSON. No default here: an empty binding is unset to the lane, which then keeps its own and refuses at
    // boot a value outside its bounds, or three that do not fit together.
    LANE_LARGE_BODY_MAX_CONCURRENT: env.LANE_LARGE_BODY_MAX_CONCURRENT ?? "",
    LANE_JSON_HELD_MAX_BYTES: env.LANE_JSON_HELD_MAX_BYTES ?? "",
    LANE_JSON_PARSED_HELD_MAX_BYTES: env.LANE_JSON_PARSED_HELD_MAX_BYTES ?? "",
    LANE_POLICY_STEP_MS: fromEnvironment(env, "LANE_POLICY_STEP_MS", "1500"),
    // D128: the compose literals (D128': the build box's measurement). No default here: an empty
    // binding is unset to `@gray/config`, which then takes each row's own default and refuses a value
    // outside its bounds at boot.
    LANE_POLICY_FUEL_PER_MS: env.LANE_POLICY_FUEL_PER_MS ?? "",
    LANE_POLICY_OVERHEAD_MS: env.LANE_POLICY_OVERHEAD_MS ?? "",
    // D109': the compose literal (app-compose.mjs --scheduler-pick-ms). No default here: an empty
    // binding is unset to `@gray/config`, which then takes LANE_SCHEDULER_PICK_MS's own default and
    // refuses a value outside its bounds at boot.
    LANE_SCHEDULER_PICK_MS: env.LANE_SCHEDULER_PICK_MS ?? "",
    // The compose literal: the bound on a streamed attempt until its first bytes, applied only while another operator
    // could take the request (Dispatcher.attemptBound). No default here: an empty binding is unset to `@gray/config`,
    // which reads it as 0 (no bound) and refuses a value at or above UPSTREAM_HEADER_MS at boot.
    UPSTREAM_ATTEMPT_SECONDS: env.UPSTREAM_ATTEMPT_SECONDS ?? "",
    // `embed` resolves relative to the config file being parsed, which is the rendered one. The paths
    // are therefore computed from here to the bundle and the certificate, wherever they are.
    WORKER_MODULE_PATH: relative(dirname(renderedPath), resolve(dirname(templatePath), "worker", "worker.mjs")),
    ENTRY_MODULE_PATH: relative(dirname(renderedPath), resolve(dirname(templatePath), "worker", "entry.js")),
    TLS_CERT_PATH: relative(dirname(renderedPath), resolve(certificate)),
    TLS_KEY_PATH: relative(dirname(renderedPath), resolve(privateKey)),
    GUEST_AGENT_SOCKET: guestSocket,
    EGRESS_SOCKET: egressSocket,
    LISTEN_ADDRESS: clientFront === null ? listenAddress : clientFront.to,
    SOURCE_REPO_URL: build.SOURCE_REPO_URL ?? "",
    SOURCE_REPO_COMMIT: build.SOURCE_REPO_COMMIT ?? "",
    SOURCE_IMAGE_DIGEST: build.SOURCE_IMAGE_DIGEST ?? "",
  };
  for (const [name, value] of Object.entries(values)) {
    if (!SAFE.test(value)) fail(`${name} holds characters a workerd config string cannot carry`);
  }

  // wrangler emits each CompiledWasm import as its own file; workerd needs one module entry per file,
  // with the module name the bundle imports. Their names are content hashes, so scan the directory
  // instead of listing them in the template.
  const workerDir = resolve(dirname(templatePath), "worker");
  const wasmNames = readdirSync(workerDir).filter((name) => name.endsWith(".wasm")).sort();
  if (wasmNames.length === 0) fail("the Worker bundle carries no compiled wasm modules: the relay-policy interpreter is required");
  const wasmModules = wasmNames
    .map((name) => `,\n          ( name = "${name}", wasm = embed "${relative(dirname(renderedPath), resolve(workerDir, name))}" )`)
    .join("");

  // P2c-2: the socket the supervisor pushes the lease's state to, beside the rendered config on the lane-only tmpfs.
  const kmsLeaseSocket = join(dirname(renderedPath), "kms-lease.sock");
  // P2e: the vault disk's socket, beside it.
  const vaultDiskSocket = join(dirname(renderedPath), "vault-disk.sock");
  // ER9 as revised: an entry replica's stop socket, beside them.
  const entryStopSocket = join(dirname(renderedPath), ENTRY_STOP_SOCKET_NAME);
  // Defect #9: local plain-HTTP liveness socket for the supervisor watchdog, beside them.
  const livenessSocket = join(dirname(renderedPath), LIVENESS_SOCKET_NAME);
  const template = readFileSync(templatePath, "utf8");
  const renderable = {
    ...values,
    TLS_SPKI_SHA256: "",
    WASM_MODULES: wasmModules,
    ...livenessFragments(livenessSocket),
    ...stackFragments(stack),
    ...replicaFragments(replica, entryStopSocket),
    ...extraTlsFragments(extraDomains),
    ...apiForwardFragments(api),
    ...peerFragments(peers),
    ...peerlinkFragments(peerlink),
    ...kmsLeaseFragments(kmsLease, kmsLeaseSocket),
    ...vaultDiskFragments(kmsLease, vaultDiskSocket),
  };
  // D57: one pass over the template. A value that itself contains `__NAME__` is data and is never
  // substituted again; the placeholders are checked against the template, before rendering.
  for (const match of template.matchAll(/__([A-Z0-9_]+)__/g)) {
    if (!(match[1] in renderable)) fail(`the config template still holds ${match[0]}: the entrypoint and the template disagree`);
  }

  await waitForEgress(egressSocket, Number(fromEnvironment(env, "EGRESS_WAIT_MS", "30000")), now, sleep);

  // D133: a new key and certificate for this boot, issued in this container. gray-acme prints its own
  // lines (the issuing CA, the account URI, the certificate SHA-256) and never key material.
  const orderedAt = now();
  const attemptMs = wallNow();
  const caCount = acmeCaCount(env);
  const runAcmeAttempt = async (attemptReplica, attemptExtras) => {
    // docs/design/entry-replicas.md ER5: an entry replica's or multi-SAN entry's dns-01 endpoint lives exactly as long as this run.
    let dns01 = null;
    const dnsNames = [values.TLS_DOMAIN, ...(attemptReplica === null ? [] : [attemptReplica.domain]), ...attemptExtras];
    if (attemptReplica !== null || attemptExtras.length > 0) {
      const socketPath = join(dirname(renderedPath), ACME_DNS01_SOCKET_NAME);
      mkdirSync(dirname(socketPath), { recursive: true, mode: 0o700 });
      try {
        const endpoint = await serveAcmeDns01({ socketPath, names: dnsNames, bridgeUrl, keyId: values.LANE_KEY_ID, seed, postBridge, wallNow, log, error });
        dns01 = {
          ...(attemptReplica === null ? {} : { replicaDomain: attemptReplica.domain }),
          ...(attemptExtras.length === 0 ? {} : { extraDomains: attemptExtras }),
          socketPath,
          endpoint,
        };
      } catch (thrown) {
        fail(`cannot serve gray-acme's dns-01 endpoint on ${socketPath}: ${thrown instanceof Error ? thrown.message : String(thrown)}`);
      }
      if (attemptReplica !== null && attemptExtras.length === 0) {
        log(`lane: entry replica ${attemptReplica.index}: ordering ${values.TLS_DOMAIN} and ${attemptReplica.domain} by dns-01 through the bridge (unix:${socketPath})`);
      } else if (attemptReplica !== null) {
        log(`lane: entry replica ${attemptReplica.index}: ordering ${dnsNames.join(", ")} by dns-01 through the bridge (unix:${socketPath})`);
      } else {
        log(`lane: multi-SAN entry: ordering ${dnsNames.join(", ")} by dns-01 through the bridge (unix:${socketPath})`);
      }
    }
    const timeoutMs = acmeTimeoutMs ?? acmeRunTimeoutMs(dnsNames.length, caCount, dns01 !== null, replica?.sets !== undefined);
    try {
      return await runAcme(spawnAcme, acme, acmeEnvironment(env, listenAddress, dns01), error, { timeoutMs, killGraceMs: acmeKillGraceMs });
    } catch (thrown) {
      fail(`cannot run ${acme}: ${thrown instanceof Error ? thrown.message : String(thrown)}`);
    } finally {
      await dns01?.endpoint.close();
    }
  };

  let activeExtraDomains = extraDomains;
  let issued = await runAcmeAttempt(replica, extraDomains);
  // Availability fallback: when a multi-SAN order carrying extra domains fails at runtime (non-config error), retry
  // once with the primary name(s) alone so a misconfigured or failing deprecated extra domain never takes the primary
  // entry down. If the primary-only order succeeds, omit TLS_EXTRA_DOMAINS from workerd/config.capnp (so the keyset
  // never claims uncertified extra domains) and emit a structured alert naming the dropped extra domains.
  if (issued.code !== 0 && issued.code !== 2 && extraDomains.length > 0) {
    const multiSanFailed = issued;
    const primaryNames = [values.TLS_DOMAIN, ...(replica === null ? [] : [replica.domain])];
    error(`lane: multi-SAN certificate order failed (${multiSanFailed.timedOut ? "timeout" : (multiSanFailed.signal ?? multiSanFailed.code)}) with extra domains [${extraDomains.join(", ")}]; retrying once with primary name(s) only (${primaryNames.join(", ")})`);
    const retried = await runAcmeAttempt(replica, []);
    if (retried.code === 0) {
      activeExtraDomains = [];
      Object.assign(renderable, extraTlsFragments([]));
      error(JSON.stringify({
        level: "alert",
        event: "lane_acme_extra_domains_dropped",
        domain: values.TLS_DOMAIN,
        ...(replica === null ? {} : { replica_domain: replica.domain, replica_index: Number(replica.index) }),
        dropped_extra_domains: extraDomains,
        exit_code: multiSanFailed.code,
        signal: multiSanFailed.signal,
        timed_out: multiSanFailed.timedOut === true,
      }));
      const failedDocument = acmeReport({
        appId,
        domain: values.TLS_DOMAIN,
        composeHash: info !== null && typeof info === "object" ? info.compose_hash : null,
        attemptMs,
        exitCode: multiSanFailed.code,
        signal: multiSanFailed.signal,
        lines: multiSanFailed.lines,
        secrets: [seed, env.ACME_EAB_KID ?? "", env.ACME_EAB_HMAC_KEY ?? ""],
      });
      await reportAcmeFailure({ bridgeUrl, keyId: values.LANE_KEY_ID, seed, document: failedDocument, postBridge, wallNow, log, error });
      issued = retried;
    } else {
      issued = retried;
    }
  }
  if (issued.code !== 0) {
    // The reason exists only in this container's log, which nobody outside the CVM can read: report it first.
    const document = acmeReport({
      appId,
      domain: values.TLS_DOMAIN,
      composeHash: info !== null && typeof info === "object" ? info.compose_hash : null,
      attemptMs,
      exitCode: issued.code,
      signal: issued.signal,
      lines: issued.lines,
      secrets: [seed, env.ACME_EAB_KID ?? "", env.ACME_EAB_HMAC_KEY ?? ""],
    });
    await reportAcmeFailure({ bridgeUrl, keyId: values.LANE_KEY_ID, seed, document, postBridge, wallNow, log, error });
    // Exit 2 is a refused configuration: no CA was contacted. Anything else may have spent an order, so
    // the next container start (and its order) waits for the hold (ISSUE_FAILURE_HOLD_MS).
    if (issued.code !== 2) {
      const left = orderedAt + ISSUE_FAILURE_HOLD_MS - now();
      if (left > 0) {
        error(`lane: ${acme} exited ${issued.signal ?? issued.code}; holding ${Math.ceil(left / 1000)} s before the container exits, so its next start's certificate order stays within the CAs' limits (D133)`);
        await sleep(left);
      }
    }
    fail(`${acme} exited ${issued.signal ?? issued.code}: the lane does not start without a certificate issued for this boot (D133)`);
  }
  if (!existsSync(certificate)) {
    fail(`LANE_TLS_CERT names ${certificate}, which does not exist: gray-acme must write this boot's certificate before the lane starts (D133)`);
  }
  if (!existsSync(privateKey)) {
    fail(`LANE_TLS_KEY names ${privateKey}, which does not exist: gray-acme must generate this boot's key inside the CVM (D133)`);
  }
  const leaf = new X509Certificate(readFileSync(certificate, "utf8"));
  const leafValidUntilMs = Date.parse(leaf.validTo);
  if (leafValidUntilMs < wallNow()) error(`lane: warning: the certificate expired at ${leaf.validTo}`);
  // Public ACME entries (non-stack, TLS_DOMAIN set) reuse their in-memory boot certificate across give-up
  // restarts while > 24 h validity remains; stack VMs (self-signed, no ACME) keep container-exit give-up.
  const certValidUntilMs = stack === null && values.TLS_DOMAIN !== "" && Number.isFinite(leafValidUntilMs) ? leafValidUntilMs : null;

  values.TLS_SPKI_SHA256 = spkiSha256(certificate);
  renderable.TLS_SPKI_SHA256 = values.TLS_SPKI_SHA256;
  const config = template.replace(/__([A-Z0-9_]+)__/g, (_match, name) => renderable[name]);

  mkdirSync(dirname(renderedPath), { recursive: true, mode: 0o700 });
  // D57: create a fresh file 0600 whatever existed at the path before (the bridge seed is in it).
  rmSync(renderedPath, { force: true });
  writeFileSync(renderedPath, config, { mode: 0o600, flag: "wx" });
  chmodSync(renderedPath, 0o600);

  // What a reviewer needs to line the report up with the image and the certificate. No key material:
  // the seed never appears, and neither does any request data (there is none at boot).
  log(`lane: listening on ${listenAddress}${clientFront === null ? "" : ` (the client front, workerd on ${clientFront.to})`} / guest agent unix:${values.GUEST_AGENT_SOCKET} / egress unix:${egressSocket}`);
  log(`lane: deploy_env=${deployEnv} tee_type=${values.TEE_TYPE} subject=${values.KEYSET_SUBJECT} not_after=${values.KEYSET_NOT_AFTER}`);
  log(`lane: tls_domain=${values.TLS_DOMAIN || "(unscoped)"} tls_spki_sha256=${values.TLS_SPKI_SHA256}`);
  if (replica !== null) log(`lane: entry replica ${replica.index}: tls_replica_domain=${replica.domain} (the certificate names ${values.TLS_DOMAIN} and ${replica.domain})`);
  if (activeExtraDomains.length > 0) log(`lane: tls_extra_domains=${activeExtraDomains.join(",")}`);
  else if (extraDomains.length > 0) log("lane: tls_extra_domains=(dropped; serving primary names only)");
  log(`lane: bridge=${bridgeUrl} key_id=${values.LANE_KEY_ID} receipt_key_id=${values.LANE_RECEIPT_KEY_ID || "(per boot)"} seed=${seed === "" ? "(none)" : "set"}`);
  log(`lane: source=${values.SOURCE_REPO_URL || "(unknown)"}@${values.SOURCE_REPO_COMMIT || "(unknown)"} image=${values.SOURCE_IMAGE_DIGEST || "(unknown)"}`);
  if (stack !== null) {
    log(`lane: relay stack ${stack.relayId}: config on ${stack.configListen} / relay ${stack.relayAddress} / poll_ms=${stack.pollMs || "(default)"}`);
    log(`lane: relay image ${stack.relayImage} (signed by the relay key, measured before the seal)`);
  }
  if (peers !== null) {
    const role = stack !== null ? `backend mode ${peers.releasePublicKey === "" ? "off" : "on"}` : `entry peers=${peers.peers || "false"}`;
    log(`lane: ${role} / release lists ${peers.releasePublicKey === "" ? "(no keys)" : `release key ${peers.releasePublicKey} freshness key ${peers.releaseFreshnessPublicKey}`}${Object.keys(peers.tunables).length === 0 ? "" : ` / ${Object.entries(peers.tunables).map(([name, value]) => `${name}=${value}`).join(" ")}`}`);
  }

  // P2c-2: the lease starts from the boot's own key fetch, which came after the VM started: the VM's start (the kernel's
  // uptime, which a container shares) is never later, so the first lease ends no later than the KMS's answer allows. A
  // container started again late in the VM's life therefore begins past its lease, not serving, and checks at once.
  let lease = null;
  if (kmsLease !== null) {
    const uptimeMs = Math.ceil(uptime() * 1000);
    const bootAllowedAtMs = wallNow() - uptimeMs;
    const bootAllowedMonoMs = monoNow() - uptimeMs;
    log(`lane: KMS lease on ${kmsLease.kmsUrl}: re-check every ${kmsLeaseTuning.recheckMs} ms, lease ${kmsLeaseTuning.leaseMs} ms from the VM's start at ${new Date(bootAllowedAtMs).toISOString()}; state to the Worker on unix:${kmsLeaseSocket}`);
    lease = startLease({
      kmsUrl: kmsLease.kmsUrl,
      guestSocket,
      vmConfig: kmsLeaseInputs.vmConfig,
      caPublicKeyHex: kmsLeaseInputs.caPublicKeyHex,
      settings: kmsLeaseTuning,
      bootAllowedAtMs,
      bootAllowedMonoMs,
      workerSocket: kmsLeaseSocket,
      monoNow,
      wallNow,
      log,
      error,
    });
  }

  // P2e: the vault's disk is served before workerd starts, so the Worker's first read finds it.
  let vaultDisk = null;
  if (kmsLease !== null) {
    try {
      vaultDisk = await startDisk({ dir: vaultDir, socketPath: vaultDiskSocket, log, error });
    } catch (thrown) {
      await lease?.stop();
      fail(`cannot serve the vault disk on unix:${vaultDiskSocket}: ${thrown instanceof Error ? thrown.message : String(thrown)}`);
    }
  }

  // D133: the CLI wrapper supervises this child (superviseWorkerd) and restarts it with `restart`. P2c-2: workerd binds
  // the lease socket itself, so a socket file a previous workerd left is removed first, and the lease's state is pushed
  // to each new workerd as soon as it listens.
  let lastOutputFlushed = Promise.resolve();
  let lastProgressMonoMs = monoNow();
  const restart = () => {
    rmSync(livenessSocket, { force: true });
    if (lease !== null) rmSync(kmsLeaseSocket, { force: true });
    const child = spawnWorker(workerd, ["serve", renderedPath], { stdio: [...WORKERD_STDIO] });
    lastProgressMonoMs = now();
    lastOutputFlushed = passWorkerdOutput(child, {
      ...(workerdOutput ?? {}),
      onProgress: () => {
        lastProgressMonoMs = now();
      },
    }).flushed;
    lease?.wake();
    return child;
  };
  // ER9 as revised: an entry replica's stop socket is served before workerd starts; the CLI wrapper attaches the stop
  // (`entryStopper`) to it.
  let replicaStop = null;
  if (replica !== null) {
    let endpoint;
    try {
      endpoint = await serveEntryStop({ socketPath: entryStopSocket });
    } catch (thrown) {
      fail(`cannot serve the entry replica's stop socket on ${entryStopSocket}: ${thrown instanceof Error ? thrown.message : String(thrown)}`);
    }
    log(`lane: entry replica ${replica.index}: stop socket unix:${entryStopSocket} (the Worker's ENTRY_STOP)`);
    replicaStop = { replica: { index: Number(replica.index), origin: `https://${replica.domain}` }, listenAddress: values.LISTEN_ADDRESS, certificate, privateKey, socketPath: entryStopSocket, endpoint };
  }
  const child = restart();
  // After gray-acme, whose tls-alpn-01 challenge answers on the same address.
  const front =
    clientFront === null
      ? null
      : superviseClientFront({
          // The process that faces the internet gets nothing of the lane's environment (its bridge key, the ACME account).
          start: () => spawnFront(env.LANE_PEERLINK ?? "/usr/local/bin/gray-peerlink", ["-role", "front", "-listen", clientFront.listen, "-to", clientFront.to, ...(clientFront.observe ? ["-observe"] : [])], { stdio: ["ignore", "inherit", "inherit"], env: {} }),
          now,
          sleep,
          error,
        });
  return {
    child,
    restart,
    clientFront: front,
    orderedAt,
    livenessSocket,
    kmsLease: lease,
    vaultDisk,
    replicaStop,
    outputFlushed: () => lastOutputFlushed,
    lastProgressAt: () => lastProgressMonoMs,
    certValidUntilMs,
  };
}

// The CLI wrapper: production gets the process defaults; the deploy-tee tests import main() and
// superviseWorkerd() and inject a fake guest agent, clock, sleep and children (D95). Real paths on both
// sides, so the wrapper still runs when the image or a host e2e reaches the file through a symlink (D81's
// rule).
function isMainModule() {
  if (process.argv[1] === undefined) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMainModule()) {
  // A stop (docker stop, compose down) is handled from the first line: this process is the container's
  // PID 1, which the kernel delivers no unhandled SIGTERM to, and a boot may be inside gray-acme or a D133
  // hold. While workerd runs the signal goes to it and its exit ends the supervision with 0; otherwise
  // this process exits at once (gray-acme, if running, goes with the container).
  const state = { stopping: false, child: null, running: false, closed: Promise.resolve(), killTimer: null };
  const clearKillTimer = () => {
    if (state.killTimer !== null) {
      clearTimeout(state.killTimer);
      state.killTimer = null;
    }
  };
  const stop = (signal) => {
    state.stopping = true;
    if (state.running && state.child !== null) {
      const target = state.child;
      try {
        target.kill(signal);
      } catch {
        // Child already exited.
      }
      if (state.killTimer === null) {
        state.killTimer = setTimeout(() => {
          state.killTimer = null;
          if (state.running && state.child === target) {
            console.error(`lane: workerd did not exit within ${WORKERD_STOP_KILL_GRACE_MS} ms after ${signal}; sending SIGKILL`);
            try {
              target.kill("SIGKILL");
            } catch {
              // Child exited just before SIGKILL.
            }
          }
        }, WORKERD_STOP_KILL_GRACE_MS);
        state.killTimer.unref?.();
      }
    } else {
      process.exit(0);
    }
  };
  process.on("SIGTERM", () => stop("SIGTERM"));
  process.on("SIGINT", () => stop("SIGINT"));
  const track = (child) => {
    clearKillTimer();
    state.child = child;
    state.running = true;
    // workerd's output passes through this process (passWorkerdOutput), and its pipes close after its exit: its last
    // lines (a crash's, say) are read before this process exits, for at most WORKERD_CLOSE_WAIT_MS.
    state.closed = new Promise((resolveClose) => {
      child.on("close", () => resolveClose(undefined));
      child.on("error", () => resolveClose(undefined));
    });
    child.on("exit", () => {
      if (state.child === child) {
        state.running = false;
        clearKillTimer();
      }
    });
    child.on("error", () => {
      if (state.child === child) {
        state.running = false;
        clearKillTimer();
      }
    });
    return child;
  };
  main().then(async ({ child, restart, clientFront, orderedAt, livenessSocket, kmsLease, vaultDisk, replicaStop, outputFlushed, lastProgressAt, certValidUntilMs }) => {
    const first = track(child);
    // ER9 as revised: the Worker's POST /stop stops workerd for good.
    const stopper = replicaStop === null ? null : entryStopper({ workerd: () => (state.running ? state.child : null) });
    if (stopper !== null) replicaStop.endpoint.attach(() => stopper.stop());
    if (replicaStop !== null) reportCpu({ pid: () => (state.running ? (state.child?.pid ?? null) : null) });
    const code = await superviseWorkerd({
      first,
      restart: () => track(restart()),
      orderedAt,
      stopped: () => state.stopping || stopper?.stopping === true,
      probe: () => probeWorkerdLiveness({ socketPath: livenessSocket }),
      lastProgressAt,
      certValidUntilMs,
    });
    rmSync(livenessSocket, { force: true });
    // A replica stopped by its role keeps its front: the stopped answer is served behind it.
    if (state.stopping || stopper?.stopping !== true) await clientFront?.stop();
    await kmsLease?.stop();
    await vaultDisk?.close();
    if (stopper?.stopping === true && !state.stopping) {
      await replicaStop.endpoint.close();
      // Stopped by its role: answer as stopped until the CVM is updated or restarted. Never exit on our own: the
      // container would be started again and order a certificate (D133). A requested stop (SIGTERM) exits 0 (`stop`).
      try {
        await serveStopped(replicaStop);
        console.log(`lane: entry replica ${replicaStop.replica.index}: workerd stopped; answering ${replicaStop.listenAddress} as stopped until the CVM is updated or restarted`);
      } catch (thrown) {
        console.error(`lane: entry replica: cannot answer as stopped on ${replicaStop.listenAddress}: ${thrown instanceof Error ? thrown.message : String(thrown)}; staying up without it`);
        setInterval(() => {}, 1 << 30);
      }
      return;
    }
    await Promise.race([
      Promise.all([state.closed, outputFlushed()]),
      new Promise((resolveWait) => setTimeout(resolveWait, WORKERD_CLOSE_WAIT_MS).unref()),
    ]);
    process.exit(code);
  }).catch((thrown) => {
    console.error(`lane: ${thrown instanceof Error ? thrown.message : String(thrown)}`);
    process.exit(1);
  });
}
