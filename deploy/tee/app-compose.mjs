#!/usr/bin/env node
// Generates dstack's app-compose.json for gray-lane from deploy/tee/compose.yaml, and prints the
// `compose_hash` — the digest customers allowlist on chain.
//
//   node deploy/tee/app-compose.mjs                 # writes deploy/tee/app-compose.json, prints the hash
//   node deploy/tee/app-compose.mjs --check         # verifies the committed file is the generated one
//   node deploy/tee/app-compose.mjs --out /tmp/a.json
//   node deploy/tee/app-compose.mjs --allow-placeholders  # development only: keep set-at-deploy / .invalid
//   node deploy/tee/app-compose.mjs --target phala --kms-ca-pubkey <hex>  # Phala's measured form (D101)
//
// A deployment also sets the measured identity and the image (D47):
//
//   node deploy/tee/app-compose.mjs \
//     --deploy-env testnet \
//     --tls-domain lane.example.com \
//     --bridge-url https://lane-bridge.example.com \
//     --keyset-not-after <unix seconds, within 400 days> \
//     --image ghcr.io/gray-ai-dev/gray-lane@sha256:<64 hex>
//
// and, when the deployment measures its own pick budget (D109'), `--scheduler-pick-ms <ms>`.
//
// `--console-origin <https origin>` (default layout only; release.mjs passes the origin of environments.json's
// `console_url`) adds lane's CONSOLE_ORIGIN under GATEWAY_FALLBACK_REGION: the console the entry's error help links
// name (`Manage API keys at <console>/#/app/keys.`, @gray/errors `helpSentence`), and the one origin whose pages may
// read the entry's answers (workers/gateway/src/cors.ts). The committed compose has no such line, so a render without
// the flag measures what it did before, and the errors then name the entry's own origin.
//
// `--api-origin <https origin>` and `--api-forward-public-key <key id>:<64 hex>` (default layout only; release.mjs passes
// environments.json's `api_url` origin and `api_forward_public_key`, docs/design/one-address.md) add lane's API_ORIGIN
// and LANE_API_FORWARD_PUBLIC_KEY under CONSOLE_ORIGIN (or GATEWAY_FALLBACK_REGION without it): the API Worker the
// entry forwards the paths without model content to (the key's status and the setup routes, no other), and the key
// whose x-gray-api-forward mark the entry accepts on a chat request the API Worker forwarded. The committed compose has
// neither line, so a render without the flags measures what it did before, and the entry then answers its 404 for those
// paths.
//
// Routing PR 9 (docs/confidential-lane-stack-routing.md section 9.1): `--release-public-key <64 hex>` and
// `--release-freshness-public-key <64 hex>` (the environment's, environments.json) set lane's list keys in either
// layout, and `--lane-peers true|false` (default layout only) sets LANE_PEERS and adds or removes egress's `-peer` and
// `-peer-link /run/peerlink/peerlink.sock` (docs/design/relay-outbound-only.md §3.2) to match. The gate refuses a compose whose keys are missing, malformed or one key twice, whose LANE_PEERS and `-peer`
// disagree, whose stack lane carries an entry's setting, or whose egress -max-body-bytes is below the lane's
// BODY_PARSE_MAX_BYTES. In the default layout it also holds egress's `-route-max-body-bytes` to at least the lane's
// largest form (LANE_FORM_MAX_BYTES, docs/design/standard-media-at-entry.md §2.3), its `-max-inflight-body-bytes` to at
// least the forms the lane holds together (LANE_FORM_HELD_MAX_BYTES) and 128 MiB beside them, and its `-memory-limit`
// to at least that budget and 128 MiB.
//
// relay-outbound-only §3.2, §3.8 (PR 1.4): the default layout's third service is `peerlink`, gray-peerlink in the entry
// role on its unix socket (PEERLINK_SOCKET), with no network (`network_mode: "none"`, the only service that may set
// it), its entrypoint and command fixed, and only the `peerlink-socket` volume, which the lane and egress mount too.
//
// `--gateway-enabled true|false` (default layout only; `true` when absent, the committed bytes) sets the app-compose's
// `gateway_enabled`, and in the Phala form `tproxy_enabled` and `features`' `tproxy-net` with it: `false` takes the
// entry off dstack's shared gateway once Cloudflare Spectrum reaches it through Phala's direct port instead
// (deploy/terraform-edge/README.md "The direct origin"). It is measured, so it changes the compose hash.
//
// `--target dstack|phala` defaults to `dstack`, whose bytes are unchanged. `phala` emits exactly the
// form Phala Cloud stores and measures (D101): it omits `requirements.platforms` (and `requirements`
// itself when `platforms` is its only member) and `storage_discard` (D100), and adds
// `features: ["kms","tproxy-net"]`, `init_script: []`, `key_provider_id` (the node KMS's `ca_pubkey`
// from the required `--kms-ca-pubkey`), `port_policy.ports[].pp: false`, `storage_fs: "zfs"` and
// `tproxy_enabled: true`. Phala keeps `docker_compose_file` and `pre_launch_script` byte for byte, so
// regenerating with the same flags reproduces the measured bytes and `compose_hash`.
//
// `--deploy-env`, `--tls-domain`, `--bridge-url`, `--keyset-not-after` and `--scheduler-pick-ms`
// rewrite the matching compose literal; `--tls-domain` sets it in `lane`, and `--image` rewrites both
// `image:` lines (one digest runs both services, D44/D45; D133 moved gray-acme into the lane container,
// so there is no separate acme service). `KEYSET_SUBJECT` is not a generator
// input: the entrypoint derives it from the app id at boot (D47), and a compose that sets it is
// refused rather than measured.
//
// checkCompose parses the compose with the `yaml` package (D58), so flow-style lists, long-form
// port maps and comments cannot hide a setting from the release gate.
//
// `--layout default|stack` (docs/confidential-lane-supply-implementation.md S1-S8, §9 B, S50, S54) picks the
// compose and its gate. `default` is compose.yaml, and its output is byte for byte what this
// generator always wrote. `stack` is compose.stack.yaml: a third-party relay's own image runs as a
// fourth service between the entry and egress, so its gate adds the stack's networks, users, limits,
// logging and start order (each allowed only where the layout has it, checked value by value), the relay's
// local image slot (`gray-relay-slot:boot`, `pull_policy: never`, S50), `allowed_envs` of the bridge seed,
// Gray's registry credential (S8/S8a), the two EAB names (D133) and the relay identity's four `GRAY_STACK_*` names
// (S54), the identity's interpolation (LANE_STACK_RELAY_ID on lane) and
// deploy/tee/pre-launch.stack.sh as the measured pre-launch script. `--pre-launch <path>` overrides the script for either layout.
// relay-outbound-only (docs/design/relay-outbound-only.md §3.8, §3.9, O1): the stack layout adds gray-peerlink, publishes
// no port, renders `gateway_enabled: false` and `port_policy.ports: []`, runs gray-acme self-signed (no EAB, no TLS
// name in the identity, no ACME account directory), and `--peer-entries <name>[,...]` (required for a release: the
// committed `.invalid` placeholder is refused) sets the entries the VM dials first, the environment's entry name.
// One stack compose serves every relay of a release (S54): it names no relay, so the relay flags of earlier
// versions are gone, and so are `--tls-domain` and `--lane-key-id` there (the identity is the app's encrypted
// env; the entrypoint derives the bridge key id from the app id).
// A stack render then runs `@gray/lane-compose`'s `checkSupplyAppCompose` (S7), the policy the relay's
// pull-token service runs, on its own output for either target, and prints the release list's `stack`
// member (S55); `--image` is required for that check.
//
//   node deploy/tee/app-compose.mjs --layout stack --image <gray digest ref> --deploy-env <env> \
//     --bridge-url <https origin> --keyset-not-after <unix seconds> [--target phala --kms-ca-pubkey <hex>]
//
// What dstack does with it (dstack v0.6.1, `dstack/dstack-types/src/lib.rs` `AppCompose`, and
// `docs/security/cvm-boundaries.md`): the guest receives these JSON bytes, hashes exactly them
// (`vmm/src/app/workdir.rs::app_compose_hash`) into RTMR3 as `compose-hash`, and runs
// `docker compose up` on the embedded text. So the bytes are the measured unit: every field below is
// either a security setting a reviewer must see or something the guest needs to start the app.
//
// Field-by-field (IMPLEMENTATION_NOTES.md §9 has the reasoning, and what Phala adds that this does not):
//
// - `manifest_version: "3"` (string): 0.6 guests read `requirements` only at "3", and an older guest
//   refuses the compose instead of silently ignoring the requirement. `docs/upgrading-to-0.6.md`.
// - `runner: "docker-compose"`: the embedded file is a compose file.
// - `public_logs` (`PUBLIC_LOGS`, owner 2026-11-12): `true` for the entry (the default layout), `false` for a
//   relay stack VM. Since Phala's log access of 2026-11-11 (dstack 0.6.3) it no longer publishes anything:
//   it lets the containers' stdout/stderr leave the VM to members of Gray's Phala workspace, through links
//   Phala signs per member (docs.phala.com/phala-cloud/monitoring/public-logs). The entry's containers log
//   only event names, ids and error codes (IMPLEMENTATION_NOTES.md §9, "public_logs"); a stack VM runs the
//   relay's own software, whose output Gray must not read, so its containers' logs never leave the VM. The
//   serial console and the VM's own stdout/stderr are readable to the workspace either way.
// - `public_sysinfo: false`: the lane's system info is not published (Phala relays it to the owner
//   anyway, `phala-deploy.mjs stats`). Set explicitly, because dstack's own default is `false` but a
//   reviewer should not have to know that to read this file.
// - `public_tcbinfo: true`: TCB/measurement info stays public — it is what a verifier needs, and it
//   contains no request data.
// - `kms_enabled: true` and `key_provider: "kms"`: keys are derived through dstack's KMS, so the host
//   cannot unseal what the CVM seals.
// - `allowed_envs` (D19, amended by D44): dstack's allowlist for **host-injected encrypted env** — the
//   `.encrypted-env` JSON the host drops into the shared directory and the CVM decrypts
//   (`docs/security/cvm-boundaries.md:127-129`). It holds the bridge seed (D17) plus the three
//   `DSTACK_DOCKER_*` names the measured `pre_launch_script` uses for `docker login`. No compose
//   service may reference those three (asserted below), so the host cannot use them to overwrite a
//   value the measured compose fixed. The image is public (ghcr.io/gray-ai-dev/gray-lane), so a lane's
//   env seals the three empty and the script skips the login; the names and the script stay measured as
//   they were, so the stack set every relay's gray-relay checks (@gray/lane-compose) does not change.
//   D133 adds `ACME_EAB_KID`/`ACME_EAB_HMAC_KEY`, the lane's External Account Binding for Google Trust
//   Services: they only choose which account registers at a CA that requires EAB, never the key.
// - `pre_launch_script` (D44): the text of `deploy/tee/pre-launch.sh`, embedded verbatim. dstack
//   sources it after dockerd and before `docker compose up` (`os/common/rootfs/app-compose.service:12-14`,
//   `os/common/rootfs/app-compose.sh:157-163`); it only runs `docker login` when all three registry
//   names are set. It is measured into the compose hash, and it is not a security gate
//   (`docs/security/security-best-practices.md:65-85`).
// - `secure_time: true`: receipts carry `served_at` (§7.3), so the clock must not be the host's.
// - `storage_discard: false`: the data disk does not return freed blocks to the host, so the host does
//   not learn allocation and deletion patterns. dstack's default is `true`; this trades disk reuse for
//   that leak, which is the right trade for a confidential lane. D100/D101: `--target phala` omits it
//   (Phala's schema refuses the member); the omission only reveals the encrypted disk's free-block
//   layout, and the measured compose/TDX quote still bind everything that matters.
// - `port_policy` (`PORT_POLICY_PORTS`): `restrict_mode: true`, so the gateway forwards only the listed ports and
//   rejects every other at TCP accept. The entry (default layout) lists 443, the lane, and 8090 (owner, 2026-11-23),
//   the dstack guest agent's external listener, which serves the containers' logs that `public_logs` lets out
//   (IMPLEMENTATION_NOTES.md §9.1: what the entry writes there, and the test that holds it). A relay stack VM lists
//   none (relay-outbound-only O1).
// - `gateway_enabled: true`: the dstack gateway routes to the app. **Only the TLS-passthrough forms
//   are usable for this lane**: the `s` suffix (`<app-id>-443s.<base-domain>`) or a custom domain with
//   a `_dstack-app-address` TXT record. The default `<app-id>-443.<base-domain>` host *terminates*
//   TLS at the gateway (`gateway/src/proxy.rs:155-168` sets `is_tls` only for the `s` suffix,
//   `:208-219` terminates otherwise), so the gateway would see plaintext and the client would see
//   its certificate, not the CVM's — a client pinning the keyset's TLS SPKI fails closed there.
//   `README.md` names the only address a customer should be handed. `--gateway-enabled false` (default layout
//   only) turns it off, for an entry that Spectrum reaches through Phala's direct port: the shared gateway then
//   routes nothing to the app, by the custom domain or by the `s` host.
// - `requirements.platforms: ["dstack-tdx"]`: the lane is a TDX lane (M0's target), so a guest on another
//   platform refuses the compose instead of running it unmeasured. D100/D101: `--target phala` omits
//   it (Phala's schema refuses `requirements.platforms`); the platform stays bound by the quote's TEE
//   type and the release list's OS measurements, which `gray-lane-verify` checks.
// - No `init_script` for dstack: nothing of ours runs before dockerd. The pre-launch script above only
//   authenticates dockerd for the pull; it does not gate the app. D101: Phala's normalized form adds
//   an empty `init_script: []`, so `--target phala` emits exactly that (and only that target).
// - D101's other Phala-normalized members: `features: ["kms","tproxy-net"]`, `storage_fs: "zfs"` and
//   `tproxy_enabled: true` describe the KMS and tproxy features Phala enables; `key_provider_id` is
//   the node KMS's `ca_pubkey`; `port_policy.ports[].pp` is Phala's per-port proxy flag (false).
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Alias, Document, LineCounter, Scalar, isScalar, isSeq, parseDocument } from "yaml";
import { GATEWAY_SETTINGS as SETTINGS } from "../../workers/packages/config/src/gateway.ts";
// The stack layout's environment rules (allowed_envs, the interpolations, the names no stack service sets and their
// formats) come from @gray/lane-compose's layout, the one source both stack gates read. layout.ts imports nothing, so
// it loads in a checkout that installed only deploy/tee, unlike the policy below.
import { STACK_LAYOUT, YAML_CORE_SCHEMA_TAGS, kmsUrlProblem } from "../../workers/packages/lane-compose/src/layout.ts";
import { PEER_TUNABLE_NAMES } from "./bin/entrypoint.mjs";

// S7: the stack layout's final gate is `@gray/lane-compose`, the policy the relay's pull-token service
// runs (checkSupplyGate below). It lives in the workers/ workspace, so its `yaml`, `@noble/hashes` and
// `@gray/json` resolve from workers/node_modules; this file's own `yaml` resolves from deploy/tee's (both
// pinned at 2.9.0). The default layout never needs it, and a checkout that installed only deploy/tee
// (CI's Phala deploy-tool job) still renders compose.yaml, so a failed load is kept, not thrown: the stack
// path refuses to render without the policy.
const SUPPLY_POLICY = await import("../../workers/packages/lane-compose/src/index.ts").then(
  (module) => ({ module }),
  (error) => ({ error }),
);

export const APP_NAME = "gray-lane";
export const MANIFEST_VERSION = "3";
export const RUNNER = "docker-compose";

/**
 * D100: the deployment targets. `dstack` is the full dstack v0.6.1 app-compose (the default, byte
 * for byte what this generator always wrote). `phala` omits the two members Phala Cloud's
 * `/cvms/provision` schema rejects as `extra_forbidden`; every other member and check is identical.
 */
export const TARGETS = Object.freeze(["dstack", "phala"]);

/** D100: the members `--target phala` omits (`requirements` itself when `platforms` is its only key). */
export const PHALA_OMITTED_MEMBERS = Object.freeze(["requirements.platforms", "storage_discard"]);

const here = dirname(fileURLToPath(import.meta.url));
export const COMPOSE_PATH = join(here, "compose.yaml");
export const APP_COMPOSE_PATH = join(here, "app-compose.json");
export const PRE_LAUNCH_PATH = join(here, "pre-launch.sh");

/**
 * D133: the External Account Binding names. gray-acme sends them only when it registers an account at
 * a CA whose directory requires EAB (Google Trust Services); the account then signs orders for a key
 * gray-acme generated in memory. A host-chosen EAB can therefore only change which account the
 * certificate is ordered under (a different account URI in the log), never the certificate key or
 * where it is written. The lane passes them through as `${NAME:-}`, never literals (the measured
 * compose is public).
 */
export const EAB_ENVS = Object.freeze(["ACME_EAB_KID", "ACME_EAB_HMAC_KEY"]);

/**
 * The env names host-injected encrypted env may set (dstack's `allowed_envs` is the allowlist for the
 * host-side `.encrypted-env` JSON, not for what the compose sets).
 *
 * D19, amended by D44: the bridge seed is the one value the lane itself must receive from the host
 * (D17). The three `DSTACK_DOCKER_*` names are read only by the measured `pre_launch_script`, whose
 * sole action is `docker login` before the pull. `TLS_SPKI_SHA256` is computed inside the CVM by
 * `bin/entrypoint.mjs` from this boot's certificate (D133) and is never read from the host.
 * `KEYSET_NOT_AFTER`, `LANE_BRIDGE_URL`, `LANE_KEY_ID`, `TEE_TYPE`, `DEPLOY_ENV`, `TLS_DOMAIN`,
 * `GUEST_AGENT_URL` and the gateway vars are literals in the measured `docker_compose_file`; a host
 * name for any of them is not in this allowlist, so dstack refuses to inject it. `LANE_RECEIPT_KEY_ID`
 * is neither a compose literal nor an entrypoint default: the gateway generates it per boot (D11/D56).
 * D133: the two EAB names (`EAB_ENVS`).
 */
export const ALLOWED_ENVS = Object.freeze([
  "LANE_BRIDGE_KEY_SEED",
  "DSTACK_DOCKER_REGISTRY",
  "DSTACK_DOCKER_USERNAME",
  "DSTACK_DOCKER_PASSWORD",
  ...EAB_ENVS,
]);

/** The registry credential names, which the measured compose must never reference (D44). */
export const REGISTRY_ENVS = Object.freeze(["DSTACK_DOCKER_REGISTRY", "DSTACK_DOCKER_USERNAME", "DSTACK_DOCKER_PASSWORD"]);

/** `image: registry/name@sha256:<64 hex>` — a digest, never a tag. */
const PINNED_IMAGE = /^[A-Za-z0-9][A-Za-z0-9._/:@-]*@sha256:[0-9a-f]{64}$/;
const PLACEHOLDER_DIGEST = /@sha256:0{64}$/;
// D133: spaces and tabs only around the value, never a newline: `\s*` let the trailing group run on into a
// comment line under `image:` and substituteImage dropped that line from the measured compose.
const IMAGE_LINE = /^([ \t]*image:[ \t]*)([^#\n]*?)([ \t]*(?:#.*)?)$/gm;

/**
 * The services of the measured compose (D63; D133 moved gray-acme into the lane container; relay-outbound-only §3.2
 * added the entry's peerlink).
 */
export const SERVICE_NAMES = Object.freeze(["egress", "lane", "peerlink"]);

/**
 * D94: the gate is a closed allowlist, not a denylist. These are exactly the top-level keys and the
 * per-service keys the committed compose uses. Anything else (include, extends, volumes_from,
 * env_file, secrets, configs, devices, network_mode, pid, ipc, privileged, cap_add, expose, ...) is
 * refused before the bytes are measured, whether this parser knows the key or not.
 */
export const TOP_LEVEL_KEYS = Object.freeze(["name", "services", "volumes"]);
export const SERVICE_KEYS = Object.freeze([
  "image", "restart", "depends_on", "ports", "entrypoint", "command", "environment", "volumes",
  "read_only", "tmpfs", "cap_drop", "security_opt", "ulimits", "logging",
]);
/**
 * The lane runs the image's own entrypoint (bin/entrypoint.mjs), which renders the config and starts gray-acme and
 * workerd. An entrypoint or command on lane would run something else under the measured image, so lane has neither.
 * egress and peerlink run other binaries of the image and set theirs.
 */
export const LANE_SERVICE_KEYS = Object.freeze(SERVICE_KEYS.filter((key) => key !== "entrypoint" && key !== "command"));

/**
 * D94: these names may never be set by a measured service (the rendered config is fixed). D133: nor
 * the entrypoint's host-test seams for the certificate (LANE_ACME, LANE_TLS_CERT, LANE_TLS_KEY), so the
 * measured lane always runs the image's gray-acme and serves the pair it wrote to ACME_KEY_DIR; nor
 * gray-acme's pre-D133 ACME_CERT_DIR, nor ACME_TLS_ALPN_ADDRESS, which the entrypoint sets to the lane's
 * own LISTEN_ADDRESS.
 */
export const FORBIDDEN_ENV_NAMES = Object.freeze([
  "LANE_RENDERED", "LANE_TEMPLATE", "LANE_RECEIPT_KEY_ID",
  "LANE_ACME", "LANE_TLS_CERT", "LANE_TLS_KEY", "ACME_CERT_DIR", "ACME_TLS_ALPN_ADDRESS",
  // docs/design/entry-replicas.md ER5: the entrypoint gives gray-acme a replica's name and its dns-01 socket itself;
  // ACME_DNS01_RESOLVERS is the simulator's DNS server for lego's propagation check, never a release's.
  "TLS_REPLICA_DOMAIN", "ACME_DNS01_SOCKET", "ACME_DNS01_RESOLVERS",
]);

/** What the committed compose allows each service to publish (D58). */
const SERVICE_PORTS = Object.freeze({
  egress: Object.freeze([]),
  lane: Object.freeze(["443:443"]),
  peerlink: Object.freeze([]),
});

/** D63: the only volume lane and egress may share, and where it is mounted. */
export const EGRESS_VOLUME = "egress-socket";
export const EGRESS_MOUNT = "/run/gray";
/**
 * docs/design/relay-sign-in-in-vm.md D1 (revision 3), stack layout only: egress makes the sign-in CA at its first start
 * in a boot and keeps the key on SIGN_IN_KEY_VOLUME, which only egress mounts. It writes the relay's trust bundle (the
 * system roots and the CA) to SIGN_IN_CA_VOLUME, which the relay mounts read-only at RELAY_SIGN_IN_CA_MOUNT. Both are
 * plain named volumes on the tmpfs docker root (S9): memory only, kept across an egress restart, new each boot. The
 * relay gains a file, no network path: the isolation check's allow and deny lists are unchanged.
 */
export const SIGN_IN_KEY_VOLUME = "egress-sign-in-key";
export const SIGN_IN_KEY_MOUNT = "/run/gray-sign-in-key";
export const SIGN_IN_CA_VOLUME = "egress-sign-in-ca";
export const SIGN_IN_CA_MOUNT = "/run/gray-sign-in-ca";
export const RELAY_SIGN_IN_CA_MOUNT = "/run/gray";
export const RELAY_SIGN_IN_CA_FILE = `${RELAY_SIGN_IN_CA_MOUNT}/sign-in-ca.pem`;
const SIGN_IN_BUNDLE = `${SIGN_IN_CA_MOUNT}/sign-in-ca.pem`;
/**
 * relay-outbound-only §3.2, §3.8: peerlink's socket volume and its mount, in both layouts. The lane and peerlink mount
 * it (and on an entry egress, which dials channel peers through peerlink's CONNECT); nothing else may, and peerlink
 * mounts nothing else.
 */
export const PEERLINK_SERVICE = "peerlink";
export const PEERLINK_VOLUME = "peerlink-socket";
export const PEERLINK_MOUNT = "/run/peerlink";
export const PEERLINK_SOCKET = `${PEERLINK_MOUNT}/peerlink.sock`;
/** The lane's setting that names peerlink's socket (bin/entrypoint.mjs `peerlinkLayout`). */
export const PEERLINK_SOCKET_ENV = "PEERLINK_SOCKET";
/** egress's flag that dials channel peers through peerlink (deploy/tee/egress config.go `-peer-link`). */
export const PEER_LINK_FLAG = "-peer-link";
/**
 * relay-outbound-only §3.2, §3.8: the entry's peerlink in the default layout, a closed allowlist of its keys and the
 * exact value of each fixed one. It has no network (`network_mode: "none"`, allowed on no other service), no
 * environment (its settings are peerlink's defaults), no port and no tmpfs; its one mount is checkPeerlinkSocket's.
 */
export const ENTRY_PEERLINK_KEYS = Object.freeze([
  "image", "restart", "entrypoint", "command", "network_mode", "volumes", "read_only", "cap_drop", "security_opt", "ulimits", "logging",
]);
export const ENTRY_PEERLINK_FIXED = Object.freeze({
  restart: "unless-stopped",
  entrypoint: ["/usr/local/bin/gray-peerlink"],
  command: ["-role", "entry", "-socket", PEERLINK_SOCKET],
  network_mode: "none",
  volumes: [`${PEERLINK_VOLUME}:${PEERLINK_MOUNT}`],
});
/** D63: the lane-only tmpfs the rendered config (with the bridge seed) lives on. */
export const LANE_RUN = "/run/lane";
/** D133: where gray-acme writes this boot's key and certificate: on the lane-only tmpfs. */
export const ACME_KEY_DIR = `${LANE_RUN}/tls`;
/** D133: the persistent volume (default layout) and the mount that hold only the ACME accounts. */
export const ACME_STATE_VOLUME = "lane-certs";
export const ACME_STATE_DIR = "/certs";
/**
 * Routing PR 9 (docs/confidential-lane-stack-routing.md sections 4.2-4.6): the environment's release-list public keys,
 * lane literals in both layouts (`--release-public-key`, `--release-freshness-public-key`). An entry verifies the stack
 * list with them before a stack VM gets any content (L1), and a stack VM in backend mode verifies an entry's hello
 * against the default list with them; neither may come from the host, so they are measured, 64 lower-case hex, and two
 * different keys (D134). `LANE_PEERS` (`--lane-peers`) is the default layout's entry switch, and egress's `-peer` runs
 * exactly when it is "true"; the relay-stack layout sets neither (a stack VM is never an entry, and egress refuses
 * -peer beside -relay-listen). The PEER_* tunables (bin/entrypoint.mjs `PEER_TUNABLE_NAMES`, @gray/config's rows) are
 * optional overrides on the default layout's lane, each inside its row's bounds.
 */
export const RELEASE_KEY_ENVS = Object.freeze(["LANE_RELEASE_PUBLIC_KEY", "LANE_RELEASE_FRESHNESS_PUBLIC_KEY"]);
/**
 * docs/design/lane-provider-routes.md §4, default layout only: egress serves the endpoint routes (`-routes`) with the
 * deployment's own zones denied to every row (`-route-deny-suffix usefallback.com,gray.ai`, @gray/snapshot's
 * ENTRY_ROUTE_DENY_SUFFIXES, which the lane's view applies before it pushes a row). Each spelled so, once.
 */
export const ROUTES_FLAG = "-routes";
export const ATTESTED_UPSTREAMS_FLAG = "-attested-upstreams";
export const ROUTE_DENY_SUFFIX_FLAG = "-route-deny-suffix";
export const ROUTE_DENY_SUFFIX = "usefallback.com,gray.ai";
/**
 * docs/design/standard-media-at-entry.md §2.3, default layout only: the /route/ kind's own body bound, spelled so,
 * once, with its value as the next argument. The entry forwards a held form whole through /route/, so the bound is at
 * least the lane's largest form: LANE_FORM_MAX_BYTES, which no compose literal sets (the entrypoint renders none), so
 * @gray/config's default is the lane's. At most ROUTE_MAX_BODY_BYTES_MAX, above which egress refuses to start
 * (deploy/tee/egress/config.go `maxRouteMaxBodyBytes`, 64 MiB).
 */
export const ROUTE_MAX_BODY_FLAG = "-route-max-body-bytes";
export const ROUTE_MAX_BODY_BYTES_MAX = 64 * 1024 * 1024;
/**
 * Largest `-max-body-bytes` egress accepts (deploy/tee/egress/config.go `maxMaxBodyBytes`, 32 MiB,
 * matching Anthropic's ANTHROPIC_REQUEST_BYTES). Above it egress refuses to start.
 */
export const EGRESS_MAX_BODY_BYTES_MAX = 32 * 1024 * 1024;
/**
 * docs/design/standard-media-at-entry.md §2.3, default layout only: what egress holds of request bodies at once
 * (`-max-inflight-body-bytes`, past which it answers 503 egress_limit) and its Go runtime's soft memory limit
 * (`-memory-limit`), each spelled so, once. The budget is at least the forms the lane holds together
 * (LANE_FORM_HELD_MAX_BYTES, which no compose literal sets, so @gray/config's default is the lane's) and, beside them, the
 * JSON the lane holds together (JSON_HELD_ENV, ENTRY_OTHER_BODY_BYTES in a compose without it) for the JSON bodies, peer hops and
 * control pushes that share it: a form the lane
 * admitted is never refused by its own egress. The limit is at least the budget and EGRESS_RUNTIME_BYTES. At most
 * INFLIGHT_BODY_BYTES_MAX, above which egress refuses to start (deploy/tee/egress/config.go
 * `maxMaxInflightBodyBytes`, 1 GiB).
 */
export const INFLIGHT_BODY_FLAG = "-max-inflight-body-bytes";
export const INFLIGHT_BODY_BYTES_MAX = 1024 * 1024 * 1024;
export const ENTRY_OTHER_BODY_BYTES = 128 * 1024 * 1024;
/**
 * Default layout only: the bodies above 4 MiB the lane holds at once (its literal LARGE_BODY_ENV) and egress's
 * LARGE_BODY_FLAG beside it, spelled so. Either one that is missing is LARGE_BODY_DEFAULT, as the lane (body-limits.ts
 * LANE_LARGE_BODY_MAX_CONCURRENT) and egress (deploy/tee/egress/config.go defaultLargeBodyMaxConcurrent) read it. Both name
 * the same number, and that many of the lane's largest body fit in the JSON it holds: a body the lane admitted is
 * never refused by its own egress. At most LARGE_BODY_MAX_CONCURRENT_MAX, above which both refuse to start.
 */
export const LARGE_BODY_ENV = "LANE_LARGE_BODY_MAX_CONCURRENT";
export const LARGE_BODY_FLAG = "-large-body-max-concurrent";
export const LARGE_BODY_DEFAULT = 4;
export const LARGE_BODY_MAX_CONCURRENT_MAX = 64;
/**
 * Default layout only: the JSON bodies the lane holds together, and their parsed size (body-limits.ts LANE_JSON_HELD_MAX_BYTES
 * and LANE_JSON_PARSED_HELD_MAX_BYTES, the defaults and the least). The second is five quarters of the first. The lane
 * refuses to start above the most, or when the two and its large-body slots do not fit together.
 */
export const JSON_HELD_ENV = "LANE_JSON_HELD_MAX_BYTES";
export const JSON_HELD_BYTES_MAX = 512 * 1024 * 1024;
/** The least of a pool above the default (body-limits.ts LANE_JSON_SHARED_LEAST_BYTES). */
export const JSON_HELD_SHARED_LEAST = 256 * 1024 * 1024;
export const JSON_PARSED_HELD_ENV = "LANE_JSON_PARSED_HELD_MAX_BYTES";
export const JSON_PARSED_HELD_DEFAULT = 160 * 1024 * 1024;
/**
 * `--lane-large-bodies wide`, default layout only: the six numbers of an entry on a larger machine, written together. Without
 * the option the compose names none of them but egress's budget and memory limit.
 */
export const LARGE_BODIES_WIDE = "wide";
export const ENTRY_WIDE_BODIES = Object.freeze({
  slots: 8,
  jsonHeldBytes: 256 * 1024 * 1024,
  jsonParsedHeldBytes: 320 * 1024 * 1024,
  inflightBodyBytes: 512 * 1024 * 1024,
  memoryLimitBytes: 640 * 1024 * 1024,
});
export const MEMORY_LIMIT_FLAG = "-memory-limit";
export const EGRESS_RUNTIME_BYTES = 128 * 1024 * 1024;
const RELEASE_KEY = /^[0-9a-f]{64}$/;
export const PEERS_ENV = "LANE_PEERS";
export const PEER_FLAG = "-peer";
export const PEER_TUNABLES = PEER_TUNABLE_NAMES;
/**
 * docs/design/entry-replicas.md ER2, default layout only: an entry replica's two settings on lane, both or neither.
 * `TLS_REPLICA_DOMAIN_PATTERN` (`--tls-replica-domain-pattern`) is the measured name pattern, for example
 * `lane-{n}.usefallback.com`: one `{n}`, in the first label, in the zone of the shared name (TLS_DOMAIN's parent).
 * `LANE_REPLICA` is the replica's index, 1 to REPLICA_MAX, and is not measured: it comes from the instance's
 * encrypted env, so the lane passes it through as REPLICA_EXPRESSION and it is one more name of `allowed_envs`. A
 * measured index would give every instance of the app the same name. The entrypoint renders the replica's name from
 * the two; an instance without an index is a single entry. A compose with neither measures what it did before.
 */
export const REPLICA_PATTERN_ENV = "TLS_REPLICA_DOMAIN_PATTERN";
export const REPLICA_ENV = "LANE_REPLICA";
export const REPLICA_EXPRESSION = "${LANE_REPLICA:-}";
/** The index's upper bound: a stack VM's entry list and gray-assistant's lane origins each hold 16. */
export const REPLICA_MAX = 16;
const REPLICA_PLACEHOLDER = "{n}";
const REPLICA_ENVS = Object.freeze([REPLICA_PATTERN_ENV, REPLICA_ENV]);
/**
 * Multi-SAN extra domains on an entry (default layout only): static lower-case DNS names (`--tls-extra-domains`)
 * and/or extra replica name patterns (`--tls-extra-replica-patterns`, each holding `{n}` once in its first label).
 * Omitted when unset so existing rendered compose hashes stay unchanged.
 */
export const EXTRA_TLS_DOMAINS_ENV = "TLS_EXTRA_DOMAINS";
export const EXTRA_TLS_REPLICA_PATTERNS_ENV = "TLS_EXTRA_REPLICA_DOMAIN_PATTERNS";
const EXTRA_TLS_ENVS = Object.freeze([EXTRA_TLS_DOMAINS_ENV, EXTRA_TLS_REPLICA_PATTERNS_ENV]);
/**
 * Maximum total DNS SANs an entry certificate may request (TLS_DOMAIN + optional TLS_REPLICA_DOMAIN + extra static
 * domains + extra replica patterns), matching @gray/lane-wire ACME_NAMES_MAX (32).
 */
export const ACME_NAMES_MAX = 32;
/** `--console-origin`, default layout only: the console's origin, a gateway var (@gray/config CONSOLE_ORIGIN). */
const CONSOLE_ORIGIN_ENV = "CONSOLE_ORIGIN";
/** `--api-origin`, default layout only: the API Worker the entry forwards the paths it does not serve to. */
const API_ORIGIN_ENV = "API_ORIGIN";
/** `--api-forward-public-key`, default layout only: the API Worker's forward key, `<key id>:<64 lowercase hex>`. */
const API_FORWARD_KEY_ENV = "LANE_API_FORWARD_PUBLIC_KEY";
/** The one-address settings (docs/design/one-address.md) only an entry may carry. */
const API_FORWARD_ENVS = Object.freeze([API_ORIGIN_ENV, API_FORWARD_KEY_ENV]);
/** `--tunnel-ticket-public-key`, default layout only: dedicated Ed25519 public key verifying `x-gray-tunnel-ticket` (64 lower-case hex). */
export const TUNNEL_TICKET_KEY_ENV = "LANE_TUNNEL_TICKET_PUBLIC_KEY";
/**
 * `--lane-private-pools`, default layout only: `on` or `off`, whether the entry asks lane-bridge for the private pools with
 * its snapshot reads (@gray/config LANE_PRIVATE_POOLS, the gateway's `lanePrivatePools`). Measured: it decides whether a
 * pool member's request is resolved into its pool at the entry.
 */
export const PRIVATE_POOLS_ENV = "LANE_PRIVATE_POOLS";
/**
 * `--routing-congestion-mode`, default layout only: `off`, `redraw_only`, or `all` (@gray/config
 * ROUTING_CONGESTION_MODE, the gateway's `routingCongestionMode`). Measured: decides whether the entry runs
 * isolate-local SoftCapacity congestion pricing during utility ranking.
 */
export const ROUTING_CONGESTION_MODE_ENV = "ROUTING_CONGESTION_MODE";
const ROUTING_CONGESTION_MODES = Object.freeze(["off", "redraw_only", "all"]);
/**
 * `--lane-video-v25-wire`, default layout only: `off`, `on` or `input_terms` (@gray/config LANE_VIDEO_V25_WIRE, the gateway's
 * `laneVideoV25Wire`). Measured: decides whether entry video job writers emit Video Protocol v2.5 wire fields
 * (`seconds_requested`, `input_media_held`, `input_media_billed`) and treat v2.5 offers as routable.
 */
export const VIDEO_V25_WIRE_ENV = "LANE_VIDEO_V25_WIRE";
const VIDEO_V25_WIRE_VALUES = Object.freeze(["off", "on", "input_terms"]);
/**
 * `--lane-fides-upstreams`, default layout only: `off`, `on` or `served` (@gray/config LANE_FIDES_UPSTREAMS, the gateway's
 * `laneFidesUpstreams`). Measured: decides whether the entry verifies, pins and sends to `fides-cvm/v1` attested
 * upstreams, keeping the evidence it checked them with; `served` also gives that evidence to the receipt's owner. `on`
 * and `served` also give egress `-fides-upstreams` (FIDES_UPSTREAMS_FLAG), and only they: absent or `off`, the
 * compose is the one measured before the setting existed (docs/design/attested-upstream-rollout.md section 7.3).
 */
export const FIDES_UPSTREAMS_ENV = "LANE_FIDES_UPSTREAMS";
export const FIDES_UPSTREAMS_FLAG = "-fides-upstreams";
const FIDES_UPSTREAMS_VALUES = Object.freeze(["off", "on", "served"]);
/** Whether a LANE_FIDES_UPSTREAMS value sends to fides upstreams (and so needs egress -fides-upstreams): `on` and `served`. */
export function fidesUpstreamsSend(value) {
  return value === "on" || value === "served";
}
/**
 * `--client-front`, default layout only: `on` puts gray-peerlink's front between the clients and workerd, so a client
 * that closes its connection aborts its request at once (bin/entrypoint.mjs `clientFrontLayout`); `observe` puts it there
 * to count alone. Absent is off, and the compose is then the one measured before the setting existed. The entrypoint
 * refuses it in the stack layout.
 */
export const CLIENT_FRONT_ENV = "LANE_CLIENT_FRONT";
/** What `--client-front`, and an environment's `client_front`, may say. */
export const CLIENT_FRONTS = Object.freeze(["on", "off", "observe"]);
/**
 * Multi-set entry composes (`--entry-sets 1|2`, environments.json `entry_sets`): a `tdx.large` VM can run 2
 * whole isolated entry sets (`lane`, `egress`, `peerlink` and `lane-2`, `egress-2`, `peerlink-2`) behind one `front`
 * container (`gray-peerlink -role front -sets lane:443,lane-2:443`). When `entry_sets === 1` (or omitted), output stays
 * byte-for-byte identical to the single-set compose and none of these three variables may appear. `entry_sets: 3` is
 * disallowed until per-set body-cap work brings worst-case per-set peak RAM (measured 1,482 MiB) within a 3-set cap.
 */
export const ENTRY_SETS_ALLOWED = Object.freeze([1, 2]);
export const ENTRY_SETS_ENV = "LANE_ENTRY_SETS";
export const REPLICA_OFFSET_ENV = "LANE_REPLICA_OFFSET";
export const REPLICA_STRIDE_ENV = "LANE_REPLICA_STRIDE";
export const MULTI_SET_STRIDE = 2;
export const MULTI_SET_ENVS = Object.freeze([ENTRY_SETS_ENV, REPLICA_OFFSET_ENV, REPLICA_STRIDE_ENV]);
export const FRONT_SERVICE = "front";
export const MULTI_SET_ENTRY_SHAPE = "tdx.large";
/** Nominal host RAM per Phala entry VM shape (`deploy/tee/release/os-images/<hash>/measured.md`). */
export const ENTRY_HOST_RAM_BYTES = Object.freeze({ "tdx.large": 8 * 1024 ** 3, "tdx.medium": 4 * 1024 ** 3 });
/**
 * Measured guest `MemTotal` on live Phala `tdx.large` CVMs (2026-12-31, deploy/tee/e2e/peer-entry.test.mjs):
 * 7,494 MiB (~698 MiB of the 8,192 MiB nominal VM RAM is reserved by TDX/BIOS/kernel before Linux reports MemTotal).
 */
const TDX_LARGE_MEASURED_GUEST_MEM_MIB = 7494;
/**
 * Container `mem_limit` sum cap on `tdx.large`: 7 GiB (7,168 MiB), strictly below the 8,192 MiB nominal VM RAM and
 * leaving 326 MiB below the 7,494 MiB measured guest `MemTotal` for OS, dstack guest agent, and dockerd without swap.
 * Rendered `N = 2` stays well under this cap at 6,144 MiB (1,350 MiB below 7,494 MiB). `N = 3` is disallowed until
 * per-set worst-case memory cap work lands (measured worst-case peak is 1,482 MiB per set).
 */
export const MULTI_SET_MAX_MEM_LIMIT_BYTES = 7 * 1024 ** 3;
export const MULTI_SET_TOP_LEVEL_KEYS = Object.freeze(["name", "services", "networks", "volumes"]);
export const ENTRY_FRONT_KEYS = Object.freeze([
  "image", "restart", "ports", "entrypoint", "command", "networks",
  "read_only", "cap_drop", "security_opt", "ulimits", "mem_limit", "stop_grace_period", "logging",
]);
/**
 * `front` stop grace period in multi-set composes: strictly greater than the 15-minute drain bound (ER9) so Docker
 * does not SIGKILL `front` after its 10 s default while in-flight connections finish draining.
 */
export const FRONT_STOP_GRACE_PERIOD = "16m";
export const FRONT_STOP_GRACE_MIN_MS = 15 * 60 * 1000;
/**
 * Default per-service hard `mem_limit` values for multi-set entry composes on `tdx.large` (`N = 2`, default body
 * profile only; `lane_large_bodies: "wide"` and `entry_sets: 3` are disallowed):
 * - N = 2: 256 + 2 * (2048 + 640 + 256) = 6,144 MiB (6.00 GiB; 1,350 MiB below 7,494 MiB measured guest MemTotal)
 */
export const MULTI_SET_MEM_LIMITS = Object.freeze({
  front: "256m",
  peerlink: "256m",
  egress: "640m",
  lane: Object.freeze({ 2: "2048m" }),
});
/** Default single-set egress in-flight body budget (384 MiB) and soft memory limit (512 MiB), ceiling for N > 1. */
const ENTRY_DEFAULT_INFLIGHT_BODY_BYTES = 402_653_184;
const ENTRY_DEFAULT_MEMORY_LIMIT_BYTES = 536_870_912;
/** Every lane setting of routing PR 9 only an entry may carry. */
const ENTRY_ENVS = Object.freeze([PEERS_ENV, TUNNEL_TICKET_KEY_ENV, PRIVATE_POOLS_ENV, ROUTING_CONGESTION_MODE_ENV, VIDEO_V25_WIRE_ENV, LARGE_BODY_ENV, JSON_HELD_ENV, JSON_PARSED_HELD_ENV, FIDES_UPSTREAMS_ENV, ...MULTI_SET_ENVS, ...PEER_TUNABLES]);
/** Go's flag package reads `-name`, `--name`, `-name=v` and `--name=v` alike; the gate reads every spelling. */
function goFlag(name) {
  return new RegExp(`^--?${name}(?:=.*)?$`);
}
/** D58: KEYSET_NOT_AFTER is in (now, now + 400 days], and never the year-2100 default (D5). */
export const KEYSET_WINDOW_SECONDS = 400 * 24 * 60 * 60;
export const FORBIDDEN_KEYSET_NOT_AFTER = 4102444800;

/**
 * The two compose layouts (implementation plan S1). `default` is compose.yaml (gray-selfhost and the
 * sealed-credential relays); `stack` is compose.stack.yaml, where a relay's own image runs in the VM.
 */
export const LAYOUTS = Object.freeze(["default", "stack"]);
/**
 * The measured `public_logs` per layout (owner, 2026-11-12; the header's field list says why): the entry's container
 * logs are readable to Gray's Phala workspace, a relay stack VM's never leave it. @gray/lane-compose's stack policy
 * (`STACK_LAYOUT.appCompose.common.public_logs`) refuses anything but `false`; lane-verify's gates test holds the two
 * to each other.
 */
export const PUBLIC_LOGS = Object.freeze({ default: true, stack: false });
/**
 * The measured `port_policy.ports` per layout (the header's field list says why). The entry forwards 443 and, since the
 * owner's decision of 2026-11-23, 8090: the dstack guest agent's external listener, which serves the containers' logs
 * (`public_logs` above) to Phala Cloud's log reader. A relay stack VM takes no inbound connection
 * (relay-outbound-only O1), and @gray/lane-compose's stack policy refuses any port.
 */
export const PORT_POLICY_PORTS = Object.freeze({ default: Object.freeze([443, 8090]), stack: Object.freeze([]) });

export const STACK_COMPOSE_PATH = join(here, "compose.stack.yaml");
export const STACK_APP_COMPOSE_PATH = join(here, "app-compose.stack.json");
/** The stack layout's measured pre-launch script (S9); another package writes it. */
export const STACK_PRE_LAUNCH_PATH = join(here, "pre-launch.stack.sh");

/**
 * S8/S8a/S54: the stack's host-injected env is the bridge seed, Gray's registry credential (which only the measured
 * pre-launch reads; empty for the public image, which it then pulls without a login, and set only for a release on the
 * earlier private image, deploy/tee/release/stack-env.mjs; no service may reference it, REGISTRY_ENVS) and the relay's
 * identity, which pre-launch validates and measures into RTMR3 before lane reads its relay id
 * (STACK_INTERPOLATIONS). The relay's registry login uses the pull token (§4), never env. relay-outbound-only §3.9:
 * no EAB (gray-acme is self-signed in this layout) and no GRAY_STACK_TLS_DOMAIN (the VM has no public name).
 * @gray/lane-compose's `STACK_LAYOUT.allowedEnvs` is the list.
 */
export const STACK_ALLOWED_ENVS = Object.freeze([...STACK_LAYOUT.allowedEnvs]);

/** S2: the stack's services (D133 merged acme into lane). `relay` is the only one that runs the relay's image. */
export const STACK_SERVICE_NAMES = Object.freeze(["egress", "isolation-check", "lane", "peerlink", "relay"]);
export const RELAY_SERVICE = "relay";
export const STACK_TOP_LEVEL_KEYS = Object.freeze(["name", "services", "networks", "volumes"]);
/** S50: the relay's local image slot: pre-launch tags the relay's signed choice into it; compose never pulls it. */
export const RELAY_SLOT_IMAGE = "gray-relay-slot:boot";

/**
 * S2-S5, §9 B: the stack's closed allowlist, per service. A key is allowed only on the service that
 * has it in compose.stack.yaml. D133: lane no longer waits for a one-shot acme service, so it has no
 * `depends_on`.
 */
export const STACK_SERVICE_KEYS = Object.freeze({
  // relay-outbound-only O1: no `ports` on any stack service.
  lane: Object.freeze([
    "image", "restart", "user", "group_add", "networks", "environment", "volumes",
    "read_only", "tmpfs", "cap_drop", "security_opt", "ulimits", "oom_score_adj", "logging",
  ]),
  peerlink: Object.freeze([
    "image", "restart", "entrypoint", "command", "user", "group_add", "networks", "volumes",
    "read_only", "cap_drop", "security_opt", "ulimits", "oom_score_adj", "logging",
  ]),
  egress: Object.freeze([
    "image", "restart", "entrypoint", "command", "user", "group_add", "networks", "volumes",
    "read_only", "tmpfs", "cap_drop", "security_opt", "ulimits", "oom_score_adj", "logging", "healthcheck",
  ]),
  "isolation-check": Object.freeze([
    "image", "restart", "depends_on", "entrypoint", "command", "user", "networks",
    "read_only", "cap_drop", "security_opt", "ulimits", "oom_score_adj", "logging",
  ]),
  relay: Object.freeze([
    "image", "pull_policy", "restart", "depends_on", "user", "environment", "networks", "read_only", "tmpfs", "volumes",
    "cap_drop", "security_opt", "ulimits", "mem_limit", "memswap_limit", "pids_limit", "cpus", "oom_score_adj", "logging",
  ]),
});

/**
 * relay-outbound-only §3.9: the stack's lane runs gray-acme in its self-signed mode (ACME_SELF_SIGNED "1"): no CA,
 * no ACME account and no persistent directory, so S2a's lane-certs bind is gone and no ACME setting but the key's
 * directory may be set.
 */
export const STACK_ACME_SELF_SIGNED = "1";
/** The ACME-mode settings the stack's lane must not set (gray-acme refuses each in its self-signed mode). */
const STACK_ACME_FORBIDDEN = Object.freeze(["TLS_DOMAIN", "ACME_DIRECTORY_URLS", "ACME_DIRECTORY_URL", "ACME_STATE_DIR", "ACME_EMAIL", ...EAB_ENVS]);
export const CERTS_MOUNT = ACME_STATE_DIR;

/** S2b: lane's uid and gid. */
const STACK_LANE_USER = "10001:10001";

/**
 * S3: lane's listener is its own `front` address, never `*:443`: a wildcard listener is also reachable at
 * 10.231.10.2:443 from the relay's network, which the isolation check refuses. relay-outbound-only §3.8: peerlink
 * (10.231.12.4) pipes the entry's streams to it; nothing is published.
 */
export const STACK_LANE_LISTEN_ADDRESS = "10.231.12.2:443";


/** S5: Gray's services log locally, capped, because the docker root is a tmpfs (S9). */
const GRAY_LOGGING = Object.freeze({ driver: "local", options: { "max-size": "10m", "max-file": "2" } });

/**
 * Ruling 2026-12-14: every service of the entry compose logs to Docker's `local` driver, capped at three 20 MiB files
 * (Docker reads "20m" as 20 MiB). The entry's docker root is on its persistent disk (pre-launch.sh leaves
 * /var/lib/docker there), so Docker's default json-file driver, which never rotates, would grow until the disk is full.
 * Worst case 180 MiB of logs: 3 containers x 3 files x 20 MiB.
 */
export const ENTRY_LOGGING = Object.freeze({ driver: "local", options: Object.freeze({ "max-size": "20m", "max-file": "3" }) });

/**
 * S2-S6, §9 B: the exact value of every stack-only setting, per service. The gate compares each
 * one (parsed, with keys in any order) and refuses a missing or different value; the rules shared
 * with compose.yaml (isolation, mounts, ports, identity) run as well.
 */
export const STACK_FIXED = Object.freeze({
  lane: Object.freeze({
    restart: "unless-stopped",
    user: STACK_LANE_USER,
    // 10100 opens egress.sock, 10101 peerlink.sock (relay-outbound-only §3.8).
    group_add: ["10100", "10101"],
    networks: { front: { ipv4_address: "10.231.12.2" }, relay_in: { ipv4_address: "10.231.10.2" } },
    volumes: ["/var/run/dstack.sock:/var/run/dstack.sock", `${EGRESS_VOLUME}:${EGRESS_MOUNT}`, `${PEERLINK_VOLUME}:${PEERLINK_MOUNT}`],
    tmpfs: ["/tmp", "/run/lane:mode=0700,uid=10001,gid=10001"],
    oom_score_adj: -500,
    logging: GRAY_LOGGING,
  }),
  egress: Object.freeze({
    restart: "unless-stopped",
    entrypoint: ["/usr/local/bin/gray-egress"],
    // S17 and the 32 MiB body profile (@gray/lane-compose STACK_LAYOUT.bodyProfiles; compose.stack.yaml names the
    // budget): 32 MiB bodies, a 320 MiB stack budget, a 512 MiB soft limit. No -max-inflight-body-bytes: egress takes
    // what the limit leaves (512 - 320 - 32 = 160 MiB). Kits from 1.12.0 accept this command; up to 1.11.2 they refuse it.
    command: ["-socket", "/run/gray/egress.sock", "-max-body-bytes", "33554432", "-relay-listen", "10.231.11.2:8080", "-stack-max-bytes", "335544320", "-memory-limit", "536870912",
      "-sign-in-key-dir", SIGN_IN_KEY_MOUNT, "-sign-in-bundle", SIGN_IN_BUNDLE],
    user: "10002:10002",
    group_add: ["10100"],
    // S3: a fixed front address too, so docker's dynamic allocation (which starts at .2) can never
    // take lane's 10.231.12.2 when egress starts first.
    networks: { front: { ipv4_address: "10.231.12.3" }, relay_out: { ipv4_address: "10.231.11.2" } },
    volumes: [`${EGRESS_VOLUME}:${EGRESS_MOUNT}`, `${SIGN_IN_KEY_VOLUME}:${SIGN_IN_KEY_MOUNT}`, `${SIGN_IN_CA_VOLUME}:${SIGN_IN_CA_MOUNT}`],
    tmpfs: ["/tmp"],
    oom_score_adj: -500,
    logging: GRAY_LOGGING,
    // D1: healthy once the relay's trust bundle is written (egress writes it before its relay listener serves).
    healthcheck: { test: ["CMD", "/usr/local/bin/gray-egress", "-check-file", SIGN_IN_BUNDLE], interval: "2s", timeout: "5s", retries: 60 },
  }),
  // relay-outbound-only §3.2, §3.8: peerlink's VM role on front only, its socket shared with lane only.
  peerlink: Object.freeze({
    restart: "unless-stopped",
    entrypoint: ["/usr/local/bin/gray-peerlink"],
    command: ["-role", "vm", "-socket", PEERLINK_SOCKET, "-lane", "10.231.12.2:443"],
    user: "10005:10005",
    group_add: ["10101"],
    networks: { front: { ipv4_address: "10.231.12.4" } },
    volumes: [`${PEERLINK_VOLUME}:${PEERLINK_MOUNT}`],
    oom_score_adj: -500,
    logging: GRAY_LOGGING,
  }),
  "isolation-check": Object.freeze({
    restart: "no",
    depends_on: { lane: { condition: "service_started" }, egress: { condition: "service_started" }, peerlink: { condition: "service_started" } },
    entrypoint: ["/usr/local/bin/gray-isolation-check"],
    // §9 B: the only endpoints the relay's position may reach (and must), and the bound on waiting
    // for them; the check's item list is fixed in the binary. D133: the wait includes lane's
    // certificate order (gray-acme runs in lane before workerd listens), so it is the check's maximum,
    // 10 minutes: a failed first order's 5-minute hold and a second order fit.
    // relay-outbound-only §3.8: no port of front's bridge, lane, egress or peerlink answers the relay's position.
    command: ["-allow", "10.231.10.2:8081,10.231.11.2:8080", "-deny", "10.231.12.1,10.231.12.2,10.231.12.3,10.231.12.4", "-wait", "10m"],
    user: "10004:10004",
    networks: { relay_in: { ipv4_address: "10.231.10.4" }, relay_out: { ipv4_address: "10.231.11.4" } },
    oom_score_adj: -500,
    logging: GRAY_LOGGING,
  }),
  relay: Object.freeze({
    // S50: the slot, never pulled.
    image: RELAY_SLOT_IMAGE,
    pull_policy: "never",
    restart: "unless-stopped",
    depends_on: { "isolation-check": { condition: "service_completed_successfully" }, egress: { condition: "service_healthy" } },
    user: "10003:10003",
    environment: {
      GRAY_RELAY_LISTEN: "0.0.0.0:3000",
      GRAY_RELAY_CONFIG_URL: "http://10.231.10.2:8081/v1/relay/config",
      GRAY_EGRESS_URL: "http://10.231.11.2:8080",
      TMPDIR: "/tmp",
      GRAY_DATA_DIR: "/data",
      // D1: every common TLS stack reads the trust bundle (system roots and the sign-in CA) from one of these.
      SSL_CERT_FILE: RELAY_SIGN_IN_CA_FILE,
      NODE_EXTRA_CA_CERTS: RELAY_SIGN_IN_CA_FILE,
      REQUESTS_CA_BUNDLE: RELAY_SIGN_IN_CA_FILE,
      CURL_CA_BUNDLE: RELAY_SIGN_IN_CA_FILE,
    },
    // D1: the trust bundle, read-only; the key's volume is egress's alone.
    volumes: [`${SIGN_IN_CA_VOLUME}:${RELAY_SIGN_IN_CA_MOUNT}:ro`],
    networks: { relay_in: { ipv4_address: "10.231.10.3" }, relay_out: { ipv4_address: "10.231.11.3" } },
    // S5/S21a: sized, and owned by the relay's uid whatever the image holds at those paths.
    tmpfs: ["/tmp:size=256m,uid=10003,gid=10003,mode=1777", "/data:size=512m,uid=10003,gid=10003,mode=0700"],
    mem_limit: "1536m",
    memswap_limit: "1536m",
    pids_limit: 512,
    cpus: 1.5,
    oom_score_adj: 500,
    logging: { driver: "none" },
  }),
});

/**
 * S3: the stack's networks, exactly. Only `front` routes out (and carries the published 443); its subnet
 * is fixed so lane's client listener can name its address. The relay bridges' names are fixed for
 * pre-launch.
 */
export const STACK_NETWORKS = Object.freeze({
  front: { driver: "bridge", ipam: { config: [{ subnet: "10.231.12.0/24" }] } },
  relay_in: {
    driver: "bridge",
    internal: true,
    driver_opts: { "com.docker.network.bridge.name": "gr-relay-in" },
    ipam: { config: [{ subnet: "10.231.10.0/24" }] },
  },
  relay_out: {
    driver: "bridge",
    internal: true,
    driver_opts: { "com.docker.network.bridge.name": "gr-relay-out" },
    ipam: { config: [{ subnet: "10.231.11.0/24" }] },
  },
});

/**
 * D63/S2a/S2b: the stack's only named volume is the egress socket's, a plain local volume: docker fills
 * it from the image's /run/gray (10002:10100, 2750) on first use, and the docker root it lives on is a
 * tmpfs (S9). A tmpfs-driver volume is mounted empty and root-owned (measured), losing that ownership.
 */
export const STACK_VOLUMES = Object.freeze({
  [EGRESS_VOLUME]: {},
  // relay-outbound-only §3.8: peerlink's socket, the same kind (filled from the image's /run/peerlink, 10005:10101 2750).
  [PEERLINK_VOLUME]: {},
  // D1: the sign-in CA's key (egress only) and the relay's trust bundle (egress writes, the relay reads).
  [SIGN_IN_KEY_VOLUME]: {},
  [SIGN_IN_CA_VOLUME]: {},
});

/**
 * D17, S8/S4: the bridge seed's name and its one form in either layout, `${LANE_BRIDGE_KEY_SEED:-}`: the seed comes
 * from the encrypted env, so a literal seed (or any other spelling) never enters a measured compose (checkSeed).
 */
export const SEED_ENV = STACK_LAYOUT.seed.name;
export const SEED_EXPRESSION = STACK_LAYOUT.seed.expression;
const SEED_PATH = `services.lane.environment.${SEED_ENV}`;
/**
 * S4/S8/S54: every interpolation the stack compose may hold, by path: lane's seed and the identity's relay id
 * (@gray/lane-compose `STACK_LAYOUT.interpolations`, the list).
 */
export const STACK_INTERPOLATIONS = Object.freeze({ ...STACK_LAYOUT.interpolations });
/** S54: the identity's one interpolation (relay-outbound-only §3.9 removed the TLS name's), exactly this expression. */
export const STACK_RELAY_ID_EXPRESSION = STACK_INTERPOLATIONS["services.lane.environment.LANE_STACK_RELAY_ID"];
/**
 * D17, D133, ER2: every interpolation the default compose may hold, by path, each exactly its expression: lane's bridge
 * seed, the two EAB names and an entry replica's index (REPLICA_EXPRESSION, which `--tls-replica-domain-pattern` adds).
 * Any other `$` would let the host's encrypted env change what the measured bytes run.
 */
export const DEFAULT_INTERPOLATIONS = Object.freeze({
  [SEED_PATH]: SEED_EXPRESSION,
  ...Object.fromEntries(EAB_ENVS.map((name) => [`services.lane.environment.${name}`, `\${${name}:-}`])),
  [`services.lane.environment.${REPLICA_ENV}`]: REPLICA_EXPRESSION,
});
/** relay-outbound-only §3.2: the stack lane's default entry list (--peer-entries), lower-case DNS names, comma-separated. */
export const PEER_ENTRIES_ENV = "LANE_PEER_ENTRIES";
/**
 * P2c-2 (docs/design/relay-no-always-on-host.md H9): the KMS a stack lane re-checks its app key with every 10 minutes
 * (--kms-url), rendered only for an app on an on-chain KMS, where the relay's contract decides whether the KMS gives
 * the app its keys. Absent, the VM keeps no lease (a phase-1 app on Phala's own KMS), and its compose is byte for byte
 * the one before. A lane literal, so it is measured: Gray's unmeasured environment cannot turn the lease off or point it
 * elsewhere (the entrypoint pins the KMS's certificate to the measured key provider whatever the URL names).
 */
export const KMS_URL_ENV = "LANE_KMS_URL";
/**
 * P2e (docs/design/relay-no-always-on-host.md §3.1, 13.11): the relay's vault on the data disk, bound read-write into
 * lane at the same path for an app with a KMS lease (--kms-url) and for no other. Pre-launch binds the data disk's
 * gray-persist at /var/lib/gray-persist (S9.1) and creates this directory owned by lane's uid, mode 0700; the lane's
 * supervisor serves it to the Worker (deploy/tee/bin/vault-disk.mjs). @gray/lane-compose `STACK_LAYOUT.vaultBind`.
 */
export const VAULT_BIND_PATH = "/var/lib/gray-persist/relay";
export const VAULT_BIND = `${VAULT_BIND_PATH}:${VAULT_BIND_PATH}`;
const DSTACK_SOCKET_BIND = "/var/run/dstack.sock:/var/run/dstack.sock";

/** What each layout's gate and output use; `default` is exactly the generator before layouts. */
const LAYOUT_SPECS = Object.freeze({
  default: Object.freeze({
    name: "default",
    label: "compose.yaml",
    composePath: COMPOSE_PATH,
    appComposePath: APP_COMPOSE_PATH,
    preLaunchPath: PRE_LAUNCH_PATH,
    services: SERVICE_NAMES,
    topLevelKeys: TOP_LEVEL_KEYS,
    serviceKeys: (name) => (name === PEERLINK_SERVICE ? ENTRY_PEERLINK_KEYS : name === "lane" ? LANE_SERVICE_KEYS : SERVICE_KEYS),
    logging: () => ENTRY_LOGGING,
    loggingRef: "ruling 2026-12-14",
    ports: SERVICE_PORTS,
    allowedEnvs: ALLOWED_ENVS,
    interpolations: DEFAULT_INTERPOLATIONS,
    interpolationWho: "the measured compose",
    interpolationRefs: "D17/D133/ER2",
    identityNames: "TLS_DOMAIN, LANE_BRIDGE_URL, KEYSET_NOT_AFTER, LANE_RELEASE_PUBLIC_KEY, LANE_RELEASE_FRESHNESS_PUBLIC_KEY",
    certsBind: undefined,
    vaultBind: undefined,
    bindRule: "only lane's guest-agent socket /var/run/dstack.sock may be bind-mounted (D94)",
  }),
  stack: Object.freeze({
    name: "stack",
    label: "compose.stack.yaml",
    composePath: STACK_COMPOSE_PATH,
    appComposePath: STACK_APP_COMPOSE_PATH,
    preLaunchPath: STACK_PRE_LAUNCH_PATH,
    services: STACK_SERVICE_NAMES,
    topLevelKeys: STACK_TOP_LEVEL_KEYS,
    serviceKeys: (name) => (Object.hasOwn(STACK_SERVICE_KEYS, name) ? STACK_SERVICE_KEYS[name] : []),
    logging: (name) => STACK_FIXED[name].logging,
    loggingRef: "S5",
    // relay-outbound-only O1: no stack service publishes a port.
    ports: Object.freeze(Object.fromEntries(STACK_SERVICE_NAMES.map((name) => [name, Object.freeze([])]))),
    allowedEnvs: STACK_ALLOWED_ENVS,
    interpolations: STACK_INTERPOLATIONS,
    interpolationWho: "the stack",
    interpolationRefs: "S4/S8/S54",
    identityNames: "LANE_BRIDGE_URL, KEYSET_NOT_AFTER, LANE_RELEASE_PUBLIC_KEY, LANE_RELEASE_FRESHNESS_PUBLIC_KEY, LANE_PEER_ENTRIES (--peer-entries)",
    certsBind: undefined,
    vaultBind: VAULT_BIND_PATH,
    bindRule:
      "only lane's guest-agent socket /var/run/dstack.sock may be bind-mounted (D94; relay-outbound-only §3.9 removed S2a's ACME account directory), and for an app with LANE_KMS_URL lane's vault directory /var/lib/gray-persist/relay at its own path, read-write (P2e)",
  }),
});

/** `--layout` is `default` (the default) or `stack`; anything else is refused, never guessed. */
function layoutSpec(options) {
  const layout = options.layout ?? "default";
  if (!LAYOUTS.includes(layout)) throw new Error(`--layout '${layout}' is not default or stack`);
  return LAYOUT_SPECS[layout];
}

/** "a, b and c": the gate's messages name a closed list in prose. */
function listText(items) {
  return items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

/** The two DEPLOY_ENV values a deployed lane takes (D47; `local` is for host e2e, never a release). */
const DEPLOY_ENVS = Object.freeze(["testnet", "production"]);

/** A lowercase DNS hostname: at least two labels, each 1-63 chars, no leading/trailing hyphen. */
const TLS_HOST = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** A parsed compose mapping; `yaml` is the measured file's only parser (D58). */
function isMap(value) {
  return value instanceof Map;
}

function isList(value) {
  return Array.isArray(value);
}

function scalarText(value) {
  if (typeof value === "string") return value;
  if (typeof value === "number" && Number.isInteger(value)) return String(value);
  return undefined;
}

/** YAML 1.2 Core Schema tags only (U-103): refuses `!!set`, `!!omap`, `!!pairs`, `!!merge`, `!!binary`, `!!timestamp`, etc. */
const ALLOWED_CORE_YAML_TAGS = new Set(YAML_CORE_SCHEMA_TAGS);

/**
 * D93 / U-103: anchors, aliases, merge keys, `%TAG` directives, custom tags and non-core YAML tags
 * (such as `!!set`, which `yaml` decodes into a JS Set that `forEachScalar` would skip) are refused
 * before `toJS`. Only the 7 YAML 1.2 Core Schema tags (`!!null`, `!!bool`, `!!int`, `!!float`,
 * `!!str`, `!!seq`, `!!map`) are allowed.
 */
function forbiddenYamlSyntax(document) {
  const tagDirectives = document.directives?.tags;
  if (tagDirectives !== undefined && tagDirectives !== null) {
    for (const [handle, prefix] of Object.entries(tagDirectives)) {
      if (handle !== "!!" || prefix !== "tag:yaml.org,2002:") return `a %TAG directive (${handle})`;
    }
  }
  let found;
  const walk = (node) => {
    if (found !== undefined || node === null || typeof node !== "object") return;
    if (node instanceof Alias) {
      found = "an alias (*name)";
      return;
    }
    if (typeof node.anchor === "string") {
      found = `an anchor (&${node.anchor})`;
      return;
    }
    if (node.key !== undefined && node.key !== null && typeof node.key === "object" && node.key.value === "<<") {
      found = "a merge key (<<)";
      return;
    }
    if (typeof node.tag === "string" && !ALLOWED_CORE_YAML_TAGS.has(node.tag)) {
      found = node.tag.startsWith("tag:yaml.org,2002:") ? `a non-core YAML tag (${node.tag})` : `a custom tag (${node.tag})`;
      return;
    }
    if (node.key !== undefined) walk(node.key);
    if (node.value !== undefined) walk(node.value);
    if (Array.isArray(node.items)) for (const item of node.items) walk(item);
  };
  walk(document.contents);
  return found;
}

/** Defense-in-depth (U-103): ensure `toJS` produced only YAML 1.2 Core Schema primitives, arrays, and Maps. */
function hasNonCoreJsValue(root) {
  const stack = [root];
  while (stack.length > 0) {
    const value = stack.pop();
    if (value === null || typeof value === "boolean" || typeof value === "number" || typeof value === "bigint" || typeof value === "string") continue;
    if (Array.isArray(value)) {
      for (const item of value) stack.push(item);
      continue;
    }
    if (value instanceof Map) {
      for (const [key, member] of value) {
        stack.push(key);
        stack.push(member);
      }
      continue;
    }
    return true;
  }
  return false;
}

/** Parse the measured compose as YAML. A compose this checker cannot place is refused. */
function parseCompose(composeText) {
  const lineCounter = new LineCounter();
  const document = parseDocument(composeText, { lineCounter, uniqueKeys: true, prettyErrors: false });
  if (document.errors.length > 0) {
    return { error: `does not parse as YAML: ${document.errors[0].message.split("\n")[0]}` };
  }
  // A `%YAML 1.1` directive changes how this parser resolves scalars (`yes`, `0700`); compose-go does not
  // follow it, so the gate would read different values than compose runs.
  if (document.directives?.yaml?.explicit === true) {
    return { error: "has a %YAML directive; the gate reads YAML 1.2 as compose-go does, so directives are refused (D93)" };
  }
  const syntax = forbiddenYamlSyntax(document);
  if (syntax !== undefined) {
    return { error: `contains ${syntax}; YAML anchors, aliases, merge keys, non-core tags and custom tags are refused (D93, U-103)` };
  }
  if (document.warnings.length > 0) {
    return { error: `has a YAML warning the gate does not accept: ${document.warnings[0].message.split("\n")[0]}` };
  }
  let data;
  try {
    data = document.toJS({ mapAsMap: true, maxAliasCount: 0 });
  } catch (thrown) {
    return { error: `does not parse as YAML: ${thrown instanceof Error ? thrown.message : String(thrown)}` };
  }
  if (hasNonCoreJsValue(data)) {
    return { error: "contains a non-core YAML value; only YAML 1.2 core types are allowed (U-103)" };
  }
  if (!isMap(data)) return { error: "does not parse as a YAML mapping" };
  const services = data.get("services");
  if (!isMap(services)) return { error: "does not parse as a services map this checker can inspect" };
  return { data, services };
}

/** Every key and string scalar, for the rules that apply to the whole document (D44, D47). */
function forEachScalar(value, visit) {
  if (isMap(value)) {
    for (const [key, member] of value) {
      if (typeof key === "string") visit(key);
      forEachScalar(member, visit);
    }
  } else if (isList(value)) {
    for (const member of value) forEachScalar(member, visit);
  } else if (typeof value === "string") {
    visit(value);
  }
}

/** Compose `environment:` as a Map; the long form is a mapping, the short form KEY=value items. */
/**
 * The environment names a service lists without a value (`NAME:` with nothing after it, or `- NAME`):
 * compose fills each from the host's environment, an interpolation without a `$`.
 */
function hostEnvironmentNames(service) {
  const environment = service.get("environment");
  if (isMap(environment)) return [...environment].filter(([, value]) => value === null).map(([key]) => String(key));
  if (isList(environment)) return environment.filter((item) => typeof item === "string" && !item.includes("="));
  return [];
}

function environmentOf(service) {
  const environment = service.get("environment");
  const values = new Map();
  if (environment === undefined) return values;
  if (isMap(environment)) {
    for (const [key, value] of environment) {
      const text = scalarText(value);
      if (typeof key === "string") values.set(key, text ?? "");
    }
    return values;
  }
  if (isList(environment)) {
    for (const item of environment) {
      if (typeof item !== "string") continue;
      const at = item.indexOf("=");
      if (at < 0) values.set(item, "");
      else values.set(item.slice(0, at), item.slice(at + 1));
    }
  }
  return values;
}

/** D58: a published port is exactly `443:443`; anything else is a different publication. */
function normalizePorts(value, serviceName, label, problems) {
  if (value === undefined) return [];
  if (!isList(value)) {
    problems.push(`${label}: ${serviceName}.ports is not a list`);
    return null;
  }
  const ports = [];
  for (const item of value) {
    if (typeof item === "string") {
      ports.push(item.trim());
      continue;
    }
    if (isMap(item)) {
      const target = scalarText(item.get("target"));
      const published = scalarText(item.get("published"));
      const protocol = item.get("protocol") ?? "tcp";
      const hostIp = item.get("host_ip");
      if (target === "443" && published === "443" && protocol === "tcp" && (hostIp === undefined || hostIp === "")) {
        ports.push("443:443");
      } else {
        ports.push(`long-form ${JSON.stringify({ target, published, protocol, host_ip: hostIp ?? null })}`);
      }
      continue;
    }
    ports.push(String(item));
  }
  return ports;
}

/** Compose `volumes:` and `tmpfs:` as sources and targets, for D63's sharing rule. */
function mountsOf(service, serviceName, label, problems) {
  const mounts = [];
  const tmpfs = [];
  const volumes = service.get("volumes");
  if (volumes !== undefined) {
    if (!isList(volumes)) {
      problems.push(`${label}: ${serviceName}.volumes is not a list`);
    } else {
      for (const item of volumes) {
        if (typeof item === "string") {
          const parts = item.split(":");
          if (parts.length < 2) problems.push(`${label}: ${serviceName} volume '${item}' names no target`);
          else mounts.push({ source: parts[0], target: parts[1], readOnly: parts.slice(2).join(":").split(",").includes("ro") });
          continue;
        }
        if (isMap(item)) {
          const type = item.get("type");
          const target = scalarText(item.get("target")) ?? "";
          if (type === "tmpfs") tmpfs.push(target);
          // A long-form bind is a host path whatever its source spells (compose resolves `certs` against the project
          // directory), so it is marked and held to the bind rule like a short-form `/path`.
          else if (type === "bind" || type === "volume") {
            mounts.push({ source: scalarText(item.get("source")) ?? "", target, readOnly: item.get("read_only") === true, bind: type === "bind" });
          } else problems.push(`${label}: ${serviceName} has a long-form volume of type ${JSON.stringify(type ?? null)}; the measured compose mounts only named volumes, tmpfs and the allowed binds`);
          continue;
        }
        problems.push(`${label}: ${serviceName} has a volume entry this checker cannot inspect`);
      }
    }
  }
  const tmpfsList = service.get("tmpfs");
  if (tmpfsList !== undefined) {
    if (!isList(tmpfsList)) {
      problems.push(`${label}: ${serviceName}.tmpfs is not a list`);
    } else {
      for (const item of tmpfsList) {
        if (typeof item === "string") tmpfs.push(item.split(":")[0]);
        else if (isMap(item)) tmpfs.push(scalarText(item.get("target")) ?? "");
        else problems.push(`${label}: ${serviceName} has a tmpfs entry this checker cannot inspect`);
      }
    }
  }
  return { mounts, tmpfs };
}

/**
 * D58: the fields that keep a service inside its container, checked on every service. `noNetwork` names the one service
 * that may set `network_mode: "none"` (the entry's peerlink, relay-outbound-only §3.8): no namespace is shared by it.
 */
function checkIsolation(name, service, label, problems, noNetwork = undefined) {
  if (service.get("read_only") !== true) problems.push(`${label}: ${name} must set read_only: true`);
  const capDrop = service.get("cap_drop");
  if (!isList(capDrop) || capDrop.length !== 1 || capDrop[0] !== "ALL") {
    problems.push(`${label}: ${name} must set cap_drop: [ALL]`);
  }
  if (service.has("cap_add") && (!isList(service.get("cap_add")) || service.get("cap_add").length > 0)) {
    problems.push(`${label}: ${name} adds a capability; no measured service may`);
  }
  // Exact lists: an extra entry (seccomp=unconfined, apparmor=unconfined, a raised nofile) is refused.
  const security = service.get("security_opt");
  if (!isList(security) || security.length !== 1 || security[0] !== "no-new-privileges:true") {
    problems.push(`${label}: ${name} must set security_opt: [no-new-privileges:true] and nothing else`);
  }
  const ulimits = service.get("ulimits");
  const core = isMap(ulimits) && ulimits.size === 1 ? ulimits.get("core") : undefined;
  const coreZero = core === 0 || (isMap(core) && core.size === 2 && core.get("soft") === 0 && core.get("hard") === 0);
  if (!coreZero) problems.push(`${label}: ${name} must set ulimits.core: 0 and no other ulimit`);
  if (service.has("privileged") && service.get("privileged") !== false) {
    problems.push(`${label}: ${name} must not be privileged`);
  }
  for (const field of ["network_mode", "pid", "ipc"]) {
    if (field === "network_mode" && name === noNetwork && service.get(field) === "none") continue;
    if (service.has(field)) problems.push(`${label}: ${name} must not set ${field}${field === "network_mode" && name === noNetwork ? ` other than "none"` : ""}: it leaves the measured namespace`);
  }
  if (service.has("expose") && (!isList(service.get("expose")) || service.get("expose").length > 0)) {
    problems.push(`${label}: ${name} must not expose a port`);
  }
}

/**
 * D94: the closed allowlist. It is enforced on the resolved maps, so a key this parser does not know
 * is refused just like `include`, `extends`, `env_file`, `secrets` or `volumes_from`; a service may
 * not smuggle in an unknown setting for compose-go to interpret. The rendered-config names are
 * refused in every environment so a measured compose cannot move the config (with the seed) onto a
 * shared path.
 */
function checkClosedKeys(data, services, spec, problems) {
  const label = spec.label;
  // The project name scopes the named volumes (compose.yaml's lane-certs) and networks; it is the app's.
  if (data.get("name") !== APP_NAME) {
    problems.push(`${label}: the compose name is ${data.has("name") ? `'${String(data.get("name"))}'` : "missing"}; it must be '${APP_NAME}'`);
  }
  for (const key of data.keys()) {
    if (!spec.topLevelKeys.includes(key)) {
      problems.push(`${label}: top-level '${key}' is not allowed; the measured compose has only ${listText(spec.topLevelKeys)} (D94)`);
    }
  }
  if (data.has("volumes") && !isMap(data.get("volumes"))) {
    problems.push(`${label}: top-level volumes is not a mapping`);
  }
  for (const [name, service] of services) {
    if (!isMap(service)) {
      problems.push(`${label}: service '${name}' is not a mapping`);
      continue;
    }
    const allowed = spec.serviceKeys(name);
    for (const key of service.keys()) {
      if (!allowed.includes(key)) {
        problems.push(`${label}: ${name}.${key} is not an allowed service setting; the measured compose allows only ${allowed.join(", ")} (D94)`);
      }
    }
    for (const passthrough of hostEnvironmentNames(service)) {
      problems.push(`${label}: ${name} sets ${passthrough} without a value; compose would take it from the host's environment without a '$' (D94)`);
    }
    const environment = environmentOf(service);
    for (const forbidden of FORBIDDEN_ENV_NAMES) {
      if (environment.has(forbidden)) {
        problems.push(`${label}: ${name} sets ${forbidden}, which the measured compose must not set: the lane's rendered-config location and receipt key id are fixed (D94)`);
      }
    }
  }
}

/**
 * D58: only `lane` publishes, and only 443; D63: the only volume `lane` and `egress` may share is the
 * egress socket's, and the lane's rendered config lives on a lane-only tmpfs the egress service cannot
 * mount. D94: the only bind mount is lane's guest-agent socket (and, in the stack layout, its ACME
 * account directory), and every named volume must be declared at the top level.
 */
function checkVolumesAndPorts(services, data, spec, problems) {
  const label = spec.label;
  const volumes = data.get("volumes");
  const declared = isMap(volumes) ? new Set([...volumes.keys()].map(String)) : new Set();
  const mounts = new Map();
  for (const name of spec.services) {
    const service = services.get(name);
    if (!isMap(service)) continue;
    const found = mountsOf(service, name, label, problems);
    mounts.set(name, found);
    for (const mount of found.mounts) {
      const source = mount.source;
      if (mount.bind === true || source.startsWith("/") || source.startsWith(".") || source.startsWith("~")) {
        const guestAgent = name === "lane" && source === "/var/run/dstack.sock" && mount.target === "/var/run/dstack.sock";
        // S2a, D133: the stack's ACME account directory, read-write on lane only, at /certs only.
        const certs = spec.certsBind !== undefined && source === spec.certsBind && mount.target === CERTS_MOUNT
          && name === "lane" && !mount.readOnly;
        // P2e: the relay's vault directory, read-write on lane only, at its own path (checkStackFixed ties it to LANE_KMS_URL).
        const vault = spec.vaultBind !== undefined && source === spec.vaultBind && mount.target === spec.vaultBind && name === "lane" && !mount.readOnly;
        if (!guestAgent && !certs && !vault) {
          problems.push(`${label}: ${name} bind-mounts '${source}' at '${mount.target}'${mount.readOnly ? " read-only" : ""}; ${spec.bindRule}`);
        }
      } else if (source !== "" && !declared.has(source)) {
        problems.push(`${label}: ${name} mounts the undeclared volume '${source}'; declare it under the top-level volumes (D94)`);
      }
    }
    const ports = normalizePorts(service.get("ports"), name, label, problems);
    if (ports !== null) {
      const expected = spec.ports[name];
      if (ports.join(",") !== expected.join(",")) {
        problems.push(`${label}: ${name} publishes ${ports.length === 0 ? "no port" : ports.join(", ")}; the measured compose allows ${expected.length === 0 ? "none" : expected.join(", ")}`);
      }
    }
  }
  const lane = mounts.get("lane");
  const egress = mounts.get("egress");
  if (lane === undefined || egress === undefined) return;
  checkPeerlinkSocket(mounts, spec, problems);
  if (spec.name === "stack") checkStackSignInVolumes(mounts, label, problems);
  else {
    for (const [name, found] of mounts) {
      if (found.mounts.some((mount) => mount.source === SIGN_IN_KEY_VOLUME || mount.source === SIGN_IN_CA_VOLUME)) {
        problems.push(`${label}: ${name} mounts a sign-in CA volume; only the relay-stack layout has them (D1)`);
      }
    }
  }
  const socketInLane = lane.mounts.filter((mount) => mount.source === EGRESS_VOLUME && mount.target === EGRESS_MOUNT);
  if (socketInLane.length !== 1) problems.push(`${label}: lane must mount ${EGRESS_VOLUME} at ${EGRESS_MOUNT} (the egress socket)`);
  // relay-outbound-only §3.8: an entry's egress also mounts peerlink's socket volume (checkPeerlinkSocket holds where).
  // D1: in the stack layout egress also mounts the sign-in CA's two volumes (checkStackSignInVolumes holds who else may).
  const signIn = spec.name === "stack" ? [SIGN_IN_KEY_VOLUME, SIGN_IN_CA_VOLUME] : [];
  const egressOwn = egress.mounts.filter((mount) => mount.source !== PEERLINK_VOLUME && !signIn.includes(mount.source));
  if (egressOwn.length !== 1 || egressOwn[0].source !== EGRESS_VOLUME || egressOwn[0].target !== EGRESS_MOUNT) {
    problems.push(`${label}: egress must mount only ${EGRESS_VOLUME} at ${EGRESS_MOUNT}${spec.name === "default" ? ` (and ${PEERLINK_VOLUME} at ${PEERLINK_MOUNT})` : ""}: no other path may be shared with the lane`);
  }
  const shared = lane.mounts.filter((mount) => egress.mounts.some((other) => other.source === mount.source));
  for (const mount of shared) {
    if (mount.source !== EGRESS_VOLUME && mount.source !== PEERLINK_VOLUME) {
      problems.push(`${label}: lane and egress share the volume '${mount.source}'; only ${EGRESS_VOLUME} (the egress socket) and ${PEERLINK_VOLUME} (peerlink's) may be shared`);
    }
  }
  if (egress.tmpfs.includes(LANE_RUN) || egress.mounts.some((mount) => mount.target === LANE_RUN)) {
    problems.push(`${label}: egress can reach ${LANE_RUN}; the rendered config must live on a lane-only tmpfs`);
  }
  if (!lane.tmpfs.includes(LANE_RUN)) {
    problems.push(`${label}: lane must mount a tmpfs at ${LANE_RUN} for its rendered config`);
  }
}

/**
 * D1 (relay-sign-in-in-vm.md revision 3): the CA key's volume is mounted by egress alone, read-write at its own path; the
 * trust bundle's volume by egress (read-write) and the relay (read-only, at RELAY_SIGN_IN_CA_MOUNT) and nothing else.
 */
function checkStackSignInVolumes(mounts, label, problems) {
  for (const [name, found] of mounts) {
    for (const mount of found.mounts) {
      if (mount.source === SIGN_IN_KEY_VOLUME && !(name === "egress" && mount.target === SIGN_IN_KEY_MOUNT && !mount.readOnly)) {
        problems.push(`${label}: ${name} mounts ${SIGN_IN_KEY_VOLUME} at ${mount.target}; only egress may, read-write at ${SIGN_IN_KEY_MOUNT} (the sign-in CA's key, D1)`);
      }
      if (mount.source === SIGN_IN_CA_VOLUME) {
        const egressWrites = name === "egress" && mount.target === SIGN_IN_CA_MOUNT && !mount.readOnly;
        const relayReads = name === RELAY_SERVICE && mount.target === RELAY_SIGN_IN_CA_MOUNT && mount.readOnly;
        if (!egressWrites && !relayReads) {
          problems.push(`${label}: ${name} mounts ${SIGN_IN_CA_VOLUME} at ${mount.target}${mount.readOnly ? " read-only" : ""}; only egress (read-write at ${SIGN_IN_CA_MOUNT}) and the relay (read-only at ${RELAY_SIGN_IN_CA_MOUNT}) may (D1)`);
        }
      }
    }
  }
}

/**
 * relay-outbound-only §3.2, §3.8: peerlink's socket volume. peerlink mounts it, and nothing else, at PEERLINK_MOUNT;
 * the lane mounts it there; on an entry (the default layout) egress may mount it there too, and in the stack layout
 * egress, which never dials a peer, may not. No other service mounts it, so the relay (stack) reaches no socket of
 * peerlink's.
 */
function checkPeerlinkSocket(mounts, spec, problems) {
  const label = spec.label;
  const may = new Set(["lane", PEERLINK_SERVICE, ...(spec.name === "default" ? ["egress"] : [])]);
  for (const [name, found] of mounts) {
    const own = found.mounts.filter((mount) => mount.source === PEERLINK_VOLUME);
    if (own.length > 0 && !may.has(name)) problems.push(`${label}: ${name} mounts ${PEERLINK_VOLUME}; only ${[...may].join(", ")} may reach peerlink's socket (relay-outbound-only §3.8)`);
    for (const mount of own) {
      if (mount.target !== PEERLINK_MOUNT || mount.readOnly) problems.push(`${label}: ${name} mounts ${PEERLINK_VOLUME} at '${mount.target}'${mount.readOnly ? " read-only" : ""}; it is mounted read-write at ${PEERLINK_MOUNT} only`);
    }
  }
  const peerlink = mounts.get(PEERLINK_SERVICE);
  if (peerlink === undefined) return;
  if (peerlink.mounts.length !== 1 || peerlink.mounts[0].source !== PEERLINK_VOLUME) {
    problems.push(`${label}: peerlink must mount only ${PEERLINK_VOLUME} at ${PEERLINK_MOUNT}: it holds no key and reaches no other file (relay-outbound-only O4)`);
  }
  if (!(mounts.get("lane")?.mounts ?? []).some((mount) => mount.source === PEERLINK_VOLUME)) {
    problems.push(`${label}: lane must mount ${PEERLINK_VOLUME} at ${PEERLINK_MOUNT}: the lane reaches peerlink only through its socket`);
  }
}

/**
 * D133: this boot's certificate key exists only on the lane's /run/lane tmpfs. The lane names
 * ACME_KEY_DIR there and mounts nothing (no named volume, no bind) over or under /run/lane, so the key
 * cannot land on a volume another compose of the app could mount; the ACME accounts go to /certs (the
 * persistent lane-certs volume, or in the stack layout its data-disk bind), which only the lane mounts.
 * The EAB is a host-injected passthrough, never a literal (the measured compose is public), and only the
 * lane may name it.
 */
function checkCertificateKey(services, spec, problems) {
  const label = spec.label;
  const lane = services.get("lane");
  if (!isMap(lane)) return;
  const environment = environmentOf(lane);
  if (environment.get("ACME_KEY_DIR") !== ACME_KEY_DIR) {
    problems.push(`${label}: lane must set ACME_KEY_DIR: "${ACME_KEY_DIR}", on the lane-only ${LANE_RUN} tmpfs (D133)`);
  }
  if (spec.name === "stack") {
    checkStackSelfSigned(services, lane, environment, label, problems);
    return;
  }
  if (environment.has("ACME_SELF_SIGNED")) {
    problems.push(`${label}: lane sets ACME_SELF_SIGNED; the default layout's lane has a WebPKI certificate for its name (only the relay-stack layout is self-signed)`);
  }
  if (environment.get("ACME_STATE_DIR") !== ACME_STATE_DIR) {
    problems.push(`${label}: lane must set ACME_STATE_DIR: "${ACME_STATE_DIR}", the directory that holds only the ACME accounts (D133)`);
  }
  const stateSource = spec.certsBind ?? ACME_STATE_VOLUME;
  const { mounts } = mountsOf(lane, "lane", label, []);
  if (!mounts.some((mount) => mount.source === stateSource && mount.target === ACME_STATE_DIR && !mount.readOnly)) {
    problems.push(`${label}: lane must mount ${stateSource} read-write at ${ACME_STATE_DIR} for the ACME accounts (D133)`);
  }
  for (const mount of mounts) {
    if (mount.target === LANE_RUN || mount.target.startsWith(`${LANE_RUN}/`)) {
      problems.push(`${label}: lane mounts '${mount.source}' at '${mount.target}'; nothing may be mounted over the ${LANE_RUN} tmpfs that holds this boot's key (D133)`);
    }
  }
  for (const name of EAB_ENVS) {
    const value = environment.get(name);
    if (value !== `\${${name}:-}`) {
      problems.push(`${label}: lane must set ${name}: "\${${name}:-}"; the EAB comes from the encrypted env and is never a measured literal (D133)`);
    }
  }
  for (const [name, service] of services) {
    if (name === "lane" || !isMap(service)) continue;
    for (const key of [...EAB_ENVS, "ACME_KEY_DIR", "ACME_STATE_DIR"]) {
      let referenced = false;
      forEachScalar(service, (text) => {
        if (new RegExp(`\\b${key}\\b`).test(text)) referenced = true;
      });
      if (referenced) problems.push(`${label}: ${name} references ${key}; only the lane's gray-acme takes this boot's ACME settings (D133)`);
    }
    const other = mountsOf(service, String(name), label, []);
    if (other.mounts.some((mount) => mount.source === stateSource)) {
      problems.push(`${label}: ${name} mounts ${stateSource}; only the lane may reach the ACME accounts (D133)`);
    }
  }
}

/**
 * relay-outbound-only §3.9: the stack's lane runs gray-acme self-signed (ACME_SELF_SIGNED "1") and sets none of ACME
 * mode's settings, no TLS_DOMAIN and no EAB; no service mounts the old ACME account directory, and nothing is
 * mounted over /run/lane, where this boot's key lives.
 */
function checkStackSelfSigned(services, lane, environment, label, problems) {
  if (environment.get("ACME_SELF_SIGNED") !== STACK_ACME_SELF_SIGNED) {
    problems.push(`${label}: lane must set ACME_SELF_SIGNED: "${STACK_ACME_SELF_SIGNED}": a stack VM has no public name, so gray-acme makes this boot's certificate itself (relay-outbound-only §3.9)`);
  }
  for (const name of STACK_ACME_FORBIDDEN) {
    if (environment.has(name)) problems.push(`${label}: lane sets ${name}; a stack VM has no public name and no ACME account (relay-outbound-only §3.9)`);
  }
  for (const mount of mountsOf(lane, "lane", label, []).mounts) {
    if (mount.target === LANE_RUN || mount.target.startsWith(`${LANE_RUN}/`)) {
      problems.push(`${label}: lane mounts '${mount.source}' at '${mount.target}'; nothing may be mounted over the ${LANE_RUN} tmpfs that holds this boot's key (D133)`);
    }
  }
  for (const [name, service] of services) {
    if (name === "lane" || !isMap(service)) continue;
    for (const key of [...EAB_ENVS, "ACME_KEY_DIR", "ACME_STATE_DIR", "ACME_SELF_SIGNED"]) {
      let referenced = false;
      forEachScalar(service, (text) => {
        if (new RegExp(`\\b${key}\\b`).test(text)) referenced = true;
      });
      if (referenced) problems.push(`${label}: ${name} references ${key}; only the lane's gray-acme takes this boot's certificate settings (D133)`);
    }
  }
}

/**
 * relay-outbound-only §3.2, §3.8: the stack lane's peerlink socket (PEERLINK_SOCKET, exactly) and its default entry
 * list (LANE_PEER_ENTRIES, the environment's entry names: --peer-entries).
 */
function checkStackPeerlink(services, label, problems) {
  const lane = services.get("lane");
  if (!isMap(lane)) return;
  const environment = environmentOf(lane);
  if (environment.get("PEERLINK_SOCKET") !== PEERLINK_SOCKET) {
    problems.push(`${label}: lane must set PEERLINK_SOCKET: "${PEERLINK_SOCKET}", the socket on ${PEERLINK_VOLUME} (relay-outbound-only §3.8)`);
  }
  const entries = environment.get(PEER_ENTRIES_ENV);
  if (typeof entries !== "string" || !entries.split(",").every((name) => TLS_HOST.test(name))) {
    problems.push(`${label}: lane must set ${PEER_ENTRIES_ENV} to one or more lower-case DNS names, comma-separated: the entries the VM dials first (relay-outbound-only §3.2, --peer-entries)`);
  }
}

/** --peer-entries: one or more lower-case DNS names, comma-separated, none of them `.invalid`. */
export function validatePeerEntries(text) {
  const names = typeof text === "string" ? text.split(",") : [];
  if (names.length === 0 || names.some((name) => !TLS_HOST.test(name) || name.endsWith(".invalid"))) {
    throw new Error(`--peer-entries '${text}' is not one or more lower-case DNS names, comma-separated (the environment's entry, e.g. lane.usefallback.com)`);
  }
  return text;
}

/** D58: every service pins the same digest; a real digest next to a placeholder is refused. */
function checkImages(services, images, options, problems) {
  for (const name of SERVICE_NAMES) {
    const service = services.get(name);
    if (!isMap(service)) continue;
    const image = service.get("image");
    if (typeof image !== "string") {
      problems.push(`compose.yaml: ${name} names no image`);
      continue;
    }
    images.push(image);
    if (!PINNED_IMAGE.test(image)) {
      problems.push(`compose.yaml: ${name} image '${image}' is not pinned by @sha256:<64 hex>`);
    } else if (PLACEHOLDER_DIGEST.test(image) && !options.allowPlaceholderDigest) {
      problems.push(`compose.yaml: ${name} image '${image}' still has the placeholder digest: set the digest deploy/tee/build.sh printed`);
    }
    if (service.has("build")) {
      problems.push(`compose.yaml: ${name} has a build: section, so the image would be built inside the CVM`);
    }
  }
  if (images.length > 0 && new Set(images).size !== 1) {
    problems.push(`compose.yaml: the services run different images (${[...new Set(images)].join(", ")}); all must name the one audited digest`);
  }
  const placeholders = images.filter((image) => PLACEHOLDER_DIGEST.test(image));
  const real = images.filter((image) => !PLACEHOLDER_DIGEST.test(image));
  if (placeholders.length > 0 && real.length > 0) {
    problems.push("compose.yaml: a real digest sits next to a placeholder; all image lines must be the same placeholder before --image substitutes one digest");
  }
}

/** D58: the deployment identity is a measured literal in the lane, never a placeholder. */
function checkIdentity(services, data, options, spec, problems) {
  const label = spec.label;
  if (!options.allowPlaceholders) {
    const found = new Set();
    const scanned = spec.services.map((name) => services.get(name));
    for (const member of scanned) {
      if (!isMap(member)) continue;
      forEachScalar(member, (text) => {
        if (/set-at-deploy\b/i.test(text)) found.add("set-at-deploy");
        if (/\b[a-z0-9.-]*\.invalid\b/i.test(text)) found.add("*.invalid");
      });
    }
    if (found.size > 0) {
      problems.push(`${label} still holds the deployment placeholder ${[...found].join(", ")}: set the real identity (${spec.identityNames}) before a release, or pass --allow-placeholders for development`);
    }
  }
  for (const name of spec.services) {
    const service = services.get(name);
    if (isMap(service) && environmentOf(service).has("KEYSET_SUBJECT")) {
      problems.push(`${label}: ${name} sets KEYSET_SUBJECT; the entrypoint derives it from the guest agent (D47)`);
    }
  }
  const lane = services.get("lane");
  const laneDomain = isMap(lane) ? environmentOf(lane).get("TLS_DOMAIN") : undefined;
  if (spec.name === "stack") {
    // relay-outbound-only §3.9: the VM has no public name, so the stack lane sets no TLS_DOMAIN (checkStackSelfSigned
    // reports it); the keyset's TLS key is then bound to no domain.
  } else if (laneDomain === undefined) {
    problems.push(`${label}: lane has no TLS_DOMAIN literal`);
  }
  if (spec.name !== "stack" && laneDomain !== undefined) {
    if (!TLS_HOST.test(laneDomain)) problems.push(`${label}: TLS_DOMAIN '${laneDomain}' is not a lowercase DNS hostname`);
    if (!options.allowPlaceholders && (laneDomain.endsWith(".invalid") || laneDomain === "invalid")) {
      problems.push(`${label}: TLS_DOMAIN '${laneDomain}' is reserved for documentation (RFC 2606) and cannot be certified`);
    }
  }
  const raw = isMap(lane) ? environmentOf(lane).get("KEYSET_NOT_AFTER") : undefined;
  if (raw === undefined) {
    problems.push(`${label}: lane has no KEYSET_NOT_AFTER literal`);
    return;
  }
  if (raw === String(FORBIDDEN_KEYSET_NOT_AFTER)) {
    problems.push(`${label}: KEYSET_NOT_AFTER is the year-2100 default ${FORBIDDEN_KEYSET_NOT_AFTER}; the operator must choose the expiry (D5/D58)`);
    return;
  }
  if (!/^(0|[1-9][0-9]*)$/.test(raw)) {
    if (!(options.allowPlaceholders && /set-at-deploy/i.test(raw))) {
      problems.push(`${label}: KEYSET_NOT_AFTER '${raw}' is not a u64 of Unix seconds`);
    }
    return;
  }
  const value = BigInt(raw);
  const now = BigInt(options.nowSeconds ?? Math.floor(Date.now() / 1000));
  const limit = now + BigInt(KEYSET_WINDOW_SECONDS);
  if (value <= now || value > limit) {
    problems.push(`${label}: KEYSET_NOT_AFTER ${raw} is not within (now, now + 400 days]; pass --keyset-not-after with the operator's expiry (D58)`);
  }
}

/**
 * D101: the DER SubjectPublicKeyInfo prefix of the KMS's P-256 `ca_pubkey` (the value Phala puts in
 * `key_provider_id`): SEQUENCE(89) { SEQUENCE(19) { id-ecPublicKey, prime256v1 }, BIT STRING(66)
 * { 0, uncompressed point } }. The full value is 91 bytes (182 lower-case hex).
 */
const P256_SPKI_PREFIX = "3059301306072a8648ce3d020106082a8648ce3d03010703420004";
const KMS_CA_PUBKEY_HEX = /^[0-9a-fA-F]{182}$/;

/** D100: the target is `dstack` (default) or `phala`; anything else is refused, never guessed. */
function targetOf(options) {
  const target = options.target ?? "dstack";
  if (!TARGETS.includes(target)) {
    throw new Error(`--target '${target}' is not dstack or phala`);
  }
  return target;
}

/**
 * D101: validate the KMS's `ca_pubkey` and return it lower-case. Phala's normalized form puts this
 * exact hex in `key_provider_id`; a wrong length, a non-hex value or a different key algorithm would
 * make the measured bytes differ from what Phala stores.
 */
export function validateKmsCaPubkey(text) {
  if (typeof text !== "string" || !KMS_CA_PUBKEY_HEX.test(text) || !text.toLowerCase().startsWith(P256_SPKI_PREFIX)) {
    throw new Error("--kms-ca-pubkey must be the node KMS's 182-hex-character P-256 SPKI ca_pubkey (30593013...03420004 + 128 hex, 91 bytes)");
  }
  return text.toLowerCase();
}

/**
 * D101: the app-compose Phala Cloud normalizes and measures, as a copy of the dstack one. Phala
 * keeps `docker_compose_file` and `pre_launch_script` byte for byte, drops
 * `requirements.platforms`/`storage_discard` (D100) and adds `features`, `init_script: []`,
 * `key_provider_id` (the KMS `ca_pubkey`), `port_policy.ports[].pp: false`, `storage_fs: "zfs"` and
 * `tproxy_enabled: true` (D101). `init_script` is emitted only here, and only as the empty list.
 * `requirements` goes away entirely when `platforms` is its only member, otherwise only that member
 * is removed, so a future requirement (a GPU list, say) is not silently dropped.
 */
export function phalaAppCompose(appCompose, kmsCaPubkey) {
  if (kmsCaPubkey === undefined) {
    throw new Error("--target phala requires --kms-ca-pubkey <the node KMS's ca_pubkey hex>");
  }
  const keyProviderId = validateKmsCaPubkey(kmsCaPubkey);
  const phala = { ...appCompose };
  delete phala.storage_discard;
  const requirements = phala.requirements;
  if (requirements !== null && typeof requirements === "object" && !Array.isArray(requirements)) {
    const remaining = Object.keys(requirements).filter((key) => key !== "platforms");
    if (remaining.length !== Object.keys(requirements).length) {
      if (remaining.length === 0) {
        delete phala.requirements;
      } else {
        const trimmed = { ...requirements };
        delete trimmed.platforms;
        phala.requirements = trimmed;
      }
    }
  }
  // D101 saw these members for a gateway-enabled app. `tproxy_enabled` and the `tproxy-net` feature are dstack's older
  // names for the gateway, so an app with `gateway_enabled: false` (--gateway-enabled false) carries neither. Phala's
  // normalized form of such an app has not been observed yet: phala-deploy.mjs update refuses to commit when
  // Phala's compose_hash differs from this file's, so a different normalization fails before the CVM changes.
  const gateway = appCompose.gateway_enabled !== false;
  phala.features = gateway ? ["kms", "tproxy-net"] : ["kms"];
  phala.init_script = [];
  phala.key_provider_id = keyProviderId;
  // D101: Phala adds its per-port proxy flag (false) to each port the app forwards (443 and 8090 for the entry, none in
  // the stack layout): no PROXY protocol header goes to the lane or to the guest agent, neither of which reads one.
  phala.port_policy = { restrict_mode: true, ports: appCompose.port_policy.ports.map((entry) => ({ ...entry, pp: false })) };
  phala.storage_fs = "zfs";
  phala.tproxy_enabled = gateway;
  return phala;
}

/** A parsed compose value as plain JSON (mappings as objects), to compare with the stack's tables. */
function plainValue(value) {
  if (isMap(value)) {
    const object = Object.create(null);
    for (const [key, member] of value) object[String(key)] = plainValue(member);
    return object;
  }
  if (isList(value)) return value.map(plainValue);
  return value;
}

function sameValue(actual, expected) {
  return actual !== undefined && canonicalJson(plainValue(actual)) === canonicalJson(expected);
}

/**
 * P2e: lane's mounts in the stack layout: STACK_FIXED's, and for an app with a KMS lease the vault's bind after the guest
 * agent's socket (where --kms-url adds its line).
 */
export function stackLaneVolumes(leased) {
  const volumes = [...STACK_FIXED.lane.volumes];
  if (leased) volumes.splice(volumes.indexOf(DSTACK_SOCKET_BIND) + 1, 0, VAULT_BIND);
  return volumes;
}

/** S2-S5, §9 B: every stack-only setting is exactly the layout's value (STACK_FIXED); `logging` is checkLogging's. */
function checkStackFixed(services, label, problems) {
  for (const [name, fixed] of Object.entries(STACK_FIXED)) {
    const service = services.get(name);
    if (!isMap(service)) continue;
    // P2e: lane's mounts gain the vault's bind exactly when lane names the KMS it keeps a lease with (LANE_KMS_URL).
    const leased = name === "lane" && environmentOf(service).has(KMS_URL_ENV);
    for (const [key, fixedValue] of Object.entries(fixed)) {
      // Egress's command is one body profile's whole, checked with lane's body literals (checkStackBodyProfile).
      if (name === "egress" && key === "command") continue;
      if (key === "logging") continue;
      const expected = leased && key === "volumes" ? stackLaneVolumes(true) : fixedValue;
      const actual = service.get(key);
      if (actual === undefined) {
        problems.push(`${label}: ${name} must set ${key}: ${canonicalJson(expected)} (S2-S5)`);
      } else if (!sameValue(actual, expected)) {
        problems.push(`${label}: ${name}.${key} is ${canonicalJson(plainValue(actual))}; the stack layout fixes it to ${canonicalJson(expected)} (S2-S5)`);
      }
    }
  }
}

/**
 * The request body profile (@gray/lane-compose STACK_LAYOUT.bodyProfiles), the rule the relays' kits hold a stack
 * compose to: egress's command is exactly one profile's, and lane names exactly that profile's body literals, no other
 * (STACK_LAYOUT.bodyEnvironment). A half-raised compose (egress in one profile, lane in the other, or one egress size
 * raised alone) is refused here as the kits refuse it. compose.stack.yaml and STACK_FIXED render the 32 MiB profile;
 * the 4 MiB one is the stack releases' rendered before it, which kits from 1.12.0 keep booting.
 */
function checkStackBodyProfile(services, label, problems) {
  const egress = services.get("egress");
  const lane = services.get("lane");
  if (!isMap(egress) || !isMap(lane)) return;
  const command = plainValue(egress.get("command"));
  const profile = STACK_LAYOUT.bodyProfiles.find((candidate) => sameValue(egress.get("command"), candidate.egressCommand));
  if (profile === undefined) {
    problems.push(`${label}: egress.command is ${canonicalJson(command ?? null)}; the stack layout takes exactly one body profile's (${STACK_LAYOUT.bodyProfiles.map((candidate) => `${candidate.name} ${canonicalJson(candidate.egressCommand)}`).join("; ")}) (S2-S5)`);
    return;
  }
  const environment = environmentOf(lane);
  for (const name of STACK_LAYOUT.bodyEnvironment) {
    const want = profile.laneEnvironment[name];
    const got = environment.get(name);
    if (want === undefined && got !== undefined) problems.push(`${label}: lane.${name} is set, but egress's command is the ${profile.name} body profile's, which has no ${name}`);
    else if (want !== undefined && got !== want) problems.push(`${label}: lane.${name} is ${got === undefined ? "absent" : JSON.stringify(got)}; egress's command is the ${profile.name} body profile's, which needs ${JSON.stringify(want)}`);
  }
}

/**
 * S5, ruling 2026-12-14: every service of either layout has a logging block, exactly the layout's value for it
 * (ENTRY_LOGGING on an entry, STACK_FIXED's on a stack VM). A service without one gets Docker's json-file driver, which
 * never rotates its log; a different driver or cap is refused too, so the bound cannot be loosened in the measured bytes.
 */
function checkLogging(services, spec, problems) {
  for (const name of spec.services) {
    const service = services.get(name);
    if (!isMap(service)) continue;
    const expected = spec.logging(name);
    const actual = service.get("logging");
    if (actual === undefined) {
      problems.push(`${spec.label}: ${name} has no logging block; the ${spec.name} layout fixes it to ${canonicalJson(expected)} (${spec.loggingRef}: Docker's default json-file log never rotates)`);
    } else if (!sameValue(actual, expected)) {
      problems.push(`${spec.label}: ${name}.logging is ${canonicalJson(plainValue(actual))}; the ${spec.name} layout fixes it to ${canonicalJson(expected)} (${spec.loggingRef})`);
    }
  }
}

/**
 * The stack's environments are mappings, the form compose.stack.yaml writes: the seed rule names lane's
 * LANE_BRIDGE_KEY_SEED by its mapping path, and @gray/lane-compose reads only that form.
 */
function checkStackEnvironmentForm(services, label, problems) {
  for (const name of STACK_SERVICE_NAMES) {
    const service = services.get(name);
    if (isMap(service) && service.has("environment") && !isMap(service.get("environment"))) {
      problems.push(`${label}: ${name}.environment is not a mapping of names to values`);
    }
  }
}

/**
 * E1b/S54: no stack service sets LANE_KEY_ID: the entrypoint derives `app-<app id>` from the guest agent, one
 * per app, as it derives KEYSET_SUBJECT (D47), so one compose serves every relay.
 */
function checkStackLaneKeyId(services, label, problems) {
  for (const name of STACK_SERVICE_NAMES) {
    const service = services.get(name);
    if (isMap(service) && environmentOf(service).has("LANE_KEY_ID")) {
      problems.push(`${label}: ${name} sets LANE_KEY_ID; in the stack layout the entrypoint derives it from the app id (S54)`);
    }
  }
}

/** S3: lane listens for clients on its front address only (STACK_LANE_LISTEN_ADDRESS). */
function checkStackLaneListen(services, label, problems) {
  const lane = services.get("lane");
  if (!isMap(lane)) return;
  const address = environmentOf(lane).get("LISTEN_ADDRESS");
  if (address !== STACK_LANE_LISTEN_ADDRESS) {
    problems.push(`${label}: lane's LISTEN_ADDRESS is ${address === undefined ? "missing" : `'${address}'`}; the stack layout fixes it to '${STACK_LANE_LISTEN_ADDRESS}', lane's front address (S3: a wildcard listener is reachable from relay_in)`);
  }
}

/**
 * §9 B: every stack service runs as its own numeric, non-root uid and gid. A user name would resolve
 * through the image's /etc/passwd, which the compose does not measure. No two services share one.
 */
function checkStackUsers(services, label, problems) {
  const owners = new Map();
  for (const name of STACK_SERVICE_NAMES) {
    const service = services.get(name);
    if (!isMap(service)) continue;
    const user = scalarText(service.get("user"));
    const match = user === undefined ? null : /^([0-9]+):([0-9]+)$/.exec(user);
    if (match === null) {
      problems.push(`${label}: ${name} must set user: "<uid>:<gid>" with numeric ids; a name resolves through the image's /etc/passwd (§9 B)`);
      continue;
    }
    const uid = Number(match[1]);
    if (uid === 0 || Number(match[2]) === 0) {
      problems.push(`${label}: ${name} runs as uid or gid 0; every stack service runs as non-root (§9 B)`);
    }
    const other = owners.get(uid);
    if (other !== undefined) problems.push(`${label}: ${other} and ${name} share uid ${uid}; every stack service has its own (§9 B)`);
    else owners.set(uid, name);
  }
}

/** S3: exactly the stack's three networks, with their internal flags, subnets and bridge names. */
function checkStackNetworks(data, label, problems) {
  const networks = data.get("networks");
  const names = Object.keys(STACK_NETWORKS);
  if (!isMap(networks)) {
    problems.push(`${label}: the stack layout must declare the top-level networks ${listText(names)} (S3)`);
    return;
  }
  for (const key of networks.keys()) {
    if (!names.includes(String(key))) problems.push(`${label}: network '${key}' is not one of the stack's ${listText(names)} (S3)`);
  }
  for (const [name, expected] of Object.entries(STACK_NETWORKS)) {
    const actual = networks.get(name);
    if (!sameValue(actual, expected)) {
      problems.push(`${label}: network ${name} is ${actual === undefined ? "missing" : canonicalJson(plainValue(actual))}; the stack layout fixes it to ${canonicalJson(expected)} (S3)`);
    }
  }
}

/**
 * D94, default layout: a top-level named volume is plain (docker's own storage, like lane-certs) or the in-memory form
 * the socket volumes use (ENTRY_TMPFS_VOLUME), exactly. Any other definition can back a name with a host path
 * (`driver_opts: {type: none, o: bind, device: /host/dir}`), another driver or an external volume, which the bind rule
 * on the services' mounts would not see.
 */
export const ENTRY_TMPFS_VOLUME = Object.freeze({ driver: "local", driver_opts: Object.freeze({ type: "tmpfs", device: "tmpfs" }) });

function checkEntryVolumes(data, label, problems) {
  const volumes = data.get("volumes");
  if (!isMap(volumes)) return;
  for (const [name, definition] of volumes) {
    const plain = definition === null || (isMap(definition) && definition.size === 0);
    if (!plain && !sameValue(definition, ENTRY_TMPFS_VOLUME)) {
      problems.push(`${label}: top-level volume '${String(name)}' is ${canonicalJson(plainValue(definition))}; a named volume is plain or exactly ${canonicalJson(ENTRY_TMPFS_VOLUME)}, never a host path, another driver or an external volume (D94)`);
    }
  }
}

/** D63/S2a: the stack's top-level volumes are exactly the egress socket's tmpfs. */
function checkStackVolumes(data, label, problems) {
  const volumes = data.get("volumes");
  if (!sameValue(volumes, STACK_VOLUMES)) {
    problems.push(`${label}: top-level volumes is ${volumes === undefined ? "missing" : canonicalJson(plainValue(volumes))}; the stack layout fixes it to ${canonicalJson(STACK_VOLUMES)} (D63, S2a)`);
  }
}

/**
 * S4/S8/S54 (stack), D17/D133/ER2 (default): the layout's interpolations (`spec.interpolations`: the bridge seed, and
 * the identity's relay id in the stack, the EAB and a replica's index in the default layout) are the only ones in the
 * file, each exactly its expression at its place. Any other `$` would let the host's encrypted env change what the
 * measured bytes run, so it is refused in every key and value.
 */
function checkInterpolation(data, spec, problems) {
  const { label, interpolations, interpolationWho: who, interpolationRefs: refs } = spec;
  const walk = (value, path) => {
    if (isMap(value)) {
      for (const [key, member] of value) {
        const keyText = String(key);
        if (keyText.includes("$")) problems.push(`${label}: ${[...path, keyText].join(".")} has a '$' in its key; ${who} allows no interpolation there (S8)`);
        walk(member, [...path, keyText]);
      }
    } else if (isList(value)) {
      value.forEach((member, index) => walk(member, [...path, String(index)]));
    } else if (typeof value === "string" && value.includes("$")) {
      if (interpolations[path.join(".")] !== value) {
        problems.push(`${label}: ${path.join(".")} interpolates '${value}'; ${who} allows only ${Object.entries(interpolations).map(([at, expression]) => `${at}: "${expression}"`).join(", ")} (${refs})`);
      }
    }
  };
  walk(data, []);
}

/**
 * D17, S4/S8: lane's bridge seed is exactly SEED_EXPRESSION in either layout, and no other service names it. The `$`
 * rule above only sees values with a `$`: a literal seed has none, and it would put the secret in the measured,
 * public compose.
 */
function checkSeed(services, label, problems) {
  for (const [name, service] of services) {
    if (!isMap(service)) continue;
    const environment = environmentOf(service);
    if (name === "lane") {
      if (environment.get(SEED_ENV) !== SEED_EXPRESSION) {
        problems.push(`${label}: lane must set ${SEED_ENV}: "${SEED_EXPRESSION}"; the bridge seed comes from the encrypted env and is never a measured literal (D17, S8)`);
      }
    } else if (environment.has(SEED_ENV)) {
      problems.push(`${label}: ${name} sets ${SEED_ENV}; only lane takes the bridge seed, from the encrypted env (D17, S8)`);
    }
  }
}

function isPlaceholderText(text) {
  return /set-at-deploy\b/i.test(text) || /\b[a-z0-9.-]*\.invalid\b/i.test(text);
}

/**
 * S23/S28/S54: the lane settings that make the entrypoint render the relay-stack layout, with their fixed
 * values: the relay the identity names (its interpolation, which the entrypoint checks against the measured
 * event), the relay config listener on lane's relay_in address (S2: 8081 only) and the relay container's
 * address (S2: 10.231.10.3:3000).
 */
export const STACK_LANE_ENVIRONMENT = Object.freeze({
  LANE_STACK_RELAY_ID: STACK_RELAY_ID_EXPRESSION,
  LANE_STACK_CONFIG_LISTEN: "10.231.10.2:8081",
  LANE_STACK_RELAY_ADDRESS: "10.231.10.3:3000",
});
/** S28: the stack's tunable, a literal inside @gray/config's LANE_STACK_POLL_MS bounds (not a fixed value). */
const STACK_LANE_POLL = "LANE_STACK_POLL_MS";

function checkStackLaneEnvironment(services, label, problems) {
  const lane = services.get("lane");
  if (!isMap(lane)) return;
  const environment = environmentOf(lane);
  for (const [key, fixed] of Object.entries(STACK_LANE_ENVIRONMENT)) {
    const value = environment.get(key);
    if (typeof value !== "string") {
      problems.push(`${label}: lane must set ${key} to "${fixed}" (S28)`);
    } else if (value !== fixed) {
      problems.push(`${label}: lane.${key} is "${value}"; the relay-stack layout fixes it to "${fixed}" (S2, S28, S54)`);
    }
  }
  const poll = environment.get(STACK_LANE_POLL);
  if (typeof poll !== "string") {
    problems.push(`${label}: lane must set ${STACK_LANE_POLL} (@gray/config, S28)`);
  } else {
    const problem = boundedMsProblem(STACK_LANE_POLL, poll);
    if (problem !== null) problems.push(`${label}: lane.${STACK_LANE_POLL} ${problem}`);
  }
}

/**
 * S2/S7/S50: Gray's three services run one Gray digest, all placeholders or all real; `relay` runs its local
 * slot (STACK_FIXED holds it to exactly that, with `pull_policy: never`).
 */
function checkStackImages(services, images, options, label, problems) {
  for (const name of STACK_SERVICE_NAMES) {
    if (name === RELAY_SERVICE) continue;
    const service = services.get(name);
    if (!isMap(service)) continue;
    const image = service.get("image");
    if (typeof image !== "string") {
      problems.push(`${label}: ${name} names no image`);
      continue;
    }
    images.push(image);
    if (!PINNED_IMAGE.test(image)) {
      problems.push(`${label}: ${name} image '${image}' is not pinned by @sha256:<64 hex>`);
    } else if (PLACEHOLDER_DIGEST.test(image) && !options.allowPlaceholderDigest) {
      problems.push(`${label}: ${name} image '${image}' still has the placeholder digest: set the digest deploy/tee/build.sh printed (--image)`);
    }
  }
  if (new Set(images).size > 1) {
    problems.push(`${label}: Gray's services run different images (${[...new Set(images)].join(", ")}); egress, isolation-check and lane must name the one audited Gray digest`);
  }
  const relay = services.get(RELAY_SERVICE);
  if (isMap(relay) && typeof relay.get("image") === "string") images.push(relay.get("image"));
}

/**
 * Parse `--entry-sets` / `options.entrySets`: `1` or `2` (integer or decimal string); defaults to `1` when
 * omitted. Refuses any other value (including `3`) and refuses the stack layout.
 */
export function parseEntrySets(value, layout = "default") {
  if (value === undefined) return 1;
  if (layout === "stack") {
    throw new Error("--entry-sets is not a stack compose value: only the entry layout runs multiple sets on one machine");
  }
  let n;
  if (typeof value === "number") {
    n = Number.isSafeInteger(value) ? value : NaN;
  } else if (typeof value === "string" && /^[1-9]$/.test(value)) {
    n = Number(value);
  } else {
    n = NaN;
  }
  if (!ENTRY_SETS_ALLOWED.includes(n)) {
    throw new Error(`--entry-sets '${value}' is not 1 or 2`);
  }
  return n;
}

/**
 * Parse a Docker Compose `mem_limit` value (positive integer bytes or binary-unit string such as `256m`, `2048m`,
 * `2g`, `1.5g`) into bytes, or return `null` on invalid/non-positive values.
 */
export function parseMemLimitBytes(value) {
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value > 0 ? value : null;
  }
  if (typeof value !== "string") return null;
  const match = /^([0-9]+(?:\.[0-9]+)?)(b|k|kb|kib|m|mb|mib|g|gb|gib)?$/i.exec(value.trim());
  if (match === null) return null;
  const amount = Number(match[1]);
  if (!Number.isFinite(amount) || amount <= 0) return null;
  const unit = (match[2] ?? "").toLowerCase();
  const scale = unit === "" || unit === "b"
    ? 1
    : unit.startsWith("k")
      ? 1024
      : unit.startsWith("m")
        ? 1024 ** 2
        : 1024 ** 3;
  const bytes = Math.ceil(amount * scale);
  return Number.isSafeInteger(bytes) && bytes > 0 ? bytes : null;
}

/**
 * Parse a positive Docker Compose / Go duration string (e.g. `16m`, `960s`, `15m30s`, `1h`) into milliseconds,
 * or return `null` on invalid/non-positive values.
 */
export function parseDurationMs(value) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (trimmed === "" || !/^(?:[0-9]+(?:\.[0-9]+)?(?:ns|us|µs|ms|s|m|h))+$/.test(trimmed)) return null;
  const unitMs = { ns: 1e-6, us: 1e-3, "µs": 1e-3, ms: 1, s: 1000, m: 60_000, h: 3_600_000 };
  let total = 0;
  for (const match of trimmed.matchAll(/([0-9]+(?:\.[0-9]+)?)(ns|us|µs|ms|s|m|h)/g)) {
    const amount = Number(match[1]);
    if (!Number.isFinite(amount)) return null;
    total += amount * unitMs[match[2]];
  }
  return Number.isFinite(total) && total > 0 ? total : null;
}

function setServiceName(base, setIndex) {
  return setIndex === 1 ? base : `${base}-${setIndex}`;
}

function setVolumeName(base, setIndex) {
  return setIndex === 1 ? base : `${base}-${setIndex}`;
}

function setNetworkName(setIndex) {
  return `set-${setIndex}`;
}

function frontNetworkName(setIndex) {
  return `front-${setIndex}`;
}

/** Parse a service's `networks` setting as a deduplicated list of strings; rejects map-form options and duplicates. */
function readServiceNetworksList(service, serviceName, label, problems) {
  const raw = service.get("networks");
  if (!isList(raw)) {
    problems.push(`${label}: ${serviceName}.networks must be a list of network names (no map options or aliases)`);
    return null;
  }
  const list = [];
  const seen = new Set();
  for (const item of raw) {
    if (typeof item !== "string" || item === "") {
      problems.push(`${label}: ${serviceName}.networks contains a non-string entry`);
      return null;
    }
    if (seen.has(item)) {
      problems.push(`${label}: ${serviceName}.networks lists '${item}' more than once`);
      return null;
    }
    seen.add(item);
    list.push(item);
  }
  return list;
}

/** Remap set `k`'s expected socket volume names back to set 1's canonical names for single-set decomposition. */
function remapVolumesForSet(rawVolumes, setIndex, egressVol, peerlinkVol) {
  if (!isList(rawVolumes)) return rawVolumes;
  const remapSource = (source) => {
    if (source === egressVol) return EGRESS_VOLUME;
    if (source === peerlinkVol) return PEERLINK_VOLUME;
    // Prevent set k > 1 from smuggling set 1's canonical volume names past single-set checks.
    if (setIndex > 1 && (source === EGRESS_VOLUME || source === PEERLINK_VOLUME)) {
      return `wrong-set-${source}`;
    }
    return source;
  };
  return rawVolumes.map((item) => {
    if (typeof item === "string") {
      const colon = item.indexOf(":");
      if (colon < 0) return item;
      return `${remapSource(item.slice(0, colon))}${item.slice(colon)}`;
    }
    if (isMap(item) && item.get("type") === "volume") {
      const clone = new Map(item);
      const source = scalarText(clone.get("source"));
      if (source !== undefined) clone.set("source", remapSource(source));
      return clone;
    }
    return item;
  });
}

/** Strip multi-set-only env vars from a `lane` service's environment before single-set checks. */
function stripMultiSetEnvs(rawEnv) {
  if (isMap(rawEnv)) {
    const out = new Map();
    for (const [key, value] of rawEnv) {
      if (!MULTI_SET_ENVS.includes(String(key))) out.set(key, value);
    }
    return out;
  }
  if (isList(rawEnv)) {
    return rawEnv.filter((item) => {
      if (typeof item !== "string") return true;
      const at = item.indexOf("=");
      const name = at < 0 ? item : item.slice(0, at);
      return !MULTI_SET_ENVS.includes(name);
    });
  }
  return rawEnv;
}

/** Run every single-set default-layout check on a parsed `(data, services)` pair. */
function checkDefaultSingleSet(data, services, images, options, spec, problems, { allowMultiSetEnvs = false } = {}) {
  const label = spec.label;
  for (const name of spec.services) {
    const service = services.get(name);
    if (!isMap(service)) continue;
    checkIsolation(name, service, label, problems, PEERLINK_SERVICE);
    for (const credential of REGISTRY_ENVS) {
      let referenced = false;
      forEachScalar(service, (text) => {
        if (new RegExp(`\\b${credential}\\b`).test(text)) referenced = true;
      });
      if (referenced) {
        problems.push(`${label}: ${name} references ${credential}: the registry credentials belong to pre_launch_script's docker login, never to a service`);
      }
    }
  }
  checkClosedKeys(data, services, spec, problems);
  checkVolumesAndPorts(services, data, spec, problems);
  checkCertificateKey(services, spec, problems);
  checkLogging(services, spec, problems);
  checkImages(services, images, options, problems);
  checkEntryVolumes(data, label, problems);
  checkEntryPeers(services, label, problems, { allowMultiSetEnvs });
  checkEntryRoutes(services, label, problems);
  checkEntryPeerlink(services, label, problems);
  const replicas = checkEntryReplica(services, options, label, problems);
  checkEntryExtraTls(services, options, label, problems);
  checkConsoleOrigin(services, label, problems);
  checkApiForward(services, label, problems);
  // The stack settings are what makes the entrypoint render the relay listener (S28); the default
  // layout has no relay network, so none of them belongs there.
  for (const [name, service] of services) {
    if (!isMap(service)) continue;
    for (const key of [...Object.keys(STACK_LANE_ENVIRONMENT), STACK_LANE_POLL, PEER_ENTRIES_ENV, KMS_URL_ENV]) {
      if (environmentOf(service).has(key)) problems.push(`${label}: ${name} sets ${key}, which only the relay-stack layout's lane sets (S28)`);
    }
  }
  checkInterpolation(data, spec, problems);
  checkSeed(services, label, problems);
  checkIdentity(services, data, options, spec, problems);
  checkSchedulerPick(services, label, problems);
  checkReleaseKeys(services, options, label, problems);
  checkBodyCap(services, label, problems);
  return replicas;
}

/**
 * Multi-set entry compose gate (`entry_sets` = 2):
 * 1. Validates exact service set (`front` + `lane[-k]`, `egress[-k]`, `peerlink[-k]` for k = 1..2; 3+ sets rejected),
 *    top-level networks (`set-1..N`, `front-1..N`), top-level volumes (`lane-certs` shared + isolated socket volumes),
 *    and explicit `entryShape === "tdx.large"`.
 * 2. Validates `front` invariants (closed keys, ports `["443:443"]`, entrypoint/command `-role front [-observe]
 *    -listen *:443 -sets lane:443,...`, networks `front-1..N`, zero volumes, zero environment, zero `$`, `mem_limit`).
 * 3. Validates per-set isolation (no ports on lanes, isolated networks, isolated socket volumes, no `LANE_CLIENT_FRONT`,
 *    all-or-none `LANE_ENTRY_SETS` / `LANE_REPLICA_STRIDE` / `LANE_REPLICA_OFFSET` with strict `0, STRIDE, 2*STRIDE, ...`
 *    order, explicit `mem_limit` on every service with sum <= 7 GiB < 8 GiB `tdx.large` host RAM).
 * 4. Decomposes into N single-set composes, runs all existing single-set checks on each set, then proves sets 2..N
 *    are identical to set 1 in every field except service names, socket volume names, network names and `LANE_REPLICA_OFFSET`.
 */
function checkMultiSetCompose(parsed, options, spec, problems, images) {
  const label = spec.label;
  const services = parsed.services;
  const serviceNames = [...services.keys()].map(String);

  // Determine N from suffixed services (`lane-k`, `egress-k`, `peerlink-k`).
  let maxSet = 1;
  for (const name of serviceNames) {
    const match = /^(?:lane|egress|peerlink)-([0-9]+)$/.exec(name);
    if (match !== null) {
      const k = Number(match[1]);
      if (k > maxSet) maxSet = k;
    }
  }
  const maxAllowed = ENTRY_SETS_ALLOWED[ENTRY_SETS_ALLOWED.length - 1];
  if (maxSet < 2 || maxSet > maxAllowed) {
    problems.push(`${label}: multi-set compose must define 2 sets (entry_sets=2; 3+ sets are disallowed until per-set worst-case memory caps fit tdx.large RAM), found ${maxSet}`);
  }
  const setCount = Math.min(Math.max(maxSet, 2), maxAllowed);

  if (options.entryShape !== MULTI_SET_ENTRY_SHAPE) {
    problems.push(`${label}: multi-set compose (entry_sets=${setCount}) requires entryShape "${MULTI_SET_ENTRY_SHAPE}" (got ${options.entryShape === undefined ? "none" : JSON.stringify(options.entryShape)})`);
  }

  // Exact expected service list.
  const expectedServices = [FRONT_SERVICE];
  for (let k = 1; k <= setCount; k += 1) {
    expectedServices.push(setServiceName("lane", k), setServiceName("egress", k), setServiceName("peerlink", k));
  }
  const expectedSorted = [...expectedServices].sort();
  const actualSorted = [...serviceNames].sort();
  if (actualSorted.join(",") !== expectedSorted.join(",")) {
    const missing = expectedSorted.filter((name) => !services.has(name));
    const extra = actualSorted.filter((name) => !expectedSorted.includes(name));
    const detail = [
      ...(missing.length > 0 ? [`missing ${missing.join(", ")}`] : []),
      ...(extra.length > 0 ? [`unexpected ${extra.join(", ")}`] : []),
    ].join("; ");
    problems.push(`${label}: multi-set compose (${setCount} sets) must define exactly ${expectedSorted.join(", ")} (${detail})`);
  }

  // Top-level name and closed keys.
  if (parsed.data.get("name") !== APP_NAME) {
    problems.push(`${label}: the compose name is ${parsed.data.has("name") ? `'${String(parsed.data.get("name"))}'` : "missing"}; it must be '${APP_NAME}'`);
  }
  for (const key of parsed.data.keys()) {
    if (!MULTI_SET_TOP_LEVEL_KEYS.includes(String(key))) {
      problems.push(`${label}: top-level '${key}' is not allowed; a multi-set compose has only ${listText(MULTI_SET_TOP_LEVEL_KEYS)} (D94)`);
    }
  }

  // Top-level networks: exactly set-1..N and front-1..N, each `{ driver: "bridge" }`.
  const expectedNetworks = [];
  for (let k = 1; k <= setCount; k += 1) {
    expectedNetworks.push(setNetworkName(k), frontNetworkName(k));
  }
  const topNetworks = parsed.data.get("networks");
  if (!isMap(topNetworks)) {
    problems.push(`${label}: multi-set compose must declare top-level networks (${expectedNetworks.join(", ")})`);
  } else {
    for (const key of topNetworks.keys()) {
      if (!expectedNetworks.includes(String(key))) {
        problems.push(`${label}: top-level network '${key}' is not allowed; expected only ${expectedNetworks.join(", ")}`);
      }
    }
    for (const net of expectedNetworks) {
      const def = topNetworks.get(net);
      if (!sameValue(def, { driver: "bridge" })) {
        problems.push(`${label}: network '${net}' is ${def === undefined ? "missing" : canonicalJson(plainValue(def))}; multi-set networks must be {"driver":"bridge"}`);
      }
    }
  }

  // Top-level volumes: lane-certs (plain) + isolated egress-socket[-k] and peerlink-socket[-k] (tmpfs).
  const expectedVolumes = new Set([ACME_STATE_VOLUME]);
  for (let k = 1; k <= setCount; k += 1) {
    expectedVolumes.add(setVolumeName(EGRESS_VOLUME, k));
    expectedVolumes.add(setVolumeName(PEERLINK_VOLUME, k));
  }
  const topVolumes = parsed.data.get("volumes");
  if (!isMap(topVolumes)) {
    problems.push(`${label}: top-level volumes is missing or not a mapping`);
  } else {
    for (const key of topVolumes.keys()) {
      if (!expectedVolumes.has(String(key))) {
        problems.push(`${label}: top-level volume '${key}' is not allowed in a ${setCount}-set compose`);
      }
    }
    for (const vol of expectedVolumes) {
      if (!topVolumes.has(vol)) {
        problems.push(`${label}: top-level volume '${vol}' is missing`);
        continue;
      }
      const def = topVolumes.get(vol);
      if (vol === ACME_STATE_VOLUME) {
        const plain = def === null || (isMap(def) && def.size === 0);
        if (!plain) {
          problems.push(`${label}: top-level volume '${vol}' must be a plain named volume`);
        }
      } else if (!sameValue(def, ENTRY_TMPFS_VOLUME)) {
        problems.push(`${label}: top-level volume '${vol}' must be exactly ${canonicalJson(ENTRY_TMPFS_VOLUME)}`);
      }
    }
  }

  // Track total memory limit across all services.
  let totalMemBytes = 0;
  let allMemLimitsValid = true;
  const checkServiceMemLimit = (serviceName, service) => {
    if (!service.has("mem_limit")) {
      problems.push(`${label}: ${serviceName} must set an explicit hard mem_limit in a multi-set compose`);
      allMemLimitsValid = false;
      return null;
    }
    const bytes = parseMemLimitBytes(service.get("mem_limit"));
    if (bytes === null) {
      problems.push(`${label}: ${serviceName}.mem_limit ${JSON.stringify(plainValue(service.get("mem_limit")))} is not a valid positive memory limit`);
      allMemLimitsValid = false;
      return null;
    }
    totalMemBytes += bytes;
    return bytes;
  };

  // Check `front` service invariants.
  const frontService = services.get(FRONT_SERVICE);
  if (isMap(frontService)) {
    if (frontService.has("volumes")) {
      problems.push(`${label}: ${FRONT_SERVICE} must have no volumes (no dstack.sock, no ${ACME_STATE_VOLUME}, no sockets)`);
    }
    if (frontService.has("environment")) {
      problems.push(`${label}: ${FRONT_SERVICE} must have no environment`);
    }
    for (const key of frontService.keys()) {
      const k = String(key);
      if (k === "volumes" || k === "environment") continue;
      if (!ENTRY_FRONT_KEYS.includes(k)) {
        problems.push(`${label}: ${FRONT_SERVICE}.${k} is not an allowed service setting; ${FRONT_SERVICE} allows only ${ENTRY_FRONT_KEYS.join(", ")} (D94)`);
      }
    }
    forEachScalar(frontService, (text) => {
      if (text.includes("$")) {
        problems.push(`${label}: ${FRONT_SERVICE} contains interpolation '${text}'; ${FRONT_SERVICE} allows no '$' interpolations`);
      }
      for (const credential of REGISTRY_ENVS) {
        if (new RegExp(`\\b${credential}\\b`).test(text)) {
          problems.push(`${label}: ${FRONT_SERVICE} references ${credential}: the registry credentials belong to pre_launch_script's docker login, never to a service`);
        }
      }
    });
    checkIsolation(FRONT_SERVICE, frontService, label, problems);
    if (frontService.get("restart") !== "unless-stopped") {
      problems.push(`${label}: ${FRONT_SERVICE}.restart must be "unless-stopped"`);
    }
    const frontPorts = normalizePorts(frontService.get("ports"), FRONT_SERVICE, label, problems);
    if (frontPorts !== null && frontPorts.join(",") !== "443:443") {
      problems.push(`${label}: ${FRONT_SERVICE} publishes ${frontPorts.length === 0 ? "no port" : frontPorts.join(", ")}; ${FRONT_SERVICE} must publish only 443:443`);
    }
    if (!sameValue(frontService.get("entrypoint"), ["/usr/local/bin/gray-peerlink"])) {
      problems.push(`${label}: ${FRONT_SERVICE}.entrypoint must be ["/usr/local/bin/gray-peerlink"]`);
    }
    const expectedSetsArg = Array.from({ length: setCount }, (_unused, index) => `${setServiceName("lane", index + 1)}:443`).join(",");
    const observeCmd = ["-role", "front", "-observe", "-listen", "*:443", "-sets", expectedSetsArg];
    const activeCmd = ["-role", "front", "-listen", "*:443", "-sets", expectedSetsArg];
    if (!sameValue(frontService.get("command"), observeCmd) && !sameValue(frontService.get("command"), activeCmd)) {
      problems.push(`${label}: ${FRONT_SERVICE}.command is ${canonicalJson(plainValue(frontService.get("command")))}; expected ${canonicalJson(observeCmd)} or ${canonicalJson(activeCmd)}`);
    }
    const frontNets = readServiceNetworksList(frontService, FRONT_SERVICE, label, problems);
    const expectedFrontNets = Array.from({ length: setCount }, (_unused, index) => frontNetworkName(index + 1));
    if (frontNets !== null && [...frontNets].sort().join(",") !== [...expectedFrontNets].sort().join(",")) {
      problems.push(`${label}: ${FRONT_SERVICE}.networks is ${JSON.stringify(frontNets)}; expected only ${JSON.stringify(expectedFrontNets)}`);
    }
    const frontLogging = frontService.get("logging");
    if (frontLogging === undefined) {
      problems.push(`${label}: ${FRONT_SERVICE} has no logging block; the default layout fixes it to ${canonicalJson(ENTRY_LOGGING)} (${spec.loggingRef}: Docker's default json-file log never rotates)`);
    } else if (!sameValue(frontLogging, ENTRY_LOGGING)) {
      problems.push(`${label}: ${FRONT_SERVICE}.logging is ${canonicalJson(plainValue(frontLogging))}; the default layout fixes it to ${canonicalJson(ENTRY_LOGGING)} (${spec.loggingRef})`);
    }
    const frontImage = frontService.get("image");
    if (typeof frontImage !== "string") {
      problems.push(`${label}: ${FRONT_SERVICE} names no image`);
    } else {
      images.push(frontImage);
      if (!PINNED_IMAGE.test(frontImage)) {
        problems.push(`${label}: ${FRONT_SERVICE} image '${frontImage}' is not pinned by @sha256:<64 hex>`);
      } else if (PLACEHOLDER_DIGEST.test(frontImage) && !options.allowPlaceholderDigest) {
        problems.push(`${label}: ${FRONT_SERVICE} image '${frontImage}' still has the placeholder digest: set the digest deploy/tee/build.sh printed`);
      }
    }
    if (frontService.has("build")) {
      problems.push(`${label}: ${FRONT_SERVICE} has a build: section, so the image would be built inside the CVM`);
    }
    checkServiceMemLimit(FRONT_SERVICE, frontService);
    if (!frontService.has("stop_grace_period")) {
      problems.push(`${label}: ${FRONT_SERVICE} must set stop_grace_period > 15m (e.g. ${FRONT_STOP_GRACE_PERIOD}) so Docker does not kill draining connections after 10s`);
    } else {
      const graceMs = parseDurationMs(frontService.get("stop_grace_period"));
      if (graceMs === null || graceMs <= FRONT_STOP_GRACE_MIN_MS) {
        problems.push(`${label}: ${FRONT_SERVICE}.stop_grace_period ${JSON.stringify(plainValue(frontService.get("stop_grace_period")))} must be a duration strictly greater than 15m (e.g. ${FRONT_STOP_GRACE_PERIOD})`);
      }
    }
  } else if (frontService !== undefined) {
    problems.push(`${label}: service '${FRONT_SERVICE}' is not a mapping`);
  }

  // Per-set isolation checks, cross-set volume/network tracking, and decomposition.
  const volumeSetOwners = new Map();
  const networkSetOwners = new Map();
  const recordOwner = (map, key, setIndex) => {
    let owners = map.get(key);
    if (owners === undefined) {
      owners = new Set();
      map.set(key, owners);
    }
    owners.add(setIndex);
  };

  let canonicalStride = null;
  const seenOffsets = new Set();
  const decomposedSets = [];
  let replicas = false;

  for (let k = 1; k <= setCount; k += 1) {
    const laneName = setServiceName("lane", k);
    const egressName = setServiceName("egress", k);
    const peerlinkName = setServiceName("peerlink", k);
    const egressVol = setVolumeName(EGRESS_VOLUME, k);
    const peerlinkVol = setVolumeName(PEERLINK_VOLUME, k);
    const setNet = setNetworkName(k);
    const frontNet = frontNetworkName(k);

    const laneSvc = services.get(laneName);
    const egressSvc = services.get(egressName);
    const peerlinkSvc = services.get(peerlinkName);
    if (!isMap(laneSvc) || !isMap(egressSvc) || !isMap(peerlinkSvc)) continue;

    // No lane/egress/peerlink may publish ports in N > 1 (only `front` publishes 443:443).
    for (const [svcName, svc] of [[laneName, laneSvc], [egressName, egressSvc], [peerlinkName, peerlinkSvc]]) {
      if (svc.has("ports")) {
        problems.push(`${label}: ${svcName} must not publish ports in a multi-set compose; only ${FRONT_SERVICE} publishes 443:443`);
      }
    }

    // Per-set network isolation.
    const laneNets = readServiceNetworksList(laneSvc, laneName, label, problems);
    if (laneNets !== null) {
      for (const net of laneNets) recordOwner(networkSetOwners, net, k);
      const expectedLaneNets = [setNet, frontNet];
      if ([...laneNets].sort().join(",") !== [...expectedLaneNets].sort().join(",")) {
        problems.push(`${label}: ${laneName}.networks is ${JSON.stringify(laneNets)}; set ${k} lane must attach only to ${JSON.stringify(expectedLaneNets)}`);
      }
    }
    const egressNets = readServiceNetworksList(egressSvc, egressName, label, problems);
    if (egressNets !== null) {
      for (const net of egressNets) recordOwner(networkSetOwners, net, k);
      if (egressNets.length !== 1 || egressNets[0] !== setNet) {
        problems.push(`${label}: ${egressName}.networks is ${JSON.stringify(egressNets)}; set ${k} egress must attach only to [${JSON.stringify(setNet)}]`);
      }
    }
    if (peerlinkSvc.has("networks")) {
      problems.push(`${label}: ${peerlinkName} must not set networks; peerlink keeps network_mode: "none"`);
    }

    // Per-set volume isolation (record non-bind, non-lane-certs named volume owners across sets).
    for (const [svcName, svc] of [[laneName, laneSvc], [egressName, egressSvc], [peerlinkName, peerlinkSvc]]) {
      const { mounts } = mountsOf(svc, svcName, label, []);
      for (const mount of mounts) {
        const src = mount.source;
        if (mount.bind === true || src === "" || src.startsWith("/") || src.startsWith(".") || src.startsWith("~")) continue;
        if (src === ACME_STATE_VOLUME) continue;
        recordOwner(volumeSetOwners, src, k);
        if (src !== egressVol && src !== peerlinkVol) {
          problems.push(`${label}: ${svcName} (set ${k}) mounts '${src}'; set ${k} may mount only its own socket volumes (${egressVol}, ${peerlinkVol})`);
        }
      }
    }

    // Per-set memory limits.
    const laneMemBytes = checkServiceMemLimit(laneName, laneSvc);
    const egressMemBytes = checkServiceMemLimit(egressName, egressSvc);
    const peerlinkMemBytes = checkServiceMemLimit(peerlinkName, peerlinkSvc);
    // Ensure egress hard mem_limit is at least its Go soft -memory-limit and disallow wide large-body flags.
    const egressCmd = egressSvc.get("command");
    if (isList(egressCmd) && egressCmd.every((arg) => typeof arg === "string")) {
      const softVal = onceBytes(egressCmd, MEMORY_LIMIT_FLAG, "", label, []);
      if (egressMemBytes !== null && softVal !== null && egressMemBytes < softVal) {
        problems.push(`${label}: ${egressName}.mem_limit (${egressMemBytes} bytes) is below its ${MEMORY_LIMIT_FLAG} (${softVal} bytes)`);
      }
      if (softVal !== null && softVal > ENTRY_DEFAULT_MEMORY_LIMIT_BYTES) {
        problems.push(`${label}: ${egressName} sets ${MEMORY_LIMIT_FLAG} ${softVal}; wide large-body limits cannot be combined with a multi-set compose (entry_sets > 1)`);
      }
      const inflightVal = onceBytes(egressCmd, INFLIGHT_BODY_FLAG, "", label, []);
      if (inflightVal !== null && inflightVal > ENTRY_DEFAULT_INFLIGHT_BODY_BYTES) {
        problems.push(`${label}: ${egressName} sets ${INFLIGHT_BODY_FLAG} ${inflightVal}; wide large-body limits cannot be combined with a multi-set compose (entry_sets > 1)`);
      }
      if (egressCmd.some((arg) => goFlag(LARGE_BODY_FLAG.slice(1)).test(arg))) {
        const slotsVal = onceBytes(egressCmd, LARGE_BODY_FLAG, "", label, []);
        if (slotsVal !== null && slotsVal > LARGE_BODY_DEFAULT) {
          problems.push(`${label}: ${egressName} sets ${LARGE_BODY_FLAG} ${slotsVal}; wide large-body limits cannot be combined with a multi-set compose (entry_sets > 1)`);
        }
      }
    }

    // Multi-set composes disallow wide large-body overrides (entrypoint checks host RAM, not container mem_limit).
    const laneEnv = environmentOf(laneSvc);
    for (const wideKey of [LARGE_BODY_ENV, JSON_HELD_ENV, JSON_PARSED_HELD_ENV]) {
      if (laneEnv.has(wideKey)) {
        problems.push(`${label}: ${laneName} sets ${wideKey}; wide large-body limits cannot be combined with a multi-set compose (entry_sets > 1)`);
      }
    }

    // Multi-set lane environment rules: no LANE_CLIENT_FRONT; all-or-none trio with exact values.
    if (laneEnv.has(CLIENT_FRONT_ENV)) {
      problems.push(`${label}: ${laneName} sets ${CLIENT_FRONT_ENV}; in a multi-set compose (entry_sets > 1), ${FRONT_SERVICE} replaces per-lane client front`);
    }
    const rawLaneEnv = laneSvc.get("environment");
    const lanePassthrough = new Set(hostEnvironmentNames(laneSvc));
    for (const key of MULTI_SET_ENVS) {
      if (lanePassthrough.has(key)) {
        problems.push(`${label}: ${laneName} sets ${key} without a value; multi-set variables must be measured literals`);
      }
      const rawVal = laneEnv.get(key);
      if (typeof rawVal === "string" && rawVal.includes("$")) {
        problems.push(`${label}: ${laneName}.${key} interpolates '${rawVal}'; multi-set variables must be measured literals`);
      }
    }
    const presentTrio = MULTI_SET_ENVS.filter((key) => laneEnv.has(key));
    if (presentTrio.length !== MULTI_SET_ENVS.length) {
      const missingTrio = MULTI_SET_ENVS.filter((key) => !laneEnv.has(key));
      problems.push(`${label}: ${laneName} is missing ${missingTrio.join(", ")}; ${MULTI_SET_ENVS.join(", ")} are required together on every lane in a multi-set compose`);
    } else {
      const rawSets = laneEnv.get(ENTRY_SETS_ENV);
      if (rawSets !== String(setCount)) {
        problems.push(`${label}: ${laneName}.${ENTRY_SETS_ENV} is ${JSON.stringify(rawSets)}; must equal actual set count "${setCount}"`);
      }
      const rawStride = laneEnv.get(REPLICA_STRIDE_ENV);
      let stride = null;
      if (typeof rawStride !== "string" || !/^[1-9]$/.test(rawStride)) {
        problems.push(`${label}: ${laneName}.${REPLICA_STRIDE_ENV} is ${JSON.stringify(rawStride)}; must be a decimal integer from 1 to 9`);
      } else {
        stride = Number(rawStride);
        if (setCount * stride > REPLICA_MAX) {
          problems.push(`${label}: ${laneName}.${REPLICA_STRIDE_ENV} ${stride} with ${setCount} sets exceeds REPLICA_MAX (${REPLICA_MAX})`);
        }
        if (canonicalStride === null) {
          canonicalStride = stride;
        } else if (stride !== canonicalStride) {
          problems.push(`${label}: ${laneName}.${REPLICA_STRIDE_ENV} is "${stride}", differing from set 1's "${canonicalStride}"`);
        }
      }
      const rawOffset = laneEnv.get(REPLICA_OFFSET_ENV);
      const effectiveStride = canonicalStride ?? stride;
      if (effectiveStride !== null) {
        const expectedOffset = String((k - 1) * effectiveStride);
        if (rawOffset !== expectedOffset) {
          problems.push(`${label}: ${laneName}.${REPLICA_OFFSET_ENV} is ${JSON.stringify(rawOffset)}; expected "${expectedOffset}" for set ${k} with stride ${effectiveStride}`);
        }
      }
      if (typeof rawOffset === "string") {
        if (seenOffsets.has(rawOffset)) {
          problems.push(`${label}: ${laneName}.${REPLICA_OFFSET_ENV} "${rawOffset}" duplicates an earlier set's offset`);
        }
        seenOffsets.add(rawOffset);
      }
    }

    // Build canonical decomposed single-set compose for set k.
    const cloneForSingleSet = (svc, baseName) => {
      const copy = new Map();
      for (const [key, value] of svc) {
        const keyStr = String(key);
        if (keyStr === "mem_limit") continue;
        if (keyStr === "networks" && (baseName === "lane" || baseName === "egress")) continue;
        if (keyStr === "ports" && baseName === "lane") continue;
        if (keyStr === "volumes") {
          copy.set(key, remapVolumesForSet(value, k, egressVol, peerlinkVol));
        } else if (keyStr === "environment" && baseName === "lane") {
          copy.set(key, stripMultiSetEnvs(value));
        } else {
          copy.set(key, value);
        }
      }
      if (baseName === "lane") copy.set("ports", ["443:443"]);
      return copy;
    };

    const singleServices = new Map([
      ["lane", cloneForSingleSet(laneSvc, "lane")],
      ["egress", cloneForSingleSet(egressSvc, "egress")],
      ["peerlink", cloneForSingleSet(peerlinkSvc, "peerlink")],
    ]);
    const singleVolumes = new Map();
    if (isMap(topVolumes)) {
      if (topVolumes.has(ACME_STATE_VOLUME)) singleVolumes.set(ACME_STATE_VOLUME, topVolumes.get(ACME_STATE_VOLUME));
      if (topVolumes.has(egressVol)) singleVolumes.set(EGRESS_VOLUME, topVolumes.get(egressVol));
      if (topVolumes.has(peerlinkVol)) singleVolumes.set(PEERLINK_VOLUME, topVolumes.get(peerlinkVol));
    }
    const singleData = new Map([
      ["name", parsed.data.get("name")],
      ["services", singleServices],
      ["volumes", singleVolumes],
    ]);

    const setSpec = { ...spec, label: `${label} (set ${k})` };
    const setImages = [];
    const setReplicas = checkDefaultSingleSet(singleData, singleServices, setImages, options, setSpec, problems, { allowMultiSetEnvs: false });
    images.push(...setImages);
    if (k === 1) replicas = setReplicas;
    else if (setReplicas !== replicas) {
      problems.push(`${label}: set ${k} disagrees with set 1 on replica domain settings`);
    }

    decomposedSets.push({
      k,
      laneName,
      egressName,
      peerlinkName,
      laneEnv,
      rawLaneEnvIsMap: isMap(rawLaneEnv),
      singleServices,
      memLimits: { lane: laneMemBytes, egress: egressMemBytes, peerlink: peerlinkMemBytes },
    });
  }

  // Explicit cross-set socket volume and network sharing checks.
  for (const [vol, owners] of volumeSetOwners) {
    if (owners.size > 1) {
      problems.push(`${label}: socket volume '${vol}' is shared across sets ${[...owners].sort((a, b) => a - b).join(", ")}; only ${ACME_STATE_VOLUME} may be shared`);
    }
  }
  for (const [net, owners] of networkSetOwners) {
    if (owners.size > 1) {
      problems.push(`${label}: network '${net}' is shared across sets ${[...owners].sort((a, b) => a - b).join(", ")}; each set must use its own isolated networks`);
    }
  }

  // Cross-set parity: sets 2..N must be identical to set 1 in every field except allowed per-set differences
  // (service names, socket volume names, network names, and LANE_REPLICA_OFFSET).
  if (decomposedSets.length >= 2) {
    const base = decomposedSets[0];
    for (const current of decomposedSets.slice(1)) {
      if (current.rawLaneEnvIsMap !== base.rawLaneEnvIsMap) {
        problems.push(`${label}: ${current.laneName}.environment form differs from set 1 (lane.environment)`);
      }
      for (const [key, value] of current.laneEnv) {
        if (key === REPLICA_OFFSET_ENV) continue;
        if (!base.laneEnv.has(key)) {
          problems.push(`${label}: ${current.laneName}.environment has extra variable '${key}' not present in lane (all sets must share identical environment except ${REPLICA_OFFSET_ENV})`);
        } else if (base.laneEnv.get(key) !== value) {
          problems.push(`${label}: ${current.laneName}.environment.${key} (${JSON.stringify(value)}) differs from lane (${JSON.stringify(base.laneEnv.get(key))})`);
        }
      }
      for (const key of base.laneEnv.keys()) {
        if (key === REPLICA_OFFSET_ENV) continue;
        if (!current.laneEnv.has(key)) {
          problems.push(`${label}: ${current.laneName}.environment is missing variable '${key}' present in lane`);
        }
      }
      for (const [role, svcName] of [["lane", current.laneName], ["egress", current.egressName], ["peerlink", current.peerlinkName]]) {
        if (current.memLimits[role] !== base.memLimits[role]) {
          problems.push(`${label}: ${svcName}.mem_limit differs from set 1 (${role}.mem_limit)`);
        }
        const curSvc = current.singleServices.get(role);
        const baseSvc = base.singleServices.get(role);
        const allKeys = new Set([...baseSvc.keys(), ...curSvc.keys()].map(String));
        for (const field of allKeys) {
          if (role === "lane" && field === "environment") continue;
          if (baseSvc.has(field) !== curSvc.has(field) || !sameValue(curSvc.get(field), plainValue(baseSvc.get(field)))) {
            problems.push(`${label}: ${svcName}.${field} differs from set 1 (${role}.${field}); sets may differ only in service names, socket volumes, networks and ${REPLICA_OFFSET_ENV}`);
          }
        }
      }
    }
  }

  // Global single-image parity across front and all sets.
  if (images.length > 0 && new Set(images).size !== 1) {
    problems.push(`${label}: the services run different images (${[...new Set(images)].join(", ")}); all must name the one audited digest`);
  }
  const placeholders = images.filter((image) => PLACEHOLDER_DIGEST.test(image));
  const real = images.filter((image) => !PLACEHOLDER_DIGEST.test(image));
  if (placeholders.length > 0 && real.length > 0) {
    problems.push(`${label}: a real digest sits next to a placeholder; all image lines must be the same placeholder before --image substitutes one digest`);
  }

  // Total memory limit budget across all services must stay strictly below tdx.large host RAM (8,192 MiB)
  // and within MULTI_SET_MAX_MEM_LIMIT_BYTES (7,168 MiB, leaving 326 MiB below 7,494 MiB measured guest MemTotal).
  if (allMemLimitsValid) {
    const hostRamBytes = ENTRY_HOST_RAM_BYTES[MULTI_SET_ENTRY_SHAPE];
    const totalMiB = Math.ceil(totalMemBytes / (1024 ** 2));
    const capMiB = MULTI_SET_MAX_MEM_LIMIT_BYTES / (1024 ** 2);
    const hostMiB = hostRamBytes / (1024 ** 2);
    if (totalMemBytes >= hostRamBytes) {
      problems.push(`${label}: sum of mem_limit across all services is ${totalMiB} MiB, which meets or exceeds ${MULTI_SET_ENTRY_SHAPE} host RAM (${hostMiB} MiB; container budget cap ${capMiB} MiB)`);
    } else if (totalMemBytes > MULTI_SET_MAX_MEM_LIMIT_BYTES) {
      problems.push(`${label}: sum of mem_limit across all services is ${totalMiB} MiB, exceeding the ${capMiB} MiB container budget cap on ${MULTI_SET_ENTRY_SHAPE} (${TDX_LARGE_MEASURED_GUEST_MEM_MIB} MiB measured guest MemTotal minus ${TDX_LARGE_MEASURED_GUEST_MEM_MIB - capMiB} MiB OS/dstack/dockerd reserve)`);
    }
  }

  return replicas;
}

/**
 * The measured compose's gate (D58). It parses the file with the `yaml` package, not line patterns:
 * a flow-style port list, a long-form port map, a `privileged: true`, a dropped isolation field or a
 * volume shared with egress is refused before the bytes are measured. `allowPlaceholders` is the
 * documented development escape only (it skips the deployment identity, never the isolation rules);
 * `nowSeconds` is the injectable clock of the KEYSET_NOT_AFTER window. `target` (D100) selects the
 * output members only (D100/D101): every check below runs unchanged for both targets. `layout` picks
 * the layout's services and allowlist; `stack` adds S2-S8's rules on top of the shared ones.
 */
export function checkCompose(composeText, options = {}) {
  targetOf(options);
  const spec = layoutSpec(options);
  const label = spec.label;
  const problems = [];
  const images = [];
  // Whether the compose carries an entry replica's settings (checkEntryReplica); never in the stack layout.
  let replicas = false;
  const parsed = parseCompose(composeText);
  if (parsed.error !== undefined) {
    problems.push(`${label} ${parsed.error}`);
    return { problems, images, replicas };
  }
  const names = [...parsed.services.keys()].map(String).sort();
  const isMultiSet = spec.name === "default" && names.some((name) => name === FRONT_SERVICE || /^(?:lane|egress|peerlink)-/.test(name));
  if (isMultiSet) {
    replicas = checkMultiSetCompose(parsed, options, spec, problems, images);
    return { problems, images, replicas };
  }
  if (names.join(",") !== [...spec.services].sort().join(",")) {
    problems.push(`${label} must define exactly the ${listText(spec.services)} services (found ${names.join(", ") || "none"})`);
  }
  if (spec.name === "default") {
    replicas = checkDefaultSingleSet(parsed.data, parsed.services, images, options, spec, problems, { allowMultiSetEnvs: false });
    return { problems, images, replicas };
  }
  for (const name of spec.services) {
    const service = parsed.services.get(name);
    if (!isMap(service)) continue;
    checkIsolation(name, service, label, problems, undefined);
    for (const credential of REGISTRY_ENVS) {
      let referenced = false;
      forEachScalar(service, (text) => {
        if (new RegExp(`\\b${credential}\\b`).test(text)) referenced = true;
      });
      if (referenced) {
        problems.push(`${label}: ${name} references ${credential}: the registry credentials belong to pre_launch_script's docker login, never to a service`);
      }
    }
  }
  checkClosedKeys(parsed.data, parsed.services, spec, problems);
  checkVolumesAndPorts(parsed.services, parsed.data, spec, problems);
  checkCertificateKey(parsed.services, spec, problems);
  checkLogging(parsed.services, spec, problems);
  checkStackLaneEnvironment(parsed.services, label, problems);
  checkStackPeerlink(parsed.services, label, problems);
  checkStackKmsUrl(parsed.services, label, problems);
  checkStackImages(parsed.services, images, options, label, problems);
  checkStackEnvironmentForm(parsed.services, label, problems);
  checkStackFixed(parsed.services, label, problems);
  checkStackBodyProfile(parsed.services, label, problems);
  checkStackLaneListen(parsed.services, label, problems);
  checkStackLaneKeyId(parsed.services, label, problems);
  checkStackUsers(parsed.services, label, problems);
  checkStackNetworks(parsed.data, label, problems);
  checkStackVolumes(parsed.data, label, problems);
  checkStackNotEntry(parsed.services, label, problems);
  checkStackEnvironmentNames(parsed.services, label, problems);
  checkInterpolation(parsed.data, spec, problems);
  checkSeed(parsed.services, label, problems);
  checkIdentity(parsed.services, parsed.data, options, spec, problems);
  checkSchedulerPick(parsed.services, label, problems);
  checkReleaseKeys(parsed.services, options, label, problems);
  checkBodyCap(parsed.services, label, problems);
  return { problems, images, replicas };
}

/** The measured pre-launch script's text: embedded verbatim, so its bytes are part of the hash. */
export function readPreLaunchScript(path = PRE_LAUNCH_PATH) {
  return readFileSync(path, "utf8");
}

/**
 * Rewrite the one `KEY: "value"` line of compose.yaml, preserving its indentation and any trailing
 * comment. Exactly one line must match: a flag that silently did nothing would leave a measurement
 * the operator did not intend.
 */
function setEnvLines(composeText, key, value, flag, expected) {
  const pattern = new RegExp(
    `^([ \\t]+${key}[ \\t]*:[ \\t]*)(?:"[^"\\n]*"|'[^'\\n]*'|[^\\n#]*?)([ \\t]*(?:#.*)?)$`,
    "gm",
  );
  const matches = composeText.match(pattern) ?? [];
  if (matches.length !== expected) {
    throw new Error(`compose.yaml has ${matches.length} ${key} lines; expected exactly ${expected} to set from ${flag}`);
  }
  return composeText.replace(pattern, (_match, prefix, suffix) => `${prefix}${JSON.stringify(value)}${suffix}`);
}

/**
 * A `key: "value"` line after the one line that sets `anchor`, with the same indentation; refused when `key` is set
 * already or `anchor` is not exactly one line.
 */
function addEnvLineAfter(composeText, anchor, key, value, flag) {
  if (new RegExp(`^[ \\t]+${key}[ \\t]*:`, "m").test(composeText)) throw new Error(`compose.yaml sets ${key} already; ${flag} adds it`);
  const pattern = new RegExp(`^([ \\t]+)${anchor}[ \\t]*:[^\\n]*$`, "gm");
  const matches = composeText.match(pattern) ?? [];
  if (matches.length !== 1) throw new Error(`compose.yaml has ${matches.length} ${anchor} lines; ${flag} adds its line under exactly one`);
  return composeText.replace(pattern, (line, indent) => `${line}\n${indent}${key}: ${JSON.stringify(value)}`);
}

/** `flag` after the one `"anchor",` of egress's command line, refused when the command has it already. */
function addEgressFlagAfter(composeText, anchor, flag, option) {
  if (composeText.includes(`"${flag}"`)) throw new Error(`compose.yaml has ${flag} already; ${option} adds it`);
  const needle = `"${anchor}", `;
  const count = composeText.split(needle).length - 1;
  if (count !== 1) throw new Error(`compose.yaml has ${count} ${anchor} arguments; ${option} adds ${flag} after exactly one`);
  return composeText.replace(needle, `${needle}"${flag}", `);
}

/** The value of `flag` in egress's command line, which has it once as `"flag", "value"`; refused otherwise. */
function setEgressValue(composeText, flag, value, option) {
  const pattern = new RegExp(`"${flag}", "[^"]*"`, "g");
  const count = (composeText.match(pattern) ?? []).length;
  if (count !== 1) throw new Error(`compose.yaml has ${count} ${flag} arguments with a value; ${option} sets exactly one`);
  return composeText.replace(pattern, `"${flag}", "${value}"`);
}

/**
 * A `- item` list line after the one line that is `- anchor`, with the same indentation; refused when `item` is listed
 * already or `anchor` is not exactly one line.
 */
function addListLineAfter(composeText, anchor, item, flag) {
  const quote = (text) => text.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  if (new RegExp(`^[ \\t]+- ${quote(item)}[ \\t]*$`, "m").test(composeText)) throw new Error(`compose.yaml lists ${item} already; ${flag} adds it`);
  const pattern = new RegExp(`^([ \\t]+)- ${quote(anchor)}[ \\t]*$`, "gm");
  const matches = composeText.match(pattern) ?? [];
  if (matches.length !== 1) throw new Error(`compose.yaml has ${matches.length} '- ${anchor}' lines; ${flag} adds its line under exactly one`);
  return composeText.replace(pattern, (line, indent) => `${line}\n${indent}- ${item}`);
}

/**
 * `--kms-url` and the gate's LANE_KMS_URL take @gray/lane-compose's `kmsUrlProblem` form (the relay's policy holds lane's
 * LANE_KMS_URL to the same one): https://<host>[:port][/path] without credentials, query or fragment (the form
 * kms-lease.mjs dials), never a reserved .invalid host.
 */
function validateKmsUrl(text, flag) {
  const problem = kmsUrlProblem(text);
  if (problem !== null) throw new Error(`${flag} '${text}' ${problem} (the KMS of the app's measured key provider)`);
  return text;
}

/**
 * P2c-2: LANE_KMS_URL only on the stack lane, and only in its form (kmsUrlProblem). Absent is a VM without a lease.
 */
function checkStackKmsUrl(services, label, problems) {
  for (const [name, service] of services) {
    if (!isMap(service)) continue;
    const value = environmentOf(service).get(KMS_URL_ENV);
    if (value === undefined) continue;
    if (name !== "lane") {
      problems.push(`${label}: ${name} sets ${KMS_URL_ENV}; only the lane keeps the KMS lease (P2c-2)`);
      continue;
    }
    const problem = typeof value === "string" ? kmsUrlProblem(value) : "is not a string";
    if (problem !== null) problems.push(`${label}: lane.${KMS_URL_ENV} ${problem}; it is the KMS of the app's measured key provider (--kms-url, P2c-2)`);
  }
}

/** `--tls-domain`: a real lowercase DNS hostname; `.invalid` can never be issued a certificate. */
function validateTlsDomain(domain) {
  if (!TLS_HOST.test(domain)) throw new Error(`--tls-domain '${domain}' is not a lowercase DNS hostname`);
  if (domain.endsWith(".invalid") || domain === "invalid") {
    throw new Error(`--tls-domain '${domain}' is reserved for documentation (RFC 2606) and cannot be certified`);
  }
  return domain;
}

/**
 * `--console-origin` and the gate's lane CONSOLE_ORIGIN: an https origin written as one (scheme://host[:port], no
 * trailing slash), the exact form the entry's CORS check compares a page's Origin with. Returns the problem, or null.
 */
function consoleOriginProblem(text) {
  let url;
  try {
    url = new URL(text);
  } catch {
    return "is not a URL";
  }
  if (url.protocol !== "https:" || url.origin !== text) return "must be an https origin written as scheme://host[:port]";
  if (url.hostname.endsWith(".invalid")) return "names a reserved .invalid host";
  return null;
}

/** The default layout's lane CONSOLE_ORIGIN, when it sets one (`--console-origin`): in consoleOriginProblem's form. */
function checkConsoleOrigin(services, label, problems) {
  const lane = services.get("lane");
  const value = isMap(lane) ? environmentOf(lane).get(CONSOLE_ORIGIN_ENV) : undefined;
  if (value === undefined) return;
  const problem = typeof value === "string" ? consoleOriginProblem(value) : "is not a string";
  if (problem !== null) problems.push(`${label}: lane.${CONSOLE_ORIGIN_ENV} ${JSON.stringify(value)} ${problem}; it is the console the entry's errors link to (--console-origin)`);
}

/**
 * `--api-origin` and the gate's lane API_ORIGIN: an https origin written as one, which the entrypoint turns into the
 * `api` service's address and certificate host. Returns the problem, or null.
 */
function apiOriginProblem(text) {
  return consoleOriginProblem(text);
}

/** `--api-forward-public-key` and the gate's lane LANE_API_FORWARD_PUBLIC_KEY: one `<key id>:<64 lowercase hex>`. */
function apiForwardKeyProblem(text) {
  return /^[A-Za-z0-9._-]{1,64}:[0-9a-f]{64}$/.test(text) ? null : "must be one <key id>:<64 lowercase hex> (the API Worker's forward key)";
}

/** The default layout's lane API_ORIGIN and LANE_API_FORWARD_PUBLIC_KEY, when it sets them: in their flags' forms. */
function checkApiForward(services, label, problems) {
  const lane = services.get("lane");
  if (!isMap(lane)) return;
  const environment = environmentOf(lane);
  for (const [name, check, what] of [
    [API_ORIGIN_ENV, apiOriginProblem, "the API Worker the entry forwards to (--api-origin)"],
    [API_FORWARD_KEY_ENV, apiForwardKeyProblem, "the key of the API Worker's forward mark (--api-forward-public-key)"],
  ]) {
    const value = environment.get(name);
    if (value === undefined) continue;
    const problem = typeof value === "string" ? check(value) : "is not a string";
    if (problem !== null) problems.push(`${label}: lane.${name} ${JSON.stringify(value)} ${problem}; it is ${what}`);
  }
}

/** `--bridge-url`: the same https-origin rule the entrypoint enforces at boot. */
function validateBridgeUrl(text) {
  return validateHttpsOrigin(text, "--bridge-url");
}

/** An https origin with no user, path, query or fragment, parsed by WHATWG URL. */
function validateHttpsOrigin(text, flag) {
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new Error(`${flag} '${text}' is not a URL`);
  }
  if (url.protocol !== "https:") throw new Error(`${flag} '${text}' must be https`);
  if (url.username !== "" || url.password !== "" || (url.pathname !== "" && url.pathname !== "/") || url.search !== "" || url.hash !== "") {
    throw new Error(`${flag} '${text}' must be an https origin with no user, path, query or fragment`);
  }
  if (url.hostname === "") throw new Error(`${flag} '${text}' names no host`);
  if (url.hostname.endsWith(".invalid")) {
    throw new Error(`${flag} '${text}' names a reserved .invalid host`);
  }
  return text;
}



/** `--keyset-not-after`: a u64 of Unix seconds, never the 2100 default and inside D58's window. */
function validateKeysetNotAfter(text, nowSeconds) {
  if (!/^(0|[1-9][0-9]*)$/.test(text)) throw new Error(`--keyset-not-after '${text}' is not a u64 of Unix seconds`);
  const value = BigInt(text);
  if (value === 0n || value > 18446744073709551615n) {
    throw new Error(`--keyset-not-after '${text}' must be a nonzero u64 of Unix seconds`);
  }
  if (value === BigInt(FORBIDDEN_KEYSET_NOT_AFTER)) {
    throw new Error(`--keyset-not-after '${text}' is the year-2100 default; the operator must choose the expiry`);
  }
  const now = BigInt(nowSeconds ?? Math.floor(Date.now() / 1000));
  if (value <= now || value > now + BigInt(KEYSET_WINDOW_SECONDS)) {
    throw new Error(`--keyset-not-after '${text}' is not within (now, now + 400 days]`);
  }
  return text;
}

/**
 * D109': `LANE_SCHEDULER_PICK_MS`'s row in `@gray/config`, the one source of its bounds: the gateway
 * refuses a value outside them at boot, so the generator refuses to measure one.
 */
function boundedRow(name) {
  const row = SETTINGS.find((setting) => setting.name === name);
  if (row === undefined || row.min === undefined || row.max === undefined) throw new Error(`@gray/config has no bounded ${name} row`);
  return row;
}

/** The problem with a millisecond setting's literal, or null: a decimal integer of ms inside its @gray/config row's bounds. */
function boundedMsProblem(name, text) {
  return boundedIntProblem(name, text, "milliseconds", "ms");
}

/** The problem with an integer setting's literal, or null: a decimal integer inside its @gray/config row's bounds. */
function boundedIntProblem(name, text, unit, short) {
  const row = boundedRow(name);
  if (!/^[1-9][0-9]*$/.test(text)) return `'${text}' is not a whole number of ${unit}`;
  const value = Number(text);
  if (value < row.min || value > row.max) return `${text} is not within ${name}'s ${row.min}..${row.max} ${short} (@gray/config)`;
  return null;
}

/** The problem with a LANE_SCHEDULER_PICK_MS value, or null: a decimal integer of ms inside the row's bounds. */
function schedulerPickProblem(text) {
  return boundedMsProblem("LANE_SCHEDULER_PICK_MS", text);
}

/** `--scheduler-pick-ms` (D109'): the lane's pick budget; each forward carries what is left of it as `budget_ms` (D122'). */
function validateSchedulerPickMs(text) {
  const problem = schedulerPickProblem(text);
  if (problem !== null) throw new Error(`--scheduler-pick-ms ${problem}`);
  return text;
}

/** D109': the lane carries its pick budget as a measured literal inside the setting's bounds. */
function checkSchedulerPick(services, label, problems) {
  const lane = services.get("lane");
  const raw = isMap(lane) ? environmentOf(lane).get("LANE_SCHEDULER_PICK_MS") : undefined;
  if (raw === undefined) {
    problems.push(`${label}: lane has no LANE_SCHEDULER_PICK_MS literal (D109')`);
    return;
  }
  const problem = schedulerPickProblem(raw);
  if (problem !== null) problems.push(`${label}: LANE_SCHEDULER_PICK_MS ${problem}; pass --scheduler-pick-ms`);
}

/**
 * Routing PR 9: the release-list keys are lane literals in both layouts, 64 lower-case hex, two different keys (D134),
 * and, when the caller names the environment's (`options.releaseKeys`, release.mjs's profile), exactly those. Only lane
 * sets them, or an entry's settings.
 */
function checkReleaseKeys(services, options, label, problems) {
  const lane = services.get("lane");
  if (!isMap(lane)) return;
  const environment = environmentOf(lane);
  const values = RELEASE_KEY_ENVS.map((name) => environment.get(name));
  RELEASE_KEY_ENVS.forEach((name, index) => {
    const value = values[index];
    if (value === undefined) {
      problems.push(`${label}: lane has no ${name} literal: the environment's release-list keys are measured in both layouts (routing PR 9); pass --release-public-key and --release-freshness-public-key`);
    } else if (!RELEASE_KEY.test(value) && !(options.allowPlaceholders && isPlaceholderText(value))) {
      problems.push(`${label}: lane.${name} '${value}' is not 64 lower-case hex (the environment's ${index === 0 ? "release" : "freshness"} public key, routing PR 9)`);
    }
  });
  if (values[0] !== undefined && RELEASE_KEY.test(values[0]) && values[0] === values[1]) {
    problems.push(`${label}: lane's LANE_RELEASE_FRESHNESS_PUBLIC_KEY is its LANE_RELEASE_PUBLIC_KEY; the freshness key is a key of its own (D134)`);
  }
  if (options.releaseKeys !== undefined) {
    const expected = [options.releaseKeys.release, options.releaseKeys.freshness];
    RELEASE_KEY_ENVS.forEach((name, index) => {
      if (values[index] !== undefined && values[index] !== expected[index]) {
        problems.push(`${label}: lane.${name} is ${values[index]}, not the environment's ${expected[index]}: a lane that verifies Gray's lists with another key accepts what that key signs (routing PR 9)`);
      }
    });
  }
  for (const [name, service] of services) {
    if (name === "lane" || !isMap(service)) continue;
    const other = environmentOf(service);
    for (const key of [...RELEASE_KEY_ENVS, ...ENTRY_ENVS]) {
      if (other.has(key)) problems.push(`${label}: ${name} sets ${key}, which only lane sets (routing PR 9)`);
    }
  }
}

/**
 * Routing PR 9, default layout: LANE_PEERS is "true" or "false", egress runs `-peer` (spelled so, once) exactly when it
 * is "true", never `-relay-listen` (the stack layout's, which egress refuses beside -peer), and every PEER_* override on
 * lane is inside its @gray/config row's bounds. An entry needs the keys too (checkReleaseKeys holds both layouts to them).
 */
function checkEntryPeers(services, label, problems, { allowMultiSetEnvs = false } = {}) {
  const lane = services.get("lane");
  if (!isMap(lane)) return;
  const environment = environmentOf(lane);
  if (!allowMultiSetEnvs) {
    for (const key of MULTI_SET_ENVS) {
      if (environment.has(key)) {
        problems.push(`${label}: lane sets ${key}, which is only allowed in a multi-set compose (entry_sets > 1)`);
      }
    }
  }
  const peers = environment.get(PEERS_ENV);
  if (peers !== "true" && peers !== "false") {
    problems.push(`${label}: lane must set ${PEERS_ENV} to "true" or "false" (the generator's --lane-peers): whether this lane is an entry for the relay stacks is a measured decision (routing PR 9)`);
  }
  const tunnelTicketKey = environment.get(TUNNEL_TICKET_KEY_ENV);
  if (tunnelTicketKey !== undefined) {
    if (typeof tunnelTicketKey !== "string" || !RELEASE_KEY.test(tunnelTicketKey)) {
      problems.push(`${label}: lane.${TUNNEL_TICKET_KEY_ENV} must be 64 lower-case hex (dedicated Ed25519 tunnel ticket public key)`);
    } else if (tunnelTicketKey === environment.get(RELEASE_KEY_ENVS[0]) || tunnelTicketKey === environment.get(RELEASE_KEY_ENVS[1])) {
      problems.push(`${label}: lane.${TUNNEL_TICKET_KEY_ENV} must be distinct from ${RELEASE_KEY_ENVS.join(" and ")}`);
    }
  }
  const privatePools = environment.get(PRIVATE_POOLS_ENV);
  if (privatePools !== undefined && privatePools !== "on" && privatePools !== "off") {
    problems.push(`${label}: lane.${PRIVATE_POOLS_ENV} must be "on" or "off"`);
  }
  const clientFront = environment.get(CLIENT_FRONT_ENV);
  if (clientFront !== undefined && !CLIENT_FRONTS.includes(clientFront)) {
    problems.push(`${label}: lane.${CLIENT_FRONT_ENV} must be "on", "off" or "observe"`);
  }
  const routingCongestionMode = environment.get(ROUTING_CONGESTION_MODE_ENV);
  if (routingCongestionMode !== undefined && !ROUTING_CONGESTION_MODES.includes(routingCongestionMode)) {
    problems.push(`${label}: lane.${ROUTING_CONGESTION_MODE_ENV} must be one of "off", "redraw_only", or "all"`);
  }
  const videoV25Wire = environment.get(VIDEO_V25_WIRE_ENV);
  if (videoV25Wire !== undefined && !VIDEO_V25_WIRE_VALUES.includes(videoV25Wire)) {
    problems.push(`${label}: lane.${VIDEO_V25_WIRE_ENV} must be "off" or "on"`);
  }
  const fidesUpstreams = environment.get(FIDES_UPSTREAMS_ENV);
  if (fidesUpstreams !== undefined && !FIDES_UPSTREAMS_VALUES.includes(fidesUpstreams)) {
    problems.push(`${label}: lane.${FIDES_UPSTREAMS_ENV} must be "off", "on" or "served"`);
  }
  for (const name of PEER_TUNABLES) {
    const value = environment.get(name);
    if (value === undefined) continue;
    const problem = boundedMsProblem(name, value);
    if (problem !== null) problems.push(`${label}: lane.${name} ${problem}`);
  }
  const egress = services.get("egress");
  if (!isMap(egress)) return;
  const command = egress.get("command");
  if (!isList(command) || !command.every((arg) => typeof arg === "string")) {
    problems.push(`${label}: egress.command is not a list of strings the gate can read`);
    return;
  }
  const spelled = command.filter((arg) => goFlag("peer").test(arg));
  if (spelled.some((arg) => arg !== PEER_FLAG)) {
    problems.push(`${label}: egress.command spells the peer mode ${spelled.filter((arg) => arg !== PEER_FLAG).join(", ")}; the measured compose writes it as ${PEER_FLAG} only`);
  }
  const on = spelled.filter((arg) => arg === PEER_FLAG).length;
  if (on > 1) problems.push(`${label}: egress.command has ${PEER_FLAG} ${on} times`);
  if (peers === "true" && on === 0) {
    problems.push(`${label}: lane's ${PEERS_ENV} is "true" but egress.command has no ${PEER_FLAG}: the entry's pins and peer calls would find no peer mode (routing PR 9)`);
  }
  if (peers !== "true" && on > 0) {
    problems.push(`${label}: egress.command has ${PEER_FLAG} but lane's ${PEERS_ENV} is not "true": only an entry runs egress's peer mode (routing PR 9)`);
  }
  if (command.some((arg) => goFlag("relay-listen").test(arg))) {
    problems.push(`${label}: egress.command has -relay-listen, which only the relay-stack layout's egress runs (and egress refuses it beside ${PEER_FLAG})`);
  }
  // relay-outbound-only §3.2: an entry's egress dials channel peers through peerlink: `-peer-link <PEERLINK_SOCKET>`,
  // spelled so, once, exactly when `-peer` is there (egress refuses -peer-link without -peer).
  const links = command.flatMap((arg, index) => (goFlag("peer-link").test(arg) ? [index] : []));
  if (links.some((index) => command[index] !== PEER_LINK_FLAG)) {
    problems.push(`${label}: egress.command spells the peer link ${links.map((index) => command[index]).filter((arg) => arg !== PEER_LINK_FLAG).join(", ")}; the measured compose writes it as ${PEER_LINK_FLAG} ${PEERLINK_SOCKET} only`);
  }
  if (links.length > 1) problems.push(`${label}: egress.command has ${PEER_LINK_FLAG} ${links.length} times`);
  if (links.length === 1 && command[links[0]] === PEER_LINK_FLAG && command[links[0] + 1] !== PEERLINK_SOCKET) {
    problems.push(`${label}: egress's ${PEER_LINK_FLAG} is ${command[links[0] + 1] ?? "missing its value"}; it is peerlink's socket ${PEERLINK_SOCKET} (relay-outbound-only §3.8)`);
  }
  if (on > 0 && links.length === 0) {
    problems.push(`${label}: egress.command has ${PEER_FLAG} without ${PEER_LINK_FLAG} ${PEERLINK_SOCKET}: an entry reaches the stack VMs that dial it only through peerlink (relay-outbound-only §3.2)`);
  }
  if (on === 0 && links.length > 0) {
    problems.push(`${label}: egress.command has ${PEER_LINK_FLAG} without ${PEER_FLAG}: egress refuses it, and only an entry dials channel peers`);
  }
}

/**
 * docs/design/lane-provider-routes.md §4, default layout: egress runs `-routes` and `-route-deny-suffix
 * usefallback.com`, each spelled so and once. The lane serves an endpoint route only through them (its view admits a
 * row only under that zone's denial), and the relay-stack layout's egress command is fixed without either
 * (STACK_FIXED), which egress refuses beside -relay-listen anyway. The route kind's body bound is `checkEntryRouteBody`'s.
 */
function checkEntryRoutes(services, label, problems) {
  const egress = services.get("egress");
  if (!isMap(egress)) return;
  const command = egress.get("command");
  // checkEntryPeers names a command it cannot read.
  if (!isList(command) || !command.every((arg) => typeof arg === "string")) return;
  const routes = command.filter((arg) => goFlag("routes").test(arg));
  if (routes.length !== 1 || routes[0] !== ROUTES_FLAG) {
    problems.push(`${label}: egress.command must have ${ROUTES_FLAG} once, spelled so (it has ${routes.length === 0 ? "none" : routes.join(", ")}): the lane's endpoint routes leave through egress's /route/ kind (docs/design/lane-provider-routes.md §4)`);
  }
  const attested = command.filter((arg) => goFlag("attested-upstreams").test(arg));
  if (attested.length !== 1 || attested[0] !== ATTESTED_UPSTREAMS_FLAG) {
    problems.push(`${label}: egress.command must have ${ATTESTED_UPSTREAMS_FLAG} once, spelled so (it has ${attested.length === 0 ? "none" : attested.join(", ")}): the entry's attested external upstreams leave through egress's /attested/ kind (docs/design/attested-upstream-rollout.md)`);
  }
  // egress serves fides-cvm/v1 upstreams exactly when the lane sends to them.
  const lane = services.get("lane");
  const fidesOn = isMap(lane) && fidesUpstreamsSend(environmentOf(lane).get(FIDES_UPSTREAMS_ENV));
  const fides = command.filter((arg) => goFlag("fides-upstreams").test(arg));
  if (fidesOn ? fides.length !== 1 || fides[0] !== FIDES_UPSTREAMS_FLAG : fides.length !== 0) {
    problems.push(`${label}: egress.command must have ${FIDES_UPSTREAMS_FLAG} ${fidesOn ? "once, spelled so," : "nowhere"} when lane.${FIDES_UPSTREAMS_ENV} is ${fidesOn ? '"on" or "served"' : 'neither "on" nor "served"'} (it has ${fides.length === 0 ? "none" : fides.join(", ")}): egress serves fides-cvm/v1 upstreams exactly when the entry sends to them (docs/design/attested-upstream-rollout.md section 7.3)`);
  }
  const deny = command.flatMap((arg, index) => (goFlag("route-deny-suffix").test(arg) ? [index] : []));
  if (deny.length !== 1 || command[deny[0]] !== ROUTE_DENY_SUFFIX_FLAG || command[deny[0] + 1] !== ROUTE_DENY_SUFFIX) {
    problems.push(`${label}: egress.command must have ${ROUTE_DENY_SUFFIX_FLAG} ${ROUTE_DENY_SUFFIX} once, spelled so: no route row may point back at the deployment's own zone, and the lane's view denies exactly that one`);
  }
  checkEntryRouteBody(command, label, problems);
  checkEntryBodyBudget(services, command, label, problems);
  checkEntryLargeBodies(services, command, label, problems);
}

/** A pool the lane's compose states, a whole number of bytes in `least`..`most`; `least` without one, null and a problem otherwise. */
function entryPoolBytes(laneEnv, name, least, most, label, problems) {
  const raw = laneEnv.get(name) ?? String(least);
  if (/^[1-9][0-9]*$/.test(raw) && Number(raw) >= least && Number(raw) <= most) return Number(raw);
  problems.push(`${label}: lane.${name} '${raw}' is not a whole number of bytes in ${least}..${most}: the lane would refuse to start`);
  return null;
}
const entryJsonHeldBytes = (laneEnv, label, problems) => entryPoolBytes(laneEnv, JSON_HELD_ENV, ENTRY_OTHER_BODY_BYTES, JSON_HELD_BYTES_MAX, label, problems);

/** Default layout: the lane's large-body slots, its pools of held JSON and egress's slots (LARGE_BODY_ENV's and JSON_HELD_ENV's comments). */
function checkEntryLargeBodies(services, command, label, problems) {
  const laneEnv = environmentOf(services.get("lane"));
  const raw = laneEnv.get(LARGE_BODY_ENV) ?? String(LARGE_BODY_DEFAULT);
  if (!/^[1-9][0-9]*$/.test(raw) || Number(raw) > LARGE_BODY_MAX_CONCURRENT_MAX) {
    problems.push(`${label}: lane.${LARGE_BODY_ENV} '${raw}' is not a whole number in 1..${LARGE_BODY_MAX_CONCURRENT_MAX}: the bodies above 4 MiB the entry holds at once`);
    return;
  }
  const named = command.some((arg) => goFlag(LARGE_BODY_FLAG.slice(1)).test(arg));
  const slots = named ? onceBytes(command, LARGE_BODY_FLAG, `egress takes the ${raw} bodies above 4 MiB the lane holds at once (${LARGE_BODY_ENV})`, label, problems) : LARGE_BODY_DEFAULT;
  if (slots !== null && slots !== Number(raw)) {
    problems.push(`${label}: egress's ${LARGE_BODY_FLAG} ${slots} is not lane.${LARGE_BODY_ENV} ${raw} (${LARGE_BODY_DEFAULT} where the compose names none): both are raised together`);
  }
  const body = Number(laneEnv.get("BODY_RAW_MAX_BYTES") ?? laneEnv.get("BODY_PARSE_MAX_BYTES"));
  const held = entryJsonHeldBytes(laneEnv, label, problems);
  const parsed = entryPoolBytes(laneEnv, JSON_PARSED_HELD_ENV, JSON_PARSED_HELD_DEFAULT, (JSON_HELD_BYTES_MAX / 4) * 5, label, problems);
  if (held === null) return;
  if (held > ENTRY_OTHER_BODY_BYTES && held < JSON_HELD_SHARED_LEAST) {
    problems.push(`${label}: lane.${JSON_HELD_ENV} ${held} is between ${ENTRY_OTHER_BODY_BYTES} and ${JSON_HELD_SHARED_LEAST}: the lane would refuse to start`);
  }
  if (Number.isSafeInteger(body) && Number(raw) * body > held) {
    problems.push(`${label}: lane.${LARGE_BODY_ENV} ${raw} bodies of ${body} bytes are above ${held}, the JSON the lane holds (${JSON_HELD_ENV}) and egress's body budget keeps beside the forms`);
  }
  if (parsed !== null && parsed * 4 !== held * 5) {
    problems.push(`${label}: lane.${JSON_PARSED_HELD_ENV} ${parsed} is not five quarters of ${JSON_HELD_ENV} ${held}: the lane would refuse to start`);
  }
}

/** The whole-number value of `flag`, spelled so and once in `command`; a problem and null otherwise. */
function onceBytes(command, flag, why, label, problems) {
  const at = command.flatMap((arg, index) => (goFlag(flag.slice(1)).test(arg) ? [index] : []));
  if (at.length !== 1 || command[at[0]] !== flag) {
    problems.push(`${label}: egress.command must have ${flag} <bytes> once, spelled so (it has ${at.length === 0 ? "none" : at.map((index) => command[index]).join(", ")}): ${why}`);
    return null;
  }
  const value = command[at[0] + 1];
  if (value === undefined || !/^[1-9][0-9]*$/.test(value)) {
    problems.push(`${label}: egress's ${flag} is not a whole number of bytes`);
    return null;
  }
  return Number(value);
}

/**
 * docs/design/standard-media-at-entry.md §2.3, default layout: egress's in-flight body budget holds the lane's forms
 * and the other bodies beside them, and its memory limit holds the budget and the runtime (INFLIGHT_BODY_FLAG's
 * comment). Without the budget flag egress keeps 128 MiB, half the forms the lane admits, and answers the rest 503
 * egress_limit after the lane admitted them.
 */
function checkEntryBodyBudget(services, command, label, problems) {
  const held = SETTINGS.find((setting) => setting.name === "LANE_FORM_HELD_MAX_BYTES");
  if (held === undefined || !/^[1-9][0-9]*$/.test(held.default ?? "")) throw new Error("@gray/config has no LANE_FORM_HELD_MAX_BYTES default");
  // A pool that cannot be read is checkEntryLargeBodies's problem.
  const others = entryJsonHeldBytes(environmentOf(services.get("lane")), label, []) ?? ENTRY_OTHER_BODY_BYTES;
  const least = Number(held.default) + others;
  const budget = onceBytes(command, INFLIGHT_BODY_FLAG, "egress holds the lane's forms and the other bodies beside them under it (docs/design/standard-media-at-entry.md §2.3)", label, problems);
  if (budget !== null) {
    if (budget < least) {
      problems.push(`${label}: egress's ${INFLIGHT_BODY_FLAG} ${budget} is below ${least}, the forms the lane holds together (LANE_FORM_HELD_MAX_BYTES ${held.default}, @gray/config's default) and ${others} for the other bodies: egress would refuse a form the lane admitted`);
    } else if (budget > INFLIGHT_BODY_BYTES_MAX) {
      problems.push(`${label}: egress's ${INFLIGHT_BODY_FLAG} ${budget} is above ${INFLIGHT_BODY_BYTES_MAX}, the most egress takes (deploy/tee/egress/config.go): it would refuse to start`);
    }
  }
  const limit = onceBytes(command, MEMORY_LIMIT_FLAG, "the Go runtime's soft memory limit, above the body budget", label, problems);
  if (budget !== null && limit !== null && limit < budget + EGRESS_RUNTIME_BYTES) {
    problems.push(`${label}: egress's ${MEMORY_LIMIT_FLAG} ${limit} is below ${budget + EGRESS_RUNTIME_BYTES}, its ${INFLIGHT_BODY_FLAG} and ${EGRESS_RUNTIME_BYTES} for the runtime: the collector would run without pause before the budget refused anything`);
  }
}

/**
 * docs/design/standard-media-at-entry.md §2.3, default layout: egress's `-route-max-body-bytes <bytes>`, spelled so and
 * once, is at least the lane's largest form (ROUTE_MAX_BODY_FLAG's comment) and at most egress's own maximum. Without
 * the flag /route/ keeps -max-body-bytes (4 MiB), and egress would answer 413 to a form the lane accepted and held.
 */
function checkEntryRouteBody(command, label, problems) {
  const form = SETTINGS.find((setting) => setting.name === "LANE_FORM_MAX_BYTES");
  if (form === undefined || !/^[1-9][0-9]*$/.test(form.default ?? "")) throw new Error("@gray/config has no LANE_FORM_MAX_BYTES default");
  const at = command.flatMap((arg, index) => (goFlag("route-max-body-bytes").test(arg) ? [index] : []));
  if (at.length !== 1 || command[at[0]] !== ROUTE_MAX_BODY_FLAG) {
    problems.push(`${label}: egress.command must have ${ROUTE_MAX_BODY_FLAG} <bytes> once, spelled so (it has ${at.length === 0 ? "none" : at.map((index) => command[index]).join(", ")}): the entry's forms leave through /route/, which otherwise keeps -max-body-bytes (docs/design/standard-media-at-entry.md §2.3)`);
    return;
  }
  const value = command[at[0] + 1];
  if (value === undefined || !/^[1-9][0-9]*$/.test(value)) {
    problems.push(`${label}: egress's ${ROUTE_MAX_BODY_FLAG} is not a whole number of bytes`);
  } else if (Number(value) < Number(form.default)) {
    problems.push(`${label}: egress's ${ROUTE_MAX_BODY_FLAG} ${value} is below the lane's largest form, LANE_FORM_MAX_BYTES ${form.default} (@gray/config's default): egress would refuse a form the lane accepted`);
  } else if (Number(value) > ROUTE_MAX_BODY_BYTES_MAX) {
    problems.push(`${label}: egress's ${ROUTE_MAX_BODY_FLAG} ${value} is above ${ROUTE_MAX_BODY_BYTES_MAX}, the most egress takes (deploy/tee/egress/config.go): it would refuse to start`);
  }
}

/**
 * relay-outbound-only §3.2, §3.8, default layout: the entry's peerlink runs exactly ENTRY_PEERLINK_FIXED, the lane names
 * its socket exactly (PEERLINK_SOCKET), and no other service names it or the stack VM's entry list.
 */
function checkEntryPeerlink(services, label, problems) {
  const peerlink = services.get(PEERLINK_SERVICE);
  if (isMap(peerlink)) {
    for (const [key, expected] of Object.entries(ENTRY_PEERLINK_FIXED)) {
      if (!sameValue(peerlink.get(key), expected)) {
        problems.push(`${label}: peerlink.${key} is ${JSON.stringify(plainValue(peerlink.get(key)))}; the measured compose fixes it at ${JSON.stringify(expected)} (relay-outbound-only §3.8)`);
      }
    }
  }
  for (const [name, service] of services) {
    if (!isMap(service)) continue;
    const environment = environmentOf(service);
    if (environment.has("LANE_PEER_ENTRIES")) problems.push(`${label}: ${name} sets LANE_PEER_ENTRIES, which only a relay stack VM's lane sets: an entry dials no entry`);
    if (name !== "lane" && environment.has(PEERLINK_SOCKET_ENV)) problems.push(`${label}: ${name} sets ${PEERLINK_SOCKET_ENV}, which only lane sets`);
  }
  const lane = services.get("lane");
  if (isMap(lane) && environmentOf(lane).get(PEERLINK_SOCKET_ENV) !== PEERLINK_SOCKET) {
    problems.push(`${label}: lane must set ${PEERLINK_SOCKET_ENV}: "${PEERLINK_SOCKET}", peerlink's socket on ${PEERLINK_VOLUME} (relay-outbound-only §3.2)`);
  }
}

/**
 * Why `pattern` is not a replica name pattern, or null: `{n}` once and in the first label before a zone, rendering a
 * lowercase multi-label DNS hostname for every index (1 and REPLICA_MAX cover both lengths of the number), and not
 * `.invalid` unless `allowPlaceholders`. When `domain` is given and `allowCrossZone` is false (the primary
 * `TLS_REPLICA_DOMAIN_PATTERN`), the pattern must share `domain`'s parent zone and never render `domain`; extra
 * replica patterns (`allowCrossZone: true`) may live in another zone (e.g. `lane-{n}.usefallback.com` beside `api.gray.ai`).
 */
export function replicaPatternProblem(pattern, domain, { allowCrossZone = false, allowPlaceholders = false } = {}) {
  if (typeof pattern !== "string") return "is not a string";
  if (pattern.split(REPLICA_PLACEHOLDER).length !== 2) return `does not hold ${REPLICA_PLACEHOLDER} exactly once`;
  const dot = pattern.indexOf(".");
  if (dot < 0 || pattern.indexOf(REPLICA_PLACEHOLDER) > dot) return `does not hold ${REPLICA_PLACEHOLDER} in its first label, before a zone`;
  const names = Array.from({ length: REPLICA_MAX }, (_unused, index) => pattern.replace(REPLICA_PLACEHOLDER, String(index + 1)));
  if (!TLS_HOST.test(names[0]) || !TLS_HOST.test(names[REPLICA_MAX - 1])) return `is not a lowercase DNS hostname once ${REPLICA_PLACEHOLDER} is a replica's index`;
  if (!allowPlaceholders && (names[0].endsWith(".invalid") || names[0] === "invalid")) {
    return "is reserved for documentation (RFC 2606) and cannot be certified";
  }
  if (typeof domain === "string" && TLS_HOST.test(domain)) {
    if (!allowCrossZone) {
      const zone = domain.slice(domain.indexOf(".") + 1);
      if (pattern.slice(dot + 1) !== zone) return `is not in the shared name's zone ${zone} (TLS_DOMAIN ${domain})`;
    }
    if (names.includes(domain)) return `renders the shared name ${domain} for a replica`;
  }
  return null;
}

/** `--tls-replica-domain-pattern`: the pattern's own form; the gate holds it to the shared name once both are set. */
function validateReplicaPattern(pattern) {
  const problem = replicaPatternProblem(pattern, undefined);
  if (problem !== null) throw new Error(`--tls-replica-domain-pattern '${pattern}' ${problem}`);
  return pattern;
}

/**
 * docs/design/entry-replicas.md ER2, default layout: the replica settings (REPLICA_PATTERN_ENV), on lane only and
 * both or neither. Returns whether the compose carries them, which decides `allowed_envs`.
 */
function checkEntryReplica(services, options, label, problems) {
  for (const [name, service] of services) {
    if (name === "lane" || !isMap(service)) continue;
    for (const key of REPLICA_ENVS) {
      let referenced = false;
      forEachScalar(service, (text) => {
        if (new RegExp(`\\b${key}\\b`).test(text)) referenced = true;
      });
      if (referenced || environmentOf(service).has(key)) problems.push(`${label}: ${name} references ${key}; only the lane takes an entry replica's name (entry-replicas ER2)`);
    }
  }
  const lane = services.get("lane");
  if (!isMap(lane)) return false;
  const environment = environmentOf(lane);
  const pattern = environment.get(REPLICA_PATTERN_ENV);
  if (pattern === undefined) {
    if (environment.has(REPLICA_ENV)) problems.push(`${label}: lane sets ${REPLICA_ENV} without ${REPLICA_PATTERN_ENV}: a replica's index needs the measured name pattern it renders (entry-replicas ER2)`);
    return false;
  }
  const problem = replicaPatternProblem(pattern, environment.get("TLS_DOMAIN"), { allowPlaceholders: options.allowPlaceholders === true });
  if (problem !== null) problems.push(`${label}: lane.${REPLICA_PATTERN_ENV} ${JSON.stringify(pattern)} ${problem}; it is the replicas' name pattern, like lane-${REPLICA_PLACEHOLDER}.<zone> (--tls-replica-domain-pattern, entry-replicas ER2)`);
  if (environment.get(REPLICA_ENV) !== REPLICA_EXPRESSION) {
    problems.push(`${label}: lane must set ${REPLICA_ENV}: "${REPLICA_EXPRESSION}" beside ${REPLICA_PATTERN_ENV}; a replica's index comes from the instance's encrypted env and is never a measured literal (entry-replicas ER2)`);
  }
  return true;
}

/** `--tls-extra-domains`: one or more comma-separated lowercase DNS hostnames, none `.invalid`, no whitespace, no duplicates. */
export function validateExtraTlsDomains(text) {
  if (typeof text !== "string" || text === "") {
    throw new Error("--tls-extra-domains must be one or more comma-separated lowercase DNS hostnames");
  }
  const seen = new Set();
  for (const name of text.split(",")) {
    if (name === "") throw new Error(`--tls-extra-domains '${text}' has an empty entry`);
    if (!TLS_HOST.test(name)) throw new Error(`--tls-extra-domains entry '${name}' is not a lowercase DNS hostname`);
    if (name.endsWith(".invalid") || name === "invalid") {
      throw new Error(`--tls-extra-domains entry '${name}' is reserved for documentation (RFC 2606) and cannot be certified`);
    }
    if (seen.has(name)) throw new Error(`--tls-extra-domains lists '${name}' more than once`);
    seen.add(name);
  }
  return text;
}

/** `--tls-extra-replica-patterns`: one or more comma-separated patterns, each valid per `replicaPatternProblem`. */
export function validateExtraTlsReplicaPatterns(text) {
  if (typeof text !== "string" || text === "") {
    throw new Error("--tls-extra-replica-patterns must be one or more comma-separated replica name patterns");
  }
  const seen = new Set();
  for (const pattern of text.split(",")) {
    if (pattern === "") throw new Error(`--tls-extra-replica-patterns '${text}' has an empty entry`);
    const problem = replicaPatternProblem(pattern, undefined, { allowCrossZone: true, allowPlaceholders: false });
    if (problem !== null) throw new Error(`--tls-extra-replica-patterns entry '${pattern}' ${problem}`);
    if (seen.has(pattern)) throw new Error(`--tls-extra-replica-patterns lists '${pattern}' more than once`);
    seen.add(pattern);
  }
  return text;
}

/**
 * Canonical validator for entry multi-SAN extra static domains and extra replica patterns, shared by
 * `checkEntryExtraTls` (compose.yaml) and `release.mjs` (`environments.json` profile validation).
 * Checks non-empty string arrays, valid lower-case DNS names / `{n}` patterns, no `.invalid` (unless
 * `allowPlaceholders`), no duplicates, no all-pairs collisions across primary domain + primary replica pattern
 * (1..REPLICA_MAX) + extra static domains + extra replica patterns (1..REPLICA_MAX), primary replica requirement for
 * extra replica patterns, and total SAN count <= ACME_NAMES_MAX (32).
 */
export function extraTlsProblems({
  domain,
  replicaPattern,
  extraDomains,
  extraReplicaPatterns,
  allowPlaceholders = false,
  names = {},
}) {
  const domainLabel = names.domain ?? "TLS_DOMAIN";
  const replicaLabel = names.replicaPattern ?? REPLICA_PATTERN_ENV;
  const extraDomainsLabel = names.extraDomains ?? EXTRA_TLS_DOMAINS_ENV;
  const extraPatternsLabel = names.extraReplicaPatterns ?? EXTRA_TLS_REPLICA_PATTERNS_ENV;
  const replicaRequirement = names.replicaRequirement ?? `${REPLICA_PATTERN_ENV} and ${REPLICA_ENV}`;
  const out = [];
  if (extraDomains === undefined && extraReplicaPatterns === undefined) return out;

  // All-pairs collision table across static domain, primary replica p(1..16), static extras, and extra patterns e_k(1..16).
  const claimed = new Map();
  if (typeof domain === "string" && domain !== "") {
    claimed.set(domain, { source: "domain", text: `${domainLabel} ${domain}` });
  }
  if (typeof replicaPattern === "string" && replicaPatternProblem(replicaPattern, undefined, { allowPlaceholders }) === null) {
    for (let index = 1; index <= REPLICA_MAX; index += 1) {
      const host = replicaPattern.replace(REPLICA_PLACEHOLDER, String(index));
      if (!claimed.has(host)) claimed.set(host, { source: "replicaPattern", text: `${replicaLabel} (replica ${index})` });
    }
  }

  let staticCount = 0;
  if (extraDomains !== undefined) {
    if (!Array.isArray(extraDomains) || extraDomains.length === 0) {
      out.push(`${extraDomainsLabel} must be a non-empty list of lowercase DNS hostnames`);
    } else {
      for (const name of extraDomains) {
        if (typeof name !== "string") {
          out.push(`${extraDomainsLabel} has a non-string entry`);
          continue;
        }
        if (name === "") {
          out.push(`${extraDomainsLabel} has an empty entry`);
          continue;
        }
        if (!TLS_HOST.test(name)) {
          out.push(`${extraDomainsLabel} entry '${name}' is not a lowercase DNS hostname`);
          continue;
        }
        if (!allowPlaceholders && (name.endsWith(".invalid") || name === "invalid")) {
          out.push(`${extraDomainsLabel} entry '${name}' is reserved for documentation (RFC 2606) and cannot be certified`);
          continue;
        }
        const existing = claimed.get(name);
        if (existing !== undefined) {
          if (existing.source === "domain") out.push(`${extraDomainsLabel} entry '${name}' repeats ${domainLabel}`);
          else if (existing.source === "replicaPattern") out.push(`${extraDomainsLabel} entry '${name}' collides with ${existing.text}`);
          else out.push(`${extraDomainsLabel} lists '${name}' more than once`);
          continue;
        }
        claimed.set(name, { source: "extraDomains", text: `${extraDomainsLabel} entry '${name}'` });
        staticCount += 1;
      }
    }
  }

  let patternCount = 0;
  if (extraReplicaPatterns !== undefined) {
    if (replicaPattern === undefined) {
      out.push(`sets ${extraPatternsLabel} without ${replicaLabel}: extra replica patterns require ${replicaRequirement}`);
    }
    if (!Array.isArray(extraReplicaPatterns) || extraReplicaPatterns.length === 0) {
      out.push(`${extraPatternsLabel} must be a non-empty list of replica name patterns`);
    } else {
      const seenPatterns = new Set();
      const parsedPatterns = [];
      for (const pattern of extraReplicaPatterns) {
        if (typeof pattern !== "string") {
          out.push(`${extraPatternsLabel} has a non-string entry`);
          continue;
        }
        if (pattern === "") {
          out.push(`${extraPatternsLabel} has an empty entry`);
          continue;
        }
        const problem = replicaPatternProblem(pattern, undefined, { allowCrossZone: true, allowPlaceholders });
        if (problem !== null) {
          out.push(`${extraPatternsLabel} entry ${JSON.stringify(pattern)} ${problem}`);
          continue;
        }
        if (seenPatterns.has(pattern)) {
          out.push(`${extraPatternsLabel} lists ${JSON.stringify(pattern)} more than once`);
          continue;
        }
        seenPatterns.add(pattern);
        parsedPatterns.push(pattern);
      }
      patternCount = parsedPatterns.length;
      const reportedCollision = new Set();
      for (const pattern of parsedPatterns) {
        for (let index = 1; index <= REPLICA_MAX; index += 1) {
          const host = pattern.replace(REPLICA_PLACEHOLDER, String(index));
          const existing = claimed.get(host);
          if (existing !== undefined) {
            const key = `${pattern}:${existing.source}:${existing.source === "extraDomains" ? host : ""}`;
            if (!reportedCollision.has(key)) {
              reportedCollision.add(key);
              if (existing.source === "domain") {
                out.push(`${extraPatternsLabel} entry ${JSON.stringify(pattern)} renders ${domainLabel} ${domain} for replica ${index}`);
              } else {
                out.push(`${extraPatternsLabel} entry ${JSON.stringify(pattern)} (replica ${index}) collides with ${existing.text} (${host})`);
              }
            }
            continue;
          }
          claimed.set(host, { source: `extraReplicaPatterns:${pattern}`, text: `${extraPatternsLabel} ${JSON.stringify(pattern)} (replica ${index})` });
        }
      }
    }
  }

  const totalNames = 1 + (replicaPattern !== undefined ? 1 : 0) + staticCount + patternCount;
  if (totalNames > ACME_NAMES_MAX) {
    out.push(`requests ${totalNames} certificate SANs per entry, exceeding ACME_NAMES_MAX (${ACME_NAMES_MAX})`);
  }
  return out;
}

/**
 * Multi-SAN extra domains on the default layout's lane (`TLS_EXTRA_DOMAINS`, `TLS_EXTRA_REPLICA_DOMAIN_PATTERNS`):
 * lane only, well-formed, no `.invalid` (unless `allowPlaceholders`), no collisions across ANY pair of names or
 * replica indices 1..REPLICA_MAX, and total SANs per entry <= ACME_NAMES_MAX (32). Extra replica patterns require
 * TLS_REPLICA_DOMAIN_PATTERN (which supplies LANE_REPLICA in allowed_envs).
 */
function checkEntryExtraTls(services, options, label, problems) {
  for (const [name, service] of services) {
    if (name === "lane" || !isMap(service)) continue;
    for (const key of EXTRA_TLS_ENVS) {
      let referenced = false;
      forEachScalar(service, (text) => {
        if (new RegExp(`\\b${key}\\b`).test(text)) referenced = true;
      });
      if (referenced || environmentOf(service).has(key)) {
        problems.push(`${label}: ${name} references ${key}; only the lane takes multi-SAN extra domain settings`);
      }
    }
  }
  const lane = services.get("lane");
  if (!isMap(lane)) return;
  const environment = environmentOf(lane);
  const rawDomains = environment.get(EXTRA_TLS_DOMAINS_ENV);
  const rawPatterns = environment.get(EXTRA_TLS_REPLICA_PATTERNS_ENV);
  if (rawDomains === undefined && rawPatterns === undefined) return;
  const shared = environment.get("TLS_DOMAIN");
  const replicaPattern = environment.get(REPLICA_PATTERN_ENV);

  let extraDomains;
  if (rawDomains !== undefined) {
    if (typeof rawDomains !== "string" || rawDomains === "") {
      problems.push(`${label}: lane.${EXTRA_TLS_DOMAINS_ENV} must be one or more comma-separated lowercase DNS hostnames`);
    } else {
      extraDomains = rawDomains.split(",");
    }
  }
  let extraReplicaPatterns;
  if (rawPatterns !== undefined) {
    if (typeof rawPatterns !== "string" || rawPatterns === "") {
      if (replicaPattern === undefined) {
        problems.push(`${label}: lane sets ${EXTRA_TLS_REPLICA_PATTERNS_ENV} without ${REPLICA_PATTERN_ENV}: extra replica patterns require ${REPLICA_PATTERN_ENV} and ${REPLICA_ENV}`);
      }
      problems.push(`${label}: lane.${EXTRA_TLS_REPLICA_PATTERNS_ENV} must be one or more comma-separated replica name patterns`);
    } else {
      extraReplicaPatterns = rawPatterns.split(",");
    }
  }
  for (const problem of extraTlsProblems({
    domain: shared,
    replicaPattern,
    extraDomains,
    extraReplicaPatterns,
    allowPlaceholders: options.allowPlaceholders === true,
  })) {
    const separator = problem.startsWith("sets ") || problem.startsWith("requests ") ? " " : ".";
    problems.push(`${label}: lane${separator}${problem}`);
  }
}

/**
 * Routing PR 9, relay-stack layout: lane sets no entry setting: a relay stack VM is never an entry (section 4.6). The
 * names are @gray/lane-compose's `STACK_LAYOUT.entryEnvironment`, which the relay's policy refuses too; every entry
 * setting this file names is among them (checked when the module loads).
 */
function checkStackNotEntry(services, label, problems) {
  const lane = services.get("lane");
  if (!isMap(lane)) return;
  const environment = environmentOf(lane);
  for (const name of STACK_LAYOUT.entryEnvironment) {
    if (!environment.has(name)) continue;
    if (REPLICA_ENVS.includes(name)) problems.push(`${label}: lane sets ${name}, an entry replica's setting: a relay stack VM is never an entry and has no public name (entry-replicas ER2)`);
    else if (EXTRA_TLS_ENVS.includes(name)) problems.push(`${label}: lane sets ${name}, an entry's multi-SAN setting: a relay stack VM is never an entry and has no public name`);
    else if (API_FORWARD_ENVS.includes(name)) problems.push(`${label}: lane sets ${name}, an entry's setting: only the entry forwards to and from the API Worker (one-address)`);
    else problems.push(`${label}: lane sets ${name}, an entry's setting: a relay stack VM is never an entry (routing PR 9)`);
  }
}

/**
 * D94, relay-stack layout: no stack service sets a name of @gray/lane-compose's `STACK_LAYOUT.forbiddenEnvironment`, the
 * list the relay's policy refuses. The names with a check of their own here (KEYSET_SUBJECT, LANE_KEY_ID and the ACME
 * settings of a self-signed lane) are reported there; every name FORBIDDEN_ENV_NAMES refuses in the default layout is
 * on the list (checked when the module loads).
 */
const STACK_OWN_ENV_CHECKS = Object.freeze(["KEYSET_SUBJECT", "LANE_KEY_ID", ...STACK_ACME_FORBIDDEN, ...FORBIDDEN_ENV_NAMES]);
function checkStackEnvironmentNames(services, label, problems) {
  for (const name of STACK_SERVICE_NAMES) {
    const service = services.get(name);
    if (!isMap(service)) continue;
    const environment = environmentOf(service);
    for (const key of STACK_LAYOUT.forbiddenEnvironment) {
      if (!STACK_OWN_ENV_CHECKS.includes(key) && environment.has(key)) {
        problems.push(`${label}: ${name} sets ${key}, which no stack service sets (@gray/lane-compose STACK_LAYOUT.forbiddenEnvironment, D94)`);
      }
    }
  }
}

// C-4: the stack gate and @gray/lane-compose refuse the same names. A name this file refuses on a stack lane that the
// layout's lists do not hold would pass the relay's policy, so the module refuses to load instead.
for (const [list, names] of [
  ["entryEnvironment", [...ENTRY_ENVS, ...REPLICA_ENVS, ...EXTRA_TLS_ENVS, ...API_FORWARD_ENVS]],
  ["forbiddenEnvironment", STACK_OWN_ENV_CHECKS],
]) {
  const missing = names.filter((name) => !STACK_LAYOUT[list].includes(name));
  if (missing.length > 0) throw new Error(`@gray/lane-compose STACK_LAYOUT.${list} lacks ${missing.join(", ")}, which app-compose.mjs refuses on a stack service`);
}

/**
 * Routing PR 9: egress's -max-body-bytes is at least the lane's body cap. The lane accepts a body of at most
 * BODY_PARSE_MAX_BYTES (and, when declared, BODY_RAW_MAX_BYTES for tier-B raw bodies, which must stay inside
 * @gray/config's 1 MiB..64 MiB bounds and be at least BODY_PARSE_MAX_BYTES), and every byte of it crosses egress:
 * to the vendor, to a stack VM over the peer hop (an entry forwards the client's exact bytes), and in the stack
 * layout to egress's registration. A lower egress bound would refuse a body the lane accepted after its admission.
 * Both are literals here (the egress flag spelled once), each inside its own bounds.
 */
function checkBodyCap(services, label, problems) {
  const lane = services.get("lane");
  const egress = services.get("egress");
  if (!isMap(lane) || !isMap(egress)) return;
  const laneEnv = environmentOf(lane);
  const parseRaw = laneEnv.get("BODY_PARSE_MAX_BYTES");
  if (parseRaw === undefined) {
    problems.push(`${label}: lane has no BODY_PARSE_MAX_BYTES literal: the lane's body cap, which egress's -max-body-bytes must cover (routing PR 9)`);
    return;
  }
  const parseProblem = boundedIntProblem("BODY_PARSE_MAX_BYTES", parseRaw, "bytes", "bytes");
  if (parseProblem !== null) {
    problems.push(`${label}: lane.BODY_PARSE_MAX_BYTES ${parseProblem}`);
    return;
  }
  const parseBytes = Number(parseRaw);
  const rawMax = laneEnv.get("BODY_RAW_MAX_BYTES");
  let capName = "BODY_PARSE_MAX_BYTES";
  let capRaw = parseRaw;
  let capBytes = parseBytes;
  if (rawMax !== undefined) {
    const rawProblem = boundedIntProblem("BODY_RAW_MAX_BYTES", rawMax, "bytes", "bytes");
    if (rawProblem !== null) {
      problems.push(`${label}: lane.BODY_RAW_MAX_BYTES ${rawProblem}`);
      return;
    }
    const rawBytes = Number(rawMax);
    if (rawBytes < parseBytes) {
      problems.push(`${label}: lane.BODY_RAW_MAX_BYTES ${rawMax} is below lane.BODY_PARSE_MAX_BYTES ${parseRaw}: BODY_RAW_MAX_BYTES must be at least BODY_PARSE_MAX_BYTES (@gray/config)`);
      return;
    }
    if (rawBytes > parseBytes) {
      capName = "BODY_RAW_MAX_BYTES";
      capRaw = rawMax;
      capBytes = rawBytes;
    }
  }
  const command = egress.get("command");
  if (!isList(command) || !command.every((arg) => typeof arg === "string")) return;
  const at = command.flatMap((arg, index) => (goFlag("max-body-bytes").test(arg) ? [index] : []));
  if (at.length !== 1) {
    problems.push(`${label}: egress.command ${at.length === 0 ? "has no" : "repeats"} -max-body-bytes; the gate holds one literal to the lane's body cap (${capName} ${capRaw})`);
    return;
  }
  const flag = command[at[0]];
  const value = flag.includes("=") ? flag.slice(flag.indexOf("=") + 1) : command[at[0] + 1];
  if (value === undefined || !/^[1-9][0-9]*$/.test(value)) {
    problems.push(`${label}: egress's -max-body-bytes is not a whole number of bytes`);
  } else if (Number(value) < capBytes) {
    problems.push(`${label}: egress's -max-body-bytes ${value} is below the lane's body cap ${capName} ${capRaw}: egress would refuse a body the lane accepted (routing PR 9)`);
  } else if (Number(value) > EGRESS_MAX_BODY_BYTES_MAX) {
    problems.push(`${label}: egress's -max-body-bytes ${value} is above ${EGRESS_MAX_BODY_BYTES_MAX}, the most egress takes (deploy/tee/egress/config.go): it would refuse to start`);
  }
}

/**
 * Apply the D47 deployment flags to the measured compose. Only the matching literal lines change;
 * `KEYSET_SUBJECT` is deliberately not one of them (the entrypoint derives it). A flag that is not
 * given leaves the committed line alone, so `--allow-placeholders` still works for development.
 */
function applyComposeFlags(composeText, options) {
  let measured = composeText;
  if (options.deployEnv !== undefined) {
    if (!DEPLOY_ENVS.includes(options.deployEnv)) {
      throw new Error(`--deploy-env '${options.deployEnv}' is not testnet or production`);
    }
    measured = setEnvLines(measured, "DEPLOY_ENV", options.deployEnv, "--deploy-env", 1);
  }
  // S54: the stack lane's name is the relay identity's (encrypted env, measured by pre-launch).
  for (const [option, flag] of [["tlsDomain", "--tls-domain"], ["laneKeyId", "--lane-key-id"], ["relayId", "--relay-id"], ["relayTokenUrl", "--relay-token-url"], ["relayRegistry", "--relay-registry"], ["relayImage", "--relay-image"]]) {
    if (options[option] !== undefined && layoutSpec(options).name === "stack") {
      throw new Error(`${flag} is not a stack compose value: one stack compose serves every relay, and the relay's identity is the app's encrypted env (S54)`);
    }
  }
  if (options.tlsDomain !== undefined) {
    measured = setEnvLines(measured, "TLS_DOMAIN", validateTlsDomain(options.tlsDomain), "--tls-domain", 1);
  }
  if (options.tlsReplicaDomainPattern !== undefined) {
    if (layoutSpec(options).name === "stack") throw new Error("--tls-replica-domain-pattern is not a stack compose value: a relay stack VM is never an entry and has no public name (entry-replicas ER2)");
    // Two new lines under lane's TLS_DOMAIN, with its indentation: the committed compose has neither, so an entry
    // without replicas measures exactly what it did before. The index's line first, so the pattern follows the name.
    measured = addEnvLineAfter(measured, "TLS_DOMAIN", REPLICA_ENV, REPLICA_EXPRESSION, "--tls-replica-domain-pattern");
    measured = addEnvLineAfter(measured, "TLS_DOMAIN", REPLICA_PATTERN_ENV, validateReplicaPattern(options.tlsReplicaDomainPattern), "--tls-replica-domain-pattern");
  }
  let extraTlsAnchor = options.tlsReplicaDomainPattern !== undefined ? REPLICA_ENV : "TLS_DOMAIN";
  if (options.tlsExtraDomains !== undefined) {
    if (layoutSpec(options).name === "stack") throw new Error("--tls-extra-domains is not a stack compose value: a relay stack VM is never an entry and has no public name");
    measured = addEnvLineAfter(measured, extraTlsAnchor, EXTRA_TLS_DOMAINS_ENV, validateExtraTlsDomains(options.tlsExtraDomains), "--tls-extra-domains");
    extraTlsAnchor = EXTRA_TLS_DOMAINS_ENV;
  }
  if (options.tlsExtraReplicaPatterns !== undefined) {
    if (layoutSpec(options).name === "stack") throw new Error("--tls-extra-replica-patterns is not a stack compose value: a relay stack VM is never an entry and has no public name");
    measured = addEnvLineAfter(measured, extraTlsAnchor, EXTRA_TLS_REPLICA_PATTERNS_ENV, validateExtraTlsReplicaPatterns(options.tlsExtraReplicaPatterns), "--tls-extra-replica-patterns");
  }
  if (options.bridgeUrl !== undefined) {
    measured = setEnvLines(measured, "LANE_BRIDGE_URL", validateBridgeUrl(options.bridgeUrl), "--bridge-url", 1);
  }
  if (options.consoleOrigin !== undefined) {
    if (layoutSpec(options).name === "stack") throw new Error("--console-origin is not a stack compose value: it names the console in the entry's error help links");
    const problem = consoleOriginProblem(options.consoleOrigin);
    if (problem !== null) throw new Error(`--console-origin '${options.consoleOrigin}' ${problem}`);
    measured = addEnvLineAfter(measured, "GATEWAY_FALLBACK_REGION", CONSOLE_ORIGIN_ENV, options.consoleOrigin, "--console-origin");
  }
  // docs/design/one-address.md: under CONSOLE_ORIGIN when it is there, else under GATEWAY_FALLBACK_REGION; the key after
  // the origin when both are given.
  let apiAnchor = options.consoleOrigin !== undefined ? CONSOLE_ORIGIN_ENV : "GATEWAY_FALLBACK_REGION";
  for (const [option, flag, name, check] of [
    ["apiOrigin", "--api-origin", API_ORIGIN_ENV, apiOriginProblem],
    ["apiForwardPublicKey", "--api-forward-public-key", API_FORWARD_KEY_ENV, apiForwardKeyProblem],
  ]) {
    const value = options[option];
    if (value === undefined) continue;
    if (layoutSpec(options).name === "stack") throw new Error(`${flag} is not a stack compose value: only the entry forwards to and from the API Worker`);
    const problem = check(value);
    if (problem !== null) throw new Error(`${flag} '${value}' ${problem}`);
    measured = addEnvLineAfter(measured, apiAnchor, name, value, flag);
    apiAnchor = name;
  }
  if (options.keysetNotAfter !== undefined) {
    measured = setEnvLines(measured, "KEYSET_NOT_AFTER", validateKeysetNotAfter(options.keysetNotAfter, options.nowSeconds), "--keyset-not-after", 1);
  }
  if (options.schedulerPickMs !== undefined) {
    measured = setEnvLines(measured, "LANE_SCHEDULER_PICK_MS", validateSchedulerPickMs(options.schedulerPickMs), "--scheduler-pick-ms", 1);
  }
  // Routing PR 9: the environment's list keys in both layouts; the entry switch in the default layout only.
  for (const [option, flag, name] of [["releasePublicKey", "--release-public-key", RELEASE_KEY_ENVS[0]], ["releaseFreshnessPublicKey", "--release-freshness-public-key", RELEASE_KEY_ENVS[1]]]) {
    if (options[option] === undefined) continue;
    if (typeof options[option] !== "string" || !RELEASE_KEY.test(options[option])) throw new Error(`${flag} is 64 lower-case hex (the environment's public key, environments.json)`);
    measured = setEnvLines(measured, name, options[option], flag, 1);
  }
  if (options.peerEntries !== undefined) {
    if (layoutSpec(options).name !== "stack") throw new Error("--peer-entries is a stack compose value: only a relay stack VM dials entries (relay-outbound-only §3.2)");
    measured = setEnvLines(measured, PEER_ENTRIES_ENV, validatePeerEntries(options.peerEntries), "--peer-entries", 1);
  }
  if (options.kmsUrl !== undefined) {
    if (layoutSpec(options).name !== "stack") throw new Error("--kms-url is a stack compose value: only a relay stack VM keeps a KMS lease (P2c-2)");
    // A new line under lane's LANE_PEER_ENTRIES, with its indentation: the committed compose has none, so an app
    // without a lease measures exactly what it did before.
    measured = addEnvLineAfter(measured, PEER_ENTRIES_ENV, KMS_URL_ENV, validateKmsUrl(options.kmsUrl, "--kms-url"), "--kms-url");
    // P2e: and the vault's bind, a new line under lane's guest-agent socket (the one service that mounts it).
    measured = addListLineAfter(measured, DSTACK_SOCKET_BIND, VAULT_BIND, "--kms-url");
  }
  if (options.lanePeers !== undefined) {
    if (layoutSpec(options).name === "stack") throw new Error("--lane-peers is not a stack compose value: a relay stack VM is never an entry (routing PR 9)");
    if (options.lanePeers !== "true" && options.lanePeers !== "false") throw new Error(`--lane-peers '${options.lanePeers}' is not true or false`);
    measured = setEgressPeer(setEnvLines(measured, PEERS_ENV, options.lanePeers, "--lane-peers", 1), options.lanePeers === "true");
  }
  if (options.tunnelTicketPublicKey !== undefined) {
    if (layoutSpec(options).name === "stack") throw new Error("--tunnel-ticket-public-key is not a stack compose value: only the entry verifies tunnel tickets");
    if (typeof options.tunnelTicketPublicKey !== "string" || !RELEASE_KEY.test(options.tunnelTicketPublicKey)) {
      throw new Error("--tunnel-ticket-public-key is 64 lower-case hex (dedicated Ed25519 tunnel ticket public key)");
    }
    measured = addEnvLineAfter(measured, PEERS_ENV, TUNNEL_TICKET_KEY_ENV, options.tunnelTicketPublicKey, "--tunnel-ticket-public-key");
  }
  if (options.lanePrivatePools !== undefined) {
    if (layoutSpec(options).name === "stack") throw new Error("--lane-private-pools is not a stack compose value: only the entry resolves private pools");
    if (options.lanePrivatePools !== "on" && options.lanePrivatePools !== "off") throw new Error(`--lane-private-pools '${options.lanePrivatePools}' is not on or off`);
    measured = addEnvLineAfter(measured, PEERS_ENV, PRIVATE_POOLS_ENV, options.lanePrivatePools, "--lane-private-pools");
  }
  if (options.clientFront !== undefined) {
    if (layoutSpec(options).name === "stack") throw new Error("--client-front is not a stack compose value: a stack VM's requests arrive through its peerlink");
    if (!CLIENT_FRONTS.includes(options.clientFront)) throw new Error(`--client-front '${options.clientFront}' is not on, off or observe`);
    // When entry_sets > 1, client_front only controls whether the standalone `front` service omits `-observe` and is
    // never rendered into lane / lane-k environment.
    if (parseEntrySets(options.entrySets, layoutSpec(options).name) === 1) {
      measured = addEnvLineAfter(measured, PEERS_ENV, CLIENT_FRONT_ENV, options.clientFront, "--client-front");
    }
  }
  if (options.routingCongestionMode !== undefined) {
    if (layoutSpec(options).name === "stack") throw new Error("--routing-congestion-mode is not a stack compose value: only the entry ranks routes");
    if (!ROUTING_CONGESTION_MODES.includes(options.routingCongestionMode)) {
      throw new Error(`--routing-congestion-mode '${options.routingCongestionMode}' is not one of ${ROUTING_CONGESTION_MODES.join(", ")}`);
    }
    measured = addEnvLineAfter(measured, PEERS_ENV, ROUTING_CONGESTION_MODE_ENV, options.routingCongestionMode, "--routing-congestion-mode");
  }
  if (options.laneVideoV25Wire !== undefined) {
    if (layoutSpec(options).name === "stack") throw new Error("--lane-video-v25-wire is not a stack compose value: only the entry writes video jobs");
    if (!VIDEO_V25_WIRE_VALUES.includes(options.laneVideoV25Wire)) {
      throw new Error(`--lane-video-v25-wire '${options.laneVideoV25Wire}' is not one of ${VIDEO_V25_WIRE_VALUES.join(", ")}`);
    }
    measured = addEnvLineAfter(measured, PEERS_ENV, VIDEO_V25_WIRE_ENV, options.laneVideoV25Wire, "--lane-video-v25-wire");
  }
  if (options.laneFidesUpstreams !== undefined) {
    if (layoutSpec(options).name === "stack") throw new Error("--lane-fides-upstreams is not a stack compose value: only the entry sends to attested upstreams");
    if (!FIDES_UPSTREAMS_VALUES.includes(options.laneFidesUpstreams)) {
      throw new Error(`--lane-fides-upstreams '${options.laneFidesUpstreams}' is not one of ${FIDES_UPSTREAMS_VALUES.join(", ")}`);
    }
    measured = addEnvLineAfter(measured, PEERS_ENV, FIDES_UPSTREAMS_ENV, options.laneFidesUpstreams, "--lane-fides-upstreams");
    if (fidesUpstreamsSend(options.laneFidesUpstreams)) measured = addEgressFlagAfter(measured, ATTESTED_UPSTREAMS_FLAG, FIDES_UPSTREAMS_FLAG, "--lane-fides-upstreams");
  }
  if (options.laneLargeBodies !== undefined) {
    const flag = "--lane-large-bodies";
    if (layoutSpec(options).name === "stack") throw new Error(`${flag} is not a stack compose value: a relay stack VM keeps its own limits`);
    if (options.laneLargeBodies !== LARGE_BODIES_WIDE) throw new Error(`${flag} '${options.laneLargeBodies}' is not ${LARGE_BODIES_WIDE}; leave it out for the defaults`);
    const wide = ENTRY_WIDE_BODIES;
    for (const [name, value] of [[JSON_PARSED_HELD_ENV, wide.jsonParsedHeldBytes], [JSON_HELD_ENV, wide.jsonHeldBytes], [LARGE_BODY_ENV, wide.slots]]) {
      measured = addEnvLineAfter(measured, "BODY_RAW_MAX_BYTES", name, String(value), flag);
    }
    measured = setEgressValue(measured, INFLIGHT_BODY_FLAG, wide.inflightBodyBytes, flag);
    measured = setEgressValue(measured, MEMORY_LIMIT_FLAG, wide.memoryLimitBytes, flag);
    measured = addEgressFlagAfter(measured, ATTESTED_UPSTREAMS_FLAG, LARGE_BODY_FLAG, flag);
    measured = measured.replace(`"${LARGE_BODY_FLAG}", `, `"${LARGE_BODY_FLAG}", "${wide.slots}", `);
  }
  for (const [option, flag] of [["laneKeyId", "--lane-key-id"], ["relayId", "--relay-id"], ["relayTokenUrl", "--relay-token-url"], ["relayRegistry", "--relay-registry"]]) {
    if (options[option] !== undefined) throw new Error(`${flag} is gone: the stack layout's relay identity is the app's encrypted env (S54), and the default layout has none`);
  }
  return measured;
}

/**
 * `--lane-peers` (routing PR 9): egress's command with `-peer -peer-link <PEERLINK_SOCKET>` appended (on) or every
 * `-peer` and `-peer-link` removed (off), found under
 * services.egress in the `yaml` syntax tree and rewritten as a flow list in its own place; nothing else of the text
 * changes, and a command that already says so is left byte for byte.
 */
function setEgressPeer(composeText, on) {
  const document = parseDocument(composeText, { uniqueKeys: true, prettyErrors: false });
  if (document.errors.length > 0) throw new Error(`compose.yaml does not parse as YAML: ${document.errors[0].message.split("\n")[0]}`);
  const node = document.getIn(["services", "egress", "command"], true);
  if (!isSeq(node) || !Array.isArray(node.range) || !node.items.every((item) => isScalar(item) && typeof item.value === "string")) {
    throw new Error("compose.yaml: egress.command is not a list of strings --lane-peers can set -peer in");
  }
  const args = node.items.map((item) => item.value);
  // relay-outbound-only §3.2: `-peer-link <socket>` rides with `-peer`.
  const off = args.filter((arg, index) => arg !== PEER_FLAG && arg !== PEER_LINK_FLAG && args[index - 1] !== PEER_LINK_FLAG);
  const next = on ? [...off, PEER_FLAG, PEER_LINK_FLAG, PEERLINK_SOCKET] : off;
  if (next.length === args.length && next.every((arg, index) => arg === args[index])) return composeText;
  return `${composeText.slice(0, node.range[0])}[${next.map((arg) => JSON.stringify(arg)).join(", ")}]${composeText.slice(node.range[1])}`;
}

/**
 * `--gateway-enabled true|false`, default layout only: whether dstack's gateway routes to the entry. `true` when absent
 * (the committed bytes). A relay stack VM is never on the gateway (relay-outbound-only O1: `false`, and
 * `port_policy.ports: []`), so the stack layout refuses the flag.
 */
function gatewayEnabledOf(options) {
  const value = options.gatewayEnabled;
  const stack = layoutSpec(options).name === "stack";
  if (stack && value !== undefined) throw new Error("--gateway-enabled is not a stack compose value: a relay stack VM is never on dstack's gateway (relay-outbound-only O1)");
  // relay-outbound-only O1: a stack VM accepts no inbound connection, so it is off the gateway and forwards no port.
  if (stack) return false;
  if (value === undefined) return true;
  if (value !== "true" && value !== "false") throw new Error(`--gateway-enabled '${value}' is not true or false`);
  return value === "true";
}

/** The AppCompose object, with its members in dstack's own order (the bytes are sorted for hashing). */
export function appComposeFor(composeText, options = {}) {
  const spec = layoutSpec(options);
  const gatewayEnabled = gatewayEnabledOf(options);
  const checked = checkCompose(composeText, options);
  const problems = [...checked.problems];
  if (problems.length > 0) {
    throw new Error(`${spec.label} is not deployable:\n  ${problems.join("\n  ")}`);
  }
  const preLaunchScript = options.preLaunchScript ?? readPreLaunchScript(spec.preLaunchPath);
  if (typeof preLaunchScript !== "string" || preLaunchScript.trim() === "") {
    throw new Error(spec.name === "stack"
      ? "the measured pre-launch script is empty: deploy/tee/pre-launch.stack.sh (or --pre-launch) must exist and do the plan-B steps (S9)"
      : "the measured pre-launch script is empty: deploy/tee/pre-launch.sh must exist and do the docker login");
  }
  const appCompose = {
    manifest_version: MANIFEST_VERSION,
    name: APP_NAME,
    runner: RUNNER,
    docker_compose_file: composeText,
    public_logs: PUBLIC_LOGS[spec.name],
    public_sysinfo: false,
    public_tcbinfo: true,
    kms_enabled: true,
    key_provider: "kms",
    gateway_enabled: gatewayEnabled,
    local_key_provider_enabled: false,
    // entry-replicas ER2: a compose with the replica settings also lets the host set the replica's index.
    allowed_envs: checked.replicas ? [...spec.allowedEnvs, REPLICA_ENV] : [...spec.allowedEnvs],
    no_instance_id: false,
    secure_time: true,
    storage_discard: false,
    // relay-outbound-only O1: the stack forwards no port; the entry (default layout) 443 and the guest agent's 8090.
    port_policy: { restrict_mode: true, ports: PORT_POLICY_PORTS[spec.name].map((port) => ({ port })) },
    requirements: { platforms: ["dstack-tdx"] },
    pre_launch_script: preLaunchScript,
  };
  if (targetOf(options) === "phala") return phalaAppCompose(appCompose, options.kmsCaPubkey);
  // A key is only measured for Phala, but an invalid one is still refused rather than ignored.
  if (options.kmsCaPubkey !== undefined) validateKmsCaPubkey(options.kmsCaPubkey);
  return appCompose;
}

/** JSON with object keys sorted at every level, compact — the form the file is written in. */
function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const members = Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`);
    return `{${members.join(",")}}`;
  }
  return JSON.stringify(value);
}

/**
 * dstack's SDK algorithm (`sdk/js/src/get-compose-hash.ts`, and its Go and Python twins): drop a
 * `docker_compose_file` from a bash runner and a `bash_script` from a compose runner, drop an empty
 * `pre_launch_script`, sort every object's keys, `JSON.stringify` compact, SHA-256 over UTF-8.
 * Our pre-launch script is non-empty, so it stays in the hash.
 */
export function sdkComposeHash(appCompose) {
  const copy = { ...appCompose };
  if (copy.runner === "bash") delete copy.docker_compose_file;
  else if (copy.runner === "docker-compose" || copy.runner === "nerdctl-compose") delete copy.bash_script;
  if ("pre_launch_script" in copy && !copy.pre_launch_script) delete copy.pre_launch_script;
  return createHash("sha256").update(canonicalJson(copy), "utf8").digest("hex");
}

/** SHA-256 of the exact bytes written to disk: what the guest measures and a customer allowlists. */
export function bytesHash(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * The compose text a release measures: the committed file with the D47 identity flags applied and the
 * lane's placeholder digest replaced by the digest `deploy/tee/build.sh` printed. Only those lines
 * change, and the image must change: the file in the repository cannot name an image that does not
 * exist yet.
 */
export function substituteImage(composeText, image) {
  if (!PINNED_IMAGE.test(image) || PLACEHOLDER_DIGEST.test(image)) {
    throw new Error(`--image '${image}' is not a pinned digest reference (name@sha256:<64 hex>)`);
  }
  const lines = [...composeText.matchAll(IMAGE_LINE)];
  if (lines.length !== SERVICE_NAMES.length) {
    throw new Error(`compose.yaml has ${lines.length} image: lines; expected exactly ${SERVICE_NAMES.length} (${SERVICE_NAMES.join(", ")})`);
  }
  // Both services run the same measured image. A real digest next to a placeholder would let
  // --image substitute only the placeholder and measure two images (D58), so refuse the mix.
  for (const line of lines) {
    const value = line[2].trim().replace(/^["']|["']$/g, "");
    if (!PLACEHOLDER_DIGEST.test(value)) {
      throw new Error(`compose.yaml already pins '${value}'; every image line must be the same placeholder before --image substitutes one digest`);
    }
  }
  IMAGE_LINE.lastIndex = 0;
  return composeText.replace(IMAGE_LINE, `$1${image}`);
}

/**
 * S2/S7/S50: the stack's one digest: `image` replaces the placeholder on egress, isolation-check and lane,
 * each found under its service in the `yaml` syntax tree (not by line order), each still a placeholder. The relay
 * keeps its slot.
 */
export function substituteStackImages(composeText, image) {
  if (typeof image !== "string" || !PINNED_IMAGE.test(image) || PLACEHOLDER_DIGEST.test(image)) {
    throw new Error(`--image '${image}' is not a pinned digest reference (name@sha256:<64 hex>)`);
  }
  const document = parseDocument(composeText, { uniqueKeys: true, prettyErrors: false });
  if (document.errors.length > 0) {
    throw new Error(`compose.stack.yaml does not parse as YAML: ${document.errors[0].message.split("\n")[0]}`);
  }
  const edits = [];
  for (const name of STACK_SERVICE_NAMES) {
    if (name === RELAY_SERVICE) continue;
    const node = document.getIn(["services", name, "image"], true);
    if (!isScalar(node) || typeof node.value !== "string" || !Array.isArray(node.range)) {
      throw new Error(`compose.stack.yaml: ${name} has no image line to substitute`);
    }
    if (!PLACEHOLDER_DIGEST.test(node.value)) {
      throw new Error(`compose.stack.yaml already pins '${node.value}' on ${name}; every Gray image line must be a placeholder before --image substitutes the digest`);
    }
    edits.push({ start: node.range[0], end: node.range[1], text: image });
  }
  let measured = composeText;
  for (const edit of edits.sort((a, b) => b.start - a.start)) {
    measured = `${measured.slice(0, edit.start)}${edit.text}${measured.slice(edit.end)}`;
  }
  return measured;
}

/**
 * S7/S55: the final gate of a stack render. The relay's pull-token service checks the measured
 * app-compose with `@gray/lane-compose`'s `checkSupplyAppCompose` against an expectation built from the
 * release list's `stack` member; Gray runs the same function on the exact bytes it renders, for either
 * target, with that expectation built the same way: the one Gray digest and the SHA-256 of the measured
 * pre-launch script. A compose the relay's service would refuse is therefore never released. Returns the
 * `stack` member the release list publishes for this compose, one per release (S55).
 */
function checkSupplyGate(json, appCompose, options) {
  if (SUPPLY_POLICY.module === undefined) {
    const reason = SUPPLY_POLICY.error instanceof Error ? SUPPLY_POLICY.error.message : String(SUPPLY_POLICY.error);
    throw new Error(`--layout stack runs @gray/lane-compose as its final gate (S7), which did not load; run npm ci in workers/ (${reason})`);
  }
  if (options.image === undefined) {
    throw new Error("--layout stack checks the rendered app-compose against the relays' expectation (S7): pass --image");
  }
  const stack = { gray_image: options.image, pre_launch_sha256: bytesHash(appCompose.pre_launch_script) };
  // Routing PR 9: the relays' policy holds the backend's list keys to the ones this render was given, as a relay that
  // knows its environment's keys does (`SupplyExpectation.releasePublicKey`, `.releaseFreshnessPublicKey`).
  const problems = SUPPLY_POLICY.module.checkSupplyAppCompose(json, {
    grayImages: [stack.gray_image],
    preLaunchSha256: stack.pre_launch_sha256,
    ...(options.releasePublicKey === undefined ? {} : { releasePublicKey: options.releasePublicKey }),
    ...(options.releaseFreshnessPublicKey === undefined ? {} : { releaseFreshnessPublicKey: options.releaseFreshnessPublicKey }),
  });
  if (problems.length > 0) {
    const lines = problems.map((problem) => `${problem.code} at ${problem.path || "(root)"}: ${problem.message}`);
    throw new Error(`@gray/lane-compose refuses this stack app-compose, so the relay's token service would refuse its pull token (S7):\n  ${lines.join("\n  ")}`);
  }
  return stack;
}

/** Plain JSON-serializable clone using normal objects (`{}`), safe for `yaml.stringify`. */
function toRegularPlain(value) {
  if (isMap(value)) {
    const out = {};
    for (const [key, member] of value) out[String(key)] = toRegularPlain(member);
    return out;
  }
  if (isList(value)) return value.map(toRegularPlain);
  if (value !== null && typeof value === "object") {
    const out = {};
    for (const [key, member] of Object.entries(value)) out[key] = toRegularPlain(member);
    return out;
  }
  return value;
}

/** Double-quoted YAML scalar node (matches compose.yaml's quoting for env values, ports, logging options and args). */
function quotedScalar(text) {
  const node = new Scalar(String(text));
  node.type = Scalar.QUOTE_DOUBLE;
  return node;
}

/** Flow-style YAML sequence of double-quoted strings (matches compose.yaml's entrypoint and command lines). */
function quotedFlowList(doc, items) {
  const seq = doc.createNode(items.map((item) => quotedScalar(item)));
  seq.flow = true;
  return seq;
}

/** Mapping whose string values are all double-quoted (matches compose.yaml's environment and logging.options). */
function quotedMap(obj) {
  const out = {};
  for (const [key, value] of Object.entries(obj)) out[key] = quotedScalar(value);
  return out;
}

/**
 * Expand a single-set default-layout compose into an `N`-set (`N = 2` or `3`) compose with one `front` container,
 * isolated per-set socket volumes (`egress-socket[-k]`, `peerlink-socket[-k]`), shared `lane-certs`, isolated per-set
 * networks (`set-k`, `front-k`), explicit hard `mem_limit` on every service, and `LANE_ENTRY_SETS` /
 * `LANE_REPLICA_OFFSET` / `LANE_REPLICA_STRIDE` on every lane.
 */
function expandMultiSetCompose(singleSetComposeText, { entrySets, clientFront }) {
  const parsed = parseCompose(singleSetComposeText);
  if (parsed.error !== undefined) throw new Error(`compose.yaml ${parsed.error}`);
  const lane = parsed.services.get("lane");
  const egress = parsed.services.get("egress");
  const peerlink = parsed.services.get("peerlink");
  if (!isMap(lane) || !isMap(egress) || !isMap(peerlink)) {
    throw new Error("compose.yaml must define lane, egress and peerlink before expanding into multiple entry sets");
  }

  const doc = new Document();
  const laneImage = lane.get("image");
  const egressMemLimit = MULTI_SET_MEM_LIMITS.egress;
  const laneMemLimit = MULTI_SET_MEM_LIMITS.lane[entrySets];
  const peerlinkMemLimit = MULTI_SET_MEM_LIMITS.peerlink;
  const frontMemLimit = MULTI_SET_MEM_LIMITS.front;

  const frontSets = Array.from({ length: entrySets }, (_unused, index) => `${setServiceName("lane", index + 1)}:443`).join(",");
  const frontCommand = clientFront === "on"
    ? ["-role", "front", "-listen", "*:443", "-sets", frontSets]
    : ["-role", "front", "-observe", "-listen", "*:443", "-sets", frontSets];
  const frontNetworks = Array.from({ length: entrySets }, (_unused, index) => frontNetworkName(index + 1));
  const loggingBlock = (value) => ({
    driver: value.driver,
    options: quotedMap(value.options),
  });

  const services = {};
  services[FRONT_SERVICE] = {
    image: laneImage,
    restart: "unless-stopped",
    ports: [quotedScalar("443:443")],
    entrypoint: quotedFlowList(doc, ["/usr/local/bin/gray-peerlink"]),
    command: quotedFlowList(doc, frontCommand),
    networks: frontNetworks,
    read_only: true,
    cap_drop: ["ALL"],
    security_opt: ["no-new-privileges:true"],
    ulimits: { core: 0 },
    mem_limit: frontMemLimit,
    stop_grace_period: FRONT_STOP_GRACE_PERIOD,
    logging: loggingBlock(ENTRY_LOGGING),
  };

  const baseLane = toRegularPlain(lane);
  const baseEgress = toRegularPlain(egress);
  const basePeerlink = toRegularPlain(peerlink);
  const remapMountList = (volumes, egressVol, peerlinkVol) => volumes.map((entry) => {
    if (typeof entry !== "string") return entry;
    if (entry.startsWith(`${EGRESS_VOLUME}:`)) return `${egressVol}${entry.slice(EGRESS_VOLUME.length)}`;
    if (entry.startsWith(`${PEERLINK_VOLUME}:`)) return `${peerlinkVol}${entry.slice(PEERLINK_VOLUME.length)}`;
    return entry;
  });

  const networks = {};
  const volumes = { [ACME_STATE_VOLUME]: {} };

  for (let k = 1; k <= entrySets; k += 1) {
    const laneName = setServiceName("lane", k);
    const egressName = setServiceName("egress", k);
    const peerlinkName = setServiceName("peerlink", k);
    const egressVol = setVolumeName(EGRESS_VOLUME, k);
    const peerlinkVol = setVolumeName(PEERLINK_VOLUME, k);
    const setNet = setNetworkName(k);
    const frontNet = frontNetworkName(k);

    const laneEnv = quotedMap({
      ...baseLane.environment,
      [ENTRY_SETS_ENV]: String(entrySets),
      [REPLICA_OFFSET_ENV]: String((k - 1) * MULTI_SET_STRIDE),
      [REPLICA_STRIDE_ENV]: String(MULTI_SET_STRIDE),
    });
    const laneEntry = {};
    for (const [key, value] of Object.entries(baseLane)) {
      if (key === "ports") continue;
      if (key === "environment") {
        laneEntry.networks = [setNet, frontNet];
        laneEntry.environment = laneEnv;
      } else if (key === "volumes") {
        laneEntry.volumes = remapMountList(value, egressVol, peerlinkVol);
      } else if (key === "logging") {
        laneEntry.mem_limit = laneMemLimit;
        laneEntry.logging = loggingBlock(value);
      } else {
        laneEntry[key] = toRegularPlain(value);
      }
    }
    if (!Object.hasOwn(laneEntry, "networks")) laneEntry.networks = [setNet, frontNet];
    if (!Object.hasOwn(laneEntry, "mem_limit")) laneEntry.mem_limit = laneMemLimit;
    services[laneName] = laneEntry;

    const egressEntry = {};
    for (const [key, value] of Object.entries(baseEgress)) {
      if (key === "entrypoint" || key === "command") {
        egressEntry[key] = quotedFlowList(doc, value);
      } else if (key === "volumes") {
        egressEntry.networks = [setNet];
        egressEntry.volumes = remapMountList(value, egressVol, peerlinkVol);
      } else if (key === "logging") {
        egressEntry.mem_limit = egressMemLimit;
        egressEntry.logging = loggingBlock(value);
      } else {
        egressEntry[key] = toRegularPlain(value);
      }
    }
    if (!Object.hasOwn(egressEntry, "networks")) egressEntry.networks = [setNet];
    if (!Object.hasOwn(egressEntry, "mem_limit")) egressEntry.mem_limit = egressMemLimit;
    services[egressName] = egressEntry;

    const peerlinkEntry = {};
    for (const [key, value] of Object.entries(basePeerlink)) {
      if (key === "entrypoint" || key === "command") {
        peerlinkEntry[key] = quotedFlowList(doc, value);
      } else if (key === "network_mode") {
        peerlinkEntry.network_mode = quotedScalar(value);
      } else if (key === "volumes") {
        peerlinkEntry.volumes = remapMountList(value, egressVol, peerlinkVol);
      } else if (key === "logging") {
        peerlinkEntry.mem_limit = peerlinkMemLimit;
        peerlinkEntry.logging = loggingBlock(value);
      } else {
        peerlinkEntry[key] = toRegularPlain(value);
      }
    }
    if (!Object.hasOwn(peerlinkEntry, "mem_limit")) peerlinkEntry.mem_limit = peerlinkMemLimit;
    services[peerlinkName] = peerlinkEntry;

    networks[setNet] = { driver: "bridge" };
    networks[frontNet] = { driver: "bridge" };
    volumes[egressVol] = toRegularPlain(ENTRY_TMPFS_VOLUME);
    volumes[peerlinkVol] = toRegularPlain(ENTRY_TMPFS_VOLUME);
  }

  doc.contents = doc.createNode({ name: parsed.data.get("name"), services, networks, volumes }, { aliasDuplicateObjects: false });
  return doc.toString({ lineWidth: 0 });
}

/**
 * The app-compose file's text. Sorted keys and no trailing newline, so the bytes are canonical: the
 * customer may hash either the file or dstack's normalized form and get one value. A stack render also
 * passes checkSupplyGate and returns the release list's `stack` member (S11a) as `stack`.
 */
export function renderAppCompose(composeText, options = {}) {
  const target = targetOf(options);
  const spec = layoutSpec(options);
  const entrySets = parseEntrySets(options.entrySets, spec.name);
  if (entrySets > 1 && options.entryShape !== MULTI_SET_ENTRY_SHAPE) {
    throw new Error(`--entry-sets ${entrySets} requires --entry-shape "${MULTI_SET_ENTRY_SHAPE}" (got ${options.entryShape === undefined ? "none" : JSON.stringify(options.entryShape)})`);
  }
  if (entrySets > 1 && options.laneLargeBodies !== undefined) {
    throw new Error(`--lane-large-bodies '${options.laneLargeBodies}' cannot be combined with --entry-sets ${entrySets}: wide large-body limits require a single-set tdx.large VM`);
  }
  const deployed = applyComposeFlags(composeText, options);
  let measured;
  if (spec.name === "stack") {
    measured = options.image === undefined ? deployed : substituteStackImages(deployed, options.image);
  } else {
    if (options.relayImage !== undefined) throw new Error("--relay-image is only for --layout stack");
    measured = options.image === undefined ? deployed : substituteImage(deployed, options.image);
    if (entrySets > 1) {
      measured = expandMultiSetCompose(measured, { entrySets, clientFront: options.clientFront });
    }
  }
  const appCompose = appComposeFor(measured, options);
  const json = canonicalJson(appCompose);
  const hash = bytesHash(json);
  const normalized = sdkComposeHash(appCompose);
  if (hash !== normalized) {
    throw new Error(`the rendered bytes are not canonical: bytes ${hash}, dstack's normalized form ${normalized}`);
  }
  if (spec.name === "stack") {
    const stack = checkSupplyGate(json, appCompose, options);
    return { target, appCompose, json, hash, normalized, composeText: measured, stack };
  }
  return { target, appCompose, json, hash, normalized, composeText: measured };
}

const USAGE = `usage: app-compose.mjs [--check] [--out <file>] [--compose <file>] [--layout default|stack]
  [--target dstack|phala] [--kms-ca-pubkey <182 hex>] [--deploy-env testnet|production]
  [--tls-domain <host> (default layout only)] [--bridge-url <https origin>] [--keyset-not-after <unix seconds>]
  [--console-origin <https origin> (default layout only: the console the entry's errors link to)]
  [--api-origin <https origin> (default layout only: the API Worker the entry forwards the paths it does not serve to)]
  [--api-forward-public-key <key id>:<64 hex> (default layout only: the API Worker's forward key)]
  [--tls-replica-domain-pattern <host with one {n}> (default layout only: the entry replicas' names, in --tls-domain's zone)]
  [--tls-extra-domains <host>[,<host>...] (default layout only: additional static SAN hostnames)]
  [--tls-extra-replica-patterns <pattern>[,<pattern>...] (default layout only: additional replica SAN patterns with one {n})]
  [--scheduler-pick-ms <ms>] [--release-public-key <64 hex>] [--release-freshness-public-key <64 hex>]
  [--lane-peers true|false (default layout only)] [--gateway-enabled true|false (default layout only; default true)]
  [--tunnel-ticket-public-key <64 hex> (default layout only: dedicated Ed25519 key for tunnel tickets)]
  [--lane-private-pools on|off (default layout only: whether the entry reads the private pools)]
  [--client-front on|off|observe (default layout only: gray-peerlink's front before workerd; off when absent)]
  [--routing-congestion-mode off|redraw_only|all (default layout only: isolate-local SoftCapacity congestion pricing)]
  [--lane-video-v25-wire off|on (default layout only: Video Protocol v2.5 wire fields and v2.5 offer routing)]
  [--lane-fides-upstreams off|on (default layout only: fides-cvm/v1 attested upstreams; on also gives egress -fides-upstreams)]
  [--lane-large-bodies wide (default layout only: 8 bodies above 4 MiB at once and 256 MiB of JSON, for the larger machine)]
  [--entry-sets 1|2 (default layout only: isolated entry sets behind one front container; 2 requires tdx.large)]
  [--entry-shape tdx.medium|tdx.large (default layout only: VM shape check for multi-set composes)]
  [--peer-entries <name>[,<name>...] (stack layout only: the entries the VM dials first)]
  [--kms-url <https url> (stack layout only: an app on an on-chain KMS, whose lane keeps the KMS lease)]
  [--image <name@sha256:<64 hex>>] [--pre-launch <file>] [--allow-placeholders]
  (the stack layout names no relay: the relay's identity is the app's encrypted env, S54)`;

const VALUE_OPTIONS = new Set([
  "--out", "--compose", "--image", "--target", "--kms-ca-pubkey", "--deploy-env", "--tls-domain", "--bridge-url",
  "--keyset-not-after", "--scheduler-pick-ms", "--layout", "--pre-launch", "--release-public-key",
  "--release-freshness-public-key", "--lane-peers", "--gateway-enabled", "--tunnel-ticket-public-key",
  "--lane-private-pools", "--client-front", "--routing-congestion-mode", "--lane-video-v25-wire", "--lane-fides-upstreams", "--lane-large-bodies", "--entry-sets", "--entry-shape", "--peer-entries", "--kms-url",
  "--tls-replica-domain-pattern", "--tls-extra-domains", "--tls-extra-replica-patterns", "--console-origin", "--api-origin", "--api-forward-public-key",
]);
const BOOLEAN_OPTIONS = new Set(["--check", "--allow-placeholders", "--help"]);

/** Parse the small option set by hand: no dependency, and an unknown option is refused, not ignored. */
function parseArgs(argv) {
  const values = {};
  const flags = new Set();
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (BOOLEAN_OPTIONS.has(arg)) {
      flags.add(arg);
      continue;
    }
    if (!VALUE_OPTIONS.has(arg)) throw new Error(`unknown option '${arg}'\n${USAGE}`);
    const value = argv[index + 1];
    if (value === undefined || value.startsWith("--")) throw new Error(`${arg} needs a value\n${USAGE}`);
    values[arg] = value;
    index += 1;
  }
  return { values, flags };
}

/** The CLI's body, with the log sink injected so a test can run it in-process. */
export function main(argv = process.argv.slice(2), log = console.log) {
  const { values, flags } = parseArgs(argv);
  if (flags.has("--help")) {
    log(USAGE);
    return;
  }
  const check = flags.has("--check");
  const layout = values["--layout"];
  const spec = layoutSpec({ layout });
  const out = values["--out"] ?? spec.appComposePath;
  const composePath = values["--compose"] ?? spec.composePath;
  const composeText = readFileSync(composePath, "utf8");
  const preLaunchPath = values["--pre-launch"] ?? spec.preLaunchPath;
  let preLaunchScript;
  try {
    preLaunchScript = readPreLaunchScript(preLaunchPath);
  } catch (thrown) {
    const code = thrown !== null && typeof thrown === "object" && "code" in thrown ? thrown.code : String(thrown);
    throw new Error(`the measured pre-launch script ${preLaunchPath} cannot be read (${code}); pass --pre-launch <file>`);
  }
  const rendered = renderAppCompose(composeText, {
    layout,
    target: values["--target"],
    kmsCaPubkey: values["--kms-ca-pubkey"],
    image: values["--image"],
    allowPlaceholders: flags.has("--allow-placeholders"),
    deployEnv: values["--deploy-env"],
    tlsDomain: values["--tls-domain"],
    tlsReplicaDomainPattern: values["--tls-replica-domain-pattern"],
    tlsExtraDomains: values["--tls-extra-domains"],
    tlsExtraReplicaPatterns: values["--tls-extra-replica-patterns"],
    bridgeUrl: values["--bridge-url"],
    consoleOrigin: values["--console-origin"],
    apiOrigin: values["--api-origin"],
    apiForwardPublicKey: values["--api-forward-public-key"],
    keysetNotAfter: values["--keyset-not-after"],
    schedulerPickMs: values["--scheduler-pick-ms"],
    releasePublicKey: values["--release-public-key"],
    releaseFreshnessPublicKey: values["--release-freshness-public-key"],
    lanePeers: values["--lane-peers"],
    tunnelTicketPublicKey: values["--tunnel-ticket-public-key"],
    lanePrivatePools: values["--lane-private-pools"],
    clientFront: values["--client-front"],
    routingCongestionMode: values["--routing-congestion-mode"],
    laneVideoV25Wire: values["--lane-video-v25-wire"],
    laneFidesUpstreams: values["--lane-fides-upstreams"],
    laneLargeBodies: values["--lane-large-bodies"],
    entrySets: values["--entry-sets"],
    entryShape: values["--entry-shape"],
    gatewayEnabled: values["--gateway-enabled"],
    peerEntries: values["--peer-entries"],
    kmsUrl: values["--kms-url"],
    preLaunchScript,
  });

  if (check) {
    const existing = readFileSync(out, "utf8");
    if (existing !== rendered.json) {
      console.error(`${out} is not what ${spec.label} generates; run node deploy/tee/app-compose.mjs${spec.name === "stack" ? " --layout stack" : ""}`);
      process.exit(1);
    }
  } else {
    writeFileSync(out, rendered.json);
  }

  const images = checkCompose(rendered.composeText, { target: rendered.target, layout, entryShape: values["--entry-shape"] }).images;
  log(`${check ? "checked" : "wrote"} ${out} (${rendered.json.length} bytes)`);
  log(`  layout       ${spec.name} (${composePath})`);
  log(`  target       ${rendered.target}${rendered.target === "phala" ? " (Phala-normalized; key_provider_id set; D101)" : ""}`);
  log(`  images       ${images.join(", ")}`);
  log(`  fields       ${Object.keys(rendered.appCompose).length} (public_logs=${rendered.appCompose.public_logs}, public_sysinfo=false, kms, port_policy ${rendered.appCompose.port_policy.ports.map((entry) => entry.port).join(",") || "none"})`);
  log(`  allowed_envs ${rendered.appCompose.allowed_envs.join(", ")}`);
  const laneEnvironment = (() => {
    const parsed = parseCompose(rendered.composeText);
    const lane = parsed.services?.get("lane");
    return isMap(lane) ? environmentOf(lane) : new Map();
  })();
  log(`  list keys    release ${laneEnvironment.get(RELEASE_KEY_ENVS[0]) ?? "(none)"}, freshness ${laneEnvironment.get(RELEASE_KEY_ENVS[1]) ?? "(none)"}`);
  log(`  peers        ${spec.name === "stack" ? "backend mode (a relay stack VM is never an entry)" : `LANE_PEERS=${laneEnvironment.get(PEERS_ENV) ?? "(none)"}${laneEnvironment.get(PEERS_ENV) === "true" ? " (egress -peer: an entry)" : ""}`}`);
  log(`  pre_launch   ${preLaunchPath} (${Buffer.byteLength(rendered.appCompose.pre_launch_script, "utf8")} bytes)`);
  log(`  compose_hash sha256:${rendered.hash}`);
  log(`  sdk form     sha256:${rendered.normalized} (equal: the file is canonical)`);
  if (rendered.stack !== undefined) {
    log("  supply gate  @gray/lane-compose passes (the relay token service's policy, S7)");
    log(`  stack entry  ${JSON.stringify(rendered.stack)} (the release list's releases[].stack, S11a)`);
  }
  if (spec.name === "stack") {
    log(`  access       none inbound: gateway off, no port; peerlink dials ${laneEnvironment.get(PEER_ENTRIES_ENV) ?? "(no entry)"} (relay-outbound-only §3)`);
    return;
  }
  if (rendered.appCompose.gateway_enabled === false) {
    log("  access       gateway off: dstack's gateway routes nothing to this app; Spectrum reaches it through Phala's direct port");
    log("               (deploy/terraform-edge/README.md \"The direct origin\")");
    return;
  }
  // The only address a customer may be handed is TLS passthrough; the default gateway host
  // terminates TLS, and this lane has no such path (README, IMPLEMENTATION_NOTES §6.2, VG-01).
  log("  access       publish only a TLS-passthrough origin: <app-id>-443s.<base-domain> or a _dstack-app-address custom domain");
  log("               (the default <app-id>-443.<base-domain> terminates TLS at the gateway — unusable for this lane)");
}

if (process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    main();
  } catch (thrown) {
    console.error(thrown instanceof Error ? thrown.message : String(thrown));
    process.exit(1);
  }
}
