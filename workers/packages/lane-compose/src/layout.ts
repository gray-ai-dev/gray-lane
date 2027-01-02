/**
 * The relay-stack layout's fixed values (docs/confidential-lane-supply-implementation.md §2, S2–S5, S8, S50, S54),
 * in one object: `checkSupplyAppCompose` checks a compose against exactly these. Every value here is the
 * one deploy/tee/app-compose.mjs renders and its stack gate pins (`STACK_FIXED`, `STACK_NETWORKS`,
 * `STACK_VOLUMES`, `STACK_SERVICE_KEYS`, `appComposeFor`, `phalaAppCompose`), except the `4mib` body profile, which
 * relays' kits keep accepting for the stack releases rendered before the `32mib` one (`STACK_BODY_PROFILES`); the
 * cross-check in workers/packages/lane-verify/test/deploy-tee-stack-gates.test.ts keeps the two in step.
 */

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object") {
    for (const member of Object.values(value)) deepFreeze(member);
    Object.freeze(value);
  }
  return value;
}

const RELAY_IN_SUBNET = "10.231.10.0/24";
const RELAY_OUT_SUBNET = "10.231.11.0/24";
const FRONT_SUBNET = "10.231.12.0/24";
const LANE_FRONT_ADDRESS = "10.231.12.2";
const EGRESS_FRONT_ADDRESS = "10.231.12.3";
const LANE_ADDRESS = "10.231.10.2";
const EGRESS_ADDRESS = "10.231.11.2";
const RELAY_IN_ADDRESS = "10.231.10.3";
const RELAY_OUT_ADDRESS = "10.231.11.3";
const CHECK_IN_ADDRESS = "10.231.10.4";
const CHECK_OUT_ADDRESS = "10.231.11.4";
/** relay-outbound-only §3.8: peerlink's front address, which the relay's position must not reach. */
const PEERLINK_FRONT_ADDRESS = "10.231.12.4";
/** front's bridge address, the host's side of the network. */
const FRONT_GATEWAY_ADDRESS = "10.231.12.1";
const LANE_CONFIG_PORT = 8081;
const EGRESS_RELAY_PORT = 8080;
const RELAY_PORT = 3000;
const SOCKET_GROUP = "10100";
/** relay-outbound-only §3.8: the group of peerlink.sock (the image's /run/peerlink), held by lane and peerlink only. */
const PEERLINK_GROUP = "10101";
const PEERLINK_VOLUME = "peerlink-socket";
const PEERLINK_MOUNT = "/run/peerlink";
const PEERLINK_SOCKET = `${PEERLINK_MOUNT}/peerlink.sock`;
/** S2b: lane's uid:gid. */
const LANE_USER = "10001:10001";
const DSTACK_SOCKET = "/var/run/dstack.sock";
/**
 * P2e (docs/design/relay-no-always-on-host.md §3.1): the relay's vault directory on the data disk, bound read-write into
 * lane at the same path for an app with a KMS lease (lane's LANE_KMS_URL), and for no other (app-compose.mjs VAULT_BIND).
 */
const VAULT_PATH = "/var/lib/gray-persist/relay";
const KMS_URL_NAME = "LANE_KMS_URL";
const EGRESS_VOLUME = "egress-socket";
const EGRESS_MOUNT = "/run/gray";
/**
 * D1 (docs/design/relay-sign-in-in-vm.md revision 3): the sign-in CA's key volume (egress only) and the relay's trust
 * bundle volume (egress writes, the relay reads at RELAY_SIGN_IN_CA_MOUNT); app-compose.mjs `SIGN_IN_*`.
 */
const SIGN_IN_KEY_VOLUME = "egress-sign-in-key";
const SIGN_IN_KEY_MOUNT = "/run/gray-sign-in-key";
const SIGN_IN_CA_VOLUME = "egress-sign-in-ca";
const SIGN_IN_CA_MOUNT = "/run/gray-sign-in-ca";
const SIGN_IN_BUNDLE = `${SIGN_IN_CA_MOUNT}/sign-in-ca.pem`;
const RELAY_SIGN_IN_CA_MOUNT = "/run/gray";
const RELAY_SIGN_IN_CA_FILE = `${RELAY_SIGN_IN_CA_MOUNT}/sign-in-ca.pem`;
/** S5: every Gray service. */
const GRAY_OOM_SCORE_ADJ = -500;
const GRAY_LOGGING = { driver: "local", options: { "max-size": "10m", "max-file": "2" } };
/** D58: the hardening every service carries; app-compose.mjs's `checkIsolation`. */
const HARDENING_KEYS = ["read_only", "cap_drop", "security_opt", "ulimits"];

/** S50: the local slot pre-launch tags the relay's chosen image into; compose never pulls it. */
const RELAY_SLOT = "gray-relay-slot:boot";
/**
 * S54: the three encrypted-env names that carry the relay's identity, which pre-launch measures. relay-outbound-only
 * §3.9: no TLS name (GRAY_STACK_TLS_DOMAIN is gone): the VM has no public name.
 */
const IDENTITY_ENVS = ["GRAY_STACK_RELAY_ID", "GRAY_STACK_TOKEN_URL", "GRAY_STACK_RELAY_KEY"];
/** S54: the one of them the compose reads, as exactly this expression. */
const RELAY_ID_EXPRESSION = "${GRAY_STACK_RELAY_ID:?the relay identity is missing}";

/** S4: the relay's environment, literals only. */
const RELAY_ENVIRONMENT = {
  GRAY_RELAY_LISTEN: `0.0.0.0:${RELAY_PORT}`,
  GRAY_RELAY_CONFIG_URL: `http://${LANE_ADDRESS}:${LANE_CONFIG_PORT}/v1/relay/config`,
  GRAY_EGRESS_URL: `http://${EGRESS_ADDRESS}:${EGRESS_RELAY_PORT}`,
  TMPDIR: "/tmp",
  GRAY_DATA_DIR: "/data",
  // D1: the trust bundle (system roots and the sign-in CA) for Go/OpenSSL, Node, Python requests and curl.
  SSL_CERT_FILE: RELAY_SIGN_IN_CA_FILE,
  NODE_EXTRA_CA_CERTS: RELAY_SIGN_IN_CA_FILE,
  REQUESTS_CA_BUNDLE: RELAY_SIGN_IN_CA_FILE,
  CURL_CA_BUNDLE: RELAY_SIGN_IN_CA_FILE,
};

/**
 * S17: egress's command in the relay-stack layout, which differs between body profiles only in its three sizes:
 * `-max-body-bytes` (the largest request body egress takes), `-stack-max-bytes` (the one budget of what egress holds on
 * the stack path) and `-memory-limit` (Go's soft limit). There is no -max-inflight-body-bytes: with -relay-listen and
 * -memory-limit egress defaults the in-flight body budget to what the limit leaves beside the stack budget and its
 * 32 MiB of headroom (deploy/tee/egress/config.go `stackMemoryHeadroomCap`).
 */
function stackEgressCommand(maxBodyBytes: string, stackMaxBytes: string, memoryLimit: string): string[] {
  return ["-socket", `${EGRESS_MOUNT}/egress.sock`, "-max-body-bytes", maxBodyBytes, "-relay-listen", `${EGRESS_ADDRESS}:${EGRESS_RELAY_PORT}`, "-stack-max-bytes", stackMaxBytes, "-memory-limit", memoryLimit,
    "-sign-in-key-dir", SIGN_IN_KEY_MOUNT, "-sign-in-bundle", SIGN_IN_BUNDLE];
}

/**
 * The request body profiles a relay-stack compose may carry. Relays' kits from 1.12.0 accept both, so a relay that
 * upgraded its kit boots either kind of stack release; Gray's tooling renders the second since 2026-12-14. A profile is egress's whole command and lane's body-cap literals together; the policy accepts a
 * compose whose egress command is one profile's and whose lane names exactly that profile's body literals, and refuses
 * every other combination, so a half-raised compose (egress raised and lane not, or the reverse, or one egress size
 * raised without the others) never passes.
 *
 * - `4mib`: the layout of the stack releases rendered before 2026-12-14. 192 MiB stack budget, 288 MiB soft limit, so 288 - 192 - 32 =
 *   64 MiB of in-flight bodies. Deployed relay kits up to 1.11.2 hold the stack's egress command to exactly this list,
 *   so their pull-token service refuses any other (app_compose_refused) until the relay upgrades its kit.
 * - `32mib`: the layout Gray's tooling renders since 2026-12-14 (deploy/tee/compose.stack.yaml; release profile min_kit
 *   1.12.0, the first kit that accepts it). Lane parses (Tier A) up to 8 MiB and reads raw bodies (Tier B) up to 32 MiB, egress takes 32 MiB bodies
 *   (`maxMaxBodyBytes`, the most it takes), with a 320 MiB stack budget and a 512 MiB soft limit: 320 + 32 + 160 MiB of
 *   in-flight bodies = 512 MiB (config.go's budget math). The relay container learns nothing from the compose: the lane
 *   offers entries up to this cap, and the relay's own `X-Gray-Max-Body-Bytes` can only lower it.
 */
const STACK_BODY_PROFILES = [
  {
    name: "4mib",
    egressCommand: stackEgressCommand("4194304", "201326592", "301989888"),
    laneEnvironment: { BODY_PARSE_MAX_BYTES: "4194304" },
  },
  {
    name: "32mib",
    egressCommand: stackEgressCommand("33554432", "335544320", "536870912"),
    laneEnvironment: { BODY_PARSE_MAX_BYTES: "8388608", BODY_RAW_MAX_BYTES: "33554432" },
  },
];

export const STACK_LAYOUT = deepFreeze({
  /** The app-compose runner (dstack `runner`). */
  runner: "docker-compose",
  /**
   * S8/S8a/S54: the host-injected encrypted env names, in the order app-compose.mjs renders them: the bridge seed,
   * Gray's registry credential, which only the measured pre-launch reads, and the relay's identity, which pre-launch
   * measures before it is used. The relay's registry login uses the pull token, never env. relay-outbound-only §3.9:
   * no EAB (gray-acme is self-signed here) and no TLS name.
   */
  allowedEnvs: ["LANE_BRIDGE_KEY_SEED", "DSTACK_DOCKER_REGISTRY", "DSTACK_DOCKER_USERNAME", "DSTACK_DOCKER_PASSWORD", ...IDENTITY_ENVS],
  /** S8a: the registry credential's names, which no service may mention. */
  registryEnvs: ["DSTACK_DOCKER_REGISTRY", "DSTACK_DOCKER_USERNAME", "DSTACK_DOCKER_PASSWORD"],
  /** S4/S8: lane's own LANE_BRIDGE_KEY_SEED, exactly this expression. */
  seed: { name: "LANE_BRIDGE_KEY_SEED", expression: "${LANE_BRIDGE_KEY_SEED:-}" },
  /** S54: the identity names of the encrypted env. */
  identityEnvs: IDENTITY_ENVS,
  /**
   * S4/S8/S54: every interpolation the compose may hold, as `services.<name>.environment.<NAME>` → its one
   * expression: the seed and the relay id lane reads.
   */
  interpolations: {
    "services.lane.environment.LANE_BRIDGE_KEY_SEED": "${LANE_BRIDGE_KEY_SEED:-}",
    "services.lane.environment.LANE_STACK_RELAY_ID": RELAY_ID_EXPRESSION,
  },
  /**
   * D47/D94/S54: names no service may set (the rendered config's location, the receipt key id, the keyset subject,
   * and the bridge key id, which the entrypoint derives from the app id as it derives the subject). D133: nor the
   * entrypoint's certificate seams (LANE_ACME, LANE_TLS_CERT, LANE_TLS_KEY: the lane always serves the pair the
   * image's gray-acme wrote for this boot), gray-acme's pre-D133 ACME_CERT_DIR, or its challenge address, which
   * the entrypoint sets to lane's LISTEN_ADDRESS.
   */
  forbiddenEnvironment: [
    "LANE_RENDERED", "LANE_TEMPLATE", "LANE_RECEIPT_KEY_ID", "KEYSET_SUBJECT", "LANE_KEY_ID",
    "LANE_ACME", "LANE_TLS_CERT", "LANE_TLS_KEY", "ACME_CERT_DIR", "ACME_TLS_ALPN_ADDRESS",
    // relay-outbound-only §3.9: a stack VM has no public name and no ACME (gray-acme refuses each of these in its
    // self-signed mode; the entrypoint refuses TLS_DOMAIN).
    "TLS_DOMAIN", "ACME_DIRECTORY_URLS", "ACME_DIRECTORY_URL", "ACME_STATE_DIR", "ACME_EMAIL", "ACME_EAB_KID", "ACME_EAB_HMAC_KEY",
    // docs/design/entry-replicas.md ER5: the entrypoint gives gray-acme a replica's name and its dns-01 socket itself;
    // ACME_DNS01_RESOLVERS is the simulator's DNS server, never a release's (app-compose.mjs FORBIDDEN_ENV_NAMES).
    "TLS_REPLICA_DOMAIN", "ACME_DNS01_SOCKET", "ACME_DNS01_RESOLVERS",
  ],
  /** The compose project name app-compose.mjs's layouts use. */
  composeName: "gray-lane",
  /** S2: the stack's services (D133 merged the one-shot acme into lane; relay-outbound-only §3.8 adds peerlink). */
  services: ["lane", "egress", "peerlink", "isolation-check", "relay"],
  /** S50: the relay's image slot. */
  relaySlot: RELAY_SLOT,
  /** The guest agent's socket: bind-mounted only on `lane`. */
  dstackSocket: DSTACK_SOCKET,
  /**
   * P2e: the relay vault's directory, bind-mounted read-write on `lane` at the same path exactly when lane sets
   * `kmsUrlName` (an app on an on-chain KMS, which keeps a KMS lease); lane's mounts are then `laneVaultVolumes`.
   */
  vaultPath: VAULT_PATH,
  kmsUrlName: KMS_URL_NAME,
  laneVaultVolumes: [`${DSTACK_SOCKET}:${DSTACK_SOCKET}`, `${VAULT_PATH}:${VAULT_PATH}`, `${EGRESS_VOLUME}:${EGRESS_MOUNT}`, `${PEERLINK_VOLUME}:${PEERLINK_MOUNT}`],

  /** S3: the top-level networks, exactly. Only `front` routes out; the relay bridges' names are fixed. */
  networks: {
    front: { driver: "bridge", ipam: { config: [{ subnet: FRONT_SUBNET }] } },
    relay_in: {
      driver: "bridge",
      internal: true,
      driver_opts: { "com.docker.network.bridge.name": "gr-relay-in" },
      ipam: { config: [{ subnet: RELAY_IN_SUBNET }] },
    },
    relay_out: {
      driver: "bridge",
      internal: true,
      driver_opts: { "com.docker.network.bridge.name": "gr-relay-out" },
      ipam: { config: [{ subnet: RELAY_OUT_SUBNET }] },
    },
  },
  /** D63/S2b: the top-level volumes, exactly: the egress socket's plain volume. */
  volumes: { [EGRESS_VOLUME]: {}, [PEERLINK_VOLUME]: {}, [SIGN_IN_KEY_VOLUME]: {}, [SIGN_IN_CA_VOLUME]: {} },

  /**
   * S2–S5: the keys each service may carry (app-compose.mjs `STACK_SERVICE_KEYS`). The relay has no
   * entrypoint/command override and no port; its one volume is the read-only trust bundle (D1).
   */
  serviceKeys: {
    lane: [
      "image", "restart", "user", "group_add", "networks", "environment", "volumes",
      "read_only", "tmpfs", "cap_drop", "security_opt", "ulimits", "oom_score_adj", "logging",
    ],
    peerlink: [
      "image", "restart", "entrypoint", "command", "user", "group_add", "networks", "volumes",
      "read_only", "cap_drop", "security_opt", "ulimits", "oom_score_adj", "logging",
    ],
    egress: [
      "image", "restart", "entrypoint", "command", "user", "group_add", "networks", "volumes",
      "read_only", "tmpfs", "cap_drop", "security_opt", "ulimits", "oom_score_adj", "logging", "healthcheck",
    ],
    "isolation-check": [
      "image", "restart", "depends_on", "entrypoint", "command", "user", "networks",
      "read_only", "cap_drop", "security_opt", "ulimits", "oom_score_adj", "logging",
    ],
    relay: [
      "image", "pull_policy", "restart", "depends_on", "user", "environment", "networks", "read_only", "tmpfs", "volumes",
      "cap_drop", "security_opt", "ulimits", "mem_limit", "memswap_limit", "pids_limit", "cpus", "oom_score_adj", "logging",
    ],
  },
  /** The published ports, per service: none (relay-outbound-only O1, §3.8). */
  ports: { lane: [], egress: [], peerlink: [], "isolation-check": [], relay: [] },
  /**
   * S2–S5, S2a, S2b, S3, §9 B: the exact value of every fixed setting, as compose reads it (app-compose.mjs
   * `STACK_FIXED`): users, groups, networks and addresses, mounts, tmpfs, start order, entrypoints and
   * commands, limits, OOM priorities and logging.
   */
  fixed: {
    lane: {
      restart: "unless-stopped",
      user: LANE_USER,
      group_add: [SOCKET_GROUP, PEERLINK_GROUP],
      networks: { front: { ipv4_address: LANE_FRONT_ADDRESS }, relay_in: { ipv4_address: LANE_ADDRESS } },
      volumes: [`${DSTACK_SOCKET}:${DSTACK_SOCKET}`, `${EGRESS_VOLUME}:${EGRESS_MOUNT}`, `${PEERLINK_VOLUME}:${PEERLINK_MOUNT}`],
      tmpfs: ["/tmp", "/run/lane:mode=0700,uid=10001,gid=10001"],
      oom_score_adj: GRAY_OOM_SCORE_ADJ,
      logging: GRAY_LOGGING,
    },
    egress: {
      restart: "unless-stopped",
      entrypoint: ["/usr/local/bin/gray-egress"],
      // S17: egress's command is one of `bodyProfiles` (its sizes go with lane's body literals), so it is not here.
      user: "10002:10002",
      group_add: [SOCKET_GROUP],
      networks: { front: { ipv4_address: EGRESS_FRONT_ADDRESS }, relay_out: { ipv4_address: EGRESS_ADDRESS } },
      volumes: [`${EGRESS_VOLUME}:${EGRESS_MOUNT}`, `${SIGN_IN_KEY_VOLUME}:${SIGN_IN_KEY_MOUNT}`, `${SIGN_IN_CA_VOLUME}:${SIGN_IN_CA_MOUNT}`],
      tmpfs: ["/tmp"],
      oom_score_adj: GRAY_OOM_SCORE_ADJ,
      logging: GRAY_LOGGING,
      // D1: healthy once the relay's trust bundle is written.
      healthcheck: { test: ["CMD", "/usr/local/bin/gray-egress", "-check-file", SIGN_IN_BUNDLE], interval: "2s", timeout: "5s", retries: 60 },
    },
    peerlink: {
      restart: "unless-stopped",
      entrypoint: ["/usr/local/bin/gray-peerlink"],
      // relay-outbound-only §3.8: the VM role, its socket on the volume lane shares, every stream piped to lane's 443.
      command: ["-role", "vm", "-socket", PEERLINK_SOCKET, "-lane", `${LANE_FRONT_ADDRESS}:443`],
      user: "10005:10005",
      group_add: [PEERLINK_GROUP],
      networks: { front: { ipv4_address: PEERLINK_FRONT_ADDRESS } },
      volumes: [`${PEERLINK_VOLUME}:${PEERLINK_MOUNT}`],
      oom_score_adj: GRAY_OOM_SCORE_ADJ,
      logging: GRAY_LOGGING,
    },
    "isolation-check": {
      restart: "no",
      depends_on: { lane: { condition: "service_started" }, egress: { condition: "service_started" }, peerlink: { condition: "service_started" } },
      entrypoint: ["/usr/local/bin/gray-isolation-check"],
      // D133: the wait includes lane's certificate order; 10 minutes is the check's maximum. relay-outbound-only
      // §3.8: no port of front's hosts (its bridge, lane, egress, peerlink) answers the relay's position.
      command: [
        "-allow", `${LANE_ADDRESS}:${LANE_CONFIG_PORT},${EGRESS_ADDRESS}:${EGRESS_RELAY_PORT}`,
        "-deny", `${FRONT_GATEWAY_ADDRESS},${LANE_FRONT_ADDRESS},${EGRESS_FRONT_ADDRESS},${PEERLINK_FRONT_ADDRESS}`,
        "-wait", "10m",
      ],
      user: "10004:10004",
      networks: { relay_in: { ipv4_address: CHECK_IN_ADDRESS }, relay_out: { ipv4_address: CHECK_OUT_ADDRESS } },
      oom_score_adj: GRAY_OOM_SCORE_ADJ,
      logging: GRAY_LOGGING,
    },
    relay: {
      // S50: the slot pre-launch fills, never pulled.
      image: RELAY_SLOT,
      pull_policy: "never",
      restart: "unless-stopped",
      depends_on: { "isolation-check": { condition: "service_completed_successfully" }, egress: { condition: "service_healthy" } },
      user: "10003:10003",
      environment: RELAY_ENVIRONMENT,
      networks: { relay_in: { ipv4_address: RELAY_IN_ADDRESS }, relay_out: { ipv4_address: RELAY_OUT_ADDRESS } },
      // S5/S21a: sized, and owned by the relay's uid whatever the image holds at those paths.
      tmpfs: ["/tmp:size=256m,uid=10003,gid=10003,mode=1777", "/data:size=512m,uid=10003,gid=10003,mode=0700"],
      // D1: the trust bundle, read-only; a file, no network path (the isolation check is unchanged).
      volumes: [`${SIGN_IN_CA_VOLUME}:${RELAY_SIGN_IN_CA_MOUNT}:ro`],
      mem_limit: "1536m",
      memswap_limit: "1536m",
      pids_limit: 512,
      cpus: 1.5,
      oom_score_adj: 500,
      logging: { driver: "none" },
    },
  },
  /**
   * The request body profiles (`STACK_BODY_PROFILES`): egress's command and lane's body literals, one profile per
   * compose. `bodyEnvironment` names every lane body literal a profile may set; lane sets exactly its profile's.
   */
  bodyProfiles: STACK_BODY_PROFILES,
  bodyEnvironment: ["BODY_PARSE_MAX_BYTES", "BODY_RAW_MAX_BYTES"],
  /** S3: lane's listener is its front address (peerlink's streams' target), never `*:443`. */
  laneListenAddress: `${LANE_FRONT_ADDRESS}:443`,
  /**
   * S23/S28: lane's relay-stack literals (app-compose.mjs `STACK_LANE_ENVIRONMENT`): the relay config
   * listener on lane's relay_in address only, and the relay container the entry calls.
   */
  laneStackEnvironment: {
    LANE_STACK_CONFIG_LISTEN: `${LANE_ADDRESS}:${LANE_CONFIG_PORT}`,
    LANE_STACK_RELAY_ADDRESS: `${RELAY_IN_ADDRESS}:${RELAY_PORT}`,
    // relay-outbound-only §3.2: the lane's PEERLINK binding.
    PEERLINK_SOCKET,
  },
  /**
   * relay-outbound-only §3.2: the entries the VM dials until the bridge's `stack.entries` names them, the environment's
   * entry name (app-compose.mjs --peer-entries): one or more lower-case DNS names, comma-separated.
   */
  lanePeerEntriesName: "LANE_PEER_ENTRIES",
  /**
   * D133, relay-outbound-only §3.9: lane's gray-acme in its self-signed mode, writing this boot's key and certificate to
   * ACME_KEY_DIR on lane's /run/lane tmpfs (which nothing is mounted over), exactly. A key on a persistent directory
   * could be copied out by another compose of the same app and used outside the VM with the attested SPKI.
   */
  laneAcmeEnvironment: { ACME_KEY_DIR: "/run/lane/tls", ACME_SELF_SIGNED: "1" },
  /** S28/S54: lane's relay id, the identity's (`interpolations`): the entry serves only that relay. */
  laneRelayIdName: "LANE_STACK_RELAY_ID",
  /**
   * Routing PR 9 (docs/confidential-lane-stack-routing.md sections 4.3, 4.6): the environment's release-list public keys,
   * lane literals (app-compose.mjs `RELEASE_KEY_ENVS`). With both, the stack VM is in backend mode: it serves an entry
   * whose hello verified against the default list these keys sign. A compose without them (a release before PR 9) runs
   * no backend mode; one that names them names both, 64 lower-case hex, two different keys.
   */
  releaseKeyEnvs: ["LANE_RELEASE_PUBLIC_KEY", "LANE_RELEASE_FRESHNESS_PUBLIC_KEY"],
  /**
   * Routing PR 9: an entry's settings (app-compose.mjs `PEERS_ENV` and `PEER_TUNABLES`), which no stack service sets: a
   * relay stack VM is never an entry (section 4.6), so its lane never routes to other relays' VMs.
   * docs/design/entry-replicas.md ER2: nor an entry replica's (app-compose.mjs `REPLICA_PATTERN_ENV` and `REPLICA_ENV`):
   * the replicas' name pattern and a replica's index name an entry, and a stack VM has no public name.
   * docs/design/one-address.md: nor the API Worker's origin and forward key (app-compose.mjs `API_FORWARD_ENVS`): only
   * the entry forwards to and from the API Worker. Nor the entry's large-body slots and
   * pools of held JSON (app-compose.mjs `ENTRY_WIDE_BODIES`), sized for the entry's machine: a stack VM keeps its own.
   */
  entryEnvironment: [
    "LANE_PEERS", "LANE_TUNNEL_TICKET_PUBLIC_KEY", "LANE_PRIVATE_POOLS", "ROUTING_CONGESTION_MODE", "LANE_VIDEO_V25_WIRE", "LANE_LARGE_BODY_MAX_CONCURRENT", "LANE_JSON_HELD_MAX_BYTES", "LANE_JSON_PARSED_HELD_MAX_BYTES", "LANE_FIDES_UPSTREAMS", "LANE_ENTRY_SETS", "LANE_REPLICA_OFFSET", "LANE_REPLICA_STRIDE", "PEER_PROBE_MS", "PEER_DOWN_MS", "PEER_DOWN_MAX_MS", "PEER_RECHECK_MS", "PEER_RENEW_MS", "PEER_CALL_MS", "PEER_FOLLOW_UP_MS",
    "TLS_REPLICA_DOMAIN_PATTERN", "LANE_REPLICA",
    "TLS_EXTRA_DOMAINS", "TLS_EXTRA_REPLICA_DOMAIN_PATTERNS",
    "API_ORIGIN", "LANE_API_FORWARD_PUBLIC_KEY",
  ],
  /** S4: the relay's environment (also in `fixed.relay`). */
  relay: { environment: RELAY_ENVIRONMENT },

  /** D58: every service's hardening, exactly. */
  hardening: {
    keys: HARDENING_KEYS,
    capDrop: ["ALL"],
    securityOpt: ["no-new-privileges:true"],
    ulimitsCore: 0,
  },

  /**
   * The app-compose members besides `docker_compose_file`, `pre_launch_script`, `allowed_envs` and the
   * Phala form's `key_provider_id`, exactly as app-compose.mjs renders them: `common` in both forms, then
   * the dstack form's (`--target dstack`) or the Phala-normalized form's (`--target phala`, D100/D101).
   */
  appCompose: {
    common: {
      manifest_version: "3",
      name: "gray-lane",
      runner: "docker-compose",
      public_logs: false,
      public_sysinfo: false,
      public_tcbinfo: true,
      kms_enabled: true,
      key_provider: "kms",
      // relay-outbound-only O1: off dstack's gateway; the VM accepts no inbound connection.
      gateway_enabled: false,
      local_key_provider_enabled: false,
      no_instance_id: false,
      secure_time: true,
    },
    dstack: {
      storage_discard: false,
      port_policy: { restrict_mode: true, ports: [] },
      requirements: { platforms: ["dstack-tdx"] },
    },
    phala: {
      // D101: tproxy is dstack's older name for the gateway, so a gateway-off app carries neither (app-compose.mjs).
      features: ["kms"],
      init_script: [],
      port_policy: { restrict_mode: true, ports: [] },
      storage_fs: "zfs",
      tproxy_enabled: false,
    },
  },
} as const);

export type StackLayout = typeof STACK_LAYOUT;

/**
 * YAML 1.2 Core Schema tags only (U-103): refuses `!!set` (which `yaml` decodes to a JS Set), `!!omap`,
 * `!!pairs`, `!!merge`, `!!binary`, `!!timestamp`, etc. Single source of truth shared by
 * `@gray/lane-compose` (`yaml.ts`) and `deploy/tee/app-compose.mjs`.
 */
export const YAML_CORE_SCHEMA_TAGS = Object.freeze([
  "tag:yaml.org,2002:null",
  "tag:yaml.org,2002:bool",
  "tag:yaml.org,2002:int",
  "tag:yaml.org,2002:float",
  "tag:yaml.org,2002:str",
  "tag:yaml.org,2002:seq",
  "tag:yaml.org,2002:map",
] as const);

/**
 * P2c-2: the problem with lane's `kmsUrlName` value, or null. It is https://<host>[:port][/path] without credentials,
 * query or fragment (the form deploy/tee/bin/kms-lease.mjs dials), never a reserved .invalid host. app-compose.mjs's
 * `--kms-url` and its stack gate use this function too.
 */
export function kmsUrlProblem(text: string): string | null {
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    return "is not a URL";
  }
  if (url.protocol !== "https:" || url.hostname === "" || url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") {
    return "is not https://<host>[:port][/path] without credentials, query or fragment";
  }
  if (url.hostname.endsWith(".invalid")) return "names a reserved .invalid host";
  return null;
}
