import { emitStructuredLog } from "@gray/config/wide-log";
import { BilledPrefixStore } from "../inference/billed-prefix.ts";
import {
  ed25519Sign,
  lowerHexBytes,
  perBootReceiptKey,
  sealKeyset,
  type KeyedPublicKey,
  type ReceiptKeyProvider,
  type SealedKeyset,
  type SignedReceipt,
  type WorkloadKeyset,
} from "@gray/attest";
import {
  bytesToHex,
  generateRelayIntakeKey,
  intakeKeyEntry,
  randomBytes,
  RelayCredentialStore,
  SchedulerClient,
  type RelayIntakeKey,
  type RelayKeyRegistry,
} from "@gray/relay-connector";
import { parsePlain } from "@gray/json";
import { SingleFlight } from "./single-flight.ts";
import { ACME_NAMES_MAX } from "@gray/lane-wire";
import { refusal, utf8Length, type Refusal, type RelayTemplate } from "@gray/lane";
import {
  DEFAULT_POLICY_MAX_HIGH_WATER_ENTRIES,
  createPolicyStore,
  policyRunFuel,
  runPolicy,
  type PolicyFloorRefusalCode,
  type PolicyRecord,
  type PolicyStore,
  type PolicyStoreOptions,
  type RelayPolicyBundle,
  type StoreRefusalCode,
} from "@gray/relay-policy";
import type { Snapshot } from "@gray/snapshot";
import { LaneDebtMode } from "./remote/debt-mode.ts";
import { appendReserveTokens, laneSafeLog } from "./hooks.ts";
import { BridgeAdmitReads } from "./remote/account.ts";
import { remoteSchedulerFetch } from "./remote/scheduler.ts";
import { laneRelaysOf, stackRelayOf } from "./remote/snapshot.ts";
import type { StackRelayConfigProvider } from "./stack-config.ts";
import { gatedStackConfig, gatedStackCredentials, KmsLeaseGate } from "./kms-lease.ts";
import { StackConfigClient } from "./remote/stack.ts";
import { fetchLaneDiskWithTimeout, guestGetKey, LANE_DISK_TIMEOUT_MS, LaneVault, VAULT_PREV_DISK_URL, VAULT_RETRY_FIRST_MS, VAULT_RETRY_MAX_MS, vaultDiskClient, vaultKeys } from "./vault.ts";
import { AFFINITY_KEY_PATH, affinityKeyFromMaterial } from "./affinity.ts";
import { CACHE_SCOPE_KEY_PATH, cacheScopeKeyFromMaterial } from "./cache-scope.ts";
import { CONTINUATION_KEY_PATH, continuationKeyFromMaterial } from "./responses-continuation.ts";
import { persistingReceiptStore, type PersistingReceiptStore } from "./receipt-persist.ts";
import { RECEIPTS_KEY_PATH, receiptSealKeysFromMaterial, type ReceiptSealKeys } from "./receipt-seal.ts";
import { LANE_ROLE_TTL_MS, LaneInstanceRole } from "./instance-role.ts";
import { keepRequestAlive } from "./background.ts";
import { bootDiskClient, LaneBootBox } from "./boot-intake.ts";
import { LanePairCopy, pairDiskClient } from "./pair-copy.ts";
import { laneStackService, type LaneStackOptions, type StackConfigService } from "./stack-service.ts";
import { BridgeLiveness, ContinuationCounterTracker, DispatchNoAttemptTracker, EntryRefusalTracker, VideoReadRefusals } from "./observability.ts";
import { PolicyStepAdmission, type PolicyAdmissionLimits } from "./policy-admission.ts";
import {
  LANE_BODY_RAW_MAX_BYTES,
  parseObservedRelayMaxBodyBytes,
  type StoredPeerAttempt,
} from "./peer-model.ts";
import { stackAdvertisedMaxBodyBytes } from "./body-limits.ts";
import type { LanePolicyRecord, LanePolicySource, LaneReceiptStore, LaneRelay, LaneRelayRegistry, LaneScheduler, LaneState, LaneTiming, StoredReceipt } from "./types.ts";

/**
 * The lane's process state (design v2 section C.2-C.3, m4): what is created once at boot and shared
 * by every request, as against `laneGatewayDeps`'s per-request members.
 *
 * One of each per process:
 *
 * - a per-boot Ed25519 key, generated in memory, used for **both** receipt signatures (§C.3) and
 *   the relay schedulers' signed calls (the connector takes a `{sign}` wrapper, so the seed never
 *   leaves `@gray/attest`'s provider);
 * - a per-boot X25519 intake key, generated in memory and published in the keyset's
 *   `e2ee_public_keys` (`intakeKeyEntry`), so a relay can seal its credentials to this boot (M10);
 * - the keyset and its digest: the attestation report binds it, and every receipt names the same
 *   one (§3.1);
 * - the receipt store (in memory, TTL, owner = the SHA-256 of the key that made the request);
 * - the relay credential store, which needs the intake key and the keyset digest;
 * - the policy store (`@gray/relay-policy`, wasmi);
 * - one `SchedulerClient` per relay, from the relay registry;
 * - the relay registry itself (§B), from the snapshot's lane routes.
 *
 * **The interpreter** is installed by whichever module imported it: the lane entry imports
 * `@gray/relay-policy/workerd` once (`policy-interpreter.ts`), and the Node tests call the same
 * installer, so one path serves both runtimes. Workerd refuses to compile wasm from bytes at run
 * time; the CompiledWasm rule of `wrangler.lane.jsonc` is what makes the import a module.
 */

/** The keyset's `not_after`: the year 2100, a bound a deployment can publish without a clock. */
export const DEFAULT_KEYSET_NOT_AFTER = 4_102_444_800n;

/** What a boot needs, from the configuration and the snapshot. */
export interface LaneStateOptions {
  /** The bridge base URL the remote clients call. */
  readonly bridgeUrl: string;
  /** The lane signing key id, as the bridge's configuration lists it. */
  readonly laneKeyId: string;
  /**
   * The per-boot Ed25519 key id, as the keyset lists it. Optional (D11): when absent, `createLaneState`
   * generates a random id, like the intake key's, so two boots are not linkable by the key id alone.
   */
  readonly receiptKeyId?: string;
  /**
   * The provisioned lane bridge key seed (D17, `LANE_BRIDGE_KEY_SEED`): the key the bridge knows before
   * the boot and verifies every signed call with. Absent only in `local`, where the per-boot receipt
   * signer signs bridge calls instead (a test bridge learns it from the report).
   */
  readonly bridgeKeySeed?: Uint8Array;
  /** The intake key id; a random one by default (`generateRelayIntakeKey`). */
  readonly intakeKeyId?: string;
  /** The keyset's `subject`; null by default. */
  readonly keysetSubject?: string | null;
  /** The keyset's `not_after` (Unix seconds); `DEFAULT_KEYSET_NOT_AFTER` by default. */
  readonly keysetNotAfter?: bigint;
  /**
   * The TLS SPKI entry of the CVM's certificate: required, because the keyset binds the TLS identity
   * the client shakes hands with and this lane serves no plaintext path (VERIFY-lane-m0 VG-07).
   * `replicaDomain` is an entry replica's own name beside the shared `domain` (docs/design/entry-replicas.md
   * ER2); absent for a single entry.
   */
  readonly tls: LaneTlsEntry;
  /**
   * The relay registry's starting content: empty by default, because the first snapshot a boot reads
   * fills it (`MutableRelayRegistry.refresh`, design v2 section B).
   */
  readonly relays?: readonly LaneRelay[];
  /**
   * The cap of the policy step's budget (§C.5, M14; F2 D128): `LANE_POLICY_STEP_MS`, or what the boot
   * raised it to (F2 D130, `calibration.ts`).
   */
  readonly policyStepMs: number;
  /** `LANE_POLICY_FUEL_PER_MS` (F2 D128), or the boot's calibration where slower (D128'): the sandbox's fuel throughput, for the step's budget. */
  readonly policyFuelPerMs: number;
  /** `LANE_POLICY_OVERHEAD_MS` (F2 D128), or the boot's calibration where larger (D128'): the fixed cost around a module's run, for the step's budget. */
  readonly policyOverheadMs: number;
  /** `LANE_BODY_MAX_BYTES` (Tier A + Tier B raw body ceiling, up to 32 MiB). */
  readonly bodyMaxBytes: number;
  /** The isolate's pool of held JSON bodies, and of their parsed size: the entry's `LANE_JSON_HELD_MAX_BYTES` and `LANE_JSON_PARSED_HELD_MAX_BYTES` (`laneJsonPoolBounds` has the defaults). */
  readonly jsonBodyHeldMaxBytes?: number;
  readonly jsonParsedHeldMaxBytes?: number;
  /** Concurrent >4 MiB large-body slots: the entry's `LANE_LARGE_BODY_MAX_CONCURRENT`, unset on a stack VM (8) and in a compose without it (4). */
  readonly largeBodyMaxConcurrent?: number;
  /** Optional known egress `-max-body-bytes` ceiling on this VM (null when unknown). */
  readonly egressMaxBodyBytes?: number | null;
  /**
   * `LANE_SCHEDULER_PICK_MS` (D109'): every relay scheduler client's `pickTimeoutMs`, and so the most
   * a pick's `scheduler.forward` carries as `budget_ms` (what is left of it when the transport sends,
   * D122' c'). The connector's own default when absent.
   */
  readonly schedulerPickMs?: number;
  /** The receipt store's TTL in milliseconds. */
  readonly receiptTtlMs?: number;
  /** The receipt store's entry cap. */
  readonly receiptMaxEntries?: number;
  /** The clock, `Date.now` by default. */
  readonly now?: () => number;
  /** How long a relay that left the snapshot is held before it is cleared: LANE_RELAY_ABSENCE_MS by default. */
  readonly relayAbsenceMs?: number;
  /**
   * The `fetch` the bridge calls use (the lane's `LANE_BRIDGE` binding in `entry.ts`); the platform's
   * `fetch` by default, which is a local test. Scheduler calls do not use it directly: they wrap a
   * scheduler request into `scheduler.forward` and travel through it (`remote/scheduler.ts`, G5).
   */
  readonly fetch?: (input: string, init: RequestInit) => Promise<Response>;
  /**
   * The relay-stack layout (S28, §8): this boot serves one relay's config to the relay's container and
   * pushes its account table to egress. Absent in the default layout.
   */
  readonly stack?: LaneStackOptions;
  /**
   * P2c-2 (docs/design/relay-no-always-on-host.md H9): the deployment keeps a KMS lease (LANE_KMS_LEASE), so the relay's
   * accounts are served only while it serves (`kms-lease.ts`).
   */
  readonly kmsLease?: boolean;
  /**
   * P2e (docs/design/relay-no-always-on-host.md §3.1, 13.11): the relay's vault, for a stack boot with a KMS lease whose
   * supervisor serves the vault's disk (LANE_VAULT_DISK). The store is then lease-gated, its accounts come from the vault
   * and every change is written there (`vault.ts`). Absent: memory only, as before.
   */
  readonly vault?: LaneVaultSettings;
  /**
   * ER7 (docs/design/entry-replicas.md): the guest agent the entry layout derives its affinity key from (`affinity.ts`).
   * Absent: a random key per boot (E3), as for local dev, the tests and the relay-stack layout.
   */
  readonly affinity?: LaneAffinitySettings;
  /**
   * Guest agent settings for deriving the per-app zero-retention continuation sealing key
   * (`responses-continuation.ts`). Absent: a random 32-byte key per boot (or `continuationKey` in tests).
   */
  readonly continuation?: LaneAffinitySettings;
  /** Test injection for a fixed 32-byte zero-retention continuation sealing key. */
  readonly continuationKey?: Uint8Array;
  /**
   * Guest agent settings for deriving the per-app `k_scope` cache-isolation key (`cache-scope.ts`,
   * `GetKey("gray-lane/v1/cache-scope")`). Absent: 32 random bytes per boot (or `cacheScopeKey` in tests).
   */
  readonly cacheScope?: LaneAffinitySettings;
  /** Test injection for a fixed 32-byte `k_scope` cache-isolation key. */
  readonly cacheScopeKey?: Uint8Array;
  /**
   * The guest agent the entry's receipts key comes from (`GetKey("gray-lane/v1/receipts")`, docs/design/persisted-
   * receipts.md section 2). Absent (the relay-stack layout, local dev): no key, and no receipt is persisted.
   */
  readonly receiptsKey?: LaneAffinitySettings;
  /** Optional override for policy-step admission caps (tests); defaults to `DEFAULT_POLICY_ADMISSION_LIMITS`. */
  readonly policyAdmissionLimits?: Partial<PolicyAdmissionLimits>;
}

/** ER7: the guest agent (`GUEST_AGENT`) the entry's affinity key comes from, its base URL and the bound on one call. */
export interface LaneAffinitySettings {
  readonly guest: { fetch(input: string, init?: RequestInit): Promise<Response> };
  readonly guestUrl: string;
  readonly guestTimeoutMs: number;
}

/**
 * ER7: the boot's affinity key `K_boot` (`affinity.ts`). With a guest agent it is the app's (`GetKey` of
 * `AFFINITY_KEY_PATH`, then HKDF), the same on every replica and every boot; the boot waits for one `GetKey`, bounded
 * by the guest agent's timeout as each of the vault's calls is. Without one it is 32 random bytes, as E3's.
 *
 * A `GetKey` that fails does what the vault does with its own (`LaneVault#open`): the boot is not refused, the failure
 * is one log line with its code, and the call is tried again behind later requests (`tick`) on the vault's schedule,
 * VAULT_RETRY_FIRST_MS doubling up to VAULT_RETRY_MAX_MS. Meanwhile the boot serves on a random key, which costs
 * prompt-cache hits across replicas and nothing else; once a `GetKey` answers, the key becomes the app's (one more
 * cache miss per conversation that started meanwhile). A request derives its token once (`inference.ts`
 * `laneTokenFor`), so a change between its attempts never splits it. The `GetKey` answer is zeroed after use.
 */
export class LaneAffinityKey {
  #key: Uint8Array;
  #derived = false;
  #failures = 0;
  #nextAt = 0;
  readonly #deriving = new SingleFlight<void>();
  readonly #settings: LaneAffinitySettings | null;
  readonly #now: () => number;
  readonly #log: (line: Record<string, unknown>) => void;

  private constructor(settings: LaneAffinitySettings | null, now: () => number, log: (line: Record<string, unknown>) => void) {
    this.#key = randomBytes(32);
    this.#settings = settings;
    this.#now = now;
    this.#log = log;
  }

  /** The boot's key: the app's when `settings` is given and its `GetKey` answers, a random one otherwise. */
  static async boot(options: { readonly settings: LaneAffinitySettings | null; readonly reason: string; readonly now: () => number; readonly log?: (line: Record<string, unknown>) => void }): Promise<LaneAffinityKey> {
    const holder = new LaneAffinityKey(options.settings, options.now, options.log ?? ((line) => emitStructuredLog(line, { stream: "log" })));
    if (options.settings === null) holder.#log({ level: "info", event: "lane_affinity_key", source: "boot", reason: options.reason });
    else await holder.#derive();
    return holder;
  }

  /** `K_boot`, 32 bytes. Never logged. */
  get key(): Uint8Array {
    return this.#key;
  }

  /** `app` once derived from the app's KMS key, `boot` while random. */
  get source(): "app" | "boot" {
    return this.#derived ? "app" : "boot";
  }

  /** The retry behind a request: one `GetKey` when the key is still random and the retry is due. Never throws. */
  async tick(): Promise<void> {
    if (this.#derived || this.#settings === null || this.#now() < this.#nextAt) return;
    await this.#deriving.run(() => this.#derive());
  }

  async #derive(): Promise<void> {
    const settings = this.#settings as LaneAffinitySettings;
    let material: Uint8Array | null = null;
    try {
      material = await guestGetKey({ guest: settings.guest, guestUrl: settings.guestUrl, timeoutMs: settings.guestTimeoutMs }, AFFINITY_KEY_PATH);
      this.#key = await affinityKeyFromMaterial(material);
      this.#derived = true;
      this.#log({ level: "info", event: "lane_affinity_key", source: "app", failures: this.#failures });
    } catch (error) {
      this.#failures += 1;
      const wait = Math.min(VAULT_RETRY_FIRST_MS * 2 ** Math.min(this.#failures - 1, 10), VAULT_RETRY_MAX_MS);
      this.#nextAt = this.#now() + wait;
      const code = error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : error instanceof Error ? error.name : "error";
      this.#log({ level: "warn", event: "lane_affinity_key_failed", source: "boot", code, failures: this.#failures, retry_ms: wait });
    } finally {
      material?.fill(0);
    }
  }
}

/**
 * Per-app AES-256-GCM sealing key for zero-retention Responses continuation state (`responses-continuation.ts`),
 * mirroring `LaneAffinityKey`: derives from `GetKey("gray-lane/v1/responses-continuation")` via HKDF-SHA256 when a
 * guest agent is present, retries on the vault schedule if boot-time `GetKey` fails, and falls back to 32 random
 * bytes per boot (or a fixed test key) otherwise.
 */
export class LaneContinuationKey {
  #key: Uint8Array;
  #derived = false;
  #failures = 0;
  #nextAt = 0;
  readonly #deriving = new SingleFlight<void>();
  readonly #settings: LaneAffinitySettings | null;
  readonly #now: () => number;
  readonly #log: (line: Record<string, unknown>) => void;

  private constructor(
    initialKey: Uint8Array,
    settings: LaneAffinitySettings | null,
    now: () => number,
    log: (line: Record<string, unknown>) => void,
    derived = false,
  ) {
    this.#key = initialKey;
    this.#settings = settings;
    this.#now = now;
    this.#log = log;
    this.#derived = derived;
  }

  /** Boot-time key derivation: fixed test key, app-derived key via guest agent, or 32 random bytes per boot. */
  static async boot(options: {
    readonly settings: LaneAffinitySettings | null;
    readonly fixedKey?: Uint8Array;
    readonly reason: string;
    readonly now: () => number;
    readonly log?: (line: Record<string, unknown>) => void;
  }): Promise<LaneContinuationKey> {
    const log = options.log ?? ((line) => emitStructuredLog(line, { stream: "log" }));
    if (options.fixedKey !== undefined) {
      if (options.fixedKey.length !== 32) throw new Error("the continuation sealing key is 32 bytes");
      return new LaneContinuationKey(options.fixedKey.slice(), null, options.now, log, true);
    }
    const holder = new LaneContinuationKey(randomBytes(32), options.settings, options.now, log);
    if (options.settings === null) holder.#log({ level: "info", event: "lane_continuation_key", source: "boot", reason: options.reason });
    else await holder.#derive();
    return holder;
  }

  /** The 32-byte AES-256-GCM sealing key. Never logged. */
  get key(): Uint8Array {
    return this.#key;
  }

  /** `app` once derived from the app's KMS key (or fixed in a test), `boot` while random. */
  get source(): "app" | "boot" {
    return this.#derived ? "app" : "boot";
  }

  /** Retries `GetKey` behind requests when the boot fell back to a random key and the retry backoff has elapsed. */
  async tick(): Promise<void> {
    if (this.#derived || this.#settings === null || this.#now() < this.#nextAt) return;
    await this.#deriving.run(() => this.#derive());
  }

  async #derive(): Promise<void> {
    const settings = this.#settings as LaneAffinitySettings;
    let material: Uint8Array | null = null;
    try {
      material = await guestGetKey({ guest: settings.guest, guestUrl: settings.guestUrl, timeoutMs: settings.guestTimeoutMs }, CONTINUATION_KEY_PATH);
      this.#key = await continuationKeyFromMaterial(material);
      this.#derived = true;
      this.#log({ level: "info", event: "lane_continuation_key", source: "app", failures: this.#failures });
    } catch (error) {
      this.#failures += 1;
      const wait = Math.min(VAULT_RETRY_FIRST_MS * 2 ** Math.min(this.#failures - 1, 10), VAULT_RETRY_MAX_MS);
      this.#nextAt = this.#now() + wait;
      const code = error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : error instanceof Error ? error.name : "error";
      this.#log({ level: "warn", event: "lane_continuation_key_failed", source: "boot", code, failures: this.#failures, retry_ms: wait });
    } finally {
      material?.fill(0);
    }
  }
}

/**
 * Per-app 32-byte `k_scope` secret key for `X-Gray-Cache-Scope` prompt/KV cache isolation on
 * attested external upstreams (`cache-scope.ts`), mirroring `LaneContinuationKey`: derives from
 * dstack `GetKey("gray-lane/v1/cache-scope")` via HKDF-SHA256 when a guest agent is present
 * (`app_id` + `path` scoped, stable across entry image releases, reboots, and replicas), retries
 * on the vault schedule if boot-time `GetKey` fails, and falls back to 32 CSPRNG bytes per boot
 * (or a fixed test key) otherwise. Raw `GetKey` material is zeroed immediately after HKDF.
 */
export class LaneCacheScopeKey {
  #key: Uint8Array;
  #derived = false;
  #failures = 0;
  #nextAt = 0;
  readonly #deriving = new SingleFlight<void>();
  readonly #settings: LaneAffinitySettings | null;
  readonly #now: () => number;
  readonly #log: (line: Record<string, unknown>) => void;

  private constructor(
    initialKey: Uint8Array,
    settings: LaneAffinitySettings | null,
    now: () => number,
    log: (line: Record<string, unknown>) => void,
    derived = false,
  ) {
    this.#key = initialKey;
    this.#settings = settings;
    this.#now = now;
    this.#log = log;
    this.#derived = derived;
  }

  /** Boot-time key derivation: fixed test key, app-derived key via guest agent, or 32 random bytes per boot. */
  static async boot(options: {
    readonly settings: LaneAffinitySettings | null;
    readonly fixedKey?: Uint8Array;
    readonly reason: string;
    readonly now: () => number;
    readonly log?: (line: Record<string, unknown>) => void;
  }): Promise<LaneCacheScopeKey> {
    const log = options.log ?? ((line) => emitStructuredLog(laneSafeLog(line), { stream: "log" }));
    if (options.fixedKey !== undefined) {
      if (options.fixedKey.length !== 32) throw new Error("the cache-scope key is 32 bytes");
      return new LaneCacheScopeKey(options.fixedKey.slice(), null, options.now, log, true);
    }
    const holder = new LaneCacheScopeKey(randomBytes(32), options.settings, options.now, log);
    if (options.settings === null) holder.#log({ level: "info", event: "lane_cache_scope_key", source: "boot", reason: options.reason });
    else await holder.#derive();
    return holder;
  }

  /** The 32-byte `k_scope` secret key. Never logged. */
  get key(): Uint8Array {
    return this.#key;
  }

  /** `app` once derived from the app's KMS key (or fixed in a test), `boot` while ephemeral random. */
  get source(): "app" | "boot" {
    return this.#derived ? "app" : "boot";
  }

  /** Retries `GetKey` behind requests when the boot fell back to an ephemeral key and backoff elapsed. */
  async tick(): Promise<void> {
    if (this.#derived || this.#settings === null || this.#now() < this.#nextAt) return;
    await this.#deriving.run(() => this.#derive());
  }

  async #derive(): Promise<void> {
    const settings = this.#settings as LaneAffinitySettings;
    let material: Uint8Array | null = null;
    try {
      material = await guestGetKey({ guest: settings.guest, guestUrl: settings.guestUrl, timeoutMs: settings.guestTimeoutMs }, CACHE_SCOPE_KEY_PATH);
      this.#key = await cacheScopeKeyFromMaterial(material);
      this.#derived = true;
      this.#log({ level: "info", event: "lane_cache_scope_key", source: "app", attempt: this.#failures });
    } catch (error) {
      this.#failures += 1;
      const wait = Math.min(VAULT_RETRY_FIRST_MS * 2 ** Math.min(this.#failures - 1, 10), VAULT_RETRY_MAX_MS);
      this.#nextAt = this.#now() + wait;
      const code = error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : error instanceof Error ? error.name : "error";
      this.#log({ level: "warn", event: "lane_cache_scope_key_failed", source: "boot", code, attempt: this.#failures, retry_after_ms: wait });
    } finally {
      material?.fill(0);
    }
  }
}

/**
 * The entry's receipts keys (docs/design/persisted-receipts.md section 2): derived from the app's `GetKey` of
 * RECEIPTS_KEY_PATH, the same on every replica and every boot of the app. Unlike the continuation key there is no
 * random stand-in: a copy sealed under a key no later boot can derive would be lost, so while the key is not the app's
 * (no guest agent, or `GetKey` failed and is retried behind requests on the vault's schedule) `keys` is null and
 * nothing is persisted or read back. The `GetKey` answer is zeroed after use.
 */
export class LaneReceiptKey {
  #keys: ReceiptSealKeys | null = null;
  #failures = 0;
  #nextAt = 0;
  readonly #deriving = new SingleFlight<void>();
  readonly #settings: LaneAffinitySettings | null;
  readonly #now: () => number;
  readonly #log: (line: Record<string, unknown>) => void;

  private constructor(settings: LaneAffinitySettings | null, now: () => number, log: (line: Record<string, unknown>) => void) {
    this.#settings = settings;
    this.#now = now;
    this.#log = log;
  }

  static async boot(options: { readonly settings: LaneAffinitySettings | null; readonly now: () => number; readonly log?: (line: Record<string, unknown>) => void }): Promise<LaneReceiptKey> {
    const holder = new LaneReceiptKey(options.settings, options.now, options.log ?? ((line) => emitStructuredLog(line, { stream: "log" })));
    if (options.settings !== null) await holder.#derive();
    return holder;
  }

  /** The keys once derived from the app's key, else null. Never logged. */
  get keys(): ReceiptSealKeys | null {
    return this.#keys;
  }

  /** `app` once derived, `none` before (or without a guest agent). */
  get source(): "app" | "none" {
    return this.#keys === null ? "none" : "app";
  }

  /** Whether the key is still to come: a guest agent is there and its `GetKey` has not answered yet (retried). */
  get pending(): boolean {
    return this.#keys === null && this.#settings !== null;
  }

  /** Retries `GetKey` behind requests while the key is not derived and the backoff has passed. */
  async tick(): Promise<void> {
    if (this.#keys !== null || this.#settings === null || this.#now() < this.#nextAt) return;
    await this.#deriving.run(() => this.#derive());
  }

  async #derive(): Promise<void> {
    const settings = this.#settings as LaneAffinitySettings;
    let material: Uint8Array | null = null;
    try {
      material = await guestGetKey({ guest: settings.guest, guestUrl: settings.guestUrl, timeoutMs: settings.guestTimeoutMs }, RECEIPTS_KEY_PATH);
      this.#keys = await receiptSealKeysFromMaterial(material);
      this.#log({ level: "info", event: "lane_receipts_key", source: "app", kid: this.#keys.kid, failures: this.#failures });
    } catch (error) {
      this.#failures += 1;
      const wait = Math.min(VAULT_RETRY_FIRST_MS * 2 ** Math.min(this.#failures - 1, 10), VAULT_RETRY_MAX_MS);
      this.#nextAt = this.#now() + wait;
      const code = error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : error instanceof Error ? error.name : "error";
      this.#log({ level: "warn", event: "lane_receipts_key_failed", code, failures: this.#failures, retry_ms: wait });
    } finally {
      material?.fill(0);
    }
  }
}

/** What the vault needs beyond the stack's settings: the measured relay key, the app id and its two sockets. */
export interface LaneVaultSettings {
  /** LANE_STACK_RELAY_KEY: the measured relay key, 64 lower hex. */
  readonly relayKey: string;
  /** The dstack app id (KEYSET_SUBJECT's), 40 lower hex. */
  readonly appId: string;
  /** The supervisor's disk service (`LANE_VAULT_DISK`). */
  readonly disk: { fetch(input: string, init?: RequestInit): Promise<Response> };
  /** The guest agent (`GUEST_AGENT`), its base URL and the bound on one call. */
  readonly guest: { fetch(input: string, init?: RequestInit): Promise<Response> };
  readonly guestUrl: string;
  readonly guestTimeoutMs: number;
}

// The store's types are the seam's (`types.ts`), re-exported for the files that import them from here.
export type { LaneReceiptStore, StoredReceipt } from "./types.ts";

/** A default TTL: long enough to fetch a receipt after an hour-long stream ends. */
export const DEFAULT_RECEIPT_TTL_MS = 3_600_000;
/** A default cap: a busy replica's receipts for one TTL window. */
export const DEFAULT_RECEIPT_MAX_ENTRIES = 10_000;
/**
 * A default bound on the inner receipts an entry holds beside its outer ones (docs/confidential-lane-stack-routing.md
 * §4.8): 32 MiB, DEFAULT_RECEIPT_MAX_ENTRIES outer receipts of one peer attempt each at about 3 KiB, the inner receipt of
 * one attempt with no relay change (measured in lane-entry.test.ts). A relay change adds up to 8 KiB per attempt and a
 * request up to RETRY_MAX_ATTEMPTS attempts that reach a vendor (docs/relay-request-changes.md §3), so past the
 * bound an attempt keeps its digest alone and its inner receipt is fetched late from the stack VM, checked against that
 * digest.
 */
export const DEFAULT_PEER_RECEIPT_MAX_BYTES = 32 * 1024 * 1024;

/**
 * The in-memory receipt store (design v2 section C.2): TTL, and the owner is the key hash. A wrong
 * key reads as "no such receipt" (404), never as a forbidden one (ACI section 7.6), and the
 * comparison happens only after the id was found, so a probe cannot tell whether the id exists.
 */
export function createReceiptStore(
  options: { readonly ttlMs?: number; readonly maxEntries?: number; readonly peerReceiptMaxBytes?: number; readonly now?: () => number } = {},
): LaneReceiptStore {
  const ttlMs = options.ttlMs ?? DEFAULT_RECEIPT_TTL_MS;
  const maxEntries = options.maxEntries ?? DEFAULT_RECEIPT_MAX_ENTRIES;
  const maxPeerBytes = options.peerReceiptMaxBytes ?? DEFAULT_PEER_RECEIPT_MAX_BYTES;
  const now = options.now ?? (() => Date.now());
  // Insertion-ordered: the sweep from the front, the cap from the front, and `get` hashes nothing.
  const entries = new Map<string, StoredReceipt>();
  // An entry's outer receipts by the customer's request id (docs/design/relay-debug-sharing.md §3): dropped with them.
  const byRequest = new Map<string, string>();
  // Ids a response named whose receipt is not put yet (`announce`), insertion-ordered as `entries`: the owner, and when
  // the announcement lapses should the request never put or withdraw it (a process that lost the request's end).
  const announced = new Map<string, { readonly owner: string; readonly until: number }>();
  const sweepAnnounced = (at: number): void => {
    for (const [id, pending] of announced) {
      if (pending.until > at) break;
      announced.delete(id);
    }
  };
  let peerBytes = 0;
  const heldBytes = (entry: StoredReceipt): number => {
    let total = 0;
    for (const peer of entry.peers.values()) total += peer.receipt?.length ?? 0;
    return total;
  };
  const drop = (id: string): void => {
    const entry = entries.get(id);
    if (entry === undefined) return;
    peerBytes -= heldBytes(entry);
    entries.delete(id);
    if (entry.requestId !== null && byRequest.get(entry.requestId) === id) byRequest.delete(entry.requestId);
  };
  const sweep = (at: number): void => {
    for (const [id, entry] of entries) {
      if (entry.expiresAt > at) break;
      drop(id);
    }
  };
  const noPeers: ReadonlyMap<number, StoredPeerAttempt> = new Map();
  return {
    put(receipt, owner, peers = [], meta) {
      const at = now();
      sweep(at);
      drop(receipt.receiptId);
      announced.delete(receipt.receiptId);
      // Copies: the store decides which bytes it holds, and a caller's records stay as they were.
      const kept = new Map<number, StoredPeerAttempt>();
      for (const peer of peers) {
        const previous = kept.get(peer.n);
        if (previous?.receipt != null) peerBytes -= previous.receipt.length;
        const bytes = peer.receipt?.length ?? 0;
        const hold = peer.receipt !== null && peerBytes + bytes <= maxPeerBytes;
        if (hold) peerBytes += bytes;
        kept.set(peer.n, { ...peer, receipt: hold ? peer.receipt : null });
      }
      entries.set(receipt.receiptId, {
        receipt,
        owner,
        storedAt: at,
        expiresAt: at + ttlMs,
        peers: kept.size === 0 ? noPeers : kept,
        requestId: meta?.requestId ?? null,
        workspaceId: meta?.workspaceId ?? null,
        ...(meta?.privatePoolId != null ? { privatePoolId: meta.privatePoolId } : {}),
      });
      if (meta !== undefined) byRequest.set(meta.requestId, receipt.receiptId);
      while (entries.size > maxEntries) {
        const oldest = entries.keys().next();
        if (oldest.done === true) break;
        drop(oldest.value);
      }
    },
    get(id, owner) {
      const at = now();
      sweep(at);
      const entry = entries.get(id);
      if (entry === undefined) return null;
      return entry.owner === owner ? entry : null;
    },
    announce(id, owner) {
      const at = now();
      sweepAnnounced(at);
      if (entries.has(id)) return;
      announced.delete(id);
      announced.set(id, { owner, until: at + ttlMs });
      // Bounded as the receipts are: a replica's announcements are its requests in flight.
      while (announced.size > maxEntries) {
        const oldest = announced.keys().next();
        if (oldest.done === true) break;
        announced.delete(oldest.value);
      }
    },
    pending(id, owner) {
      sweepAnnounced(now());
      return announced.get(id)?.owner === owner;
    },
    withdraw(id) {
      announced.delete(id);
    },
    byRequest(requestId, owner) {
      const at = now();
      sweep(at);
      const id = byRequest.get(requestId);
      const entry = id === undefined ? undefined : entries.get(id);
      return entry !== undefined && entry.owner === owner ? entry : null;
    },
    holdPeerReceipt(id, n, bytes) {
      const entry = entries.get(id);
      const peer = entry?.peers.get(n);
      if (entry === undefined || peer === undefined || peer.receipt !== null || peerBytes + bytes.length > maxPeerBytes) return;
      peerBytes += bytes.length;
      (entry.peers as Map<number, StoredPeerAttempt>).set(n, { ...peer, receipt: bytes });
    },
    get size() {
      sweep(now());
      return entries.size;
    },
    get peerBytes() {
      sweep(now());
      return peerBytes;
    },
    // Memory alone: no member (`persistingReceiptStore` signs the persisted copy's).
    retentionSeconds: null,
  };
}

/** The seam's `LaneState` plus the stores a request path uses: the concrete boot state. */
export interface LaneProcessState extends LaneState {
  readonly keyset: SealedKeyset;
  readonly intakeKey: RelayIntakeKey;
  /** The Ed25519 receipt key as the connector's signer: a `{sign}` wrapper, never the seed. */
  readonly signer: { sign(message: Uint8Array): Promise<Uint8Array> };
  /**
   * The signer of every bridge call: the provisioned lane key (`LANE_BRIDGE_KEY_SEED`, D17), whose
   * public half the bridge has fixed before this boot. Never the per-boot receipt key, which the
   * bridge cannot know; absent only in `local`, where it falls back to `signer` for a test bridge.
   */
  readonly bridgeSigner: { sign(message: Uint8Array): Promise<Uint8Array> };
  readonly receipts: LaneReceiptStore;
  readonly credentials: RelayCredentialStore;
  readonly policies: LanePolicyStore;
  /** The lane's view of the policy store (the seam's `LanePolicySource`). */
  readonly policySource: LanePolicySource;
  /** Process-scoped per-key and per-entry concurrency admission for relay policy steps (`policy-admission.ts`). */
  readonly policyAdmission: PolicyStepAdmission;
  /**
   * The relay registry, and the one place a snapshot may change it: a relay it drops is cleared from
   * every store in the same refresh (§C.2), so nothing of a removed relay stays in memory until reboot.
   */
  readonly registry: MutableRelayRegistry;
  readonly timing: LaneTiming;
  /** One client per relay id; a client batches its reports (§C.10, M15). */
  readonly scheduler: (relayId: string) => LaneScheduler;
  readonly bridgeUrl: string;
  readonly laneKeyId: string;
  /** The process clock every signed call's timestamp comes from (`Date.now` in production). */
  readonly now: () => number;
  /**
   * docs/design/entry-replicas.md ER6: this replica's own origin (`https://<replica name>`), which its answers name
   * beside the keyset digest so a verifier asks the replica that served; null for an entry without a replica index.
   */
  readonly laneOrigin: string | null;
  /** The relay config of a stack lane (S28, section 8): null outside the stack layout. */
  readonly stackConfig: StackRelayConfigProvider;
  /** The stack layout's config service (the relay listener's two GETs, the egress table); null otherwise. */
  readonly stack: StackConfigService | null;
  /** P0-14: the boot's measured relay Ed25519 public key (LANE_STACK_RELAY_KEY, 32 bytes); null outside the stack layout. */
  readonly stackRelayKey: Uint8Array | null;
  /** P2c-2: the KMS lease's gate when the deployment keeps one (LANE_KMS_LEASE); null for a phase-1 boot. */
  readonly kmsLease: KmsLeaseGate | null;
  /** P2e: the relay's vault when the deployment keeps one (LANE_VAULT_DISK); null for a phase-1 boot and the empty slot. */
  readonly vault: LaneVault | null;
  /**
   * P4b: the boot box intake of a phase-2 boot (LANE_VAULT_DISK), in the empty slot as well as serving; null for a
   * phase-1 boot.
   */
  readonly bootBox: LaneBootBox | null;
  /**
   * P7 (docs/design/relay-no-always-on-host.md 13.4): whether this boot is its relay's serving instance, for a boot with a
   * vault; null for a phase-1 boot and the empty slot (one instance, nothing to share).
   */
  readonly instanceRole: LaneInstanceRole | null;
  /** ER7: where `affinityKey` comes from, and the retry of a `GetKey` that failed (`tick`, behind requests). */
  readonly affinity: LaneAffinityKey;
  /** Where `continuationKey` comes from, and the retry of a boot-time `GetKey` that failed (`tick`, behind requests). */
  readonly continuation: LaneContinuationKey;
  /** Where `cacheScopeKey` (`k_scope`) comes from, and the retry of a boot-time `GetKey` that failed (`tick`, behind requests). */
  readonly cacheScope: LaneCacheScopeKey;
  /** Always present on a live `LaneProcessState` (32 bytes, app KMS key or per-boot CSPRNG). */
  readonly cacheScopeKey: Uint8Array;
  /** The receipts keys of the persisted copies, and the retry of a `GetKey` that failed (`tick`, behind requests). */
  readonly receiptsKey: LaneReceiptKey;
  /** The memory store with its persisted copy (`receipts` is the same object): the entry attaches the persister. */
  readonly persistingReceipts: PersistingReceiptStore;
  /** Process-scoped tracker of the last successful `lane-bridge` RPC (for `/healthz` `bridge_last_ok_age_ms`). */
  readonly bridgeLiveness: BridgeLiveness;
  /**
   * Process-scoped: whether the bridge's last answer said it reads an admit's private pool (`remote/account.ts`), fed by
   * every answer of the request path's bridge clients (`entry.ts` `bridgeOptionsOf`).
   */
  readonly bridgeReads: BridgeAdmitReads;
  /** What endpoints billed for the prompts this process served (inference/billed-prefix.ts): in memory alone, gone with the process. */
  readonly billedPrefixes: BilledPrefixStore;
  /**
   * Process-scoped: debt mode's switch and breaker reading as lane-bridge last gave them (`remote/debt-mode.ts`); the
   * reading in the Workers gateway's own cache class.
   */
  readonly debtMode: LaneDebtMode;
  /** Pure aggregate pre-admission and in-entry refusal counters (zero per-customer data). */
  readonly refusals: EntryRefusalTracker;
  /** Aggregate 0-attempt dispatch refusals, closed words and counts only (signed `GET /v1/aci/entry-refusals`). */
  readonly dispatchNoAttempt: DispatchNoAttemptTracker;
  /** Video-read refusals since this boot, exported as counts only (signed `GET /v1/aci/entry-refusals` `video_reads`). */
  readonly videoReadRefusals: VideoReadRefusals;
  /** Aggregate sealed-continuation counters since this boot (signed `GET /v1/aci/entry-refusals` `continuation`). */
  readonly continuationCounters: ContinuationCounterTracker;
  /** Records the local partner relay's `X-Gray-Max-Body-Bytes` header (clamped to `[4 MiB, 32 MiB]`). */
  readonly observeRelayMaxBodyBytes: (headerValue: string | null) => void;
  /** Records a known egress `-max-body-bytes` cap (e.g., 4 MiB after an old-egress binary refusal). */
  readonly noteEgressMaxBodyBytes: (limitBytes: number) => void;
  /** Latest valid partner relay body cap observed from `X-Gray-Max-Body-Bytes`, or null before observed. */
  readonly observedRelayMaxBodyBytes: () => number | null;
  /** Known egress body cap, or null when not yet observed/configured. */
  readonly egressMaxBodyBytes: () => number | null;
  /**
   * Effective `max_body_bytes` advertised on `/v1/peer/hello` and `/healthz`:
   * on a Stack VM, `min(bodyRawMaxBytes, egressMaxBodyBytesIfKnown, observedRelayMaxBodyBytes if any)`: a relay that
   * sends no `X-Gray-Max-Body-Bytes` takes the VM's own cap (the compose's body profile), and one that sends it may only
   * lower it (ruled 2026-12-14);
   * on an Entry CVM, `min(bodyRawMaxBytes, egressMaxBodyBytesIfKnown)`.
   */
  readonly advertisedMaxBodyBytes: () => number;
}

/** A boot's TLS identity: its one SPKI, the name it is scoped to, an entry replica's own name, and any extra attested names. */
export interface LaneTlsEntry {
  readonly spkiSha256: string;
  readonly domain?: string;
  readonly replicaDomain?: string;
  readonly extraDomains?: readonly string[];
}

/**
 * The keyset's TLS records. One, as before, without a replica name or extra domains. An entry replica's or multi-SAN
 * entry's keyset lists one record per attested hostname, all carrying this boot's one SPKI (ACI §3.1,
 * docs/design/entry-replicas.md ER2, EI3): the shared name first, then the replica name (when set), then each extra
 * domain. Keeping the shared name at record 0 preserves compatibility with already-deployed stack VMs (`peer.ts`
 * `verifyEntryReport`) and already-released `@gray/lane-verify` (`tlsKeysForHost` checks every entry).
 */
function laneTlsRecords(tls: LaneTlsEntry): WorkloadKeyset["tls_public_keys"] {
  const extras = tls.extraDomains ?? [];
  if (tls.replicaDomain === undefined && extras.length === 0) {
    return [tls.domain === undefined ? { spki_sha256: tls.spkiSha256 } : { spki_sha256: tls.spkiSha256, domain: tls.domain }];
  }
  // A record without a domain applies to every host, so another named record beside one would restrict nothing.
  if (tls.domain === undefined) {
    throw new Error(
      tls.replicaDomain !== undefined
        ? "a replica name stands beside the shared name: the TLS entry has no domain"
        : "extra TLS names stand beside the shared name: the TLS entry has no domain",
    );
  }
  const seen = new Set<string>([tls.domain]);
  const records: { readonly spki_sha256: string; readonly domain: string }[] = [{ spki_sha256: tls.spkiSha256, domain: tls.domain }];
  if (tls.replicaDomain !== undefined) {
    if (seen.has(tls.replicaDomain)) throw new Error("the replica name is the shared name");
    seen.add(tls.replicaDomain);
    records.push({ spki_sha256: tls.spkiSha256, domain: tls.replicaDomain });
  }
  for (const extra of extras) {
    if (seen.has(extra)) throw new Error(`duplicate extra TLS domain: ${extra}`);
    seen.add(extra);
    records.push({ spki_sha256: tls.spkiSha256, domain: extra });
  }
  if (records.length > ACME_NAMES_MAX) {
    throw new Error(`too many TLS records (${records.length}), exceeding ACME_NAMES_MAX (${ACME_NAMES_MAX})`);
  }
  return records;
}

/**
 * The keyset this boot publishes: the receipt key, the intake key and the TLS entry. The TLS entry is
 * not optional (the lane has no no-TLS mode; `workers/lane-m0/src/keyset.ts` carries the same rule),
 * so a keyset without one cannot be built here.
 */
export function laneKeyset(options: {
  readonly receiptKeys: readonly KeyedPublicKey[];
  readonly intakeEntry: KeyedPublicKey;
  readonly subject: string | null;
  readonly notAfter: bigint;
  readonly tls: LaneTlsEntry;
}): SealedKeyset {
  const keyset: WorkloadKeyset = {
    subject: options.subject,
    not_after: options.notAfter,
    receipt_signing_keys: [...options.receiptKeys],
    // M10: the per-boot X25519 intake key is published here, or no relay could seal anything to this boot.
    e2ee_public_keys: [options.intakeEntry],
    tls_public_keys: laneTlsRecords(options.tls),
  };
  return sealKeyset(keyset);
}

/**
 * The lane's process state for `options`. Async only because the two keys are generated with
 * WebCrypto; everything after that is frozen, so no request can rebuild a store.
 */
export async function createLaneState(options: LaneStateOptions): Promise<LaneProcessState> {
  // D11: the receipt key id is random per boot, like the intake key's, unless a test or a pinned
  // deployment overrides it. A constant would let two boots' keysets be correlated by id alone.
  const receiptKeyId = options.receiptKeyId ?? `lane-receipt-${bytesToHex(randomBytes(8))}`;
  const receiptKey: ReceiptKeyProvider = await perBootReceiptKey(receiptKeyId);
  const intakeKey: RelayIntakeKey = await generateRelayIntakeKey(options.intakeKeyId);
  // K_boot, in memory only and not part of the keyset, so no report, receipt or log names it. ER7: the entry layout's
  // comes from the app's KMS key through the guest agent (one bounded GetKey); otherwise E3's 32 random bytes.
  const affinity = await LaneAffinityKey.boot({
    settings: options.affinity ?? null,
    reason: options.stack === undefined ? "no_guest_agent" : "stack_layout",
    now: options.now ?? (() => Date.now()),
  });
  const receiptsKey = await LaneReceiptKey.boot({ settings: options.receiptsKey ?? null, now: options.now ?? (() => Date.now()) });
  const continuation = await LaneContinuationKey.boot({
    settings: options.continuation ?? null,
    ...(options.continuationKey === undefined ? {} : { fixedKey: options.continuationKey }),
    reason: options.stack === undefined ? "no_guest_agent" : "stack_layout",
    now: options.now ?? (() => Date.now()),
  });
  const cacheScope = await LaneCacheScopeKey.boot({
    settings: options.cacheScope ?? null,
    ...(options.cacheScopeKey === undefined ? {} : { fixedKey: options.cacheScopeKey }),
    reason: options.stack === undefined ? "no_guest_agent" : "stack_layout",
    now: options.now ?? (() => Date.now()),
  });
  const keyset = laneKeyset({
    receiptKeys: receiptKey.receiptKeys,
    intakeEntry: intakeKeyEntry(intakeKey),
    subject: options.keysetSubject ?? null,
    notAfter: options.keysetNotAfter ?? DEFAULT_KEYSET_NOT_AFTER,
    tls: options.tls,
  });
  const stackRelayId = options.stack?.relayId ?? null;
  const measuredStackKey = options.stack === undefined ? null : requireKey(options.stack.relayKey, `stack relay ${options.stack.relayId}'s measured key`);
  if (options.vault !== undefined && options.stack !== undefined && options.vault.relayKey !== options.stack.relayKey) {
    throw new Error("vault relayKey does not match stack measured relayKey");
  }
  const registry = new MutableRelayRegistry(options.relays ?? [], { now: options.now ?? (() => Date.now()), absenceMs: options.relayAbsenceMs ?? LANE_RELAY_ABSENCE_MS });
  // S22/S28/P0-14: a stack boot's relay is not a registry entry (no scheduler), and its signing key
  // is fixed to the boot-measured LANE_STACK_RELAY_KEY (never a key pushed by Gray in a snapshot).
  // A boot that keeps the relay's accounts in a vault holds them through any absence (`trackStackRelay`).
  if (options.stack !== undefined) {
    registry.trackStackRelay(options.stack.relayId, {
      vault: options.vault !== undefined && options.kmsLease === true && (options.stack.relayImage ?? null) !== null,
      measuredRelayKey: options.stack.relayKey,
    });
  }
  // The relay key registry the credential store authenticates bundles against, read live from the
  // same registry the schedulers come from. Live matters: the first snapshot arrives after the boot
  // (`primeRegistry`), and a relay the snapshot no longer names is revoked for use as well as intake
  // (the connector's `upstreamAuth` consults this registry). In stack layout, only the boot-measured
  // LANE_STACK_RELAY_KEY is ever returned for the measured relay id (P0-14).
  const relayKeys: RelayKeyRegistry = {
    publicKeyFor(relayId: string): Uint8Array | null {
      const signingPublicKey = registry.signingKeyOf(relayId);
      if (signingPublicKey === undefined) return null;
      if (stackRelayId !== null && measuredStackKey !== null) {
        if (relayId !== stackRelayId) return null;
        return measuredStackKey;
      }
      const bytes = lowerHexBytes(signingPublicKey);
      // A registry entry whose key is not 32 bytes of hex names no usable key: refused, not thrown.
      return bytes !== null && bytes.length === 32 ? bytes : null;
    },
  };
  // P2e: with a vault, the KMS lease bounds the relay's accounts, not a bundle's end (`leaseGated`).
  const vaultSettings = options.vault !== undefined && options.stack !== undefined && options.kmsLease === true ? options.vault : null;
  const now = options.now ?? (() => Date.now());
  const bridgeLiveness = new BridgeLiveness(now);
  const bridgeReads = new BridgeAdmitReads(now);
  const debtMode = new LaneDebtMode();
  const refusals = new EntryRefusalTracker();
  const dispatchNoAttempt = new DispatchNoAttemptTracker();
  const videoReadRefusals = new VideoReadRefusals();
  const continuationCounters = new ContinuationCounterTracker();
  const policyAdmission = new PolicyStepAdmission(options.policyAdmissionLimits);
  const onBridgeOk = (at: number): void => bridgeLiveness.recordOk(at);
  const credentials = new RelayCredentialStore({ intakeKey, keys: relayKeys, keysetDigest: keyset.digest, ...(vaultSettings === null ? {} : { leaseGated: true }) });
  const policies = createLanePolicyStore({
    now: () => BigInt(Math.floor(now() / 1000)),
    ...(vaultSettings === null || options.stack === undefined
      ? {}
      : { floorDisk: policyFloorDiskClient(vaultSettings.disk), floorRelayId: options.stack.relayId }),
    ...(stackRelayId !== null && measuredStackKey !== null ? { pinnedRelay: { relayId: stackRelayId, publicKey: measuredStackKey } } : {}),
    currentKeyFor: (relayId) => relayKeys.publicKeyFor(relayId),
  });
  const receipts = persistingReceiptStore(
    createReceiptStore({
      ...(options.receiptTtlMs === undefined ? {} : { ttlMs: options.receiptTtlMs }),
      ...(options.receiptMaxEntries === undefined ? {} : { maxEntries: options.receiptMaxEntries }),
      now,
    }),
  );
  const signer = { sign: (message: Uint8Array) => receiptKey.signReceipt(receiptKeyId, message) };
  // D17: bridge calls are signed with the provisioned lane key, a key the bridge knows before this
  // boot (LANE_BRIDGE_PUBLIC_KEYS). The per-boot receipt key cannot work there: the bridge has no way
  // to learn it. `local` without a seed keeps the receipt signer, which a test bridge learns from the
  // report; a deployed lane without a seed never reaches this state (the entry answers 503).
  const bridgeKeySeed = options.bridgeKeySeed;
  if (bridgeKeySeed !== undefined && bridgeKeySeed.length !== 32) throw new Error("the lane bridge key seed is 32 bytes");
  const bridgeSigner = bridgeKeySeed === undefined ? signer : { sign: (message: Uint8Array) => ed25519Sign(bridgeKeySeed, message) };
  const schedulers = new Map<string, SchedulerClient>();
  const scheduler = (relayId: string): LaneScheduler => {
    const existing = schedulers.get(relayId);
    if (existing !== undefined) return existing as unknown as LaneScheduler;
    const relay = registry.get(relayId);
    if (relay === undefined) throw new Error(`lane relay ${relayId} is not in this boot's registry`);
    const client = new SchedulerClient({
      baseUrl: relay.schedulerUrl,
      relayId: relay.relayId,
      keyId: receiptKeyId,
      signingKey: signer,
      relayKeyId: relay.schedulerKeyId,
      relayPublicKey: requireKey(relay.schedulerPublicKey, `lane relay ${relayId}'s scheduler key`),
      // The store is the membership view the pickers check: another relay's account is never picked.
      membership: credentials,
      // F2 G5 (D16): the scheduler's transport is `scheduler.forward` over the bridge, signed with
      // the provisioned lane key; the scheduler request itself stays signed with the per-boot key
      // (`keyId`/`signingKey` above). Passing the bridge binding's `fetch` here would send the
      // relay's URL to the bridge Worker, which has no scheduler route (entry-2).
      fetch: remoteSchedulerFetch({
        baseUrl: options.bridgeUrl,
        keyId: options.laneKeyId,
        signingKey: bridgeSigner,
        ...(options.fetch === undefined ? {} : { fetch: options.fetch }),
        now,
        onOk: onBridgeOk,
        relayId,
        schedulerUrl: relay.schedulerUrl,
      }),
      now,
      // Defect #9: entry callers always flush via `ctx.waitUntil(scheduler.flushReports())`; never arm
      // an un-waitUntil'd `setTimeout` inside workerd that can outlive its request's IoContext.
      // Failed release batches retry inline inside the caller's live `waitUntil` context so lost-pick
      // leases do not wait for another request or TTL.
      autoFlush: false,
      retryFailedReleases: true,
      // D109': the lane's pick budget, LANE_SCHEDULER_PICK_MS; the report and lease timeouts stay the
      // connector's.
      ...(options.schedulerPickMs === undefined ? {} : { timings: { pickTimeoutMs: options.schedulerPickMs } }),
      // D116(b): a report batch the relay (or the bridge) did not take is one line in the CVM's log,
      // with its kind and the answer's status; the relay logs its side of a refusal too. Metadata
      // only: no account id, no report, no request.
      onReportFailed: (failure) =>
        emitStructuredLog({
            level: "warn",
            event: "lane_scheduler_report_failed",
            relay_id: relayId,
            kind: failure.kind,
            count: failure.count,
            status: failure.status,
            code: failure.code,
            attempt: failure.attempt,
            dropped: failure.dropped,
          }, { stream: "warn" }),
    });
    schedulers.set(relayId, client);
    return client as unknown as LaneScheduler;
  };
  /**
   * Stops and forgets one relay's scheduler client: its report timer and any lease pull (entry-7). A
   * flush already in flight cannot re-arm the retry timer after `close()`. The next call to
   * `scheduler(relayId)` builds a fresh client from the registry's current record, which is also how
   * D10 rebuilds one whose scheduler record changed.
   */
  const closeScheduler = (relayId: string): void => {
    const client = schedulers.get(relayId);
    schedulers.delete(relayId);
    client?.close();
  };
  // §C.2: a relay the registry clears (a definite end, or an absence past LANE_RELAY_ABSENCE_MS) takes
  // everything this process holds for it with it — the sealed credentials and their version state, the
  // accepted policy bundle (its prepared module and template texts), and the scheduler client with its
  // report buffer. A relay that comes back must re-submit both (gray-relay does at once: the health
  // answer names its sealed version, null here); nothing of it survives inside this boot. A stack relay
  // whose accounts this boot keeps in a vault has no host that re-submits, so an absence alone never
  // clears it (`trackStackRelay`). D10: a relay whose scheduler URL or key changed is only rebuilt (its
  // credentials and policy are untouched by that record).
  registry.clearWith(
    (relayId) => {
      credentials.clearRelay(relayId);
      policies.clearRelay(relayId);
      closeScheduler(relayId);
    },
    closeScheduler,
  );
  // P2c-2: with a KMS lease, the stack services read the store through its gate (no account while it does not serve).
  const kmsLease = options.kmsLease === true ? new KmsLeaseGate(now) : null;
  const bridgeOptions = { baseUrl: options.bridgeUrl, keyId: options.laneKeyId, signingKey: bridgeSigner, ...(options.fetch === undefined ? {} : { fetch: options.fetch }), now, onOk: onBridgeOk };
  let vault: LaneVault | null = null;
  let bootBox: LaneBootBox | null = null;
  let instanceRole: LaneInstanceRole | null = null;
  // P7: a merge with another instance's version changed the store: the document follows (set once the stack service exists).
  let restored: () => Promise<void> = async () => {};
  // P2d: a phase-2 boot in the empty slot has no relay image, so no K_vault of its own: it keeps no vault. P4b: it takes
  // the relay's boot box (`boot-intake.ts`), and after one, the accounts for the designated image in a vault of their own
  // (`stagedVault`, over a store nothing serves), which the boot on that image opens after the restart.
  const stackImage = options.stack?.relayImage ?? null;
  if (vaultSettings !== null && options.stack !== undefined) {
    const relayId = options.stack.relayId;
    const bridge = new StackConfigClient(bridgeOptions);
    const keys = vaultKeys({ guest: vaultSettings.guest, guestUrl: vaultSettings.guestUrl, timeoutMs: vaultSettings.guestTimeoutMs, bridge, relayId, appId: vaultSettings.appId });
    // P7-4: Gray's copy is one pair (boot box, vault, previous image's vault) under one compare-and-swap; each writer
    // uploads through its slot, and every upload carries the pair the disk holds.
    // Every queue of these records keeps its steps with the request that queued them (`background.ts`): the records are
    // this process's, and a step workerd dropped with its request would hold the queue for every later one.
    const pair = new LanePairCopy({ relayId, appId: vaultSettings.appId, bridge, disk: pairDiskClient(vaultSettings.disk), background: keepRequestAlive });
    const vaultFor = (image: string, store: RelayCredentialStore, role?: LaneInstanceRole, previousImage?: string | null): LaneVault =>
      new LaneVault({
        relayId,
        relayKey: vaultSettings.relayKey,
        image,
        ...(previousImage === undefined || previousImage === null ? {} : { previousImage }),
        appId: vaultSettings.appId,
        store,
        disk: vaultDiskClient(vaultSettings.disk),
        keys,
        copy: pair.member("vault"),
        previousCopy: pair.member("vault_prev"),
        previousDisk: vaultDiskClient(vaultSettings.disk, VAULT_PREV_DISK_URL),
        // P7 (13.4): a draining instance's last upload, marked final.
        final: (base) => pair.final(base),
        // DP2-04: wait for a serving KMS lease before opening on boot or accepting deliveries/rewraps.
        ...(kmsLease === null ? {} : { leaseServing: () => kmsLease.serving() }),
        now,
        background: keepRequestAlive,
        // P7 (13.4): only the serving instance writes; a merge's accounts reach the document at once.
        ...(role === undefined ? {} : { writer: role, onRestored: () => restored() }),
      });
    if (stackImage !== null) {
      // P7 (13.4, the final mark): named serving during a rollout's drain, this instance waits for the retiring one's final
      // mark at Gray (LANE_FINAL_MARK_WAIT_MS at most) before it writes or egress refreshes.
      const finalMark = async (retiring: string): Promise<boolean> => (await pair.read()).finalFrom === retiring;
      const role = new LaneInstanceRole({ relayId, source: bridge, now, pollMs: options.stack.pollMs, ttlMs: LANE_ROLE_TTL_MS, keyId: options.laneKeyId, finalMark });
      const served = vaultFor(stackImage, credentials, role, options.stack.relayPrevious ?? null);
      // Becoming serving (a rollout's new instance at its shift, an instance a rollback serves again): Gray's newest copy
      // is read, and merged when another instance wrote it, before this one writes.
      role.onChange((now) => (now === "serving" ? served.becameServing() : undefined));
      instanceRole = role;
      vault = served;
    }
    bootBox = new LaneBootBox({
      relayId,
      relayKey: vaultSettings.relayKey,
      appId: vaultSettings.appId,
      runningImage: stackImage,
      disk: bootDiskClient(vaultSettings.disk),
      keys,
      copy: pair.member("boot"),
      ...(kmsLease === null ? {} : { leaseServing: () => kmsLease.serving() }),
      now,
      background: keepRequestAlive,
      // The vault that follows the designation: the running one, or in the empty slot one made for an image.
      ...(stackImage !== null
        ? { vault }
        : { stagedVault: (image: string) => vaultFor(image, new RelayCredentialStore({ intakeKey, keys: relayKeys, keysetDigest: keyset.digest, leaseGated: true })) }),
    });
  }
  const laneVault = vault;
  const stack =
    options.stack === undefined
      ? null
      : laneStackService({
          ...options.stack,
          bridge: bridgeOptions,
          credentials: gatedStackCredentials(credentials, kmsLease),
          kmsLease,
          ...(laneVault === null ? {} : { vault: () => laneVault.report() }),
          refusals: () => refusals.snapshot(),
          onSnapshot: (snapshot) => {
            registry.refresh(snapshot);
          },
          onUnknownRelay: (relayId) => registry.clearRelay(relayId),
          onRelayRecord: (relayId, record) => registry.setStackRecord(relayId, record),
          ...(laneVault === null || vaultSettings === null
            ? {}
            : {
                onRelayRestored: async (relayId: string): Promise<boolean> => {
                  if (relayId !== laneVault.relayId) return true;
                  const signingKey = registry.signingKeyOf(relayId);
                  if (signingKey === undefined) return false;
                  // U-059 + P0-14: after an authoritative unknown_relay clear, only reload the vault
                  // when the snapshot itself names the boot-measured key (never under a rotated key).
                  if (!registry.stackSnapshotKeyMatched(relayId) || signingKey !== vaultSettings.relayKey) return true;
                  if (credentials.vaultSnapshot(relayId) !== null) return true;
                  return laneVault.reloadAfterClear();
                },
              }),
          now,
        });
  if (stack !== null) restored = () => stack.refresh();
  const timing: LaneTiming = Object.freeze({
    policyStepMs: options.policyStepMs,
    policyFuelPerMs: options.policyFuelPerMs,
    policyOverheadMs: options.policyOverheadMs,
    bodyMaxBytes: options.bodyMaxBytes,
    ...(options.jsonBodyHeldMaxBytes === undefined ? {} : { jsonBodyHeldMaxBytes: options.jsonBodyHeldMaxBytes }),
    ...(options.jsonParsedHeldMaxBytes === undefined ? {} : { jsonParsedHeldMaxBytes: options.jsonParsedHeldMaxBytes }),
    ...(options.largeBodyMaxConcurrent === undefined ? {} : { largeBodyMaxConcurrent: options.largeBodyMaxConcurrent }),
  });
  let observedRelayMax: number | null = null;
  let egressMax: number | null =
    options.egressMaxBodyBytes !== undefined && options.egressMaxBodyBytes !== null && Number.isSafeInteger(options.egressMaxBodyBytes) && options.egressMaxBodyBytes > 0
      ? Math.min(options.egressMaxBodyBytes, LANE_BODY_RAW_MAX_BYTES)
      : null;
  const observeRelayMaxBodyBytes = (headerValue: string | null): void => {
    const parsed = parseObservedRelayMaxBodyBytes(headerValue);
    if (parsed !== null) observedRelayMax = parsed;
  };
  const noteEgressMaxBodyBytes = (limitBytes: number): void => {
    if (!Number.isSafeInteger(limitBytes) || limitBytes <= 0) return;
    const bounded = Math.min(limitBytes, LANE_BODY_RAW_MAX_BYTES);
    egressMax = egressMax === null ? bounded : Math.min(egressMax, bounded);
  };
  const advertisedMaxBodyBytes = (): number => {
    if (stack !== null) return stackAdvertisedMaxBodyBytes({ bodyMaxBytes: timing.bodyMaxBytes, egressMaxBodyBytes: egressMax, observedRelayMaxBodyBytes: observedRelayMax });
    return egressMax === null ? timing.bodyMaxBytes : Math.min(timing.bodyMaxBytes, egressMax);
  };
  return {
    receiptKey,
    // ER7: read on each use, so a key a retried GetKey derived later serves the next request.
    get affinityKey() {
      return affinity.key;
    },
    get affinityKeySource() {
      return affinity.source;
    },
    affinity,
    get continuationKey() {
      return continuation.key;
    },
    continuation,
    get cacheScopeKey() {
      return cacheScope.key;
    },
    cacheScope,
    receiptsKey,
    persistingReceipts: receipts,
    receiptKeyId,
    keysetDigest: keyset.digest,
    relays: registry,
    keyset,
    intakeKey,
    signer,
    bridgeSigner,
    receipts,
    credentials,
    policies,
    policySource: lanePolicySource(policies),
    policyAdmission,
    registry,
    timing,
    scheduler,
    bridgeUrl: options.bridgeUrl,
    laneKeyId: options.laneKeyId,
    now,
    laneOrigin: options.tls.replicaDomain === undefined ? null : `https://${options.tls.replicaDomain}`,
    // P2c-2: the request path plans on no config while the KMS lease does not serve (`gatedStackConfig`).
    stackConfig: stack === null ? { relayId: null, relayImage: null, current: () => null } : gatedStackConfig(stack, kmsLease, now),
    stack,
    stackRelayKey: measuredStackKey,
    kmsLease,
    vault,
    bootBox,
    instanceRole,
    bridgeLiveness,
    bridgeReads,
    billedPrefixes: new BilledPrefixStore(),
    debtMode,
    refusals,
    dispatchNoAttempt,
    videoReadRefusals,
    continuationCounters,
    observeRelayMaxBodyBytes,
    noteEgressMaxBodyBytes,
    observedRelayMaxBodyBytes: () => observedRelayMax,
    egressMaxBodyBytes: () => egressMax,
    advertisedMaxBodyBytes,
  };
}

function requireKey(hex: string, what: string): Uint8Array {
  const bytes = lowerHexBytes(hex);
  if (bytes === null || bytes.length !== 32) throw new Error(`${what} is not a 32-byte Ed25519 key`);
  return bytes;
}

function sameKeyBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let index = 0; index < left.length; index += 1) diff |= left[index]! ^ right[index]!;
  return diff === 0;
}

/** Options for {@link createLanePolicyStore}. */
export interface LanePolicyStoreOptions extends PolicyStoreOptions {
  /**
   * P0-14: in stack layout, the boot-measured relay identity (`LANE_STACK_RELAY_ID` + `LANE_STACK_RELAY_KEY`).
   * When set, `accept` rejects any other relay id and verifies only against the boot-measured key.
   */
  readonly pinnedRelay?: { readonly relayId: string; readonly publicKey: Uint8Array };
  /**
   * N-1: live signing key lookup for the post-await re-check in `accept` (non-stack layout).
   * If a relay's effective signing key swapped in-place while `accept` awaited verification, the accept fails closed.
   */
  readonly currentKeyFor?: (relayId: string) => Uint8Array | null;
  /** D-10: optional persistent policy version floor backed by vault-disk.mjs (`policy.v1.seen`). */
  readonly floorDisk?: LanePolicyFloorDisk;
  /** When set, restricts `floorDisk` persistence to this single relay (a relay-stack VM's own relay). */
  readonly floorRelayId?: string;
}

/**
 * The lane's policy store: one `@gray/relay-policy` store per relay, plus the one local removal the
 * lane needs.
 *
 * `createPolicyStore` keeps every relay's prepared policy in a closure and offers no removal, so a
 * relay that leaves the registry would keep its module bytes and template texts in memory for the
 * life of the boot. Giving each relay its own store *is* the removal — `clearRelay` drops the whole
 * record with it — while the package's own rules stay the package's: verification of the signed
 * claim, and a strictly increasing version within that relay (`version_rollback`/`version_replay`).
 * A relay that comes back therefore starts from a fresh sequence, exactly as its credentials do
 * (`RelayCredentialStore.clearRelay`), and must submit both again.
 */
export interface LanePolicyStore extends Omit<PolicyStore, "accept"> {
  /**
   * Accept one signed bundle (the package's rules unchanged), or refuse it. `unknown_relay` is the
   * lane's own refusal: the relay left the registry (or its store was replaced) while the accept was
   * in flight, so the accepted module must not be kept (entry-6).
   */
  accept(
    bundle: RelayPolicyBundle,
    relayPublicKey: Uint8Array,
  ): Promise<{ readonly ok: true; readonly record: PolicyRecord; readonly previous: bigint | null } | Refusal<StoreRefusalCode | "unknown_relay">>;
  /** Forgets a relay's policy: its bundle, its prepared module and its template texts. */
  clearRelay(relayId: string): boolean;
}

/** D-10: the supervisor's policy-floor route on `LANE_VAULT_DISK` (vault-disk.mjs `POLICY_FLOOR_DISK_PATH`). */
export const POLICY_FLOOR_DISK_URL = "http://vault-disk/v1/lane/policy-floor";
/** Bounded timeout for local unix-socket policy-floor calls so a stalled disk cannot deadlock the per-relay queue. */
export const POLICY_FLOOR_DISK_TIMEOUT_MS = LANE_DISK_TIMEOUT_MS;

const POLICY_FLOOR_U64_DECIMAL = /^(0|[1-9][0-9]{0,19})$/;
const POLICY_FLOOR_U64_MAX = 0xffff_ffff_ffff_ffffn;
const POLICY_FLOOR_ERROR_CODE = /^[a-z0-9_]{1,64}$/;

/** D-10: persisted min_policy_version disk store beside boot.v1.seen. */
export interface LanePolicyFloorDisk {
  /** Read persisted min_policy_version (0n when absent); throws fail-closed on corrupt/oversized/unreadable disk state. */
  read(): Promise<bigint>;
  /** Persist min_policy_version atomically; returns `{refused}` with disk floor on downgrade, throws on I/O or corrupt disk state. */
  write(minPolicyVersion: bigint): Promise<{ readonly written: true } | { readonly refused: bigint }>;
}

interface PolicyFloorFetchLike {
  fetch(input: string, init?: RequestInit): Promise<Response>;
}

export class PolicyFloorDiskError extends Error {
  override readonly name = "PolicyFloorDiskError";
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}

function parsePolicyFloorDecimal(value: unknown): bigint | null {
  if (typeof value !== "string" || !POLICY_FLOOR_U64_DECIMAL.test(value)) return null;
  const n = BigInt(value);
  return n >= 0n && n <= POLICY_FLOOR_U64_MAX ? n : null;
}

function parseDiskErrorCode(text: string, fallback: string): string {
  try {
    const parsed = parsePlain(text);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      const code = (parsed as Record<string, unknown>).error;
      if (typeof code === "string" && POLICY_FLOOR_ERROR_CODE.test(code)) return code;
    }
  } catch {
    // Malformed or non-JSON error body: fall back to the HTTP status code.
  }
  return fallback;
}

/** D-10: client for vault-disk.mjs `/v1/lane/policy-floor` over `LANE_VAULT_DISK`, with bounded timeout and preserved disk error codes. */
export function policyFloorDiskClient(binding: PolicyFloorFetchLike, options: { readonly timeoutMs?: number } = {}): LanePolicyFloorDisk {
  const timeoutMs = options.timeoutMs ?? POLICY_FLOOR_DISK_TIMEOUT_MS;
  return {
    async read() {
      const { status, text } = await fetchLaneDiskWithTimeout(
        binding,
        POLICY_FLOOR_DISK_URL,
        { method: "GET" },
        timeoutMs,
        () => new PolicyFloorDiskError("policy_floor_read_failed"),
      );
      if (status !== 200) throw new PolicyFloorDiskError(parseDiskErrorCode(text, `policy_floor_disk_${status}`));
      let parsed: unknown;
      try {
        parsed = parsePlain(text);
      } catch {
        throw new PolicyFloorDiskError("policy_floor_disk_invalid_answer");
      }
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) throw new PolicyFloorDiskError("policy_floor_disk_invalid_answer");
      const record = parsed as Record<string, unknown>;
      const keys = Object.keys(record);
      const version = keys.length === 1 && keys[0] === "min_policy_version" ? parsePolicyFloorDecimal(record.min_policy_version) : null;
      if (version === null) throw new PolicyFloorDiskError("policy_floor_disk_invalid_answer");
      return version;
    },
    async write(minPolicyVersion) {
      const { status, text } = await fetchLaneDiskWithTimeout(
        binding,
        POLICY_FLOOR_DISK_URL,
        {
          method: "PUT",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ min_policy_version: minPolicyVersion.toString() }),
        },
        timeoutMs,
        () => new PolicyFloorDiskError("policy_floor_write_failed"),
      );
      if (status === 204) return { written: true };
      if (status === 409) {
        try {
          const parsed = parsePlain(text) as Record<string, unknown>;
          if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed) && parsed.error === "policy_version_below") {
            const floor = parsePolicyFloorDecimal(parsed.min_policy_version);
            if (floor !== null) return { refused: floor };
          }
        } catch {
          // fall through to fail-closed error
        }
      }
      throw new PolicyFloorDiskError(parseDiskErrorCode(text, `policy_floor_disk_${status}`));
    },
  };
}

function policyFloorRefusal(thrown: unknown, phase: "read" | "write"): Refusal<PolicyFloorRefusalCode> {
  const code = thrown instanceof Error && "code" in thrown && typeof thrown.code === "string" ? thrown.code : null;
  if (code === "policy_floor_invalid") {
    return refusal("policy_floor_invalid", "this VM's persisted policy.v1.seen is corrupt or invalid; provision a fresh CVM with an empty volume");
  }
  if (code === "policy_floor_read_failed") {
    return refusal("policy_floor_read_failed", "this VM could not read its persisted minimum policy version");
  }
  if (code === "policy_floor_write_failed" || code === "policy_floor_write_uncertain") {
    return refusal("policy_floor_write_failed", "this VM could not persist its minimum policy version");
  }
  if (code === "vault_disk_unavailable" || code === "policy_floor_unavailable") {
    return refusal("policy_floor_unavailable", "this VM's policy floor disk is unavailable");
  }
  return phase === "read"
    ? refusal("policy_floor_read_failed", "this VM could not read its persisted minimum policy version")
    : refusal("policy_floor_write_failed", "this VM could not persist its minimum policy version");
}

/** The lane's policy store: one `createPolicyStore` per relay, with per-boot high-water (TEE-06), optional persistent floor (D-10), and measured relay pin (P0-14/N-1). */
export function createLanePolicyStore(options: LanePolicyStoreOptions = {}): LanePolicyStore {
  const { pinnedRelay = null, currentKeyFor = null, floorDisk, floorRelayId, ...storeOptions } = options;
  const stores = new Map<string, PolicyStore>();
  const highWater = new Map<string, bigint>();
  const clearEpochs = new Map<string, number>();
  const queues = new Map<string, Promise<unknown>>();
  const maxHighWaterEntries = storeOptions.maxHighWaterEntries ?? DEFAULT_POLICY_MAX_HIGH_WATER_ENTRIES;

  function usesFloorDisk(relayId: string): boolean {
    return floorDisk !== undefined && (floorRelayId === undefined || floorRelayId === relayId);
  }

  function serial<T>(relayId: string, work: () => Promise<T>): Promise<T> {
    const prev = queues.get(relayId) ?? Promise.resolve();
    const run = prev.then(work, work);
    const tail = run.then(
      () => undefined,
      () => undefined,
    );
    queues.set(relayId, tail);
    void tail.finally(() => {
      if (queues.get(relayId) === tail) queues.delete(relayId);
    });
    return run;
  }

  function recordHighWater(relayId: string, version: bigint): void {
    const prev = highWater.get(relayId);
    const next = prev !== undefined && prev > version ? prev : version;
    if (prev !== undefined) {
      highWater.delete(relayId);
    } else if (highWater.size >= maxHighWaterEntries) {
      let evicted = false;
      for (const key of highWater.keys()) {
        if (!stores.has(key)) {
          highWater.delete(key);
          evicted = true;
          break;
        }
      }
      if (!evicted) {
        const oldest = highWater.keys().next().value;
        if (oldest !== undefined) highWater.delete(oldest);
      }
    }
    highWater.set(relayId, next);
  }

  return {
    accept(bundle, relayPublicKey) {
      if (pinnedRelay !== null) {
        if (bundle.relayId !== pinnedRelay.relayId) {
          return Promise.resolve(refusal("unknown_relay", "this stack VM accepts policy bundles only for its measured relay"));
        }
        if (!sameKeyBytes(relayPublicKey, pinnedRelay.publicKey)) {
          return Promise.resolve(refusal("invalid_signature", "the policy bundle key does not match the boot-measured relay key"));
        }
      }
      const verifyKey = pinnedRelay !== null ? pinnedRelay.publicKey : relayPublicKey;
      const startEpoch = clearEpochs.get(bundle.relayId) ?? 0;
      return serial(bundle.relayId, async () => {
        if ((clearEpochs.get(bundle.relayId) ?? 0) !== startEpoch) {
          return refusal("unknown_relay", "the relay left the registry while its bundle was being accepted");
        }
        const persistent = usesFloorDisk(bundle.relayId);
        // Entry-5: register the store before the first await inside `store.accept`.
        // Signature verification always runs inside `store.accept` BEFORE `readPersistedFloor` or version-floor checks,
        // so unsigned/forged bundles get `invalid_signature` and never act as an oracle over persisted floor state.
        let store = stores.get(bundle.relayId);
        if (store === undefined) {
          const floor = highWater.get(bundle.relayId);
          const storeEpoch = startEpoch;
          store = createPolicyStore({
            ...storeOptions,
            ...(floor === undefined ? {} : { initialHighWater: new Map([[bundle.relayId, floor]]) }),
            ...(persistent
              ? {
                  readPersistedFloor: async (relayId) => {
                    if (stores.get(relayId) !== store || (clearEpochs.get(relayId) ?? 0) !== storeEpoch) {
                      return refusal("policy_floor_unavailable", "the relay store changed while reading the policy floor");
                    }
                    try {
                      return { ok: true, floor: await floorDisk!.read() };
                    } catch (thrown) {
                      return policyFloorRefusal(thrown, "read");
                    }
                  },
                  beforeCommit: async (relayId, version) => {
                    if (stores.get(relayId) !== store || (clearEpochs.get(relayId) ?? 0) !== storeEpoch) {
                      return refusal("policy_floor_unavailable", "the relay store changed while persisting the policy floor");
                    }
                    try {
                      const written = await floorDisk!.write(version);
                      if ("refused" in written) {
                        return refusal("version_rollback", "the bundle's version is below the persisted minimum policy version");
                      }
                      return { ok: true };
                    } catch (thrown) {
                      return policyFloorRefusal(thrown, "write");
                    }
                  },
                }
              : {}),
          });
          stores.set(bundle.relayId, store);
        }
        const accepted = await store.accept(bundle, verifyKey);
        // Entry-6 / N-1: a removal, replacement, or in-place key swap during the await wins over the accept.
        // Without this the removed or rekeyed relay's module and templates would be stored after `clearRelay` ran.
        if (stores.get(bundle.relayId) !== store || (clearEpochs.get(bundle.relayId) ?? 0) !== startEpoch) {
          return refusal("unknown_relay", "the relay left the registry while its bundle was being accepted");
        }
        if (currentKeyFor !== null) {
          const currentKey = currentKeyFor(bundle.relayId);
          if (currentKey !== null && !sameKeyBytes(currentKey, verifyKey)) {
            stores.delete(bundle.relayId);
            return refusal("unknown_relay", "the relay's signing key changed while its bundle was being accepted");
          }
        }
        if (accepted.ok) recordHighWater(bundle.relayId, accepted.record.policy.version);
        return accepted;
      });
    },
    get(relayId) {
      return stores.get(relayId)?.get(relayId);
    },
    relays() {
      // Only stores that hold a record: a relay whose every accept was refused has no policy (D7
      // passes it over rather than answering 403).
      const holding: string[] = [];
      for (const [relayId, store] of stores) if (store.get(relayId) !== undefined) holding.push(relayId);
      return holding;
    },
    clearRelay(relayId) {
      clearEpochs.set(relayId, (clearEpochs.get(relayId) ?? 0) + 1);
      const held = stores.get(relayId)?.get(relayId);
      if (held !== undefined) recordHighWater(relayId, held.policy.version);
      return stores.delete(relayId);
    },
  };
}

/**
 * The lane's policy source over the lane's store: `get(relayId)` returns the record the request path
 * runs. A relay whose policy could not be prepared has no record (`undefined`), which the request path
 * passes over (F2 D7: "not ready" is availability, not content), never refuses.
 *
 * The module's allow answer is resolved to the appends here, with `selectAppends` inside `runPolicy`:
 * it names ids only, and the host resolves each against the accepted registry **for the protocol the
 * request named** (F2 entry-4). `appendReserveTokens` is the largest selection the same registry
 * allows, converted at a token per byte (F2 D2).
 */
export function lanePolicySource(store: Pick<PolicyStore, "get">): LanePolicySource {
  return {
    get(relayId: string): LanePolicyRecord | undefined {
      const record: PolicyRecord | undefined = store.get(relayId);
      if (record === undefined) return undefined;
      return {
        moduleSha256: record.policy.moduleSha256,
        policyVersion: record.policy.version,
        appendReserveTokens: appendReserveTokens(largestSelectionBytes(record.policy.registry)),
        // F2 D128: the budget `run` gives the module, from the same input length `runPolicy` sizes it on.
        fuel: (request) => policyRunFuel(record.policy, request),
        run: (request) => {
          const result = runPolicy(record.policy, request);
          if (result.cause !== null) return { ok: false, reasonCode: "policy_unavailable" };
          if (result.outcome.decision === "allow") {
            // `selectAppends` already resolved every id for `request.protocol`; the positions are the
            // ones that protocol has, so a two-protocol template lands where its request needs it.
            return { ok: true, decision: "allow", appends: result.outcome.appends };
          }
          // The module's own two refusal codes; anything else it could name is not a decision.
          return { ok: true, decision: "block", reasonCode: result.outcome.reasonCode === "append_limit" ? "append_limit" : "blocked" };
        },
      };
    },
  };
}

/**
 * The most bytes one selection of `registry` may append (F2 D2): the `maxItems` largest registered
 * texts, summed and capped at the registry's `maxTotalBytes`. An upper bound over every protocol's
 * selections, which is what the hold needs before the relay (and so the protocol's exact selection)
 * is known.
 */
function largestSelectionBytes(registry: PolicyRecord["policy"]["registry"]): number {
  const sizes: number[] = [];
  for (const template of registry.templates) sizes.push(utf8Length(template.text));
  sizes.sort((left, right) => right - left);
  let total = 0;
  for (const bytes of sizes.slice(0, registry.maxItems)) {
    total += bytes;
    if (total >= registry.maxTotalBytes) return registry.maxTotalBytes;
  }
  return total;
}

/**
 * How long a relay that left the snapshot keeps what this boot holds for it (its sealed credentials,
 * policy and scheduler client) before they are cleared: 300 s (originally sized to the legacy 300 s
 * snapshot TTL and matching gateway `UNCONFIRMED_RECHECK_MS`, kept independent of the 600 s
 * `SNAPSHOT_TTL_SECONDS`). A relay leaves the snapshot whenever no route of it is
 * published, for a moment too: on 2026-10-31 the test relay's mapping edit unbound its offer 19 s
 * before the new one was approved (08:48:50Z to 08:49:09Z), and clearing then cost it 17.5 minutes
 * of 502s until gray-relay's lease renewal re-sealed (up to half its 3,580 s lease). A withdrawn
 * relay's routes may still be served from a cached snapshot during this window, so keeping its
 * credentials as long, unusable, adds nothing a stale snapshot does not already allow.
 *
 * It does not apply to a stack relay whose accounts this boot keeps in a vault (`trackStackRelay`).
 */
export const LANE_RELAY_ABSENCE_MS = 300_000;

/**
 * The relay registry a boot fills from each raw snapshot it reads (§B, L3). The types module's
 * `LaneRelayRegistry` is read-only so a request cannot change it; this is the one place a snapshot
 * is allowed to. An inconsistent snapshot (two records for one relay id that differ) drops only that
 * relay, with an error line naming it (D8, `@gray/snapshot` `dedupedLaneRelays`); the rest of the
 * snapshot is served.
 *
 * A relay a refresh no longer finds leaves the registry at once, so nothing of it is usable: the
 * credential store's key lookup (`signingKeyOf`) no longer finds it, intake refuses it, and no route
 * names it. What this boot holds for it is **cleared** (§C.2) by the one removal callback
 * `createLaneState` binds (the credential store, the policy store and the scheduler clients) when its
 * absence is definite: it stayed away for `absenceMs` (LANE_RELAY_ABSENCE_MS), it came back under
 * another signing key, or `clearRelay` was called (the console has no stack for it any more). A relay
 * back within `absenceMs` under its key is served from what it sealed, as before it left: a mapping
 * or offer change, a rebuild or a deploy that drops it from one snapshot costs it nothing.
 *
 * A held relay is cleared at the first refresh past its window; until then its credentials sit in
 * memory unusable. Leaving a removed relay merely absent from the registry for good would keep its
 * module and templates in memory until the next reboot.
 *
 * **A stack relay with a vault is held for as long as it is away** (`trackStackRelay` with `vault`).
 * The window stands on a host that seals again when the relay is back (gray-relay's health poll). A
 * phase-2 relay has no such host: its accounts were delivered once and live in this boot's vault, and
 * the vault loads them into the store only when it opens. Cleared after 300 s, they stayed gone until
 * the VM was restarted: on 2026-11-15 23:46Z Gray's snapshots lapsed for 42 minutes (an outage of
 * Gray's, not the relay's) and production's test relay served nothing for two days after its routes
 * were back. Holding them takes nothing from a withdrawal: while the relay is away no key is published
 * for it, so the store serves no account of it and intake refuses it; the vault's records are on this
 * VM's disk under a key this boot holds either way; and what takes the accounts from a VM is the KMS
 * lease: a KMS that refuses the app (its contract paused) drops the vault's key and the accounts it
 * opened (`LaneVault.drop`). A definite end from the console (`clearRelay`) still clears it immediately.
 */
export class MutableRelayRegistry implements LaneRelayRegistry {
  #byId = new Map<string, LaneRelay>();
  #removed: ((relayId: string) => void) | null = null;
  #changed: ((relayId: string) => void) | null = null;
  /** The stack layout's relay id, boot-measured Ed25519 key (P0-14, 64 lowercase hex), and vault flag (`trackStackRelay`). */
  #stackTarget: { readonly relayId: string; readonly measuredKey: string; readonly vault: boolean } | null = null;
  /** Latest snapshot observation for `#stackTarget`: absent, present with matching key, or present with mismatched key. */
  #stackState: "absent" | "matched" | "mismatched" = "absent";
  /** Once-per-onset dedupe flags for `lane_stack_relay_key_mismatch` alerts (reset when the snapshot key matches). */
  #stackRouteMismatchAlerted = false;
  #sealedRouteMismatchAlerted = false;
  /**
   * The stack relay's own record from the last `stack.config` answer (`relay_record`, a group's dedicated relay whose
   * routes the snapshot this VM reads does not carry), and the last snapshot refreshed, so a record that arrives or goes
   * is judged at once (`setStackRecord`).
   */
  #configRecord: { readonly relayId: string; readonly signingPublicKey: string } | null = null;
  #lastSnapshot: Snapshot | null = null;
  /** Each relay that left the snapshot and is not cleared yet: its signing key, and when it left. */
  #held = new Map<string, { readonly signingPublicKey: string; readonly since: number }>();
  readonly #now: () => number;
  readonly #absenceMs: number;
  readonly #log: (line: Record<string, unknown>) => void;

  constructor(
    relays: readonly LaneRelay[] = [],
    options: { readonly now?: () => number; readonly absenceMs?: number; readonly log?: (line: Record<string, unknown>) => void } = {},
  ) {
    for (const relay of relays) this.#byId.set(relay.relayId, relay);
    this.#now = options.now ?? (() => Date.now());
    this.#absenceMs = options.absenceMs ?? LANE_RELAY_ABSENCE_MS;
    this.#log = options.log ?? ((line) => (line.level === "alert" ? emitStructuredLog(line, { stream: "error" }) : emitStructuredLog(line, { stream: "warn" })));
  }

  /**
   * The one place a removal or a changed record reaches the stores. `createLaneState` binds it once,
   * after the stores it names exist; a registry used without one (a test feeding a static list)
   * clears nothing.
   */
  clearWith(onRemoved: (relayId: string) => void, onChanged?: (relayId: string) => void): void {
    this.#removed = onRemoved;
    this.#changed = onChanged ?? null;
  }

  /**
   * Replace the registry with the snapshot's lane records. A relay the snapshot no longer names is
   * held; one held past `absenceMs`, back under another signing key, or whose `signingPublicKey`
   * swapped in-place (N-1) is cleared immediately and named in `removed`. A relay whose records
   * conflict is already dropped by `laneRelaysOf` (D8), so it is held like one the snapshot no longer
   * names; the rest of the snapshot still refreshes.
   *
   * In stack layout (`trackStackRelay`, P0-14), the snapshot's `signingPublicKey` is never trusted:
   * a snapshot advertising a different key for the stack relay emits a once-per-onset
   * `lane_stack_relay_key_mismatch` alert (reset when the snapshot key matches again) and ignores
   * the forged key, while sealed-relay entries are not admitted into `#byId`.
   *
   * A relay named twice with the same signing key and scheduler record is not a change; one whose
   * scheduler URL or key differs (under the same signing key) is reported in `changed`, and
   * `createLaneState` rebuilds its scheduler client at this refresh (D10).
   */
  refresh(snapshot: Snapshot): { readonly removed: readonly string[]; readonly added: readonly string[]; readonly changed: readonly string[] } {
    const now = this.#now();
    this.#lastSnapshot = snapshot;
    const next = laneRelaysOf(snapshot);
    const stackTarget = this.#stackTarget;
    const nextById = stackTarget !== null ? new Map<string, LaneRelay>() : new Map(next.relays.map((relay) => [relay.relayId, relay]));
    const removed: string[] = [];
    const added = [...nextById.keys()].filter((relayId) => !this.#byId.has(relayId));
    const changed: string[] = [];
    for (const [relayId, previous] of this.#byId) {
      const nextRelay = nextById.get(relayId);
      if (nextRelay === undefined) {
        this.#hold(relayId, previous.signingPublicKey, now);
      } else if (nextRelay.signingPublicKey !== previous.signingPublicKey) {
        // N-1: an in-place signingPublicKey swap is another relay under the same id; evict cached
        // credentials, policy store, and scheduler client immediately as if removed and re-added.
        this.#held.delete(relayId);
        removed.push(relayId);
        added.push(relayId);
      } else if (schedulerRecordChanged(previous, nextRelay)) {
        changed.push(relayId);
      }
    }
    this.#byId = nextById;
    // The stack relay leaves the same way: the snapshot no longer names its stack record.
    const wasStackPresent = this.#stackState !== "absent";
    if (stackTarget !== null) {
      // P0-14: detect and ignore any forged key advertised in either a sealed or stack route.
      const forgedSealed = next.get(stackTarget.relayId);
      if (forgedSealed !== undefined && forgedSealed.signingPublicKey !== stackTarget.measuredKey) {
        if (!this.#sealedRouteMismatchAlerted) {
          this.#sealedRouteMismatchAlerted = true;
          this.#alertKeyMismatch(stackTarget.relayId, "sealed", stackTarget.measuredKey, forgedSealed.signingPublicKey);
        }
      }
      // The snapshot's record, else the dedicated relay's own from `stack.config`: judged against the measured key alike.
      const configRecord = this.#configRecord?.relayId === stackTarget.relayId ? this.#configRecord : null;
      const nextStack = stackRelayOf(snapshot, stackTarget.relayId) ?? configRecord;
      if (nextStack === null) {
        this.#stackState = "absent";
        if (forgedSealed !== undefined && forgedSealed.signingPublicKey === stackTarget.measuredKey) {
          this.#sealedRouteMismatchAlerted = false;
        }
      } else if (nextStack.signingPublicKey !== stackTarget.measuredKey) {
        if (!this.#stackRouteMismatchAlerted) {
          this.#stackRouteMismatchAlerted = true;
          this.#alertKeyMismatch(stackTarget.relayId, "stack", stackTarget.measuredKey, nextStack.signingPublicKey);
        }
        // Pin to boot-measured LANE_STACK_RELAY_KEY; never trust a substituted snapshot key.
        this.#stackState = "mismatched";
      } else {
        this.#stackRouteMismatchAlerted = false;
        if (forgedSealed === undefined || forgedSealed.signingPublicKey === stackTarget.measuredKey) {
          this.#sealedRouteMismatchAlerted = false;
        }
        this.#stackState = "matched";
      }
      if (wasStackPresent && this.#stackState === "absent") {
        this.#hold(stackTarget.relayId, stackTarget.measuredKey, now);
      }
    }
    // A held relay back under its key is served from what it sealed; under another key it is another relay.
    for (const [relayId, held] of this.#held) {
      const key = this.signingKeyOf(relayId);
      // Away: held for the window, and with no end while this boot's vault keeps its accounts.
      if (key === undefined && (now - held.since < this.#absenceMs || (stackTarget !== null && stackTarget.vault && relayId === stackTarget.relayId))) continue;
      this.#held.delete(relayId);
      if (key !== held.signingPublicKey && !removed.includes(relayId)) removed.push(relayId);
    }
    // After the swap, so the credential store's live key lookup already reads the updated key or "not in the registry".
    for (const relayId of removed) this.#removed?.(relayId);
    for (const relayId of changed) this.#changed?.(relayId);
    return { removed, added, changed };
  }

  /** Emit the once-per-onset security alert when a snapshot advertises a key differing from `LANE_STACK_RELAY_KEY`. */
  #alertKeyMismatch(relayId: string, source: "stack" | "sealed", measuredKey: string, snapshotKey: string): void {
    this.#log({
      level: "alert",
      event: "lane_stack_relay_key_mismatch",
      alert_key: `lane_stack_relay_key_mismatch:${relayId}`,
      relay_id: relayId,
      source,
      measured_key_prefix: measuredKey.slice(0, 12),
      snapshot_key_prefix: snapshotKey.slice(0, 12),
    });
  }

  /** Start holding a relay that left the snapshot, unless it is held already (its absence runs from when it first left). */
  #hold(relayId: string, signingPublicKey: string, now: number): void {
    if (!this.#held.has(relayId)) this.#held.set(relayId, { signingPublicKey, since: now });
  }

  /** The relays that left the snapshot and are held, not cleared yet, by id. */
  heldRelayIds(): readonly string[] {
    return [...this.#held.keys()].sort();
  }

  /**
   * S22/S28/P0-14: follow the relay-stack layout's relay. Its stack record is not a registry entry
   * (`get` and `relays` never name it: it has no scheduler), and `measuredRelayKey` (required, 64
   * lowercase hex from `LANE_STACK_RELAY_KEY`) is the sole key `signingKeyOf` ever returns for it —
   * any substituted `signingPublicKey` in a snapshot is ignored and alerted once per onset.
   *
   * `vault`: this boot keeps the relay's accounts in a vault (phase 2, on the relay's image). Then an
   * absence of any length only holds it, and it is cleared by `clearRelay`: nothing would seal the
   * accounts again (the class's note).
   */
  trackStackRelay(relayId: string, options: { readonly measuredRelayKey: string; readonly vault?: boolean }): void {
    if (typeof options?.measuredRelayKey !== "string") {
      throw new Error(`stack relay ${relayId}'s measured key is required (64 lowercase hex)`);
    }
    requireKey(options.measuredRelayKey, `stack relay ${relayId}'s measured key`);
    this.#byId.clear();
    this.#stackTarget = { relayId, measuredKey: options.measuredRelayKey, vault: options.vault === true };
    this.#stackState = "absent";
    this.#stackRouteMismatchAlerted = false;
    this.#sealedRouteMismatchAlerted = false;
  }

  /**
   * The stack relay's own record from a `stack.config` answer (`relay_record`), or null when the answer carried none. Only
   * the tracked stack relay's is kept; a change is judged against the last snapshot at once (`refresh`).
   */
  setStackRecord(relayId: string, record: { readonly signing_public_key: string } | null): void {
    if (this.#stackTarget === null || relayId !== this.#stackTarget.relayId) return;
    const next = record === null ? null : { relayId, signingPublicKey: record.signing_public_key };
    if (next?.signingPublicKey === this.#configRecord?.signingPublicKey) return;
    this.#configRecord = next;
    if (this.#lastSnapshot !== null) this.refresh(this.#lastSnapshot);
  }

  /** Whether the latest snapshot's stack route for `relayId` matched the boot-measured `LANE_STACK_RELAY_KEY`. */
  stackSnapshotKeyMatched(relayId: string): boolean {
    return this.#stackTarget !== null && relayId === this.#stackTarget.relayId && this.#stackState === "matched";
  }

  /**
   * The Ed25519 key (lowercase hex) a relay signs its pushes with: in stack layout, always the
   * boot-measured `LANE_STACK_RELAY_KEY` for the measured relay id (never a snapshot key and never
   * another relay); outside stack layout, the registry entry's key.
   */
  signingKeyOf(relayId: string): string | undefined {
    if (this.#stackTarget !== null) {
      return relayId === this.#stackTarget.relayId && this.#stackState !== "absent" ? this.#stackTarget.measuredKey : undefined;
    }
    return this.#byId.get(relayId)?.signingPublicKey;
  }

  /** Clear one relay now, a definite end (§C.2): the registry, its hold and every store. */
  clearRelay(relayId: string): boolean {
    const stack = this.#stackTarget !== null && this.#stackState !== "absent" && this.#stackTarget.relayId === relayId;
    const held = this.#held.delete(relayId);
    if (!this.#byId.delete(relayId) && !stack && !held) return false;
    if (stack) this.#stackState = "absent";
    this.#removed?.(relayId);
    return true;
  }

  get(relayId: string): LaneRelay | undefined {
    return this.#byId.get(relayId);
  }

  get relays(): readonly LaneRelay[] {
    return [...this.#byId.values()];
  }
}

/**
 * Whether a relay's scheduler record changed between two snapshots (D10): the URL the client signs
 * calls to, and the key id/public key pair it verifies answers with. The relay's own signing key is
 * not here — it authenticates credentials and policy, which this record change does not affect.
 */
function schedulerRecordChanged(before: LaneRelay, after: LaneRelay): boolean {
  return before.schedulerUrl !== after.schedulerUrl || before.schedulerPublicKey !== after.schedulerPublicKey || before.schedulerKeyId !== after.schedulerKeyId;
}
